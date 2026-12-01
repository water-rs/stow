//! Cloudflare Workers bootstrap: binds the scheduler Durable Object,
//! the CF cache, and GHCR config, then mounts the public API routes.

use skyzen::routing::{CreateRouteNode, Route, RouteNode, Router};
use skyzen::runtime::wasm;
use skyzen::utils::State;
use skyzen_cloudflare::worker::send::{IntoSendFuture as _, SendWrapper};
use skyzen_cloudflare::{CfCache, CfDurableNamespace};

use stow_types::admission;

use crate::api::GhcrConfig;
use crate::stats::StatsContext;
use crate::{api, env_binding, ghcr, github_auth, release_hook, runtime_settings, webhook};

const SCHEDULER_BINDING: &str = "SCHEDULER";
const GITHUB_REPO_BINDING: &str = "GITHUB_REPO";
const STOW_OIDC_AUDIENCE_BINDING: &str = "STOW_OIDC_AUDIENCE";
pub const GHCR_BASE_URL_BINDING: &str = "GHCR_BASE_URL";
const STOW_LOCAL_CI_URL_BINDING: &str = "STOW_LOCAL_CI_URL";
const STOW_GITHUB_API_URL_BINDING: &str = "STOW_GITHUB_API_URL";
const GITHUB_APP_ID_BINDING: &str = "GITHUB_APP_ID";
const GITHUB_APP_INSTALLATION_ID_BINDING: &str = "GITHUB_APP_INSTALLATION_ID";
const GITHUB_APP_PRIVATE_KEY_BINDING: &str = "GITHUB_APP_PRIVATE_KEY";
const GITHUB_APP_SLUG_BINDING: &str = "GITHUB_APP_SLUG";
const STOW_POW_CHALLENGE_SECRET_BINDING: &str = "STOW_POW_CHALLENGE_SECRET";
const STOW_POW_MIN_BITS_BINDING: &str = "STOW_POW_MIN_BITS";
const TURNSTILE_SECRET_KEY_BINDING: &str = "TURNSTILE_SECRET_KEY";
const TURNSTILE_HOSTNAME_BINDING: &str = "TURNSTILE_HOSTNAME";
const STOW_ANALYTICS_BINDING: &str = "STOW_ANALYTICS";
const CF_ACCOUNT_ID_BINDING: &str = "CF_ACCOUNT_ID";
const CF_ANALYTICS_TOKEN_BINDING: &str = "CF_ANALYTICS_TOKEN";
const STOW_STATS_SQL_URL_BINDING: &str = "STOW_STATS_SQL_URL";
const STOW_STATS_BINDING: &str = "STOW_STATS";
const STOW_STATS_SALT_SECRET_BINDING: &str = "STOW_STATS_SALT_SECRET";
const STOW_GITHUB_WEBHOOK_SECRET_BINDING: &str = "STOW_GITHUB_WEBHOOK_SECRET";
const WORKFLOW_WEBHOOK_SECRET_BINDING: &str = "WORKFLOW_WEBHOOK_SECRET";
const STOW_NEWRELEASES_WEBHOOK_SECRET_BINDING: &str = "STOW_NEWRELEASES_WEBHOOK_SECRET";

/// `WinterCG` `fetch` export the generated Worker shim calls.
///
/// Written by hand rather than `#[skyzen::main]`: the macro's entry function
/// takes no arguments and 0.3 removed the ambient `current_env()`, so the
/// only way to keep reading every binding eagerly at startup is to take the
/// `env` that `launch` hands the endpoint factory.
#[::skyzen::wasm_bindgen::prelude::wasm_bindgen(wasm_bindgen = ::skyzen::wasm_bindgen)]
#[expect(
    clippy::future_not_send,
    reason = "the isolate's router is per-thread and not Send; a wasm-bindgen export never crosses threads"
)]
pub async fn fetch(
    request: wasm::Request,
    env: wasm::Env,
    ctx: wasm::ExecutionContext,
) -> Result<wasm::Response, skyzen::wasm_bindgen::JsValue> {
    crate::console_log::init();
    wasm::launch(|env| async move { worker(&env) }, request, env, ctx).await
}

/// The Cloudflare Cron Trigger's `scheduled` export (stow#1100):
/// dispatches the workflows the deployed `STOW_PERIODIC_WORKFLOWS` names
/// for the cron expression that fired. Binding reads fail the tick —
/// the invocation shows as failed in Workers Logs — and a failed
/// dispatch is mailed; see [`crate::periodic`].
#[::skyzen::scheduled]
pub async fn scheduled(
    event: skyzen::events::ScheduledTick,
    env: wasm::Env,
) -> Result<(), crate::periodic::TickFailed> {
    crate::console_log::init();
    let schedule = env_binding::required_string(&env, stow_types::periodic::SCHEDULE_BINDING)
        .parse::<stow_types::periodic::PeriodicSchedule>()
        .unwrap_or_else(|error| panic!("{error}"));
    let scheduler = CfDurableNamespace::from_env(&env, SCHEDULER_BINDING).unwrap_or_else(|error| {
        panic!("failed to load Durable Object binding '{SCHEDULER_BINDING}': {error}")
    });
    let alerter = crate::email::EdgeAlerter::new(&env);
    let tracker = CfCache::default();
    crate::periodic::run_tick(
        &schedule,
        &event.cron,
        &SchedulerDispatcher(SendWrapper::new(scheduler)),
        &alerter,
        &tracker,
    )
    .await
}

/// Dispatches a due workflow through the scheduler Durable Object, which
/// holds the GitHub App token cache.
struct SchedulerDispatcher(SendWrapper<CfDurableNamespace>);

impl crate::periodic::Dispatcher for SchedulerDispatcher {
    fn dispatch(
        &self,
        request: &stow_types::periodic::WorkflowFile,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        let request = request.clone();
        async move {
            crate::scheduler_client::send_periodic_dispatch(&self.0, &request)
                .into_send()
                .await
                .map_err(|error| error.to_string())
        }
    }
}

fn worker(
    env: &wasm::Env,
) -> crate::no_store::NoStoreOnError<
    crate::faults::OverloadFaults<Router, skyzen_cloudflare::worker::AnalyticsEngineDataset>,
> {
    let scheduler = CfDurableNamespace::from_env(env, SCHEDULER_BINDING).unwrap_or_else(|error| {
        panic!("failed to load Durable Object binding '{SCHEDULER_BINDING}': {error}")
    });
    let cache = CfCache::default();
    let analytics = env_binding::required_analytics_dataset(env, STOW_ANALYTICS_BINDING);
    let account_id = env_binding::required_string(env, CF_ACCOUNT_ID_BINDING);
    let stats = StatsContext {
        dataset: env_binding::required_analytics_dataset(env, STOW_STATS_BINDING),
        salt_secret: env_binding::required_string(env, STOW_STATS_SALT_SECRET_BINDING),
        analytics_token: env_binding::required_string(env, CF_ANALYTICS_TOKEN_BINDING),
        // `STOW_STATS_SQL_URL` is the mock manifest's override; it is
        // absent in production, where the route always posts the account's
        // real endpoint. The token rides in Authorization, so the same
        // loopback rule `STOW_LOCAL_CI_URL` gets applies here.
        sql_url: env_binding::optional_string(env, STOW_STATS_SQL_URL_BINDING).map_or_else(
            || {
                format!(
                    "{}/{}/analytics_engine/sql",
                    crate::stats::SQL_API_URL,
                    account_id
                )
            },
            |url| {
                crate::scheduler::object::loopback_url("STOW_STATS_SQL_URL", &url)
                    .unwrap_or_else(|error| panic!("{error}"))
            },
        ),
    };
    // The scheduler Durable Object reads the same bindings lazily on each
    // dispatch pass; probing them here fails worker startup on a missing
    // App credential instead of surfacing it as a burned dispatch
    // attempt. Local-CI dispatch needs none of them.
    let local_ci_url = env_binding::optional_string(env, STOW_LOCAL_CI_URL_BINDING);
    if local_ci_url.is_none() {
        env_binding::required_string(env, GITHUB_APP_ID_BINDING);
        env_binding::required_string(env, GITHUB_APP_INSTALLATION_ID_BINDING);
        env_binding::required_string(env, GITHUB_APP_PRIVATE_KEY_BINDING);
    }
    // The webhook's `in_progress` filter needs the App's bot login in
    // every deployment — under `STOW_LOCAL_CI_URL` the mock CI stamps
    // the same `<slug>[bot]` on its dispatches (stow#940).
    let app_bot_login = format!(
        "{}[bot]",
        env_binding::required_string(env, GITHUB_APP_SLUG_BINDING)
    );
    // The bearer check's GitHub probes: `STOW_LOCAL_CI_URL` marks the
    // mock stack, where they must resolve inside it — a mock manifest
    // that forgets `STOW_GITHUB_API_URL` fails startup rather than
    // letting the trusted lanes reach the real API (stow#793). A set
    // value pins to loopback like `STOW_STATS_SQL_URL`, because the
    // caller's credential rides in `Authorization`.
    let probe_base_url = match env_binding::optional_string(env, STOW_GITHUB_API_URL_BINDING) {
        Some(url) => Some(
            crate::scheduler::object::loopback_url(STOW_GITHUB_API_URL_BINDING, &url)
                .unwrap_or_else(|error| panic!("{error}")),
        ),
        None if local_ci_url.is_some() => panic!(
            "{STOW_GITHUB_API_URL_BINDING} is required when {STOW_LOCAL_CI_URL_BINDING} is set: \
             the mock stack's bearer check must stay inside it"
        ),
        None => None,
    };
    let ghcr = GhcrConfig {
        base_url: env_binding::optional_string(env, GHCR_BASE_URL_BINDING)
            .unwrap_or_else(|| ghcr::default_base_url().to_owned()),
        tokens: crate::registry_auth::RegistryTokens::default(),
        trust_mode: if local_ci_url.is_some() {
            crate::records_verify::TrustMode::MockEnvelope
        } else {
            crate::records_verify::TrustMode::FulcioBuildWorkflow
        },
    };
    let resolver_settings = runtime_settings::ResolverSettings::from_env(env);
    let pow_admission = api::PowAdmission {
        challenge_secret: env_binding::required_string(env, STOW_POW_CHALLENGE_SECRET_BINDING),
        min_bits: env_binding::optional_u32(env, STOW_POW_MIN_BITS_BINDING)
            .unwrap_or(admission::DEFAULT_POW_MIN_BITS),
    };

    // When the GitHub trust check upstream is rate-limited, this renders
    // the 503 with the `Retry-After` GitHub asked for.
    let trust_gate = github_auth::TrustRateLimitGate;

    let mut nodes = anonymous_nodes();
    nodes.extend(trusted_nodes(&trust_gate));
    // The GitHub `workflow_run` webhook's authentication is its
    // `X-Hub-Signature-256` HMAC — it carries neither the trust gate's
    // caller credential nor the zone WAF rules' shedding (completions
    // must drain during a partial reopen).
    nodes.push("/api/v1/github/workflow-run".post(webhook::github_workflow_run));
    // Same shape: the newreleases.io delivery's authentication is its
    // `X-Newreleases-Signature` HMAC under the webhook's own secret.
    nodes.push("/api/v1/newreleases/release".post(release_hook::newreleases_release));

    let router = Route::new(nodes)
        .with(State(scheduler))
        .with(State(cache))
        .with(State(analytics.clone()))
        .with(State(stats))
        .with(State(ghcr))
        .with(State(resolver_settings))
        .with(State(pow_admission))
        .with(State(crate::turnstile::CfTurnstileVerifier::new(
            env_binding::required_string(env, TURNSTILE_SECRET_KEY_BINDING),
            env_binding::required_string(env, TURNSTILE_HOSTNAME_BINDING),
        )))
        .with(State(github_auth::GitHubTrustConfig {
            repo: env_binding::required_string(env, GITHUB_REPO_BINDING),
            oidc_audience: env_binding::required_string(env, STOW_OIDC_AUDIENCE_BINDING),
            probe_base_url,
        }))
        .with(State(github_auth::CfJwks::default()))
        .with(State(github_auth::PushVerdicts::default()))
        .with(State(webhook::WebhookSecret(env_binding::required_string(
            env,
            STOW_GITHUB_WEBHOOK_SECRET_BINDING,
        ))))
        .with(State(webhook::WorkflowWebhookSecret(
            env_binding::required_string(env, WORKFLOW_WEBHOOK_SECRET_BINDING),
        )))
        .with(State(webhook::AppBotLogin(app_bot_login)))
        .with(State(release_hook::NewreleasesSecret(
            env_binding::required_string(env, STOW_NEWRELEASES_WEBHOOK_SECRET_BINDING),
        )))
        .build();

    // The outermost response boundary — every error answer leaves here,
    // so `Cache-Control: no-store` is stamped in one place rather than
    // per handler (`no_store` module docs). Inside it, the fault
    // recorder counts each overload-marked answer into the bound
    // Analytics Engine dataset (stow#888; `faults` module docs).
    crate::no_store::NoStoreOnError::new(crate::faults::OverloadFaults::new(router, analytics))
}

/// Every route that requires a trusted caller — the admin surface and
/// the scheduler lane — each wrapped in `gate` so a rate-limited GitHub
/// trust check answers 503 + `Retry-After` instead of the bare error
/// envelope.
fn trusted_nodes(gate: &github_auth::TrustRateLimitGate) -> [RouteNode; 2] {
    [
        "/api/v1/admin"
            .route((
                "/index/published".post(api::record_published_index),
                // Nested to stay under the router's route-tuple arity —
                // the URLs are unchanged.
                Route::new((
                    "/dispatch-freeze"
                        .at(api::get_dispatch_freeze)
                        .post(api::set_dispatch_freeze),
                    "/dispatch-cap"
                        .at(api::get_dispatch_cap)
                        .post(api::set_dispatch_cap),
                    "/dispatch-rate"
                        .at(api::get_dispatch_rate)
                        .post(api::set_dispatch_rate),
                    "/min-cli-version"
                        .at(api::get_min_cli_version)
                        .post(api::set_min_cli_version),
                    "/cost-budget"
                        .at(api::get_cost_budget)
                        .post(api::set_cost_budget),
                )),
                "/release-priority"
                    .at(api::get_release_priority)
                    .post(api::set_release_priority),
                "/memory-line"
                    .at(api::get_memory_line)
                    .post(api::set_memory_line),
                "/queue".at(api::admin_queue_list),
                "/queue/retry".post(api::admin_queue_retry),
                "/queue/cancel".post(api::admin_queue_cancel),
                "/queue/promote".post(api::admin_queue_promote),
                "/queue/purge".post(api::admin_queue_purge),
                "/queue/complete-run".post(api::admin_queue_complete_run),
                "/scheduler/reset".post(api::admin_scheduler_reset),
                // Nested to stay under the router's route-tuple arity —
                // the URLs are unchanged.
                "/scheduler/budget".route((
                    "".post(api::admin_scheduler_budget),
                    "/seed".post(api::admin_scheduler_budget_seed),
                    "/rearm".post(api::admin_scheduler_budget_rearm),
                    "/ledger".at(api::admin_scheduler_budget_ledger),
                )),
                "/scheduler/demand".post(api::admin_scheduler_demand),
                "/scheduler/demand-feed".route((
                    "/query".post(api::admin_scheduler_demand_feed_query),
                    "/begin".post(api::admin_scheduler_demand_feed_begin),
                    "/page".post(api::admin_scheduler_demand_feed_page),
                    "/complete".post(api::admin_scheduler_demand_feed_complete),
                    "/cleanup".post(api::admin_scheduler_demand_feed_cleanup),
                    "/deliver".post(api::admin_scheduler_demand_feed_deliver),
                    "/status".at(api::admin_scheduler_demand_feed_status),
                )),
                "/status".at(api::admin_status),
            ))
            .with(gate.clone()),
        "/api/v1/scheduler"
            .route((
                "/tasks/submit".post(api::submit_scheduler_tasks),
                "/tasks/submit-ids".post(api::submit_task_ids),
                "/requests/{request_id}/outcome".post(api::scheduler_request_outcome),
                "/status".at(api::scheduler_status),
                "/health".at(api::scheduler_health),
            ))
            .with(gate.clone()),
    ]
}

/// Every route an unauthenticated caller can reach — artifact byte reads,
/// catalog search, miss-admission minting and enqueue redemption, the
/// human request lane, and the stats and request-status reads the
/// Pages-served site calls. The anonymous-traffic breaker
/// is the zone's `stow maintenance: anonymous` WAF rule (`stow-admin
/// maintenance`), not a gate here — blocked requests never invoke the
/// Worker. The `scheduler_lanes` mounts share their path constants with
/// that rule's `scheduler lanes` scope, so the rule and the router can
/// never disagree on which lanes reach the Durable Object.
fn anonymous_nodes() -> Vec<RouteNode> {
    use stow_types::api::scheduler_lanes as lanes;
    vec![
        "/api/v1/bundles/{rustc_version}/{digest}".at(api::get_bundle),
        "/api/v1/crates".route((
            "/search".at(api::search_crates),
            "/{crate_name}/versions".at(api::crate_versions),
            "/{crate_name}/versions/{version}/features".at(api::crate_features),
        )),
        lanes::ADMISSIONS.post(api::mint_miss_admissions),
        "/api/v1/build-report".post(api::build_report),
        "/api/v1/stats".at(api::usage_stats),
        lanes::ENQUEUE.post(api::enqueue_admitted_task),
        lanes::REQUESTS.post(api::submit_crate_request),
        lanes::REQUEST.at(api::crate_request_status),
    ]
}
