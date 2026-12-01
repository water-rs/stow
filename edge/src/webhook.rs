//! `POST /api/v1/github/workflow-run` — GitHub's `workflow_run` webhook.
//!
//! Completion reaches the scheduler here instead of from CI (stow#455):
//! `build-crate.yml` sets `run-name` to `<rustc>-<task_id>`, GitHub
//! delivers the run's `completed` event signed `sha256=<HMAC-SHA256>` with
//! `X-Hub-Signature-256` over the raw body under the
//! `STOW_GITHUB_WEBHOOK_SECRET` binding, and this route parses
//! `display_title` back into its rustc and task id, verifies the run's
//! signed records artifact in GHCR, and forwards the settled outcome
//! to the scheduler — one task, one run (stow#876).
//!
//! The route carries no caller-credential gate: the HMAC signature is the
//! authentication. Shed control lives in the zone WAF maintenance rules
//! (`admin/src/maintenance.rs`): the `lanes` scope covers only the
//! scheduler-lane paths, so a partial reopen keeps draining completions,
//! and the `anonymous` scope carves `/api/v1/github` out alongside the
//! trusted prefixes for the same reason. Only `all` blocks the route —
//! the whole site is down then, and a delivery sent during the outage is
//! lost: GitHub never redelivers on its own, and stale-dispatch recovery
//! reclaims the row a lost completion left behind.

use std::future::Future;

#[cfg(target_arch = "wasm32")]
use crate::api::OkResponse;
use crate::errors::{GetArtifactError, SchedulerClientError};
#[cfg(target_arch = "wasm32")]
use crate::scheduler_client;
#[cfg(not(target_arch = "wasm32"))]
use hmac::{Hmac, KeyInit, Mac};
#[cfg(not(target_arch = "wasm32"))]
use sha2::Sha256;
use skyzen::Request;
use skyzen::extract::Extractor;
#[cfg(target_arch = "wasm32")]
use skyzen::utils::Json;
use skyzen::utils::State;
#[cfg(target_arch = "wasm32")]
use skyzen_cloudflare::CfDurableNamespace;
#[cfg(target_arch = "wasm32")]
use skyzen_cloudflare::worker::send::IntoSendFuture as _;
use stow_types::api::{TaskRunUpdate, WorkflowRunComplete};
use stow_types::records::parse_run_title;

#[cfg(not(target_arch = "wasm32"))]
type HmacSha256 = Hmac<Sha256>;

/// The `STOW_GITHUB_WEBHOOK_SECRET` binding, stored via `State`.
#[derive(Debug, Clone)]
pub struct WebhookSecret(pub String);

/// The `WORKFLOW_WEBHOOK_SECRET` binding, stored via `State` — verifies
/// enterprise/org `workflow_job` deliveries separately from
/// `STOW_GITHUB_WEBHOOK_SECRET` so occupancy webhooks cannot forge
/// trusted `workflow_run` build completions.
#[derive(Debug, Clone)]
pub struct WorkflowWebhookSecret(pub String);

/// The `GITHUB_APP_SLUG` binding rendered into the
/// `triggering_actor.login` a scheduler-dispatched run carries —
/// `<slug>[bot]`. A `build-crate.yml` `in_progress` delivery whose run
/// carries it forwards nothing: the CI listing's reconcile reports own
/// runs' running state instead (stow#940). Required at worker startup
/// in every deployment — the mock stack sets it to the slug the local
/// CI stamps.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[derive(Debug, Clone)]
pub struct AppBotLogin(pub String);

/// The webhook's signing headers and the raw body they cover, pulled off
/// the request by [`SignedDelivery`]'s extractor.
struct SignedDelivery {
    /// The `X-GitHub-Event` value — only `workflow_run` events are
    /// consumed.
    event: String,
    /// The `X-Hub-Signature-256` header (`sha256=<hex>`).
    signature: String,
    /// The exact body bytes the signature covers — never the
    /// deserialized JSON, whose re-serialization GitHub does not promise
    /// is byte-identical.
    body: Vec<u8>,
}

impl Extractor for SignedDelivery {
    type Error = GetArtifactError;

    async fn extract(request: &mut Request) -> Result<Self, Self::Error> {
        let header = |name: &str| -> Result<String, GetArtifactError> {
            request
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
                .ok_or_else(|| {
                    GetArtifactError::BadRequestWithMessage(format!(
                        "missing required `{name}` header"
                    ))
                })
        };
        let event = header("X-GitHub-Event")?;
        let signature = header("X-Hub-Signature-256")?;
        let body = skyzen_core::take_body_bytes::<Self>(request)
            .await
            .map_err(|error| {
                GetArtifactError::BadRequestWithMessage(format!("read webhook body: {error}"))
            })?
            .to_vec();
        Ok(Self {
            event,
            signature,
            body,
        })
    }
}

/// A delivery after its HMAC signature verified — the raw event name and
/// body, undecoded. Verification runs before any payload inspection:
/// GitHub's `ping` and the `workflow_run` subscription's
/// `requested`/`in_progress` deliveries all reach the handler, which
/// answers 200 to everything it does not consume.
#[derive(Debug)]
pub struct VerifiedDelivery {
    /// `X-GitHub-Event`.
    event: String,
    /// The exact body bytes the signature covered.
    body: Vec<u8>,
}

impl Extractor for VerifiedDelivery {
    type Error = GetArtifactError;

    async fn extract(request: &mut Request) -> Result<Self, Self::Error> {
        let delivery = SignedDelivery::extract(request).await?;
        let State(run_secret) =
            State::<WebhookSecret>::extract(request)
                .await
                .map_err(|error| {
                    GetArtifactError::InternalWithMessage(format!(
                        "webhook secret binding missing: {error}"
                    ))
                })?;
        let State(job_secret) = State::<WorkflowWebhookSecret>::extract(request)
            .await
            .map_err(|error| {
                GetArtifactError::InternalWithMessage(format!(
                    "workflow webhook secret binding missing: {error}"
                ))
            })?;
        match delivery.event.as_str() {
            "workflow_job" => {
                verify_signature(&job_secret.0, &delivery.signature, &delivery.body).await?;
            }
            "ping" => {
                if verify_signature(&run_secret.0, &delivery.signature, &delivery.body)
                    .await
                    .is_err()
                {
                    verify_signature(&job_secret.0, &delivery.signature, &delivery.body).await?;
                }
            }
            _ => verify_signature(&run_secret.0, &delivery.signature, &delivery.body).await?,
        }
        Ok(Self {
            event: delivery.event,
            body: delivery.body,
        })
    }
}

/// The `workflow_run` object fields this route reads — GitHub sends the
/// full run document; the rest is ignored.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[derive(Debug, serde::Deserialize)]
struct WorkflowRunFields {
    /// `run-name` — the title the trusted workflow stamps.
    display_title: String,
    /// What dispatched the run — must be `workflow_dispatch`.
    event: String,
    head_branch: String,
    path: String,
    /// Read by the task forward's report and the request run update.
    conclusion: Option<String>,
    id: u64,
    /// `run_attempt` — GitHub's attempt number for the run, a positive
    /// integer. Read by the task forward's report.
    run_attempt: std::num::NonZeroU32,
    /// Read by the task forward's report and the request run update.
    html_url: Option<String>,
    /// The repo the head commit lives in — a fork's run names its fork.
    head_repository: RepoRef,
    /// `triggering_actor` — whose dispatch started the run: the App's
    /// `<slug>[bot]` login on a scheduler dispatch, an operator's login
    /// on one dispatched by hand (stow#940). A delivery without it
    /// fails the parse — GitHub always sends it.
    triggering_actor: RunActor,
}

/// `triggering_actor` — only `login` is read.
#[derive(Debug, serde::Deserialize)]
struct RunActor {
    login: String,
}

/// `full_name` (`owner/name`) of a repo the payload carries.
#[derive(Debug, serde::Deserialize)]
struct RepoRef {
    full_name: String,
}

#[derive(Debug, serde::Deserialize)]
struct WorkflowRunEvent {
    /// The repo the workflow belongs to — the trusted repo.
    repository: RepoRef,
    workflow_run: WorkflowRunFields,
}

/// Single-pass decode of a `workflow_run` webhook JSON object.
///
/// GitHub emits `"action"` first in the object, so non-lifecycle deliveries
/// (`requested`/`queued`/`waiting`) skip `repository`, `workflow_run`, and
/// every other field via `IgnoredAny` without allocating or parsing them;
/// `in_progress` and `completed` deserialize `repository` and `workflow_run`
/// directly in the same pass. Out-of-order JSON where `repository` or
/// `workflow_run` precedes `action` is buffered as a `serde_json::Value` and
/// decoded only if `action` turns out to be a lifecycle action.
enum DecodedWorkflowRunDelivery {
    Lifecycle(String, Box<WorkflowRunEvent>),
    Ignored,
}

impl<'de> serde::Deserialize<'de> for DecodedWorkflowRunDelivery {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = DecodedWorkflowRunDelivery;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a GitHub workflow_run webhook object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                use serde::de::{Error as _, IgnoredAny};

                let mut action: Option<String> = None;
                let mut repository: Option<RepoRef> = None;
                let mut workflow_run: Option<WorkflowRunFields> = None;
                let mut pending_repository: Option<serde_json::Value> = None;
                let mut pending_workflow_run: Option<serde_json::Value> = None;

                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "action" => {
                            if action.is_some() {
                                return Err(A::Error::duplicate_field("action"));
                            }
                            action = Some(map.next_value::<String>()?);
                        }
                        "repository" => match action.as_deref() {
                            Some("in_progress" | "completed") => {
                                if repository.is_some() || pending_repository.is_some() {
                                    return Err(A::Error::duplicate_field("repository"));
                                }
                                repository = Some(map.next_value::<RepoRef>()?);
                            }
                            Some(_) => {
                                let _ = map.next_value::<IgnoredAny>()?;
                            }
                            None => {
                                if pending_repository.is_some() {
                                    return Err(A::Error::duplicate_field("repository"));
                                }
                                pending_repository = Some(map.next_value::<serde_json::Value>()?);
                            }
                        },
                        "workflow_run" => match action.as_deref() {
                            Some("in_progress" | "completed") => {
                                if workflow_run.is_some() || pending_workflow_run.is_some() {
                                    return Err(A::Error::duplicate_field("workflow_run"));
                                }
                                workflow_run = Some(map.next_value::<WorkflowRunFields>()?);
                            }
                            Some(_) => {
                                let _ = map.next_value::<IgnoredAny>()?;
                            }
                            None => {
                                if pending_workflow_run.is_some() {
                                    return Err(A::Error::duplicate_field("workflow_run"));
                                }
                                pending_workflow_run = Some(map.next_value::<serde_json::Value>()?);
                            }
                        },
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                let action = action.ok_or_else(|| A::Error::missing_field("action"))?;
                if action != "in_progress" && action != "completed" {
                    return Ok(DecodedWorkflowRunDelivery::Ignored);
                }

                let repository = match (repository, pending_repository) {
                    (Some(repo), _) => repo,
                    (None, Some(raw)) => serde_json::from_value(raw).map_err(A::Error::custom)?,
                    (None, None) => return Err(A::Error::missing_field("repository")),
                };
                let workflow_run = match (workflow_run, pending_workflow_run) {
                    (Some(run), _) => run,
                    (None, Some(raw)) => serde_json::from_value(raw).map_err(A::Error::custom)?,
                    (None, None) => return Err(A::Error::missing_field("workflow_run")),
                };
                Ok(DecodedWorkflowRunDelivery::Lifecycle(
                    action,
                    Box::new(WorkflowRunEvent {
                        repository,
                        workflow_run,
                    }),
                ))
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

/// The `workflow_job` payload fields read for enterprise dynamic yielding
/// (stow#1697).
#[derive(serde::Deserialize)]
struct WorkflowJobEvent {
    action: String,
    repository: RepoRef,
    workflow_job: WorkflowJobFields,
}

#[derive(serde::Deserialize)]
struct WorkflowJobFields {
    id: u64,
    #[serde(default)]
    labels: Vec<String>,
}

/// Infer the GitHub-hosted runner family from a `workflow_job`'s `labels`,
/// returning `None` for self-hosted jobs (which do not consume the shared
/// GitHub-hosted 500-runner pool).
fn hosted_runner_family(labels: &[String]) -> Option<stow_types::api::RunnerFamily> {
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
        return Some(stow_types::api::RunnerFamily::MacOs);
    }
    if labels
        .iter()
        .any(|label| label.to_ascii_lowercase().starts_with("windows"))
    {
        return Some(stow_types::api::RunnerFamily::Windows);
    }
    if labels.iter().any(|label| {
        let lower = label.to_ascii_lowercase();
        (lower.starts_with("ubuntu") || lower.starts_with("linux")) && lower.contains("arm")
    }) {
        return Some(stow_types::api::RunnerFamily::LinuxArm);
    }
    Some(stow_types::api::RunnerFamily::Linux)
}

/// Decode a signed `workflow_job` delivery for an external repository on a
/// GitHub-hosted runner into an [`stow_types::api::EnterpriseJobUpdate`].
///
/// Returns `Ok(None)` without touching the scheduler DO when:
/// - `repository.full_name` is `water-rs/stow` (already tracked via `workflow_run`),
/// - `action` is not `queued`, `in_progress`, or `completed`, or
/// - `labels` include `self-hosted`.
fn decode_enterprise_job_update(
    delivery: &VerifiedDelivery,
) -> Result<Option<stow_types::api::EnterpriseJobUpdate>, GetArtifactError> {
    let event: WorkflowJobEvent = serde_json::from_slice(&delivery.body).map_err(|error| {
        GetArtifactError::BadRequestWithMessage(format!("malformed workflow_job payload: {error}"))
    })?;
    if event.repository.full_name == stow_types::trusted_builder::REPOSITORY {
        return Ok(None);
    }
    let (active, queued) = match event.action.as_str() {
        "queued" => (true, true),
        "in_progress" => (true, false),
        "completed" => (false, false),
        _ => return Ok(None),
    };
    let Some(family) = hosted_runner_family(&event.workflow_job.labels) else {
        return Ok(None);
    };
    Ok(Some(stow_types::api::EnterpriseJobUpdate {
        job_id: event.workflow_job.id,
        family,
        active,
        queued,
    }))
}

/// Decode a signed delivery into the `workflow_run` event plus its
/// action. `None` covers everything this hook does not consume —
/// non-`workflow_run` events (`ping`) answer 200 so GitHub's delivery
/// log stays clean; the action is returned for the caller to gate per
/// workflow (a build run is consumed on `completed`, a resolve run on
/// `in_progress` and `completed`). `Err` is a 400: the signature was
/// fine but the payload is not the shape GitHub documented.
fn decode_delivery(
    delivery: &VerifiedDelivery,
) -> Result<Option<(String, WorkflowRunEvent)>, GetArtifactError> {
    if delivery.event != "workflow_run" {
        return Ok(None);
    }
    match serde_json::from_slice::<DecodedWorkflowRunDelivery>(&delivery.body).map_err(|error| {
        GetArtifactError::BadRequestWithMessage(format!("malformed workflow_run payload: {error}"))
    })? {
        DecodedWorkflowRunDelivery::Lifecycle(action, event) => Ok(Some((action, *event))),
        DecodedWorkflowRunDelivery::Ignored => Ok(None),
    }
}

/// The subject a pinned run's `run-name` decodes to — each trusted
/// workflow stamps its own shape.
#[derive(Debug)]
enum RunSubject<'a> {
    /// `build-crate.yml`'s `<rustc>-<task_id>` — a build task's own
    /// run (stow#876).
    Task {
        /// The rustc the task built under.
        rustc_version: &'a str,
        /// The task the run reports on.
        task_id: &'a str,
    },
    /// `resolve-request.yml`'s `resolve-a<attempt>-<request_id>` — the
    /// human request record's lifecycle signal (stow#428).
    Request {
        /// The record's dispatch epoch the run served.
        attempt: u32,
        /// The request record the run served.
        request_id: &'a str,
    },
}

/// The authority boundary a run event must sit inside — a fork or a
/// feature-branch run's signature still verifies, so the run's own
/// fields are what make it ours: a trusted workflow's file
/// (`build-crate.yml` or `resolve-request.yml`), on a release tag (a run
/// started by the previous release's dispatch still completes after a
/// deploy, so any release tag counts, not only the edge's own),
/// dispatched by `workflow_dispatch`, in the trusted repository (its head repo
/// equal to the event repo, so a fork's delivery cannot pose as
/// upstream's).
///
/// Returns the run with its title decoded into its [`RunSubject`]. A
/// pinned run whose title does not parse is a 400 — the workflow stamps
/// every run-name itself, so a shapeless title can only mean a
/// hand-edited dispatch.
fn authorized_run(
    event: &WorkflowRunEvent,
) -> Result<Option<(&WorkflowRunFields, RunSubject<'_>)>, GetArtifactError> {
    let run = &event.workflow_run;
    let pinned = run
        .head_branch
        .parse::<stow_types::trusted_builder::ReleaseTag>()
        .is_ok()
        && run.event == "workflow_dispatch"
        && run.head_repository.full_name == event.repository.full_name
        && event.repository.full_name == stow_types::trusted_builder::REPOSITORY;
    if !pinned {
        return Ok(None);
    }
    let subject = match run.path.strip_prefix(".github/workflows/") {
        Some(stow_types::trusted_builder::WORKFLOW_FILE) => {
            let Some((rustc_version, task_id)) = parse_run_title(&run.display_title) else {
                return Err(GetArtifactError::BadRequestWithMessage(format!(
                    "run {}'s display_title {:?} is not <rustc>-<task_id>",
                    run.id, run.display_title
                )));
            };
            RunSubject::Task {
                rustc_version,
                task_id,
            }
        }
        Some(stow_types::trusted_builder::RESOLVE_WORKFLOW_FILE) => {
            let Some((attempt, request_id)) =
                stow_types::records::parse_resolve_run_title(&run.display_title)
            else {
                return Err(GetArtifactError::BadRequestWithMessage(format!(
                    "run {}'s display_title {:?} is not resolve-a<attempt>-<request_id>",
                    run.id, run.display_title
                )));
            };
            RunSubject::Request {
                attempt,
                request_id,
            }
        }
        // Any other workflow in the trusted repo.
        _ => return Ok(None),
    };
    Ok(Some((run, subject)))
}

/// Constant-time check of `sha256=<hex>` against the HMAC of `body` under
/// `secret`. `Mac::verify_slice` is the constant-time compare; a
/// malformed or wrong-length signature fails the same way rather than
/// short-circuiting on shape.
#[cfg(not(target_arch = "wasm32"))]
#[expect(
    clippy::unused_async,
    reason = "matches the wasm32 WebCrypto async signature so callers share one signature"
)]
async fn verify_signature(
    secret: &str,
    signature: &str,
    body: &[u8],
) -> Result<(), GetArtifactError> {
    let Some(hex_signature) = signature.strip_prefix("sha256=") else {
        return Err(GetArtifactError::Unauthorized);
    };
    let expected = hex::decode(hex_signature).map_err(|_| GetArtifactError::Unauthorized)?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|error| GetArtifactError::InternalWithMessage(error.to_string()))?;
    mac.update(body);
    mac.verify_slice(&expected)
        .map_err(|_| GetArtifactError::Unauthorized)
}

#[cfg(target_arch = "wasm32")]
mod webcrypto_hmac {
    use std::cell::RefCell;

    use sha2::{Digest as _, Sha256};
    use skyzen_cloudflare::worker::send::{IntoSendFuture as _, SendWrapper};
    use wasm_bindgen::{JsCast as _, JsValue};

    use crate::errors::GetArtifactError;

    /// Bounded per-isolate cache of imported HMAC-SHA256 `CryptoKey`s keyed by
    /// `SHA-256(secret)` so both `STOW_GITHUB_WEBHOOK_SECRET` and
    /// `WORKFLOW_WEBHOOK_SECRET` stay warm simultaneously without storing raw
    /// secret bytes in the cache.
    const MAX_CACHED_KEYS: usize = 8;

    thread_local! {
        static HMAC_KEYS: RefCell<Vec<([u8; 32], SendWrapper<web_sys::CryptoKey>)>> =
            const { RefCell::new(Vec::new()) };
    }

    fn hmac_sha256_algorithm() -> Result<js_sys::Object, JsValue> {
        let alg = js_sys::Object::new();
        js_sys::Reflect::set(&alg, &JsValue::from_str("name"), &JsValue::from_str("HMAC"))?;
        js_sys::Reflect::set(
            &alg,
            &JsValue::from_str("hash"),
            &JsValue::from_str("SHA-256"),
        )?;
        Ok(alg)
    }

    fn subtle() -> Result<web_sys::SubtleCrypto, JsValue> {
        let crypto: web_sys::Crypto =
            js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("crypto"))?.unchecked_into();
        Ok(crypto.subtle())
    }

    async fn import_hmac_key(
        secret: &[u8],
    ) -> Result<SendWrapper<web_sys::CryptoKey>, GetArtifactError> {
        let import_promise = {
            let subtle = subtle().map_err(|error| {
                GetArtifactError::InternalWithMessage(format!("webcrypto global: {error:?}"))
            })?;
            let alg = hmac_sha256_algorithm().map_err(|error| {
                GetArtifactError::InternalWithMessage(format!("hmac algorithm: {error:?}"))
            })?;
            let key_data: js_sys::Object = js_sys::Uint8Array::from(secret).unchecked_into();
            let usages: JsValue = js_sys::Array::of1(&JsValue::from_str("verify")).into();
            subtle
                .import_key_with_object("raw", &key_data, &alg, false, &usages)
                .map_err(|error| {
                    GetArtifactError::InternalWithMessage(format!(
                        "import webhook HMAC key: {error:?}"
                    ))
                })?
        };
        let key = wasm_bindgen_futures::JsFuture::from(import_promise)
            .into_send()
            .await
            .map_err(|error| {
                GetArtifactError::InternalWithMessage(format!("import webhook HMAC key: {error:?}"))
            })?
            .unchecked_into::<web_sys::CryptoKey>();
        Ok(SendWrapper::new(key))
    }

    async fn cached_hmac_key(
        secret: &[u8],
    ) -> Result<SendWrapper<web_sys::CryptoKey>, GetArtifactError> {
        let key_digest: [u8; 32] = Sha256::digest(secret).into();
        if let Some(key) = HMAC_KEYS.with(|cache| {
            cache
                .borrow()
                .iter()
                .find(|(digest, _)| *digest == key_digest)
                .map(|(_, key)| key.clone())
        }) {
            return Ok(key);
        }
        let imported = import_hmac_key(secret).await?;
        HMAC_KEYS.with(|cache| {
            let mut cache = cache.borrow_mut();
            if !cache.iter().any(|(digest, _)| *digest == key_digest) {
                if cache.len() >= MAX_CACHED_KEYS {
                    cache.remove(0);
                }
                cache.push((key_digest, imported.clone()));
            }
        });
        Ok(imported)
    }

    /// Constant-time check of `sha256=<hex>` against the HMAC-SHA256 of `body`
    /// under `secret` using native `WebCrypto` (`SubtleCrypto`) with an
    /// isolate-cached `CryptoKey`.
    pub async fn verify_signature(
        secret: &str,
        signature: &str,
        body: &[u8],
    ) -> Result<(), GetArtifactError> {
        let Some(hex_signature) = signature.strip_prefix("sha256=") else {
            return Err(GetArtifactError::Unauthorized);
        };
        let expected = hex::decode(hex_signature).map_err(|_| GetArtifactError::Unauthorized)?;
        let key = cached_hmac_key(secret.as_bytes()).await?;
        let verify_promise = {
            let subtle = subtle().map_err(|error| {
                GetArtifactError::InternalWithMessage(format!("webcrypto global: {error:?}"))
            })?;
            let alg = hmac_sha256_algorithm().map_err(|error| {
                GetArtifactError::InternalWithMessage(format!("hmac algorithm: {error:?}"))
            })?;
            subtle
                .verify_with_object_and_u8_array_and_u8_array(&alg, &key, &expected, body)
                .map_err(|error| {
                    tracing::warn!(?error, "webhook HMAC verify refused by webcrypto");
                    GetArtifactError::Unauthorized
                })?
        };
        let valid = wasm_bindgen_futures::JsFuture::from(verify_promise)
            .into_send()
            .await
            .map_err(|error| {
                tracing::warn!(?error, "webhook HMAC verify rejected by webcrypto");
                GetArtifactError::Unauthorized
            })?;
        if valid.is_truthy() {
            Ok(())
        } else {
            Err(GetArtifactError::Unauthorized)
        }
    }
}

#[cfg(target_arch = "wasm32")]
use webcrypto_hmac::verify_signature;

/// `POST /api/v1/github/workflow-run`.
///
/// Everything this hook does not consume answers 200 — a `ping`, a
/// `requested` action, a resolve run's non-lifecycle action, and a run
/// outside the authority boundary are deliveries, not failures. Consumed
/// events always answer 200 too: the scheduler's 404/409 answers mean the
/// event names nothing live, so they are logged, not propagated. Only a
/// malformed payload (400), a bad signature (401), and an upstream failure
/// (500) leave the 2xx path. GitHub never redelivers a failed delivery on
/// its own, so a 500 loses the event; for a completion the stale
/// check repairs the loss.
#[cfg(target_arch = "wasm32")]
pub async fn github_workflow_run(
    delivery: VerifiedDelivery,
    State(ghcr): State<crate::api::GhcrConfig>,
    State(scheduler): State<CfDurableNamespace>,
    State(app_bot_login): State<AppBotLogin>,
) -> Result<Json<OkResponse>, GetArtifactError> {
    consume_delivery(&delivery, &ghcr, &scheduler, &app_bot_login.0).await?;
    Ok(Json(OkResponse { ok: true }))
}

/// The route's whole decision for one verified delivery: what it
/// checks and which scheduler requests it forwards. Host-compiled over
/// the outbound seams so the tests drive every `workflow_run` action
/// through it and count the forwards against `stow_types::forwards` —
/// the counts the traffic projection prices (stow#937).
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
async fn consume_delivery(
    delivery: &VerifiedDelivery,
    records: &impl RecordsCheck,
    forward: &(impl TaskRunForward + RequestRunForward + EnterpriseJobForward),
    app_bot_login: &str,
) -> Result<(), GetArtifactError> {
    if delivery.event == "workflow_job" {
        if let Some(update) = decode_enterprise_job_update(delivery)?
            && let Err(error) = forward.send_enterprise_job_update(&update).await
        {
            tracing::warn!(
                job_id = update.job_id,
                %error,
                "forward enterprise workflow_job update"
            );
        }
        return Ok(());
    }
    let Some((action, event)) = decode_delivery(delivery)? else {
        tracing::debug!(event = %delivery.event, "ignoring non-workflow_run delivery");
        return Ok(());
    };
    let Some((run, subject)) = authorized_run(&event)? else {
        tracing::debug!("ignoring workflow_run outside the authority boundary");
        return Ok(());
    };
    match subject {
        // A build run's `completed` forwards for every run — the
        // slot-freeing channel the scheduler cannot learn elsewhere;
        // its `in_progress` only for a run the scheduler did not
        // dispatch (stow#940): own runs' running state comes from the
        // CI listing's reconcile, so their deliveries would only spend
        // a DO request each.
        RunSubject::Task {
            rustc_version,
            task_id,
        } if action == "completed" => {
            complete_build_task(records, forward, run, rustc_version, task_id).await?;
        }
        RunSubject::Task { task_id, .. } if action == "in_progress" => {
            update_external_task_run(forward, app_bot_login, run, task_id).await?;
        }
        RunSubject::Request {
            attempt,
            request_id,
        } if action == "in_progress" || action == "completed" => {
            update_request_run(forward, run, &action, attempt, request_id).await?;
        }
        // A build run's `requested`/`waiting` and a resolve run's
        // `requested`/`waiting`: neither event carries anything to
        // apply — the task's lifecycle the scheduler reads starts at
        // `in_progress` (dispatched → running) and `completed`.
        _ => {}
    }
    Ok(())
}

use crate::records_verify::RecordsVerifier as RecordsCheck;

/// The outbound channel a `build-crate.yml` delivery uses: the
/// forwards to the object's `POST /tasks/complete-run` and
/// `/tasks/run-update`. `CfDurableNamespace` carries it on wasm; tests
/// stub it to count what the handler sends.
trait TaskRunForward: Sync {
    /// Forward `report` to `POST /tasks/complete-run`.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    fn send_run_complete<'a>(
        &'a self,
        report: &'a WorkflowRunComplete,
    ) -> impl Future<Output = Result<(), SchedulerClientError>> + Send + 'a;

    /// Forward `update` to `POST /tasks/run-update`.
    fn send_task_run_update<'a>(
        &'a self,
        update: &'a TaskRunUpdate,
    ) -> impl Future<Output = Result<(), SchedulerClientError>> + Send + 'a;
}

#[cfg(target_arch = "wasm32")]
impl TaskRunForward for CfDurableNamespace {
    fn send_run_complete<'a>(
        &'a self,
        report: &'a WorkflowRunComplete,
    ) -> impl Future<Output = Result<(), SchedulerClientError>> + Send + 'a {
        scheduler_client::send_run_complete(self, report).into_send()
    }

    fn send_task_run_update<'a>(
        &'a self,
        update: &'a TaskRunUpdate,
    ) -> impl Future<Output = Result<(), SchedulerClientError>> + Send + 'a {
        scheduler_client::send_task_run_update(self, update).into_send()
    }
}

/// The outbound channel a `resolve-request.yml` delivery uses: the
/// forward to the object's `POST /requests/{id}/run-update`.
/// `CfDurableNamespace` carries it on wasm; tests stub it to count
/// what the handler sends.
trait RequestRunForward: Sync {
    /// Forward `update` to `POST /requests/{id}/run-update`.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    fn send_request_run_update<'a>(
        &'a self,
        request_id: &'a str,
        update: &'a stow_types::api::RequestRunUpdate,
    ) -> impl Future<Output = Result<(), SchedulerClientError>> + Send + 'a;
}

#[cfg(target_arch = "wasm32")]
impl RequestRunForward for CfDurableNamespace {
    fn send_request_run_update<'a>(
        &'a self,
        request_id: &'a str,
        update: &'a stow_types::api::RequestRunUpdate,
    ) -> impl Future<Output = Result<(), SchedulerClientError>> + Send + 'a {
        scheduler_client::send_request_run_update(self, request_id, update).into_send()
    }
}

/// The outbound channel an enterprise `workflow_job` delivery uses:
/// `POST /enterprise/job-update` (stow#1697).
trait EnterpriseJobForward: Sync {
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    fn send_enterprise_job_update<'a>(
        &'a self,
        update: &'a stow_types::api::EnterpriseJobUpdate,
    ) -> impl Future<Output = Result<(), SchedulerClientError>> + Send + 'a;
}

#[cfg(target_arch = "wasm32")]
impl EnterpriseJobForward for CfDurableNamespace {
    fn send_enterprise_job_update<'a>(
        &'a self,
        update: &'a stow_types::api::EnterpriseJobUpdate,
    ) -> impl Future<Output = Result<(), SchedulerClientError>> + Send + 'a {
        scheduler_client::send_enterprise_job_update(self, update).into_send()
    }
}

/// `build-crate.yml` `in_progress` — `POST /tasks/run-update` serves
/// external runs only (stow#940): a run the scheduler dispatched
/// carries the App's bot login and its running state arrives through
/// the CI listing's reconcile instead, so the delivery is consumed
/// without a forward.
async fn update_external_task_run(
    forward: &impl TaskRunForward,
    app_bot_login: &str,
    run: &WorkflowRunFields,
    task_id: &str,
) -> Result<(), GetArtifactError> {
    if run.triggering_actor.login == app_bot_login {
        tracing::debug!(
            task_id,
            run_id = run.id,
            "own run's in_progress — the CI listing's reconcile reports it"
        );
        return Ok(());
    }
    update_task_run(forward, run, task_id).await
}

/// `build-crate.yml` `in_progress` of a run the scheduler did not
/// dispatch — the external run's occupancy record lands through
/// `POST /tasks/run-update` (stow#940). An unknown task or a run the
/// row is not bound to is a stale generation's event — the object's
/// 404/409 is logged, never an error back to GitHub.
async fn update_task_run(
    forward: &impl TaskRunForward,
    run: &WorkflowRunFields,
    task_id: &str,
) -> Result<(), GetArtifactError> {
    let update = TaskRunUpdate {
        task_id: task_id.to_owned(),
        github_run_id: run.id.to_string(),
    };
    match forward.send_task_run_update(&update).await {
        Ok(()) => {
            tracing::debug!(task_id, run_id = run.id, "task run in_progress applied");
        }
        Err(SchedulerClientError::Http {
            status: 404 | 409,
            body,
            ..
        }) => {
            tracing::warn!(task_id, %body, "task run update named no live binding");
        }
        Err(other) => {
            return Err(GetArtifactError::from(other)).inspect_err(|error| {
                tracing::error!(task_id, %error, "forward task run update");
            });
        }
    }
    Ok(())
}

/// `build-crate.yml` `completed` — verify the run's records artifact
/// in GHCR, then forward the settled outcome to
/// `POST /tasks/complete-run` (stow#876). An unknown task is an orphan
/// run from an abandoned dispatch — the object's 404 is logged, never
/// an error back to GitHub.
async fn complete_build_task(
    records: &impl RecordsCheck,
    forward: &impl TaskRunForward,
    run: &WorkflowRunFields,
    rustc_version: &str,
    task_id: &str,
) -> Result<(), GetArtifactError> {
    let mut success = run.conclusion.as_deref() == Some("success");
    let mut cancelled = run.conclusion.as_deref() == Some("cancelled");
    let mut error = None;
    if success {
        let build = stow_types::records::BuildRun {
            run_id: run.id,
            run_attempt: run.run_attempt.get(),
        };
        match records
            .verify_records_artifact(rustc_version, task_id, build)
            .await
        {
            Ok(crate::records_verify::RecordsVerdict::Verified) => {}
            Ok(crate::records_verify::RecordsVerdict::Missing) => {
                success = false;
                error = Some(stow_types::records::missing_records_error(task_id));
                tracing::error!(task_id, "successful run produced no records artifact");
            }
            Ok(crate::records_verify::RecordsVerdict::Invalid(reason)) => {
                // Verification failure must never authorize completion: leave
                // the row unapplied so reconciliation reports the drift
                // through `edge.reconcile_drift` (stow#526).
                tracing::error!(
                    task_id,
                    run_id = run.id,
                    reason = %reason,
                    "records signature/identity verification failed — leaving task unapplied"
                );
                return Ok(());
            }
            Err(fetch_error) => {
                // GitHub never redelivers a failed delivery, so a 500
                // would drop the completion and the task would hold its
                // slot until the dispatch lease ran out (stow#944).
                // Forward not-a-verdict instead: the scheduler re-queues
                // the task, the re-dispatched run finds its records
                // already published and exits quickly, and that run's
                // own completion is verified here the same way.
                tracing::warn!(task_id, %fetch_error, "records artifact check failed");
                success = false;
                cancelled = true;
                error = Some(format!(
                    "records artifact check failed for {task_id}: {fetch_error}"
                ));
            }
        }
    } else {
        error = Some(format!(
            "workflow run concluded `{}`{}",
            run.conclusion.as_deref().unwrap_or("<none>"),
            run.html_url
                .as_deref()
                .map_or_default(|url| format!(" ({url})"))
        ));
    }

    forward_run_complete(forward, run, task_id, success, cancelled, error).await
}

/// Forward the settled outcome to `POST /tasks/complete-run` — every
/// `completed` delivery forwards, whether the run was dispatched by
/// the scheduler or not: the delivery is what frees the slot or the
/// external run's occupancy (stow#940). An unknown task is an orphan
/// run from an abandoned dispatch — the object's 404 is logged, never
/// an error back to GitHub.
async fn forward_run_complete(
    forward: &impl TaskRunForward,
    run: &WorkflowRunFields,
    task_id: &str,
    success: bool,
    cancelled: bool,
    error: Option<String>,
) -> Result<(), GetArtifactError> {
    let completion = WorkflowRunComplete {
        source_failure: None,
        github_run_attempt: run.run_attempt.get(),
        task_id: task_id.to_owned(),
        success,
        error,
        // Not a build verdict — the scheduler re-queues the task without
        // recording a failure or bumping the attempt: a `cancelled`
        // conclusion on a superseded duplicate of the task's concurrency
        // group (stow#877), or a records check the edge could not verify
        // (stow#944). The caller decides.
        cancelled,
        github_run_id: run.id.to_string(),
        generation: None,
    };
    match forward.send_run_complete(&completion).await {
        Ok(()) => {
            tracing::debug!(task_id, success, "workflow_run completion applied");
        }
        // The queue's 404/409 mean the task is not live for this event —
        // consumed, never an error back to GitHub.
        Err(SchedulerClientError::Http {
            status: 404 | 409,
            body,
            ..
        }) => {
            tracing::warn!(task_id, %body, "workflow_run completion did not match a live task");
        }
        Err(other) => {
            return Err(GetArtifactError::from(other)).inspect_err(|error| {
                tracing::error!(task_id, %error, "forward workflow_run completion");
            });
        }
    }
    Ok(())
}

/// `resolve-request.yml` `in_progress`/`completed` — the request
/// record's lifecycle channel (`accepted` → `resolving`, and the
/// backstop that fails a run which finished without an outcome). The
/// backstop only fires when it is needed: a `success` conclusion means
/// the run's "Resolve the request and submit its outcome" step already
/// posted the outcome — the workflow fails the step, and so the run,
/// when the post does not land — so that `completed` forwards nothing
/// (stow#940).
async fn update_request_run(
    forward: &impl RequestRunForward,
    run: &WorkflowRunFields,
    action: &str,
    attempt: u32,
    request_id: &str,
) -> Result<(), GetArtifactError> {
    if action == "completed" && run.conclusion.as_deref() == Some("success") {
        tracing::debug!(
            request_id,
            attempt,
            "resolve run completed successfully — its outcome already posted"
        );
        return Ok(());
    }
    let update = stow_types::api::RequestRunUpdate {
        attempt,
        action: if action == "completed" {
            stow_types::api::RequestRunAction::Completed
        } else {
            stow_types::api::RequestRunAction::InProgress
        },
        conclusion: run.conclusion.clone(),
        run_id: Some(run.id.to_string()),
        run_url: run.html_url.clone(),
    };
    match forward.send_request_run_update(request_id, &update).await {
        Ok(()) => {
            tracing::debug!(request_id, attempt, %action, "request run update applied");
        }
        // Unknown record or a superseded attempt — consumed, never an
        // error back to GitHub: a stale run's events cannot apply to
        // the record's live attempt by design.
        Err(crate::errors::SchedulerClientError::Http {
            status: 404 | 409,
            body,
            ..
        }) => {
            tracing::warn!(
                request_id,
                %body,
                "request run update did not match the live attempt"
            );
        }
        Err(other) => {
            return Err(GetArtifactError::from(other)).inspect_err(|error| {
                tracing::error!(request_id, %error, "forward request run update");
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "webhook-secret";
    const WORKFLOW_SECRET: &str = "workflow-webhook-secret";

    fn signed_body(secret: &str, body: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac accepts any key");
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }

    /// A request the way GitHub sends it: event + signature headers over
    /// the raw body, the `STOW_GITHUB_WEBHOOK_SECRET` and
    /// `WORKFLOW_WEBHOOK_SECRET` bindings layered in as `State`.
    fn delivery_request(event: &str, body: &[u8], signature: &str) -> Request {
        let mut request = Request::new(skyzen::Body::from(body.to_vec()));
        request
            .headers_mut()
            .insert("X-GitHub-Event", event.parse().expect("header value"));
        request.headers_mut().insert(
            "X-Hub-Signature-256",
            signature.parse().expect("header value"),
        );
        request
            .extensions_mut()
            .insert(State(WebhookSecret(SECRET.to_owned())));
        request
            .extensions_mut()
            .insert(State(WorkflowWebhookSecret(WORKFLOW_SECRET.to_owned())));
        request
    }

    async fn verified(event: &str, body: &[u8]) -> Result<VerifiedDelivery, GetArtifactError> {
        let secret = if event == "workflow_job" {
            WORKFLOW_SECRET
        } else {
            SECRET
        };
        let signature = signed_body(secret, body);
        let mut request = delivery_request(event, body, &signature);
        VerifiedDelivery::extract(&mut request).await
    }

    /// The `triggering_actor.login` a run dispatched through the CI
    /// interface carries — `<slug>[bot]`, the App's bot login.
    const APP_BOT_LOGIN: &str = "stow-ci[bot]";

    /// An operator's login — what every run the scheduler did not
    /// dispatch carries.
    const OPERATOR_LOGIN: &str = "mock-operator";

    fn completed_event(over: impl Fn(&mut serde_json::Value)) -> Vec<u8> {
        let mut event = serde_json::json!({
            "action": "completed",
            "repository": {"full_name": stow_types::trusted_builder::REPOSITORY},
            "workflow_run": {
                "display_title": "1.99.0-abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "event": "workflow_dispatch",
                "head_branch": stow_types::trusted_builder::RELEASE_TAG,
                "path": ".github/workflows/build-crate.yml",
                "conclusion": "success",
                "id": 987_654_321_u64,
                "run_attempt": 1,
                "html_url": "https://github.com/water-rs/stow/actions/runs/987654321",
                "head_repository": {"full_name": stow_types::trusted_builder::REPOSITORY},
                "triggering_actor": {"login": OPERATOR_LOGIN},
            },
        });
        over(&mut event);
        serde_json::to_vec(&event).expect("event json")
    }

    #[tokio::test]
    async fn a_correct_signature_verifies() {
        let body = b"{}";
        let signature = signed_body("secret", body);
        assert!(verify_signature("secret", &signature, body).await.is_ok());
    }

    #[tokio::test]
    async fn wrong_secret_or_tampered_body_rejects() {
        let body = b"{}";
        let signature = signed_body("secret", body);
        assert!(verify_signature("other", &signature, body).await.is_err());
        assert!(
            verify_signature("secret", &signature, b"{\"x\":1}")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn malformed_signatures_reject() {
        let body = b"{}";
        for signature in ["", "sha256=", "sha1=abc", "sha256=zz", "abc"] {
            assert!(
                verify_signature("secret", signature, body).await.is_err(),
                "{signature:?}"
            );
        }
    }

    /// Out-of-order JSON where `workflow_run`/`repository` precede `action`
    /// still decodes identically in a single pass, and missing `action` is 400.
    #[tokio::test]
    async fn single_pass_decode_handles_reordered_keys_and_missing_action() {
        // Non-lifecycle action arriving after empty `repository`/`workflow_run` objects.
        let ignored_body = br#"{"repository":{},"workflow_run":{},"action":"requested"}"#;
        let delivery = verified("workflow_run", ignored_body)
            .await
            .expect("signed delivery verifies");
        assert!(
            decode_delivery(&delivery)
                .expect("reordered ignored decodes")
                .is_none()
        );

        // Lifecycle action arriving after valid `repository` and `workflow_run`.
        let completed_body = format!(
            r#"{{"workflow_run":{{"display_title":"1.99.0-abcdef","event":"workflow_dispatch","head_branch":"{}","path":".github/workflows/build-crate.yml","conclusion":"success","id":42,"run_attempt":1,"html_url":null,"head_repository":{{"full_name":"{}"}},"triggering_actor":{{"login":"{}"}}}},"repository":{{"full_name":"{}"}},"action":"completed"}}"#,
            stow_types::trusted_builder::RELEASE_TAG,
            stow_types::trusted_builder::REPOSITORY,
            OPERATOR_LOGIN,
            stow_types::trusted_builder::REPOSITORY,
        );
        let delivery = verified("workflow_run", completed_body.as_bytes())
            .await
            .expect("signed delivery verifies");
        let (action, event) = decode_delivery(&delivery)
            .expect("reordered completed decodes")
            .expect("completed action");
        assert_eq!(action, "completed");
        assert_eq!(event.workflow_run.id, 42);

        // Missing `action` is 400.
        let missing_action = br#"{"repository":{"full_name":"water-rs/stow"}}"#;
        let delivery = verified("workflow_run", missing_action)
            .await
            .expect("signed delivery verifies");
        let error = decode_delivery(&delivery).expect_err("missing action rejects");
        assert!(matches!(error, GetArtifactError::BadRequestWithMessage(_)));
    }

    /// A bad signature fails before the payload is ever looked at —
    /// `ping`, `in_progress`, everything.
    #[tokio::test]
    async fn a_bad_signature_rejects_401_before_any_decode() {
        for event in ["ping", "workflow_run"] {
            let mut request = delivery_request(event, b"{}", "sha256=deadbeef");
            let error = VerifiedDelivery::extract(&mut request)
                .await
                .expect_err("bad signature rejects");
            assert!(matches!(error, GetArtifactError::Unauthorized), "{event}");
        }
    }

    /// `ping` is a delivery GitHub requires to succeed — ignored, 200.
    #[tokio::test]
    async fn a_ping_event_is_ignored() {
        let delivery = verified("ping", b"{\"zen\":\"huh\"}")
            .await
            .expect("signed ping verifies");
        assert!(decode_delivery(&delivery).expect("ping decodes").is_none());
    }

    /// `requested`/`queued`/`waiting` deliveries on the `workflow_run`
    /// subscription are lifecycle noise — ignored, 200, before the run
    /// payload is ever parsed.
    #[tokio::test]
    async fn a_non_lifecycle_action_is_ignored() {
        for action in ["requested", "queued", "waiting"] {
            let body =
                format!("{{\"action\":\"{action}\",\"repository\":{{}},\"workflow_run\":{{}}}}");
            let delivery = verified("workflow_run", body.as_bytes())
                .await
                .expect("signed delivery verifies");
            assert!(
                decode_delivery(&delivery)
                    .unwrap_or_else(|error| unreachable!("{action} decodes: {error}"))
                    .is_none(),
                "{action}"
            );
        }
    }

    /// A signed, well-formed run outside the authority boundary —
    /// forked head repo, a non-dispatch event, another repository, a
    /// different workflow file — is ignored with 200.
    #[tokio::test]
    async fn a_run_outside_the_authority_boundary_is_ignored() {
        let cases = [
            completed_event(|event| {
                event["workflow_run"]["head_repository"]["full_name"] =
                    serde_json::json!("attacker/fork");
            }),
            completed_event(|event| {
                event["workflow_run"]["event"] = serde_json::json!("pull_request");
            }),
            completed_event(|event| {
                event["repository"]["full_name"] = serde_json::json!("attacker/fork");
            }),
            completed_event(|event| {
                event["workflow_run"]["path"] =
                    serde_json::json!(".github/workflows/index-publish.yml");
            }),
            completed_event(|event| {
                event["workflow_run"]["head_branch"] = serde_json::json!("topic");
            }),
            completed_event(|event| {
                event["workflow_run"]["head_branch"] = serde_json::json!("main");
            }),
            completed_event(|event| {
                event["workflow_run"]["head_branch"] = serde_json::json!("stow-cli-v1.2.3");
            }),
            completed_event(|event| {
                event["workflow_run"]["head_branch"] = serde_json::json!("v1.2");
            }),
        ];
        for body in cases {
            let delivery = verified("workflow_run", &body)
                .await
                .expect("signed delivery verifies");
            let (_action, event) = decode_delivery(&delivery)
                .expect("decodes")
                .expect("completed action");
            assert!(authorized_run(&event).expect("checks").is_none());
        }
    }

    /// `run_attempt` is required and positive — a delivery that cannot
    /// name its run's attempt is malformed like any other missing field.
    #[tokio::test]
    async fn a_run_without_a_valid_attempt_is_a_400() {
        for body in [
            completed_event(|event| {
                let _ = event["workflow_run"]
                    .as_object_mut()
                    .expect("workflow_run object")
                    .remove("run_attempt");
            }),
            completed_event(|event| {
                event["workflow_run"]["run_attempt"] = serde_json::json!(0);
            }),
        ] {
            let delivery = verified("workflow_run", &body)
                .await
                .expect("signed delivery verifies");
            let error = decode_delivery(&delivery).expect_err("an unusable run_attempt rejects");
            assert!(matches!(error, GetArtifactError::BadRequestWithMessage(_)));
        }
    }

    /// A `resolve-request.yml` run on both lifecycle actions decodes
    /// `resolve-a<attempt>-<request_id>` into the request subject.
    #[tokio::test]
    async fn a_resolve_run_decodes_its_request_subject() {
        for action in ["in_progress", "completed"] {
            let body = completed_event(|event| {
                event["action"] = serde_json::json!(action);
                event["workflow_run"]["path"] = serde_json::json!(format!(
                    ".github/workflows/{}",
                    stow_types::trusted_builder::RESOLVE_WORKFLOW_FILE
                ));
                event["workflow_run"]["display_title"] = serde_json::json!(
                    stow_types::records::resolve_run_title(2, "req-serde-1.0.0-ab12")
                );
            });
            let delivery = verified("workflow_run", &body)
                .await
                .expect("signed delivery verifies");
            let (decoded, event) = decode_delivery(&delivery)
                .expect("decodes")
                .unwrap_or_else(|| unreachable!("{action} decodes"));
            assert_eq!(decoded, action);
            let (run, subject) = authorized_run(&event).expect("checks").expect("authorized");
            let RunSubject::Request {
                attempt,
                request_id,
            } = subject
            else {
                panic!("resolve-request.yml decodes a request subject");
            };
            assert_eq!((attempt, request_id), (2, "req-serde-1.0.0-ab12"));
            assert_eq!(run.id, 987_654_321_u64);
        }
    }

    /// A resolve run's `completed` forwards only as the backstop:
    /// `success` means the outcome already posted inside the run, so
    /// the delivery sends nothing; every other conclusion forwards
    /// the `RequestRunUpdate` (stow#940).
    #[tokio::test]
    async fn a_successful_resolve_completion_forwards_nothing() {
        let body = completed_event(|event| {
            event["workflow_run"]["path"] = serde_json::json!(format!(
                ".github/workflows/{}",
                stow_types::trusted_builder::RESOLVE_WORKFLOW_FILE
            ));
            event["workflow_run"]["display_title"] =
                serde_json::json!("resolve-a2-req-serde-1.0.0-ab12");
        });
        let delivery = verified("workflow_run", &body)
            .await
            .expect("signed delivery verifies");
        let (_action, event) = decode_delivery(&delivery)
            .expect("decodes")
            .expect("completed action");
        let (run, subject) = authorized_run(&event).expect("checks").expect("authorized");
        let RunSubject::Request {
            attempt,
            request_id,
        } = subject
        else {
            panic!("resolve-request.yml decodes a request subject");
        };
        let forward = CountingForward::default();
        update_request_run(&forward, run, "completed", attempt, request_id)
            .await
            .expect("consumed");
        assert!(
            forward
                .request_updates
                .lock()
                .expect("request updates")
                .is_empty(),
            "a success conclusion posts nothing — the outcome already landed"
        );
    }

    /// Any conclusion but `success` means the outcome never posted, so
    /// the `completed` backstop forwards the update as today.
    #[tokio::test]
    async fn a_failed_resolve_completion_forwards_the_update() {
        let body = completed_event(|event| {
            event["workflow_run"]["path"] = serde_json::json!(format!(
                ".github/workflows/{}",
                stow_types::trusted_builder::RESOLVE_WORKFLOW_FILE
            ));
            event["workflow_run"]["display_title"] =
                serde_json::json!("resolve-a2-req-serde-1.0.0-ab12");
            event["workflow_run"]["conclusion"] = serde_json::json!("failure");
        });
        let delivery = verified("workflow_run", &body)
            .await
            .expect("signed delivery verifies");
        let (_action, event) = decode_delivery(&delivery)
            .expect("decodes")
            .expect("completed action");
        let (run, subject) = authorized_run(&event).expect("checks").expect("authorized");
        let RunSubject::Request {
            attempt,
            request_id,
        } = subject
        else {
            panic!("resolve-request.yml decodes a request subject");
        };
        let forward = CountingForward::default();
        update_request_run(&forward, run, "completed", attempt, request_id)
            .await
            .expect("forwarded");
        let sent = forward.request_updates.lock().expect("request updates");
        assert_eq!(sent.len(), 1, "the backstop forwards once");
        assert_eq!(sent[0].action, stow_types::api::RequestRunAction::Completed);
        assert_eq!(sent[0].conclusion.as_deref(), Some("failure"));
    }

    /// The `in_progress` delivery is unaffected — `accepted` →
    /// `resolving` is the visible progress a user waits on.
    #[tokio::test]
    async fn a_resolve_run_in_progress_still_forwards() {
        let body = completed_event(|event| {
            event["action"] = serde_json::json!("in_progress");
            event["workflow_run"]["path"] = serde_json::json!(format!(
                ".github/workflows/{}",
                stow_types::trusted_builder::RESOLVE_WORKFLOW_FILE
            ));
            event["workflow_run"]["display_title"] =
                serde_json::json!("resolve-a2-req-serde-1.0.0-ab12");
        });
        let delivery = verified("workflow_run", &body)
            .await
            .expect("signed delivery verifies");
        let (_action, event) = decode_delivery(&delivery)
            .expect("decodes")
            .expect("in_progress action");
        let (run, subject) = authorized_run(&event).expect("checks").expect("authorized");
        let RunSubject::Request {
            attempt,
            request_id,
        } = subject
        else {
            panic!("resolve-request.yml decodes a request subject");
        };
        let forward = CountingForward::default();
        update_request_run(&forward, run, "in_progress", attempt, request_id)
            .await
            .expect("forwarded");
        let sent = forward.request_updates.lock().expect("request updates");
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0].action,
            stow_types::api::RequestRunAction::InProgress
        );
    }

    /// A pinned resolve run whose title is not
    /// `resolve-a<attempt>-<request_id>` is a 400 — same rule as a
    /// build run's.
    #[tokio::test]
    async fn a_resolve_run_with_a_shapeless_title_is_a_400() {
        let body = completed_event(|event| {
            event["workflow_run"]["path"] = serde_json::json!(format!(
                ".github/workflows/{}",
                stow_types::trusted_builder::RESOLVE_WORKFLOW_FILE
            ));
            event["workflow_run"]["display_title"] = serde_json::json!("not-a-resolve-title");
        });
        let delivery = verified("workflow_run", &body)
            .await
            .expect("signed delivery verifies");
        let (_action, event) = decode_delivery(&delivery)
            .expect("decodes")
            .expect("completed action");
        let error = authorized_run(&event).expect_err("shapeless title rejects");
        assert!(matches!(error, GetArtifactError::BadRequestWithMessage(_)));
    }

    /// A pinned build run whose title is not `<rustc>-<task_id>` is a
    /// 400 — the workflow stamps run-name itself, so a shapeless title
    /// means the dispatch was hand-edited.
    #[tokio::test]
    async fn an_authorized_run_with_a_shapeless_title_is_a_400() {
        let body = task_completed_event(|event| {
            event["workflow_run"]["display_title"] = serde_json::json!("nodashintitle");
        });
        let delivery = verified("workflow_run", &body)
            .await
            .expect("signed delivery verifies");
        let (_action, event) = decode_delivery(&delivery)
            .expect("decodes")
            .expect("completed action");
        let error = authorized_run(&event).expect_err("shapeless title rejects");
        assert!(matches!(error, GetArtifactError::BadRequestWithMessage(_)));
    }

    /// A signed but malformed `workflow_run` payload is a 400.
    #[tokio::test]
    async fn a_malformed_completed_payload_is_a_400() {
        let delivery = verified("workflow_run", b"{\"action\":\"completed\"}")
            .await
            .expect("signed delivery verifies");
        let error = decode_delivery(&delivery).expect_err("malformed payload rejects");
        assert!(matches!(error, GetArtifactError::BadRequestWithMessage(_)));
    }

    /// The build workflow's file and title stamp, applied to a
    /// `completed` delivery.
    fn task_completed_event(over: impl Fn(&mut serde_json::Value)) -> Vec<u8> {
        completed_event(|event| {
            event["workflow_run"]["path"] = serde_json::json!(format!(
                ".github/workflows/{}",
                stow_types::trusted_builder::WORKFLOW_FILE
            ));
            event["workflow_run"]["display_title"] = serde_json::json!(
                "1.99.0-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            );
            over(event);
        })
    }

    /// A `build-crate.yml` run decodes `<rustc>-<task_id>` into the
    /// task subject — inside the same authority boundary a resolve run
    /// sits in (stow#876).
    #[tokio::test]
    async fn a_task_run_decodes_its_task_subject() {
        let body = task_completed_event(|_| {});
        let delivery = verified("workflow_run", &body)
            .await
            .expect("signed delivery verifies");
        let (_action, event) = decode_delivery(&delivery)
            .expect("decodes")
            .expect("completed action");
        let (run, subject) = authorized_run(&event).expect("checks").expect("authorized");
        let RunSubject::Task {
            rustc_version,
            task_id,
        } = subject
        else {
            panic!("build-crate.yml decodes a task subject");
        };
        assert_eq!(rustc_version, "1.99.0");
        assert_eq!(
            task_id,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        assert_eq!(run.id, 987_654_321_u64);
    }

    /// A `build-crate.yml` run outside the authority boundary —
    /// another branch, another event, another repo — is refused like
    /// any other run's delivery.
    #[tokio::test]
    async fn a_task_run_outside_the_authority_boundary_is_ignored() {
        let cases = [
            task_completed_event(|event| {
                event["workflow_run"]["head_branch"] = serde_json::json!("topic");
            }),
            task_completed_event(|event| {
                event["workflow_run"]["head_branch"] = serde_json::json!("main");
            }),
            task_completed_event(|event| {
                event["workflow_run"]["event"] = serde_json::json!("pull_request");
            }),
            task_completed_event(|event| {
                event["repository"]["full_name"] = serde_json::json!("attacker/fork");
            }),
            task_completed_event(|event| {
                event["workflow_run"]["head_repository"]["full_name"] =
                    serde_json::json!("attacker/fork");
            }),
        ];
        for body in cases {
            let delivery = verified("workflow_run", &body)
                .await
                .expect("signed delivery verifies");
            let (_action, event) = decode_delivery(&delivery)
                .expect("decodes")
                .expect("completed action");
            assert!(authorized_run(&event).expect("checks").is_none());
        }
    }

    /// The task forward's test double: records both channels —
    /// `send_task_run_update` and `send_run_complete` are the task
    /// arm's only outbound calls, so these logs are the whole of what
    /// the handler can send.
    #[derive(Default)]
    struct CountingForward {
        updates: std::sync::Mutex<Vec<TaskRunUpdate>>,
        completions: std::sync::Mutex<Vec<WorkflowRunComplete>>,
        request_updates: std::sync::Mutex<Vec<stow_types::api::RequestRunUpdate>>,
        enterprise_updates: std::sync::Mutex<Vec<stow_types::api::EnterpriseJobUpdate>>,
        /// Scripted status — when `Some`, the stub answers
        /// `SchedulerClientError::Http` with it.
        status: Option<u16>,
    }

    impl EnterpriseJobForward for CountingForward {
        fn send_enterprise_job_update<'a>(
            &'a self,
            update: &'a stow_types::api::EnterpriseJobUpdate,
        ) -> impl Future<Output = Result<(), SchedulerClientError>> + Send + 'a {
            self.enterprise_updates
                .lock()
                .expect("enterprise updates")
                .push(*update);
            std::future::ready(Ok(()))
        }
    }

    impl RequestRunForward for CountingForward {
        fn send_request_run_update<'a>(
            &'a self,
            _request_id: &'a str,
            update: &'a stow_types::api::RequestRunUpdate,
        ) -> impl Future<Output = Result<(), SchedulerClientError>> + Send + 'a {
            self.request_updates
                .lock()
                .expect("request updates")
                .push(update.clone());
            std::future::ready(Ok(()))
        }
    }

    impl TaskRunForward for CountingForward {
        fn send_run_complete<'a>(
            &'a self,
            report: &'a WorkflowRunComplete,
        ) -> impl Future<Output = Result<(), SchedulerClientError>> + Send + 'a {
            self.completions
                .lock()
                .expect("completions")
                .push(report.clone());
            std::future::ready(self.status.map_or(Ok(()), |status| {
                Err(SchedulerClientError::Http {
                    url: "https://scheduler.internal/tasks/complete-run".to_owned(),
                    status,
                    body: "{\"error\":\"unknown task\"}".to_owned(),
                })
            }))
        }

        fn send_task_run_update<'a>(
            &'a self,
            update: &'a TaskRunUpdate,
        ) -> impl Future<Output = Result<(), SchedulerClientError>> + Send + 'a {
            self.updates.lock().expect("updates").push(update.clone());
            std::future::ready(self.status.map_or(Ok(()), |status| {
                Err(SchedulerClientError::Http {
                    url: "https://scheduler.internal/tasks/run-update".to_owned(),
                    status,
                    body: "{\"error\":\"unknown task\"}".to_owned(),
                })
            }))
        }
    }

    /// The `in_progress` arm's handler issues exactly one outbound
    /// call — the `POST /tasks/run-update` forward carrying the task
    /// and run ids (stow#876). A DO 404 — an orphan run from an
    /// abandoned dispatch — is consumed: logged, still 200 to GitHub.
    /// A 5xx propagates as a 500.
    #[tokio::test]
    async fn a_task_run_update_forwards_once_and_a_404_is_consumed() {
        let body = task_completed_event(|event| {
            event["action"] = serde_json::json!("in_progress");
        });
        let delivery = verified("workflow_run", &body)
            .await
            .expect("signed delivery verifies");
        let (_action, event) = decode_delivery(&delivery)
            .expect("decodes")
            .expect("in_progress action");
        let (run, subject) = authorized_run(&event).expect("checks").expect("authorized");
        let RunSubject::Task { task_id, .. } = subject else {
            panic!("build-crate.yml decodes a task subject");
        };
        let forward = CountingForward::default();
        update_task_run(&forward, run, task_id)
            .await
            .expect("forwarded");
        let updates = forward.updates.lock().expect("updates").clone();
        assert_eq!(updates.len(), 1, "the task arm issues only the DO forward");
        assert_eq!(updates[0].task_id, task_id);
        assert_eq!(updates[0].github_run_id, "987654321");

        let unknown = CountingForward {
            status: Some(404),
            ..CountingForward::default()
        };
        update_task_run(&unknown, run, task_id)
            .await
            .expect("an unknown task is consumed, not propagated");
        let failing = CountingForward {
            status: Some(500),
            ..CountingForward::default()
        };
        let error = update_task_run(&failing, run, task_id)
            .await
            .expect_err("a DO failure propagates as a 500");
        assert!(matches!(error, GetArtifactError::InternalWithMessage(_)));
    }

    /// The `in_progress` gate (stow#940): a run the scheduler
    /// dispatched — `triggering_actor.login` is the App's bot login —
    /// forwards nothing, since the CI listing's reconcile reports its
    /// running state. An operator's run still forwards to
    /// `POST /tasks/run-update`.
    #[tokio::test]
    async fn an_own_run_in_progress_forwards_nothing_an_external_ones_does() {
        for (actor, forwards) in [(APP_BOT_LOGIN, 0_usize), (OPERATOR_LOGIN, 1)] {
            let body = task_completed_event(|event| {
                event["action"] = serde_json::json!("in_progress");
                event["workflow_run"]["triggering_actor"]["login"] = serde_json::json!(actor);
            });
            let delivery = verified("workflow_run", &body)
                .await
                .expect("signed delivery verifies");
            let (_action, event) = decode_delivery(&delivery)
                .expect("decodes")
                .expect("in_progress action");
            let (run, subject) = authorized_run(&event).expect("checks").expect("authorized");
            let RunSubject::Task { task_id, .. } = subject else {
                panic!("build-crate.yml decodes a task subject");
            };
            let forward = CountingForward::default();
            update_external_task_run(&forward, APP_BOT_LOGIN, run, task_id)
                .await
                .expect("handled");
            assert_eq!(
                forward.updates.lock().expect("updates").len(),
                forwards,
                "{actor}"
            );
        }
    }

    /// `completed` forwards for every run — the actor never gates the
    /// slot-freeing channel (stow#940).
    #[tokio::test]
    async fn a_completed_run_forwards_regardless_of_actor() {
        for actor in [APP_BOT_LOGIN, OPERATOR_LOGIN] {
            let body = task_completed_event(|event| {
                event["workflow_run"]["triggering_actor"]["login"] = serde_json::json!(actor);
            });
            let delivery = verified("workflow_run", &body)
                .await
                .expect("signed delivery verifies");
            let (_action, event) = decode_delivery(&delivery)
                .expect("decodes")
                .expect("completed action");
            let (run, subject) = authorized_run(&event).expect("checks").expect("authorized");
            let RunSubject::Task { task_id, .. } = subject else {
                panic!("build-crate.yml decodes a task subject");
            };
            let forward = CountingForward::default();
            forward_run_complete(&forward, run, task_id, true, false, None)
                .await
                .expect("forwarded");
            let completions = forward.completions.lock().expect("completions");
            assert_eq!(completions.len(), 1, "{actor}");
            assert_eq!(completions[0].task_id, task_id);
            assert_eq!(completions[0].github_run_id, "987654321");
        }
    }

    /// A `workflow_run` delivery without `triggering_actor` is not
    /// the shape GitHub documents — rejected like any other missing
    /// field (stow#940).
    #[tokio::test]
    async fn a_delivery_without_triggering_actor_is_a_400() {
        let body = completed_event(|event| {
            let _ = event["workflow_run"]
                .as_object_mut()
                .expect("workflow_run object")
                .remove("triggering_actor");
        });
        let delivery = verified("workflow_run", &body)
            .await
            .expect("signed delivery verifies");
        let error = decode_delivery(&delivery).expect_err("missing triggering_actor rejects");
        assert!(matches!(error, GetArtifactError::BadRequestWithMessage(_)));
    }

    /// The records check's test double: every artifact is in GHCR, so
    /// a successful `completed` forwards a success.
    struct RecordsPresent;

    impl RecordsCheck for RecordsPresent {
        type Error = std::convert::Infallible;

        fn verify_records_artifact<'a>(
            &'a self,
            _rustc_version: &'a str,
            _task_id: &'a str,
            _build: stow_types::records::BuildRun,
        ) -> impl Future<Output = Result<crate::records_verify::RecordsVerdict, Self::Error>> + Send + 'a
        {
            std::future::ready(Ok(crate::records_verify::RecordsVerdict::Verified))
        }
    }

    /// The records check's test double for a transient registry
    /// failure — the fetch never produced a verdict.
    struct RecordsUnreachable;

    impl RecordsCheck for RecordsUnreachable {
        type Error = &'static str;

        fn verify_records_artifact<'a>(
            &'a self,
            _rustc_version: &'a str,
            _task_id: &'a str,
            _build: stow_types::records::BuildRun,
        ) -> impl Future<Output = Result<crate::records_verify::RecordsVerdict, Self::Error>> + Send + 'a
        {
            std::future::ready(Err("registry boom"))
        }
    }

    /// The records check's test double for a missing artifact — the
    /// check answered and the artifact is not in GHCR.
    struct RecordsAbsent;

    impl RecordsCheck for RecordsAbsent {
        type Error = std::convert::Infallible;

        fn verify_records_artifact<'a>(
            &'a self,
            _rustc_version: &'a str,
            _task_id: &'a str,
            _build: stow_types::records::BuildRun,
        ) -> impl Future<Output = Result<crate::records_verify::RecordsVerdict, Self::Error>> + Send + 'a
        {
            std::future::ready(Ok(crate::records_verify::RecordsVerdict::Missing))
        }
    }

    /// The records check's test double for an unsigned or invalidly signed
    /// records artifact — verification failed and must leave the row unapplied.
    struct RecordsInvalid;

    impl RecordsCheck for RecordsInvalid {
        type Error = std::convert::Infallible;

        fn verify_records_artifact<'a>(
            &'a self,
            _rustc_version: &'a str,
            _task_id: &'a str,
            _build: stow_types::records::BuildRun,
        ) -> impl Future<Output = Result<crate::records_verify::RecordsVerdict, Self::Error>> + Send + 'a
        {
            std::future::ready(Ok(crate::records_verify::RecordsVerdict::Invalid(
                "invalid signature".to_owned(),
            )))
        }
    }

    /// An unsigned or invalidly signed records artifact never authorizes
    /// completion and leaves the scheduler row unapplied (stow#526).
    #[tokio::test]
    async fn an_invalid_records_signature_leaves_the_row_unapplied() {
        let body = task_completed_event(|_| {});
        let delivery = verified("workflow_run", &body)
            .await
            .expect("signed delivery verifies");
        let forward = CountingForward::default();
        consume_delivery(&delivery, &RecordsInvalid, &forward, APP_BOT_LOGIN)
            .await
            .expect("consumed without authorizing completion");
        assert!(
            forward.completions.lock().expect("completions").is_empty(),
            "verification failure must leave the row unapplied"
        );
    }

    /// A transient records-check error is not a build verdict and
    /// GitHub never redelivers a failed delivery (stow#944): the
    /// handler forwards the completion `cancelled` — the scheduler
    /// re-queues the task without recording a failure — and still
    /// answers Ok.
    #[tokio::test]
    async fn a_records_check_error_forwards_not_a_verdict() {
        let body = task_completed_event(|_| {});
        let delivery = verified("workflow_run", &body)
            .await
            .expect("signed delivery verifies");
        let forward = CountingForward::default();
        consume_delivery(&delivery, &RecordsUnreachable, &forward, APP_BOT_LOGIN)
            .await
            .expect("a transient check error is consumed, not a 500");
        let completion = {
            let completions = forward.completions.lock().expect("completions");
            assert_eq!(completions.len(), 1, "the completion still forwards");
            completions[0].clone()
        };
        assert!(!completion.success);
        assert!(completion.cancelled, "not a build verdict");
        let error = completion.error.as_deref().expect("the check names itself");
        assert!(error.contains("records artifact check"), "{error}");
        assert!(error.contains("registry boom"), "{error}");
    }

    /// A missing artifact is a verdict the check did render: the run
    /// forwards as a failure the scheduler records, not a `cancelled`
    /// re-queue.
    #[tokio::test]
    async fn a_missing_records_artifact_still_forwards_a_failure() {
        let body = task_completed_event(|_| {});
        let delivery = verified("workflow_run", &body)
            .await
            .expect("signed delivery verifies");
        let forward = CountingForward::default();
        consume_delivery(&delivery, &RecordsAbsent, &forward, APP_BOT_LOGIN)
            .await
            .expect("consumed");
        let completion = {
            let completions = forward.completions.lock().expect("completions");
            assert_eq!(completions.len(), 1);
            completions[0].clone()
        };
        assert!(!completion.success);
        assert!(!completion.cancelled, "a missing artifact is a verdict");
        assert!(
            completion
                .error
                .as_deref()
                .is_some_and(|error| error.contains("records artifact")),
        );
    }

    /// One run of `workflow` (its file under `.github/workflows/`)
    /// titled `title`, started by `actor` and concluding `conclusion`,
    /// delivered as `action`: GitHub sends no conclusion before
    /// `completed`.
    fn run_delivery(
        action: &str,
        workflow: &str,
        title: &str,
        actor: &str,
        conclusion: &str,
    ) -> Vec<u8> {
        completed_event(|event| {
            event["action"] = serde_json::json!(action);
            event["workflow_run"]["path"] =
                serde_json::json!(format!(".github/workflows/{workflow}"));
            event["workflow_run"]["display_title"] = serde_json::json!(title);
            event["workflow_run"]["triggering_actor"]["login"] = serde_json::json!(actor);
            event["workflow_run"]["conclusion"] = if action == "completed" {
                serde_json::json!(conclusion)
            } else {
                serde_json::Value::Null
            };
        })
    }

    /// Scheduler requests the handler forwarded for one delivery,
    /// across every outbound channel it has.
    async fn forwards_for(body: &[u8]) -> u32 {
        let delivery = verified("workflow_run", body)
            .await
            .expect("signed delivery verifies");
        let forward = CountingForward::default();
        consume_delivery(&delivery, &RecordsPresent, &forward, APP_BOT_LOGIN)
            .await
            .expect("consumed");
        let sent = forward.updates.lock().expect("updates").len()
            + forward.completions.lock().expect("completions").len()
            + forward
                .request_updates
                .lock()
                .expect("request updates")
                .len()
            + forward
                .enterprise_updates
                .lock()
                .expect("enterprise updates")
                .len();
        u32::try_from(sent).expect("a delivery forwards a handful")
    }

    /// Scheduler requests the handler forwarded for one `workflow_job` delivery.
    async fn job_forwards_for(action: &str, repo: &str, labels: &[&str]) -> u32 {
        let body = serde_json::to_vec(&serde_json::json!({
            "action": action,
            "repository": { "full_name": repo },
            "workflow_job": { "id": 777, "labels": labels }
        }))
        .expect("serialize");
        let delivery = verified("workflow_job", &body)
            .await
            .expect("signed delivery verifies");
        let forward = CountingForward::default();
        consume_delivery(&delivery, &RecordsPresent, &forward, APP_BOT_LOGIN)
            .await
            .expect("consumed");
        let sent = forward.updates.lock().expect("updates").len()
            + forward.completions.lock().expect("completions").len()
            + forward
                .request_updates
                .lock()
                .expect("request updates")
                .len()
            + forward
                .enterprise_updates
                .lock()
                .expect("enterprise updates")
                .len();
        u32::try_from(sent).expect("a delivery forwards a handful")
    }

    /// Every lifecycle the traffic projection prices, delivered action
    /// by action through the real handler: what it forwards is the
    /// `stow_types::forwards` row the projection reads (stow#937). A
    /// handler change that forwards another delivery fails here until
    /// the row — and with it the projected bill — moves too.
    #[tokio::test]
    async fn each_lifecycle_forwards_what_the_projection_prices() {
        use stow_types::forwards::{
            EXTERNAL_BUILD_RUN, EXTERNAL_ENTERPRISE_JOB, FAILED_RESOLVE_RUN, INDEX_PUBLISH_RUN,
            OWN_BUILD_RUN, OWN_REPO_JOB, SUCCESSFUL_RESOLVE_RUN, WORKFLOW_JOB_ACTIONS,
            WORKFLOW_RUN_ACTIONS,
        };
        let build = stow_types::trusted_builder::WORKFLOW_FILE;
        let resolve = stow_types::trusted_builder::RESOLVE_WORKFLOW_FILE;
        let build_title = "1.99.0-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let resolve_title = "resolve-a2-req-serde-1.0.0-ab12";
        for (name, forwards, workflow, title, actor, conclusion) in [
            (
                "own build run",
                OWN_BUILD_RUN,
                build,
                build_title,
                APP_BOT_LOGIN,
                "success",
            ),
            (
                "external build run",
                EXTERNAL_BUILD_RUN,
                build,
                build_title,
                OPERATOR_LOGIN,
                "success",
            ),
            (
                "successful resolve run",
                SUCCESSFUL_RESOLVE_RUN,
                resolve,
                resolve_title,
                APP_BOT_LOGIN,
                "success",
            ),
            (
                "failed resolve run",
                FAILED_RESOLVE_RUN,
                resolve,
                resolve_title,
                APP_BOT_LOGIN,
                "failure",
            ),
            (
                "index-publish run",
                INDEX_PUBLISH_RUN,
                "index-publish.yml",
                "index publish",
                APP_BOT_LOGIN,
                "success",
            ),
        ] {
            for action in WORKFLOW_RUN_ACTIONS {
                let body = run_delivery(action, workflow, title, actor, conclusion);
                assert_eq!(
                    forwards_for(&body).await,
                    forwards.on(action).expect("a delivered action"),
                    "{name} {action}"
                );
            }
        }
        for (name, forwards, repo) in [
            (
                "own-repo workflow_job",
                OWN_REPO_JOB,
                stow_types::trusted_builder::REPOSITORY,
            ),
            (
                "external enterprise hosted workflow_job",
                EXTERNAL_ENTERPRISE_JOB,
                "May-Agent/may",
            ),
        ] {
            for action in WORKFLOW_JOB_ACTIONS {
                assert_eq!(
                    job_forwards_for(action, repo, &["ubuntu-latest"]).await,
                    forwards.on(action).expect("a delivered job action"),
                    "{name} {action}"
                );
            }
        }
    }

    #[tokio::test]
    async fn enterprise_workflow_job_filters_self_hosted_and_stow_and_forwards_hosted() {
        let records = RecordsPresent;
        let forward = CountingForward::default();

        // 1. External repo on ubuntu-latest (queued) -> forwarded as Linux, active, queued.
        let body = serde_json::to_vec(&serde_json::json!({
            "action": "queued",
            "repository": { "full_name": "May-Agent/may" },
            "workflow_job": { "id": 101, "labels": ["ubuntu-latest"] }
        }))
        .expect("serialize");
        let delivery = verified("workflow_job", &body).await.expect("sign");
        consume_delivery(&delivery, &records, &forward, APP_BOT_LOGIN)
            .await
            .expect("consume");

        // 2. External repo on macos-15 (in_progress) -> forwarded as MacOs, active, !queued.
        let body = serde_json::to_vec(&serde_json::json!({
            "action": "in_progress",
            "repository": { "full_name": "lexoliu/helios" },
            "workflow_job": { "id": 102, "labels": ["macos-15"] }
        }))
        .expect("serialize");
        let delivery = verified("workflow_job", &body).await.expect("sign");
        consume_delivery(&delivery, &records, &forward, APP_BOT_LOGIN)
            .await
            .expect("consume");

        // 3. Self-hosted job -> ignored (0 forwards).
        let body = serde_json::to_vec(&serde_json::json!({
            "action": "queued",
            "repository": { "full_name": "May-Agent/may" },
            "workflow_job": { "id": 103, "labels": ["self-hosted", "linux", "gcp-spot"] }
        }))
        .expect("serialize");
        let delivery = verified("workflow_job", &body).await.expect("sign");
        consume_delivery(&delivery, &records, &forward, APP_BOT_LOGIN)
            .await
            .expect("consume");

        // 4. water-rs/stow's own workflow_job -> ignored (0 forwards).
        let body = serde_json::to_vec(&serde_json::json!({
            "action": "queued",
            "repository": { "full_name": stow_types::trusted_builder::REPOSITORY },
            "workflow_job": { "id": 104, "labels": ["ubuntu-latest"] }
        }))
        .expect("serialize");
        let delivery = verified("workflow_job", &body).await.expect("sign");
        consume_delivery(&delivery, &records, &forward, APP_BOT_LOGIN)
            .await
            .expect("consume");

        // 5. External repo on ubuntu-26.04-arm (queued) -> forwarded as LinuxArm.
        let body = serde_json::to_vec(&serde_json::json!({
            "action": "queued",
            "repository": { "full_name": "May-Agent/may" },
            "workflow_job": { "id": 105, "labels": ["ubuntu-26.04-arm"] }
        }))
        .expect("serialize");
        let delivery = verified("workflow_job", &body).await.expect("sign");
        consume_delivery(&delivery, &records, &forward, APP_BOT_LOGIN)
            .await
            .expect("consume");

        // 6. Completed external job -> forwarded with active=false.
        let body = serde_json::to_vec(&serde_json::json!({
            "action": "completed",
            "repository": { "full_name": "May-Agent/may" },
            "workflow_job": { "id": 101, "labels": ["ubuntu-latest"] }
        }))
        .expect("serialize");
        let delivery = verified("workflow_job", &body).await.expect("sign");
        consume_delivery(&delivery, &records, &forward, APP_BOT_LOGIN)
            .await
            .expect("consume");

        let sent = forward.enterprise_updates.lock().expect("lock").clone();
        assert_eq!(
            sent,
            vec![
                stow_types::api::EnterpriseJobUpdate {
                    job_id: 101,
                    family: stow_types::api::RunnerFamily::Linux,
                    active: true,
                    queued: true,
                },
                stow_types::api::EnterpriseJobUpdate {
                    job_id: 102,
                    family: stow_types::api::RunnerFamily::MacOs,
                    active: true,
                    queued: false,
                },
                stow_types::api::EnterpriseJobUpdate {
                    job_id: 105,
                    family: stow_types::api::RunnerFamily::LinuxArm,
                    active: true,
                    queued: true,
                },
                stow_types::api::EnterpriseJobUpdate {
                    job_id: 101,
                    family: stow_types::api::RunnerFamily::Linux,
                    active: false,
                    queued: false,
                },
            ]
        );
    }

    #[tokio::test]
    async fn workflow_webhook_secret_isolated_from_workflow_run() {
        let body = b"{}";

        // `workflow_job` accepts WORKFLOW_SECRET and rejects SECRET.
        let mut ok_job =
            delivery_request("workflow_job", body, &signed_body(WORKFLOW_SECRET, body));
        assert!(VerifiedDelivery::extract(&mut ok_job).await.is_ok());

        let mut bad_job = delivery_request("workflow_job", body, &signed_body(SECRET, body));
        assert!(VerifiedDelivery::extract(&mut bad_job).await.is_err());

        // `workflow_run` accepts SECRET and rejects WORKFLOW_SECRET.
        let mut ok_run = delivery_request("workflow_run", body, &signed_body(SECRET, body));
        assert!(VerifiedDelivery::extract(&mut ok_run).await.is_ok());

        let mut bad_run =
            delivery_request("workflow_run", body, &signed_body(WORKFLOW_SECRET, body));
        assert!(VerifiedDelivery::extract(&mut bad_run).await.is_err());

        // `ping` accepts either secret so both webhook registrations verify.
        let mut ping_run = delivery_request("ping", body, &signed_body(SECRET, body));
        assert!(VerifiedDelivery::extract(&mut ping_run).await.is_ok());

        let mut ping_job = delivery_request("ping", body, &signed_body(WORKFLOW_SECRET, body));
        assert!(VerifiedDelivery::extract(&mut ping_job).await.is_ok());
    }
}
