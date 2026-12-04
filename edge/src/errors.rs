//! Centralized typed error model for the edge worker.
//!
//! Every internal helper returns one of the per-module error enums below
//! (`ResolverError`, `QueueError`, `SchedulerClientError`). The
//! handler-facing `GetArtifactError` absorbs them via `From` impls so
//! endpoints answer a single error type whose status mapping is
//! host-testable.
//!
//! Stringly-typed `Result<_, String>` paths in this crate are being phased
//! out in favor of these enums.

use stow_types::identity::IdentityError;

impl From<String> for ResolverError {
    fn from(message: String) -> Self {
        Self::Json(message)
    }
}

impl From<String> for QueueError {
    fn from(message: String) -> Self {
        Self::Sql(message)
    }
}

impl From<IdentityError> for QueueError {
    fn from(error: IdentityError) -> Self {
        Self::Invariant(format!("stored identity rejected: {error}"))
    }
}

/// Errors raised by the dependency-resolver / graph expansion layer.
#[derive(Debug, thiserror::Error)]
pub enum ResolverError {
    /// The crates.io cache layer (Workers Cache API) rejected a read or
    /// write — surfaced as an error, never silently as a miss.
    #[error("crates.io cache: {0}")]
    Cache(String),
    /// An upstream fetch failed — crates.io, github.com, or the
    /// rustc-data base. Handlers map this to 5xx; retrying may help.
    #[error("upstream fetch: {0}")]
    Upstream(String),
    /// crates.io answered 404 — the crate (or version) is not published.
    /// Handlers map this to `404 Not Found`, not an internal error.
    #[error("crate `{crate_name}` is not published on crates.io")]
    CrateNotPublished {
        /// The crate name crates.io did not find.
        crate_name: String,
    },
    /// The crate is published but the exact version asked for is not in
    /// the registry index. Distinct from [`Self::CrateNotPublished`] so a
    /// bad version does not report the crate as missing.
    #[error("`{crate_name}` has no published version {version}")]
    VersionNotPublished {
        /// The crate the caller asked for.
        crate_name: String,
        /// The version that is not in the index.
        version: String,
    },
    /// JSON decode failed (crates.io response, cached row, etc.).
    #[error("decode JSON: {0}")]
    Json(String),
    /// An identity newtype rejected a value at construction.
    #[error("identity: {0}")]
    Identity(#[from] IdentityError),
    /// Generic invariant violation found while normalizing the graph.
    #[error("graph invariant: {0}")]
    Invariant(String),
    /// The request exceeded a documented edge limit. Handlers map this to
    /// a client-visible `413 Payload Too Large` naming the limit — not an
    /// internal error — because retrying the same request can never help.
    #[error(
        "{what} exceeds the edge limit of {limit} (got {got}); split the request into smaller batches"
    )]
    LimitExceeded {
        /// What was counted (e.g. `dependency graph entries`).
        what: &'static str,
        /// The observed count.
        got: usize,
        /// The configured maximum.
        limit: usize,
    },
    /// The caller's own input is malformed, rejected before any lookup ran.
    /// Handlers map this to `400 Bad Request` with the message verbatim,
    /// so it must stay free of upstream diagnostics.
    #[error("{0}")]
    BadRequest(String),
}

/// Errors raised by the scheduler queue (Durable Object).
#[derive(Debug, thiserror::Error)]
pub enum QueueError {
    /// GitHub's recovery deadline has not arrived; no new dispatch may start.
    #[error("GitHub API is waiting for its rate-limit recovery deadline")]
    CiRateLimited,
    /// Underlying durable-object SQL access failed.
    #[error("queue sql: {0}")]
    Sql(String),
    /// A request-lane report or update named a request id the scheduler
    /// has no record for.
    #[error("request report for unknown request `{0}`")]
    UnknownRequest(String),
    /// A slice report that does not extend the slice's live generation:
    /// a delta whose base is not the live generation, or whose
    /// generation is not the next one. Handlers map this to
    /// `409 Conflict`: the reporter resyncs with a full report.
    #[error("{0}")]
    SliceReportConflict(String),
    /// A request-lane report claimed an attempt that is not the record's
    /// live one — a stale report from a superseded run. Handlers map
    /// this to `409 Conflict`: retrying it unchanged can never apply.
    #[error(
        "report for request `{request_id}` names attempt {reported}; the record's live attempt is {live}"
    )]
    RequestAttemptSuperseded {
        /// The request id the report named.
        request_id: String,
        /// The attempt the record is currently on.
        live: u32,
        /// The attempt the report claimed.
        reported: u32,
    },
    /// The `STOW_MAX_QUEUE_PENDING` gate refused a miss-lane submit: the
    /// queue already holds `cap` pending tasks.
    #[error("scheduler queue is full: {pending} pending tasks >= cap {cap}")]
    QueueFull {
        /// Pending tasks when the submit was refused.
        pending: u32,
        /// Configured `STOW_MAX_QUEUE_PENDING`.
        cap: u32,
    },
    /// Today's `STOW_HUMAN_DAILY_TASK_BUDGET` cannot absorb the submit's
    /// human-lane tasks.
    #[error(
        "human-lane daily task budget exhausted: refusing {attempted} tasks (budget {budget} per UTC day)"
    )]
    HumanDailyBudgetExhausted {
        /// Human-lane tasks the refused submit carried.
        attempted: u64,
        /// Configured `STOW_HUMAN_DAILY_TASK_BUDGET`.
        budget: u64,
    },
    /// A queue mutation selector named no rows: empty `task_ids` and a
    /// filter with no predicates would touch every row in the queue.
    /// Handlers map this to `400 Bad Request`.
    #[error("queue mutation selector is empty: name task_ids or at least one filter predicate")]
    EmptySelector,
    /// A purge selector carried no `older_than_secs` age floor, so it
    /// could delete rows that finished moments ago.
    /// Handlers map this to `400 Bad Request`.
    #[error("queue purge requires filter.older_than_secs so live work cannot be swept")]
    PurgeRequiresAge,
    /// Stored queue state contradicts an invariant (e.g. dispatch capacity
    /// reported exhausted while no dispatched/running row exists).
    #[error("queue invariant violated: {0}")]
    Invariant(String),
    /// The graph a wake loads is larger than the Durable Object's
    /// memory line: the scheduler cannot serve from it. Every route and
    /// the alarm fail with this named error rather than a `RangeError`
    /// out of an exhausted isolate.
    #[error(
        "scheduler graph needs {needed} bytes but the memory line is {budget} bytes \
         (STOW_SCHEDULER_SMALL_MEMORY_LINE)"
    )]
    GraphExceedsBudget {
        /// Bytes the graph's counts need.
        needed: u64,
        /// The small-submission line, the most a graph may hold.
        budget: u64,
    },
    /// Numeric overflow when packing a queue field.
    #[error("queue numeric overflow on `{field}`: {value}")]
    Overflow {
        /// Field name.
        field: &'static str,
        /// Offending value.
        value: u64,
    },
}

/// Errors raised by Cloudflare Turnstile siteverify.
#[derive(Debug, thiserror::Error)]
pub enum TurnstileError {
    /// Building or sending the siteverify POST failed.
    #[error("turnstile siteverify request: {0}")]
    Request(String),
    /// siteverify answered with a non-2xx status.
    #[error("turnstile siteverify returned HTTP {status}: {body}")]
    Http {
        /// HTTP status code.
        status: u16,
        /// Response body.
        body: String,
    },
    /// The siteverify JSON body could not be decoded.
    #[error("decode siteverify response: {0}")]
    Decode(String),
}

/// Errors raised while resolving the current stable rustc version.
#[derive(Debug, thiserror::Error)]
pub enum RustChannelError {
    /// The stable channel manifest fetch failed.
    #[error("rust channel fetch: {0}")]
    Fetch(String),
    /// The channel manifest could not be parsed into a rustc version.
    #[error("parse rust channel manifest: {0}")]
    Parse(String),
    /// The Workers Cache API rejected the version read or write.
    /// `CacheError` exists only on wasm (the cache module binds CF
    /// types), so the variant does too.
    #[cfg(target_arch = "wasm32")]
    #[error("rust channel cache: {0}")]
    Cache(#[from] crate::cache::CacheError),
}

/// Errors raised when the edge talks to the scheduler Durable Object.
#[derive(Debug, thiserror::Error)]
pub enum SchedulerClientError {
    /// Could not resolve the Durable Object stub.
    #[error("scheduler stub: {0}")]
    Stub(String),
    /// `worker::Request` construction failed.
    #[error("build scheduler request: {0}")]
    BuildRequest(String),
    /// `stub.fetch` returned an error.
    #[error("scheduler fetch {url}: {message}")]
    Fetch {
        /// URL that was being fetched.
        url: String,
        /// Underlying error message.
        message: String,
    },
    /// The platform shed the call — a "Durable Object is overloaded"
    /// rejection, thrown by `stub.fetch` or returned in a non-2xx body.
    /// Kept distinct: the fault recorder keys on this variant to mark
    /// the error response the watchdog counts (stow#888).
    #[error("scheduler {url} shed the call as overloaded: {message}")]
    Overloaded {
        /// URL that was being fetched.
        url: String,
        /// HTTP status when the rejection arrived as a response;
        /// `None` when the runtime threw before answering.
        status: Option<u16>,
        /// The thrown error's text or the response body.
        message: String,
    },
    /// HTTP non-2xx response.
    #[error("scheduler {url} returned HTTP {status}: {body}")]
    Http {
        /// URL that was being fetched.
        url: String,
        /// HTTP status code.
        status: u16,
        /// Body for diagnostics.
        body: String,
    },
    /// JSON decode failed.
    #[error("decode scheduler response: {0}")]
    Decode(String),
}

/// Unwrap the scheduler's `{"error": "..."}` JSON envelope so a refusal's
/// message reaches the client once, not nested inside a second object;
/// an unexpected body passes through verbatim.
pub fn scheduler_error_message(body: &str) -> &str {
    #[derive(serde::Deserialize)]
    struct ErrorBody<'a> {
        error: &'a str,
    }
    serde_json::from_str::<ErrorBody<'_>>(body).map_or(body, |parsed| parsed.error)
}

/// The error every serving endpoint answers. It lives here — in the
/// host-testable half of the crate — rather than with the handlers so
/// its status mapping runs under `cargo test` on the host target.
#[skyzen::error]
pub enum GetArtifactError {
    #[error("bad request", status = BAD_REQUEST)]
    BadRequest,
    /// A rejected request whose reason is safe to show the caller — the
    /// request page renders the body's `error` verbatim.
    #[error("{0}", status = BAD_REQUEST)]
    BadRequestWithMessage(String),
    #[error("unauthorized", status = UNAUTHORIZED)]
    Unauthorized,
    /// Turnstile rejected the request. The request-API contract renders
    /// this as `{"error":"turnstile rejected","error-codes":[...]}` — a
    /// shape the shared `{"error": ...}` renderer cannot express — so
    /// handlers return [`Self::rejection_response`] instead of `Err`.
    /// `status = FORBIDDEN` keeps even that fallback path correct.
    #[error("turnstile rejected", status = FORBIDDEN)]
    TurnstileRejected {
        /// Codes surfaced to the client verbatim (`siteverify-unavailable`,
        /// `hostname-mismatch`, or siteverify's own `error-codes`).
        error_codes: Vec<String>,
    },
    #[error("artifact not found", status = NOT_FOUND)]
    NotFound,
    /// The caller asked to build a target trusted CI has no runner for.
    /// Refused here so it can never become a dispatch: `build-crate.yml`
    /// resolves an unknown target to an empty `runs-on`, and the run then
    /// dies before any job starts, spending a queue slot and reporting
    /// nothing.
    #[error(
        "`{target}` is not a target this cache builds; supported: {supported}",
        status = BAD_REQUEST
    )]
    UnsupportedTarget {
        /// The target the caller asked for.
        target: String,
        /// The targets trusted CI can build, comma-separated.
        supported: String,
    },
    /// The caller named a non-stable rustc version (nightly, beta, dev, …).
    /// Refused here before any admission minting or scheduler enqueue:
    /// `dtolnay/rust-toolchain` rejects prerelease version strings and
    /// `<rustc>-<task_id>` run titles split on the first `-`, so a
    /// hyphenated version can never complete cleanly.
    #[error(
        "`{rustc_version}` is not a stable rustc release; only stable `<major>.<minor>.<patch>` toolchains are built",
        status = BAD_REQUEST
    )]
    UnsupportedRustcVersion {
        /// The rustc version the caller named.
        rustc_version: String,
    },
    /// A request named a crate (or an exact version) crates.io does not
    /// publish; the message names it because the request page shows the
    /// body's `error` verbatim.
    #[error("crate `{crate_name}` is not published on crates.io", status = NOT_FOUND)]
    CrateNotPublished {
        /// The crate the caller asked for.
        crate_name: String,
    },
    /// The crate exists but the requested version does not (or every
    /// candidate is yanked or a prerelease).
    #[error("`{crate_name}` has no published {requested}", status = NOT_FOUND)]
    VersionNotPublished {
        /// The crate the caller asked for.
        crate_name: String,
        /// `version X.Y.Z` when one was asked for, else `stable release`.
        requested: String,
    },
    /// `GET /api/v1/requests/{request_id}` for a request the scheduler
    /// has no record for: never admitted, or a mistyped id.
    #[error("unknown request id `{request_id}`", status = NOT_FOUND)]
    UnknownRequest {
        /// The id from the request path.
        request_id: String,
    },
    #[error("GHCR unavailable", status = BAD_GATEWAY)]
    GhcrUnavailable,
    /// GitHub (OIDC JWKS or the repo-permission API) could not be consulted
    /// — a 502 so CI retries instead of recording a permanent auth failure.
    /// The upstream reason stays in the worker log.
    #[error("github trust upstream unavailable", status = BAD_GATEWAY)]
    TrustUpstreamUnavailable,
    /// GitHub rate-limited the trust check itself — a 503 so CI backs
    /// off rather than hammering the probe that triggered the limit.
    /// The `TrustRateLimitGate` middleware turns this into a 503 with the
    /// `Retry-After` GitHub asked for; this variant is the bare-status
    /// fallback when it surfaces through the shared error envelope.
    #[error("github trust upstream rate limited", status = SERVICE_UNAVAILABLE)]
    TrustUpstreamRateLimited,
    /// A request exceeded a documented edge limit. The message names the
    /// observed count and the limit — a client error (413 renders its
    /// message, 5xx does not), because retrying the same request can
    /// never help.
    #[error("{0}", status = PAYLOAD_TOO_LARGE)]
    TooLarge(String),
    /// The scheduler refused a report that conflicts with the state it
    /// holds — a delta slice report on a stale `base_generation`, or a
    /// request outcome naming a superseded attempt. Retrying the same
    /// report can never apply; the caller resyncs (a full slice
    /// report) or drops it (a superseded outcome).
    #[error("{0}", status = CONFLICT)]
    SchedulerConflict(String),
    /// The scheduler refused a CLI submission because the CLI is older
    /// than the operator's minimum version, or names no version
    /// (stow#1605). The message tells the user to update stow; the CLI
    /// prints it.
    #[error("{0}", status = UPGRADE_REQUIRED)]
    CliUpgradeRequired(String),
    /// The scheduler refused a submit with 429 — on the human lane the
    /// daily task budget, on the miss lane the pending-depth cap.
    /// Handlers that know the retry semantics answer a `Retry-After`
    /// response instead; this status is the fallback for paths that
    /// surface the error as-is.
    #[error("{0}", status = TOO_MANY_REQUESTS)]
    SchedulerBusy(String),
    /// Dispatch is frozen (systematic-failure or cost trip). The body's
    /// `error` names the stored trigger so the operator sees why.
    #[error("{0}", status = SERVICE_UNAVAILABLE)]
    DispatchFrozen(String),
    /// The scheduler Durable Object returned a non-freeze 503 (e.g. GitHub API
    /// rate-limit recovery fence on `/preheat/release` or `/periodic/dispatch`).
    #[error("scheduler unavailable: {0}", status = SERVICE_UNAVAILABLE)]
    SchedulerUnavailable(String),
    /// The platform shed the scheduler call — the DO's own `overloaded`
    /// rejection. Transient like the freeze refusal, so it answers the
    /// same 503; the fault recorder marks its envelope with the
    /// `OverloadFault` extension (stow#888). The [`OVERLOADED_PREFIX`]
    /// in its display is the marker that survives the router's
    /// `Box<dyn HttpError>` erasure; the outer error renderer turns it
    /// into an explicit `scheduler_overloaded` JSON response with
    /// `Retry-After: 5`.
    #[error("overloaded: {0}", status = SERVICE_UNAVAILABLE)]
    SchedulerOverloaded(String),
    #[error("internal server error: {0}")]
    InternalWithMessage(String),
}

/// The [`GetArtifactError::SchedulerOverloaded`] display prefix — the
/// boundary the router's `Box<dyn HttpError>` preserves for the fault
/// recorder.
pub const OVERLOADED_PREFIX: &str = "overloaded:";

/// The [`GetArtifactError::DispatchFrozen`] display prefix — the boundary the
/// router's `Box<dyn HttpError>` preserves for the outer error renderer so
/// dispatch-freeze 503s are never redacted to `"Internal server error"`.
pub const DISPATCH_FROZEN_PREFIX: &str = "dispatch is frozen";

/// Machine-readable `code` field on 503 dispatch-freeze responses.
pub const DISPATCH_FROZEN_CODE: &str = "dispatch_frozen";

/// Machine-readable `code` field on 503 scheduler-overload responses.
pub const SCHEDULER_OVERLOADED_CODE: &str = "scheduler_overloaded";

/// `Retry-After` seconds advertised on 503 scheduler-overload responses.
pub const SCHEDULER_OVERLOADED_RETRY_AFTER_SECS: u64 = 5;

fn format_dispatch_frozen(reason: &str) -> String {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        DISPATCH_FROZEN_PREFIX.to_owned()
    } else if trimmed.starts_with(DISPATCH_FROZEN_PREFIX) {
        trimmed.to_owned()
    } else {
        format!("{DISPATCH_FROZEN_PREFIX}: {trimmed}")
    }
}

fn scheduler_error_code(body: &str) -> Option<&str> {
    #[derive(serde::Deserialize)]
    struct CodedErrorBody<'a> {
        code: &'a str,
    }
    serde_json::from_str::<CodedErrorBody<'_>>(body)
        .ok()
        .map(|parsed| parsed.code)
}

#[derive(serde::Serialize)]
struct CodedErrorBody<'a> {
    error: &'a str,
    code: &'a str,
}

/// Build an explicit `503 Service Unavailable` JSON response for a dispatch
/// freeze (`{"error":"dispatch is frozen: ...","code":"dispatch_frozen"}`,
/// no `Retry-After`) so `skyzen::error_response` never redacts it.
#[must_use]
pub fn dispatch_frozen_response(message: &str) -> skyzen::Response {
    let formatted = format_dispatch_frozen(message);
    let payload = serde_json::to_vec(&CodedErrorBody {
        error: &formatted,
        code: DISPATCH_FROZEN_CODE,
    })
    .expect("dispatch_frozen JSON body serializes");
    let mut response = skyzen::Response::new(skyzen::Body::from(payload));
    *response.status_mut() = skyzen::StatusCode::SERVICE_UNAVAILABLE;
    response.headers_mut().insert(
        skyzen::header::CONTENT_TYPE,
        skyzen::header::HeaderValue::from_static("application/json"),
    );
    response
}

/// Build an explicit `503 Service Unavailable` JSON response for a platform
/// Durable Object overload (`{"error":"scheduler overloaded; retry later",
/// "code":"scheduler_overloaded"}` + `Retry-After: 5`).
#[must_use]
pub fn scheduler_overloaded_response() -> skyzen::Response {
    let payload = serde_json::to_vec(&CodedErrorBody {
        error: "scheduler overloaded; retry later",
        code: SCHEDULER_OVERLOADED_CODE,
    })
    .expect("scheduler_overloaded JSON body serializes");
    let mut response = skyzen::Response::new(skyzen::Body::from(payload));
    *response.status_mut() = skyzen::StatusCode::SERVICE_UNAVAILABLE;
    response.headers_mut().insert(
        skyzen::header::CONTENT_TYPE,
        skyzen::header::HeaderValue::from_static("application/json"),
    );
    response.headers_mut().insert(
        skyzen::header::RETRY_AFTER,
        skyzen::header::HeaderValue::from(SCHEDULER_OVERLOADED_RETRY_AFTER_SECS),
    );
    response
}

/// Render an erased endpoint error into an HTTP response, preserving distinct
/// unredacted 503 JSON bodies for `DispatchFrozen` and `SchedulerOverloaded`
/// instead of letting `skyzen::error_response` collapse both into
/// `{"error":"Internal server error"}`.
#[must_use]
pub fn render_endpoint_error(error: &dyn skyzen::HttpError) -> skyzen::Response {
    if error.status() == skyzen::StatusCode::SERVICE_UNAVAILABLE {
        let message = error.to_string();
        if message.starts_with(DISPATCH_FROZEN_PREFIX) {
            return dispatch_frozen_response(&message);
        }
        if message.starts_with(OVERLOADED_PREFIX) {
            return scheduler_overloaded_response();
        }
    }
    skyzen::error_response(error)
}

impl From<SchedulerClientError> for GetArtifactError {
    fn from(error: SchedulerClientError) -> Self {
        match error {
            // A 429 is a capacity refusal — the queue-depth cap or the
            // human-lane daily budget — not a malformed request. The body
            // is the scheduler's own `{"error": ...}` JSON; unwrap it so
            // the message is not nested inside a second envelope.
            SchedulerClientError::Http {
                status: 429, body, ..
            } => Self::SchedulerBusy(scheduler_error_message(&body).to_owned()),
            // A 503 carrying `code: "dispatch_frozen"` or `"dispatch is frozen"`
            // is the dispatch freeze's refusal — propagate its reason so callers
            // distinguish a freeze from transient overload or CI rate limits.
            SchedulerClientError::Http {
                status: 503, body, ..
            } => {
                let message = scheduler_error_message(&body).to_owned();
                if scheduler_error_code(&body) == Some(DISPATCH_FROZEN_CODE)
                    || message.starts_with(DISPATCH_FROZEN_PREFIX)
                {
                    Self::DispatchFrozen(format_dispatch_frozen(&message))
                } else {
                    Self::SchedulerUnavailable(message)
                }
            }
            // A 409 is a conflict with the object's live state — the
            // slice-generation conflict and the superseded-attempt
            // refusal — and flattening it to 400 would hide the
            // resync signal the reporter keys on. The message unwraps
            // the same `{"error": ...}` envelope as the 429/503 arms.
            SchedulerClientError::Http {
                status: 409, body, ..
            } => Self::SchedulerConflict(scheduler_error_message(&body).to_owned()),
            // A 426 is the producer check of the anonymous submit lane
            // (stow#1605); its message names the version to update to.
            SchedulerClientError::Http {
                status: 426, body, ..
            } => Self::CliUpgradeRequired(scheduler_error_message(&body).to_owned()),
            // A 4xx from the scheduler is a client problem — e.g. a
            // submit naming a task the queue never held — and the body
            // is the scheduler's own client-safe message, so it reaches
            // the caller verbatim instead of as a bare 500.
            // The platform's own overload rejection — distinct from a
            // queue refusal because the fault recorder tags its answer
            // with the marker the watchdog counts.
            SchedulerClientError::Overloaded { message, .. } => {
                Self::SchedulerOverloaded(scheduler_error_message(&message).to_owned())
            }
            SchedulerClientError::Http { status, body, .. } if (400..500).contains(&status) => {
                Self::BadRequestWithMessage(format!("scheduler rejected the request: {body}"))
            }
            other => Self::InternalWithMessage(other.to_string()),
        }
    }
}

impl From<RustChannelError> for GetArtifactError {
    fn from(error: RustChannelError) -> Self {
        // Fetch and parse failures are upstream problems
        // (static.rust-lang.org, or the Cache API) — the caller cannot
        // fix them, so they surface as the 500 the detail string rides.
        Self::InternalWithMessage(error.to_string())
    }
}

impl From<ResolverError> for GetArtifactError {
    fn from(error: ResolverError) -> Self {
        match error {
            ResolverError::CrateNotPublished { crate_name } => {
                Self::CrateNotPublished { crate_name }
            }
            ResolverError::LimitExceeded { .. } => Self::TooLarge(error.to_string()),
            ResolverError::VersionNotPublished {
                crate_name,
                version,
            } => Self::VersionNotPublished {
                crate_name,
                requested: format!("version {version}"),
            },
            ResolverError::BadRequest(message) => Self::BadRequestWithMessage(message),
            other => Self::InternalWithMessage(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{GetArtifactError, ResolverError, SchedulerClientError};
    use skyzen::{HttpError as _, StatusCode};

    /// Submitters split their batches at `REQUEST_BODY_LIMIT_BYTES`; the
    /// submit route and the scheduler forward both parse at skyzen's
    /// default body limit and answer a larger body 413, so the two must
    /// stay one number.
    #[test]
    fn submit_body_bound_is_the_extractor_limit() {
        assert_eq!(
            stow_types::api::REQUEST_BODY_LIMIT_BYTES,
            skyzen::RequestBodyLimit::DEFAULT
        );
    }

    #[test]
    fn unsupported_rustc_version_maps_to_400() {
        let error = GetArtifactError::UnsupportedRustcVersion {
            rustc_version: "1.101.0-nightly".to_owned(),
        };
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        assert!(error.to_string().contains("1.101.0-nightly"));
    }

    /// An upstream fetch failure stays a server error — its detail is
    /// redacted from the body by the shared renderer, so only the status
    /// is asserted here.
    #[test]
    fn upstream_maps_to_500() {
        let error = GetArtifactError::from(ResolverError::Upstream(
            "fetch crates.io: refused".to_owned(),
        ));
        assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// stow#1605: the object's 426 keeps its status and its message,
    /// which the CLI prints.
    #[test]
    fn scheduler_upgrade_required_maps_to_426() {
        let error = GetArtifactError::from(SchedulerClientError::Http {
            url: "https://scheduler.internal/tasks/submit".to_owned(),
            status: 426,
            body: r#"{"error":"stow 0.21.6 is too old to report cache misses; update stow to 0.21.7 or newer so your cache misses get queued"}"#.to_owned(),
        });
        assert_eq!(error.status(), StatusCode::UPGRADE_REQUIRED);
        assert!(error.to_string().starts_with("stow 0.21.6 is too old"));
    }

    /// The scheduler's 409 — here a delta slice report on a stale
    /// `base_generation` — keeps its status and its `{"error": ...}`
    /// message through the admin index route's forward path, because the
    /// reporter's resync keys on the conflict code (stow#780).
    #[test]
    fn scheduler_conflict_maps_to_409() {
        let error = GetArtifactError::from(SchedulerClientError::Http {
            url: "https://scheduler.internal/index/published".to_owned(),
            status: 409,
            body:
                r#"{"error":"slice report base generation 3 conflicts with the live generation 1"}"#
                    .to_owned(),
        });
        assert_eq!(error.status(), StatusCode::CONFLICT);
        assert_eq!(
            error.to_string(),
            "slice report base generation 3 conflicts with the live generation 1"
        );
    }

    /// Raw-body passthrough leaves full schema/identity validation
    /// (`FeaturesJson`, `CrateVersion`, missing fields) to the Durable
    /// Object; a 400 or 422 from the DO must propagate as a client 400
    /// rather than a 500/502.
    #[test]
    fn scheduler_client_rejection_maps_to_400() {
        for status in [400, 422] {
            let error = GetArtifactError::from(SchedulerClientError::Http {
                url: "https://scheduler.internal/tasks/submit/trusted".to_owned(),
                status,
                body: r#"{"error":"Failed to parse JSON payload: features must be strictly sorted and deduplicated"}"#.to_owned(),
            });
            assert_eq!(error.status(), StatusCode::BAD_REQUEST);
            assert!(
                matches!(error, GetArtifactError::BadRequestWithMessage(ref msg) if msg.contains("features must be strictly sorted")),
                "expected BadRequestWithMessage carrying DO error for status {status}, got {error:?}"
            );
        }
    }

    #[tokio::test]
    async fn dispatch_frozen_and_overloaded_render_distinct_unredacted_503s() {
        let frozen = GetArtifactError::from(SchedulerClientError::Http {
            url: "https://scheduler.internal/tasks/submit/trusted".to_owned(),
            status: 503,
            body:
                r#"{"error":"dispatch is frozen: cost budget exceeded","code":"dispatch_frozen"}"#
                    .to_owned(),
        });
        assert!(matches!(frozen, GetArtifactError::DispatchFrozen(_)));
        let response = super::render_endpoint_error(&frozen);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            response
                .headers()
                .get(skyzen::header::RETRY_AFTER)
                .is_none(),
            "dispatch_frozen must not advertise Retry-After"
        );
        let body: serde_json::Value = response.into_body().into_json().await.expect("json");
        assert_eq!(
            body,
            serde_json::json!({
                "error": "dispatch is frozen: cost budget exceeded",
                "code": "dispatch_frozen",
            })
        );

        let overloaded = GetArtifactError::from(SchedulerClientError::Overloaded {
            url: "https://scheduler.internal/tasks/submit/trusted".to_owned(),
            status: Some(503),
            message: "Durable Object is overloaded".to_owned(),
        });
        assert!(matches!(
            overloaded,
            GetArtifactError::SchedulerOverloaded(_)
        ));
        let response = super::render_endpoint_error(&overloaded);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(skyzen::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );
        let body: serde_json::Value = response.into_body().into_json().await.expect("json");
        assert_eq!(
            body,
            serde_json::json!({
                "error": "scheduler overloaded; retry later",
                "code": "scheduler_overloaded",
            })
        );

        let other_503 = GetArtifactError::from(SchedulerClientError::Http {
            url: "https://scheduler.internal/preheat/release".to_owned(),
            status: 503,
            body: r#"{"error":"Internal server error"}"#.to_owned(),
        });
        assert!(matches!(
            other_503,
            GetArtifactError::SchedulerUnavailable(_)
        ));
        let response = super::render_endpoint_error(&other_503);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: serde_json::Value = response.into_body().into_json().await.expect("json");
        assert_eq!(
            body,
            serde_json::json!({ "error": "Internal server error" })
        );
    }
}
