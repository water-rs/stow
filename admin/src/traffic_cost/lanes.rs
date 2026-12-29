//! The traffic lanes the Traffic cost test fires — one lane per kind
//! of user or operator request the launch model counts. The peak drive
//! (`peak.rs`) paces every lane at the model's peak rate; the Worker CPU
//! measurement (`cpu.rs`) fires each lane alone under the isolate's CPU
//! profiler. Both build their lanes here, so the request a CPU number
//! prices is the request the peak drive sends.
//!
//! The public lanes need no credential; `--scheduler` adds the trusted
//! lanes on the operator bearer, `--webhook-secret` adds the
//! `workflow_run` callback lane — a `build-crate.yml` run's `completed`
//! delivery for a seeded in-flight task, re-armed on the operator
//! bearer outside its counted events so each delivery is a first one —
//! signed under the mock's `STOW_GITHUB_WEBHOOK_SECRET`, and
//! `--pow-secret` adds the untrusted
//! miss lanes — real `POST /api/v1/admissions` calls, and `POST
//! /api/v1/enqueue` redemptions on tickets minted under the mock's
//! `STOW_POW_CHALLENGE_SECRET`. Alarm passes are never fired directly —
//! the submits, mutations and completions the lanes drive arm the
//! dispatch alarm, which is exactly how production earns them.

use std::path::PathBuf;
use std::time::Duration;

use clap::Args;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use stow_types::admission::{DEFAULT_POW_MIN_BITS, difficulty, issue_challenge};
use stow_types::api::{
    AdmissionRequest, DependencyGraphEntry, EnqueueRequest, EnqueueSource, EnqueueTicket,
    PublishedRunReport, PublishedSlice, PublishedSliceRow, QueueSelector,
    ResolvedDependencyGraphEntry,
};
use stow_types::fixture::{
    FixtureShape, REQUEST_FIXTURE_ENQUEUED, REQUEST_FIXTURE_FAILED, fixture_task_id,
};
use stow_types::identity::{CrateName, CrateVersion, FeaturesJson, TargetTriple, WireRustcVersion};
use stow_types::launch_model::{EventKind, LaunchModel};
use stow_types::node_profile::NodeProfile;
use stow_types::pow::enqueue_pow_zero_bits;

use zenwave::Client;

use crate::Edge;

// Which lanes run and what they name — shared by the peak drive and
// the CPU measurement. Not a doc comment: a doc comment on a flattened
// `Args` struct becomes the `about` of every command it is flattened
// into.
#[derive(Debug, Args)]
pub struct LaneArgs {
    /// The checked-in launch model.
    #[arg(long, default_value = "launch-model.toml")]
    pub model: PathBuf,
    /// Also drive the trusted scheduler lanes (`/api/v1/admin/*`,
    /// `/api/v1/scheduler/tasks/submit`) on the operator bearer —
    /// requires the push-capable credential CI carries.
    #[arg(long)]
    pub scheduler: bool,
    /// Mock newreleases signing secret; enables fixed preheat CPU lanes.
    #[arg(long, requires = "preheat_cron")]
    pub newreleases_secret: Option<String>,
    /// Native Miniflare scheduled event's configured daily preheat cron.
    #[arg(long, requires = "newreleases_secret")]
    pub preheat_cron: Option<String>,
    /// Queue rows the seeded fixture holds — picks the task ids the
    /// mutation and callback lanes name.
    #[arg(long, default_value_t = 100_000)]
    pub queue_rows: u64,
    /// The rustc the seeded rows and synthetic tasks name.
    #[arg(long, default_value = "1.85.0")]
    pub rustc: String,
    /// Comma-separated lane names to run instead of the full set — a
    /// debugging aid; the test runs them all.
    #[arg(long, value_delimiter = ',')]
    pub lanes: Vec<String>,
    /// Mint the redemption lane's tickets under this challenge secret —
    /// the mock manifest's `STOW_POW_CHALLENGE_SECRET`
    /// (`mock-pow-challenge-secret`). With it the `admissions` and
    /// `enqueue` lanes run; without it they stay off.
    #[arg(long)]
    pub pow_secret: Option<String>,
    /// Leading-zero bits the redemption lane's tickets solve to — the
    /// mock manifest's `STOW_POW_MIN_BITS` (default 12).
    #[arg(long, default_value_t = DEFAULT_POW_MIN_BITS)]
    pub pow_min_bits: u32,
    /// A bundle digest the mock registry holds (`stow-mock-registry
    /// put-blob`): the bundle lane streams it instead of asking for
    /// rotating absent digests, so it pays the covered-fetch path a
    /// CLI byte-path fetch pays.
    #[arg(long)]
    pub bundle_digest: Option<String>,
    /// File containing the mock issuer token for index-publish.yml.
    #[arg(long, requires = "index_publish_rustc")]
    pub index_publish_token_file: Option<PathBuf>,
    /// Actual toolchain for the index-report slice; must differ from seeded toolchains.
    #[arg(long, requires = "index_publish_token_file")]
    pub index_publish_rustc: Option<String>,
    /// Mock resolve-request.yml OIDC token for the complete human lifecycle lane.
    #[arg(long, requires = "stable_rustc")]
    pub resolve_token_file: Option<PathBuf>,
    /// The stable rustc the edge's channel manifest names: the toolchain
    /// a human request resolves under, which the human lifecycle lane
    /// requests and settles.
    #[arg(long, requires = "resolve_token_file")]
    pub stable_rustc: Option<String>,
}

/// A response that takes this long under the mock stack is a stall,
/// not slowness: an unanswered request would otherwise freeze its lane
/// forever — `run_lane` only checks the deadline between fires — and
/// `join_all` would sit until the CI job's timeout kills the whole
/// load run. The lane scores a stall as a transport error, the same
/// signal any other failed request leaves.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// What one lane event is.
#[derive(Debug)]
pub enum Fire {
    /// Admission, resolve workflow deliveries and nonempty outcome reporting.
    HumanLifecycle(super::human::HumanLane),
    /// Round-robin `GET`s over public paths.
    PublicGet(Vec<String>),
    /// `GET /api/v1/bundles/{rustc}/{digest}` — the stored `digest`
    /// when one is given (the covered fetch), else rotating synthetic
    /// digests under the run's rustc, whose 404 is the miss the launch
    /// fleet sees on an uncovered unit and still costs the full route.
    BundleFetch {
        rustc: String,
        digest: Option<String>,
    },
    /// `GET /api/v1/requests/{request_id}` over the seeded request
    /// records — alternates the `enqueued` record (whose read re-probes
    /// its stored roots into live queue rows) with the `failed` record.
    StatusRead,
    /// Bearer `GET` on a trusted path.
    TrustedGet(String),
    /// `POST /api/v1/admin/queue/{verb}` over seeded failed ids.
    QueueMutate { verb: &'static str, queue_rows: u64 },
    /// `POST /api/v1/scheduler/tasks/submit` — one synthetic task over
    /// a rotating pool of real crates.
    TrustedSubmit { rustc: String },
    /// A nonempty signed-index membership report on its own workflow identity.
    IndexReport { token_file: PathBuf, rustc: String },
    /// A signed stable Rust release notification.
    PreheatRelease { secret: String, rustc: String },
    /// `POST /api/v1/admissions` — one miss entry whose resolved graph
    /// rides in the body, so the lane pays the real mint path without
    /// a crates.io hop.
    Admission { target: String, rustc: String },
    /// `POST /api/v1/enqueue` — a ticket the driver mints itself under
    /// the mock's challenge secret, nonce solved to `min_bits`.
    EnqueueRedeem {
        secret: String,
        min_bits: u32,
        rustc: String,
    },
}

impl Fire {
    /// Make the next `needed` events fireable, outside any timed or
    /// profiled window — the human lifecycle lane's identity preparation;
    /// every other lane needs nothing.
    ///
    /// # Errors
    /// Preparation failed or exceeded its request deadline.
    pub async fn ready(&self, edge: &Edge, needed: usize) -> Result<(), String> {
        match self {
            Self::HumanLifecycle(lane) => {
                tokio::time::timeout(REQUEST_TIMEOUT, lane.ready(edge, needed))
                    .await
                    .map_err(|_| {
                        "human lifecycle preparation exceeded its request deadline".to_owned()
                    })?
            }
            _ => Ok(()),
        }
    }
}

/// One lane: what to fire, at what peak rate, and which statuses are
/// the route working as designed (a bundle 404 is the miss path).
pub struct Lane {
    /// Report label — also the key of the lane's Worker CPU budget.
    pub name: &'static str,
    /// Events per second at the peak rate the run drives.
    pub eps: f64,
    /// What one event does.
    pub fire: Fire,
    /// Statuses the lane accepts as designed work.
    pub expected: fn(u16) -> bool,
}

/// One fired request's outcome.
pub enum Outcome {
    /// A response arrived: its status and whether the body or the
    /// status itself signalled overload.
    Response { status: u16, overloaded: bool },
    /// The request never completed — connect, timeout, stream error.
    Transport(String),
}

/// The queue-order shape the seeded ids come from —
/// `stow_types::fixture` owns the math so the lanes and the seeders
/// cannot drift (stow#452 F11).
fn shape(queue_rows: u64) -> FixtureShape {
    FixtureShape {
        queue_rows: u32::try_from(queue_rows).unwrap_or(u32::MAX),
    }
}

/// The k-th failed row's task id — `completed_end < n <= failed_end`.
fn failed_task_id(k: u64, queue_rows: u64) -> String {
    let shape = shape(queue_rows);
    let span = shape
        .failed_end()
        .saturating_sub(shape.completed_end())
        .max(1);
    let index = u32::try_from(k % u64::from(span)).unwrap_or_default();
    fixture_task_id(u64::from(shape.failed_row(index)))
}

/// Real crates the submit lane rotates through — each posts a pinned
/// `(crate, version)` that lands verbatim through the trusted submit
/// path. The pool is fixed, so every submission dedupes onto
/// the same eight task ids — the lane exercises the resubmit path;
/// the fresh-row inserts come from the miss lanes' per-counter
/// features.
const SUBMIT_POOL: &[(&str, &str)] = &[
    ("cfg-if", "1.0.0"),
    ("scopeguard", "1.2.0"),
    ("unicode-xid", "0.2.4"),
    ("stable_deref_trait", "1.2.0"),
    ("memchr", "2.7.1"),
    ("either", "1.9.0"),
    ("bitflags", "2.4.1"),
    ("log", "0.4.21"),
];

/// A full, nonempty wasm slice isolated from the Linux fixture and byte-path slice.
fn index_report(rustc: &str, counter: u64) -> Result<PublishedRunReport, String> {
    use stow_types::public_cache::UnitInvocation;

    let mut task = submit_task(rustc, counter)?;
    task.target = "wasm32-unknown-unknown"
        .parse::<TargetTriple>()
        .map_err(|error| error.to_string())?;
    let dependency_identity = task
        .dependency_identity()
        .map_err(|error| error.to_string())?;
    let added = task
        .profile
        .required_shapes(false, UnitInvocation::Target, task.explicit_spelling)
        .into_iter()
        .map(|unit_shape| PublishedSliceRow {
            local_build: None,
            crate_name: task.crate_name.clone(),
            version: task.version.clone(),
            features_json: task.features_json.clone(),
            node_profile: task.profile.clone(),
            unit_shape,
            dependency_identity: dependency_identity.clone(),
        })
        .collect();
    let generation = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_nanos(),
    )
    .map_err(|error| error.to_string())?;
    Ok(PublishedRunReport {
        slices: vec![PublishedSlice {
            target: task.target,
            rustc_version: task.rustc_version,
            base_generation: None,
            generation,
            part: 0,
            parts: 1,
            added,
            retired: Vec::new(),
        }],
    })
}

/// A lane event resolved into an HTTP request — `fire_once` turns the
/// plan into a zenwave call.
enum Plan {
    /// `GET url`, optionally on the operator bearer.
    Get { url: String, bearer: Option<String> },
    /// `POST url` with a JSON body, optionally on the bearer.
    PostJson {
        url: String,
        bearer: Option<String>,
        body: serde_json::Value,
    },
    /// `POST url` with raw bytes and fixed headers — the webhook lane.
    PostBytes {
        url: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
}

/// The crate task a submit lane posts — a real crates.io crate at the
/// run's rustc, round-robined over the pool.
fn submit_task(rustc: &str, counter: u64) -> Result<EnqueueRequest, String> {
    let index = usize::try_from(counter).unwrap_or_default() % SUBMIT_POOL.len();
    let (crate_name, version) = SUBMIT_POOL[index];
    Ok(EnqueueRequest {
        crate_name: crate_name
            .parse::<CrateName>()
            .map_err(|error| format!("crate name: {error}"))?,
        version: version
            .parse::<CrateVersion>()
            .map_err(|error| format!("version: {error}"))?,
        features_json: FeaturesJson::default(),
        target: "x86_64-unknown-linux-gnu"
            .parse::<TargetTriple>()
            .map_err(|error| format!("target: {error}"))?,
        rustc_version: rustc
            .parse::<WireRustcVersion>()
            .map_err(|error| format!("rustc: {error}"))?,
        downloads: 0,
        source: EnqueueSource::CrateUpdate,
        dependency_subgraph: stow_types::api::TaskSubgraph {
            root_deps: Vec::new(),
            nodes: Vec::new(),
        },
        host_side: false,
        profile: NodeProfile::Dev,
        explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
        preserve_lockfile: false,
    })
}

/// The miss-lane task — same pool crates but a per-counter feature, so
/// every admission mint and every redemption inserts a task the queue
/// has not seen instead of measuring the dedup path (stow#452 F7/F9).
fn miss_task(rustc: &str, counter: u64) -> Result<EnqueueRequest, String> {
    let mut task = submit_task(rustc, counter)?;
    task.source = EnqueueSource::CacheMiss;
    task.features_json = FeaturesJson::canonicalize(vec![format!("stow-load-{counter}")])
        .map_err(|error| format!("features: {error}"))?;
    Ok(task)
}

/// The admission's request body: one miss entry whose resolved graph
/// rides in `expanded_entries` — the edge's expansion consumes the
/// supplied graph and never calls crates.io.
fn admission_body(target: &str, rustc: &str, counter: u64) -> Result<serde_json::Value, String> {
    let task = miss_task(rustc, counter)?;
    let crate_name = task.crate_name.clone();
    let version = semver::Version::parse(&task.version.to_string())
        .map_err(|error| format!("version: {error}"))?;
    let features = vec![format!("stow-load-{counter}")];
    serde_json::to_value(AdmissionRequest {
        target: target
            .parse::<TargetTriple>()
            .map_err(|error| format!("target: {error}"))?,
        rustc_version: task.rustc_version,
        source: stow_types::api::CliAdmissionSource::CacheMiss,
        entries: vec![DependencyGraphEntry {
            crate_name: crate_name.clone(),
            version: version.clone(),
            features: features.clone(),
        }],
        expanded_entries: vec![ResolvedDependencyGraphEntry {
            crate_name,
            version,
            features,
            host_side: false,
            profile: NodeProfile::Dev,
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
            dependencies: Vec::new(),
            dependency_subgraph: stow_types::api::TaskSubgraph::default(),
        }],
    })
    .map_err(|error| error.to_string())
}

/// Wall-clock minute the admission protocol stamps challenges with —
/// the host twin of the edge handler's `now_minute()`.
fn now_minute() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 60
}

/// Mint a redeemable ticket for `request` under `secret` — the same
/// `issue_challenge` the edge runs, then a nonce scanned to the
/// configured difficulty. A ticket exactly like what `POST
/// /api/v1/admissions` would have returned, minus the round trip.
fn mint_ticket(
    secret: &str,
    min_bits: u32,
    request: &EnqueueRequest,
) -> Result<EnqueueTicket, String> {
    let tree = stow_types::api::SubmissionTree::from_enqueue_requests(
        stow_types::api::SubmissionSource::CacheMiss,
        std::slice::from_ref(request),
    )
    .map_err(|error| error.to_string())?;
    let task_id = tree
        .roots
        .first()
        .and_then(|&root| tree.nodes.get(root as usize))
        .map(|node| node.task_id.clone())
        .ok_or("submission tree names no roots")?;
    let request_json = serde_json::to_vec(&tree).map_err(|error| error.to_string())?;
    let challenge = issue_challenge(secret, &task_id, &request_json, now_minute());
    let required = difficulty(min_bits);
    // The scan bound is 2^(bits+14) — at the default 12 that is ~16M
    // hashes against an expected 4k, so `None` means the configured
    // difficulty, not the search.
    let bound = 1u64
        .checked_shl(required.saturating_add(14).min(63))
        .unwrap_or(u64::MAX);
    let nonce = (0u64..bound)
        .find(|nonce| enqueue_pow_zero_bits(&task_id, &challenge, *nonce) >= required)
        .ok_or_else(|| format!("no PoW nonce below {bound} for {required} bits"))?;
    Ok(EnqueueTicket {
        task_id,
        challenge,
        nonce,
        tree,
    })
}

async fn index_report_plan(
    base: &str,
    token_file: &std::path::Path,
    rustc: &str,
    counter: u64,
) -> Result<Plan, String> {
    Ok(Plan::PostJson {
        url: format!("{base}/api/v1/admin/index/published"),
        bearer: Some(
            tokio::fs::read_to_string(token_file)
                .await
                .map_err(|error| error.to_string())?
                .trim()
                .to_owned(),
        ),
        body: serde_json::to_value(index_report(rustc, counter)?)
            .map_err(|error| error.to_string())?,
    })
}

fn public_get_plan(base: &str, paths: &[String], counter: u64) -> Plan {
    let index = usize::try_from(counter).unwrap_or_default() % paths.len();
    Plan::Get {
        url: format!("{base}{}", paths[index]),
        bearer: None,
    }
}

fn preheat_release_plan(base: &str, secret: &str, rustc: &str) -> Result<Plan, String> {
    let body = serde_json::to_vec(&serde_json::json!({
        "provider": "github", "project": "rust-lang/rust", "version": rustc,
        "is_prerelease": false,
    }))
    .map_err(|error| error.to_string())?;
    let timestamp = time::OffsetDateTime::now_utc().unix_timestamp().to_string();
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|error| error.to_string())?;
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(&body);
    Ok(Plan::PostBytes {
        url: format!("{base}/api/v1/newreleases/release"),
        headers: vec![
            ("X-Newreleases-Timestamp".to_owned(), timestamp),
            (
                "X-Newreleases-Signature".to_owned(),
                hex::encode(mac.finalize().into_bytes()),
            ),
            ("Content-Type".to_owned(), "application/json".to_owned()),
        ],
        body,
    })
}

/// Resolve one lane event into its request — bearer fetches happen here.
async fn plan(fire: &Fire, edge: &Edge, counter: u64) -> Result<Plan, String> {
    let base = edge.base();
    let bearer = || async { edge.bearer().await.map_err(|error| error.to_string()) };
    match fire {
        Fire::HumanLifecycle(_) => Err("human lifecycle has no single-request plan".to_owned()),
        Fire::PublicGet(paths) => Ok(public_get_plan(base, paths, counter)),
        Fire::BundleFetch { rustc, digest } => {
            let digest = digest.clone().unwrap_or_else(|| {
                format!(
                    "sha256:{:064x}",
                    counter.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                )
            });
            Ok(Plan::Get {
                url: format!("{base}/api/v1/bundles/{rustc}/{digest}"),
                bearer: None,
            })
        }
        Fire::StatusRead => {
            // Alternate the per-request read with the fleet-wide status —
            // both are DO reads the model's status rate pays for.
            let path = if counter.is_multiple_of(2) {
                "/api/v1/scheduler/status".to_owned()
            } else if counter % 4 == 1 {
                format!("/api/v1/requests/{REQUEST_FIXTURE_ENQUEUED}")
            } else {
                format!("/api/v1/requests/{REQUEST_FIXTURE_FAILED}")
            };
            Ok(Plan::Get {
                url: format!("{base}{path}"),
                bearer: None,
            })
        }
        Fire::TrustedGet(path) => Ok(Plan::Get {
            url: format!("{base}{path}"),
            bearer: Some(bearer().await?),
        }),
        Fire::QueueMutate { verb, queue_rows } => Ok(Plan::PostJson {
            url: format!("{base}/api/v1/admin/queue/{verb}"),
            bearer: Some(bearer().await?),
            body: serde_json::to_value(QueueSelector {
                task_ids: vec![failed_task_id(counter, *queue_rows)],
                ..QueueSelector::default()
            })
            .map_err(|error| error.to_string())?,
        }),
        Fire::TrustedSubmit { rustc } => Ok(Plan::PostJson {
            url: format!("{base}/api/v1/scheduler/tasks/submit"),
            bearer: Some(bearer().await?),
            body: serde_json::to_value(vec![
                stow_types::api::SubmissionTree::from_enqueue_requests(
                    stow_types::api::SubmissionSource::HumanRequest,
                    &[submit_task(rustc, counter)?],
                )
                .map_err(|error| error.to_string())?,
            ])
            .map_err(|error| error.to_string())?,
        }),
        Fire::IndexReport { token_file, rustc } => {
            index_report_plan(base, token_file, rustc, counter).await
        }
        Fire::PreheatRelease { secret, rustc } => preheat_release_plan(base, secret, rustc),
        Fire::Admission { target, rustc } => Ok(Plan::PostJson {
            url: format!("{base}/api/v1/admissions"),
            bearer: None,
            body: admission_body(target, rustc, counter)?,
        }),
        Fire::EnqueueRedeem {
            secret,
            min_bits,
            rustc,
        } => {
            let request = miss_task(rustc, counter)?;
            let ticket = mint_ticket(secret, *min_bits, &request)?;
            // The redemption is the stow CLI's route and the edge refuses
            // a caller that does not identify as a CLI of at least the
            // minimum version (stow#1605), so the driver names itself
            // as the CLI of this workspace's version, in the CLI's
            // `stow-cli/<version> (<os>)` form.
            Ok(cli_post_plan(
                format!("{base}/api/v1/enqueue"),
                serde_json::to_vec(&ticket).map_err(|error| error.to_string())?,
            ))
        }
    }
}

/// A JSON `POST` of `body` the way the stow CLI makes it: its
/// `stow-cli/<version> (<os>)` user agent, at this workspace's version.
fn cli_post_plan(url: String, body: Vec<u8>) -> Plan {
    Plan::PostBytes {
        url,
        headers: vec![
            (
                "User-Agent".to_owned(),
                format!(
                    "stow-cli/{} ({})",
                    env!("CARGO_PKG_VERSION"),
                    std::env::consts::OS
                ),
            ),
            ("Content-Type".to_owned(), "application/json".to_owned()),
        ],
        body,
    }
}

/// Completed request phases. A missing phase was not reached or was interrupted.
#[derive(Debug, Default, serde::Serialize)]
pub struct RequestTimingMs {
    /// Includes pointer HTTP fetches and credential acquisition when the lane needs them.
    pub planning: Option<f64>,
    /// Through response headers on success; HTTP errors can include their collected body.
    pub response: Option<f64>,
    /// Complete success-body consumption and overload scan.
    pub body: Option<f64>,
    #[cfg(test)]
    #[serde(skip)]
    body_started: Option<std::sync::Arc<tokio::sync::Notify>>,
}

/// Fire one lane event and retain each completed request phase.
pub async fn fire_once(
    fire: &Fire,
    edge: &Edge,
    client: &mut zenwave::DefaultClient,
    counter: u64,
    timing: &mut RequestTimingMs,
) -> Result<Outcome, String> {
    if let Fire::HumanLifecycle(lane) = fire {
        return lane.fire(edge, client).await;
    }
    let started = tokio::time::Instant::now();
    let planned = plan(fire, edge, counter).await;
    timing.planning = Some(started.elapsed().as_secs_f64() * 1000.0);
    let request = match planned? {
        Plan::Get { url, bearer } => {
            let request = client.get(url).map_err(|error| error.to_string())?;
            match bearer {
                Some(token) => request
                    .header("Authorization", format!("Bearer {token}"))
                    .map_err(|error| error.to_string())?,
                None => request,
            }
        }
        Plan::PostJson { url, bearer, body } => {
            let request = client.post(url).map_err(|error| error.to_string())?;
            let request = match bearer {
                Some(token) => request
                    .header("Authorization", format!("Bearer {token}"))
                    .map_err(|error| error.to_string())?,
                None => request,
            };
            request
                .json_body(&body)
                .map_err(|error| error.to_string())?
        }
        Plan::PostBytes { url, headers, body } => {
            let mut request = client.post(url).map_err(|error| error.to_string())?;
            for (name, value) in headers {
                request = request
                    .header(name, value)
                    .map_err(|error| error.to_string())?;
            }
            request.bytes_body(body)
        }
    };
    // Per-request work: await, read the body, scan for the overload
    // marker. zenwave lifts non-2xx statuses into `Error::Http` — they
    // are lane responses all the same (a 404 is the designed miss), so
    // they rejoin the status path while transport failures stay `Err`.
    let started = tokio::time::Instant::now();
    let response = request.await;
    timing.response = Some(started.elapsed().as_secs_f64() * 1000.0);
    match response {
        Err(error) => match error {
            zenwave::Error::Http {
                status, response, ..
            } => {
                let overloaded = matches!(status.as_u16(), 429 | 503)
                    || response
                        .body_text
                        .as_deref()
                        .unwrap_or_default()
                        .to_lowercase()
                        .contains("overload");
                Ok(Outcome::Response {
                    status: status.as_u16(),
                    overloaded,
                })
            }
            error => Ok(Outcome::Transport(error.to_string())),
        },
        Ok(response) => {
            let started = tokio::time::Instant::now();
            #[cfg(test)]
            if let Some(signal) = &timing.body_started {
                signal.notify_one();
            }
            let status = response.status().as_u16();
            let body = response.into_body().into_bytes().await;
            timing.body = Some(started.elapsed().as_secs_f64() * 1000.0);
            let body = match body {
                Ok(body) => body,
                Err(error) => return Ok(Outcome::Transport(error.to_string())),
            };
            let scan = &body[..body.len().min(8 * 1024)];
            let text = String::from_utf8_lossy(scan).to_lowercase();
            let overloaded = matches!(status, 429 | 503) || text.contains("overload");
            timing.body = Some(started.elapsed().as_secs_f64() * 1000.0);
            Ok(Outcome::Response { status, overloaded })
        }
    }
}

/// Whether a status is a 2xx.
fn ok2xx(status: u16) -> bool {
    (200..300).contains(&status)
}

/// The index/bundle miss path answers 404 as designed — a request the
/// launch fleet pays for either way.
fn ok_or_404(status: u16) -> bool {
    ok2xx(status) || status == 404
}

/// Build this run's lane set — the public lanes always, the trusted
/// scheduler lanes behind `--scheduler` — each at `scale` × the model's
/// peak rate, narrowed to `--lanes` when given.
pub fn build_lanes(args: &LaneArgs, model: &LaunchModel, scale: f64) -> Result<Vec<Lane>, String> {
    let eps = |kind: EventKind| model.peak_events_per_second(kind) * scale;

    let mut lanes = vec![
        Lane {
            name: "stats",
            eps: eps(EventKind::StatsView),
            fire: Fire::PublicGet(vec!["/api/v1/stats".to_owned()]),
            expected: ok2xx,
        },
        Lane {
            name: "bundle-fetch",
            eps: eps(EventKind::CliBytePathFetch),
            fire: Fire::BundleFetch {
                rustc: args.rustc.clone(),
                digest: args.bundle_digest.clone(),
            },
            expected: if args.bundle_digest.is_some() {
                ok2xx
            } else {
                ok_or_404
            },
        },
        Lane {
            name: "status-read",
            eps: eps(EventKind::RequestStatusRead),
            fire: Fire::StatusRead,
            expected: ok2xx,
        },
    ];
    lanes.push(Lane {
        name: "health-probe",
        eps: eps(EventKind::HealthProbe),
        fire: Fire::PublicGet(vec!["/api/v1/scheduler/health".to_owned()]),
        expected: ok2xx,
    });
    lanes.extend(index_lanes(args, model, scale)?);
    lanes.extend(human_lanes(args, model, scale)?);
    if args.scheduler {
        lanes.extend(scheduler_lanes(args, model, scale));
    }
    if let Some(secret) = &args.pow_secret {
        lanes.extend([
            Lane {
                name: "admission",
                eps: eps(EventKind::Admission),
                fire: Fire::Admission {
                    target: "x86_64-unknown-linux-gnu".to_owned(),
                    rustc: args.rustc.clone(),
                },
                expected: ok2xx,
            },
            Lane {
                name: "enqueue-redeem",
                eps: eps(EventKind::EnqueueRedemption),
                fire: Fire::EnqueueRedeem {
                    secret: secret.clone(),
                    min_bits: args.pow_min_bits,
                    rustc: args.rustc.clone(),
                },
                expected: ok2xx,
            },
        ]);
    }
    lanes.extend(preheat_lanes(args, model, scale)?);
    if !args.lanes.is_empty() {
        lanes.retain(|lane| args.lanes.iter().any(|name| name == lane.name));
        if lanes.is_empty() {
            return Err(format!("no lane matches --lanes {}", args.lanes.join(",")));
        }
    }
    Ok(lanes)
}

fn preheat_lanes(args: &LaneArgs, model: &LaunchModel, scale: f64) -> Result<Vec<Lane>, String> {
    let Some(secret) = &args.newreleases_secret else {
        return Ok(Vec::new());
    };
    let mut lanes = Vec::new();
    let cron = args
        .preheat_cron
        .as_ref()
        .ok_or("preheat CPU needs --preheat-cron")?;
    lanes.push(Lane {
        name: "preheat-release",
        eps: model.monthly_stable_releases() / (f64::from(model.scale.days_per_month) * 86_400.0)
            * scale,
        fire: Fire::PreheatRelease {
            secret: secret.clone(),
            rustc: args.rustc.clone(),
        },
        expected: ok2xx,
    });
    let query = serde_html_form::to_string([("cron", cron)]).map_err(|error| error.to_string())?;
    lanes.push(Lane {
        name: "preheat-scheduled",
        eps: model.monthly_resubmits() / (f64::from(model.scale.days_per_month) * 86_400.0) * scale,
        fire: Fire::PublicGet(vec![format!("/cdn-cgi/local/scheduled?{query}")]),
        expected: ok2xx,
    });
    Ok(lanes)
}

fn human_lanes(args: &LaneArgs, model: &LaunchModel, scale: f64) -> Result<Vec<Lane>, String> {
    let Some(token_file) = &args.resolve_token_file else {
        return Ok(Vec::new());
    };
    Ok(vec![Lane {
        name: "human-lifecycle",
        eps: model.peak_events_per_second(EventKind::HumanRequest) * scale,
        fire: Fire::HumanLifecycle(super::human::HumanLane::new(
            token_file.clone(),
            args.stable_rustc
                .as_deref()
                .ok_or("human lifecycle needs --stable-rustc")?,
        )?),
        expected: ok2xx,
    }])
}

fn index_lanes(args: &LaneArgs, model: &LaunchModel, scale: f64) -> Result<Vec<Lane>, String> {
    let eps = |kind: EventKind| model.peak_events_per_second(kind) * scale;
    let mut lanes = Vec::new();
    if let Some(token_file) = &args.index_publish_token_file {
        let rustc = args
            .index_publish_rustc
            .as_ref()
            .ok_or("index report requires --index-publish-rustc")?;
        if stow_types::fixture::SEEDED_RUSTC_VERSIONS.contains(&rustc.as_str()) {
            return Err(format!(
                "index-report rustc {rustc} overlaps the seeded population"
            ));
        }
        lanes.push(Lane {
            name: "index-report",
            eps: eps(EventKind::IndexPublish),
            fire: Fire::IndexReport {
                token_file: token_file.clone(),
                rustc: rustc.clone(),
            },
            expected: ok2xx,
        });
    }
    Ok(lanes)
}

/// The `--scheduler` lanes — the trusted surface's admin reads, a queue
/// mutation, and the human-lane submits (the miss lanes' enqueues fire
/// on their own routes, so `trusted-submit` carries only the model's
/// human traffic).
fn scheduler_lanes(args: &LaneArgs, model: &LaunchModel, scale: f64) -> Vec<Lane> {
    let eps = |kind: EventKind| model.peak_events_per_second(kind) * scale;
    vec![
        Lane {
            name: "admin-status",
            eps: eps(EventKind::AdminOperation).max(0.005),
            fire: Fire::TrustedGet("/api/v1/admin/status".to_owned()),
            expected: ok2xx,
        },
        Lane {
            name: "queue-read",
            eps: eps(EventKind::AdminOperation).max(0.005),
            fire: Fire::TrustedGet("/api/v1/admin/queue?status=failed&limit=50".to_owned()),
            expected: ok2xx,
        },
        Lane {
            name: "queue-mutate",
            eps: eps(EventKind::AdminOperation).max(0.005),
            fire: Fire::QueueMutate {
                verb: "retry",
                queue_rows: args.queue_rows,
            },
            expected: ok2xx,
        },
        Lane {
            name: "trusted-submit",
            eps: eps(EventKind::HumanRequest).max(0.005),
            fire: Fire::TrustedSubmit {
                rustc: args.rustc.clone(),
            },
            expected: ok2xx,
        },
    ]
}

#[cfg(test)]
mod tests {
    use stow_types::do_budgets::WORKER_CPU_BUDGETS;
    use stow_types::launch_model::LaunchModel;

    use super::{LaneArgs, build_lanes};

    fn lane_args() -> LaneArgs {
        LaneArgs {
            model: "launch-model.toml".into(),
            scheduler: true,
            newreleases_secret: Some("newreleases-secret".to_owned()),
            preheat_cron: Some("17 0 * * *".to_owned()),
            queue_rows: 100_000,
            rustc: "1.85.0".to_owned(),
            lanes: Vec::new(),
            pow_secret: Some("secret".to_owned()),
            pow_min_bits: 12,
            bundle_digest: None,
            index_publish_token_file: Some("index-publish-token".into()),
            index_publish_rustc: Some("1.99.1".to_owned()),
            resolve_token_file: Some("resolve-token".into()),
            stable_rustc: Some("1.99.1".to_owned()),
        }
    }

    #[test]
    fn index_reports_replace_nonempty_membership_on_their_own_slice() {
        let first = super::index_report("1.99.1", 0).expect("report");
        let next = super::index_report("1.99.1", 1).expect("report");
        let row = &first.slices[0];
        assert_eq!(row.target.as_str(), "wasm32-unknown-unknown");
        assert_eq!(row.rustc_version.as_str(), "1.99.1");
        assert!(row.base_generation.is_none());
        assert_eq!((row.part, row.parts), (0, 1));
        assert_ne!(row.added, []);
        assert_eq!(row.retired, []);
        assert_ne!(row.added, next.slices[0].added);
        assert!(next.slices[0].generation > row.generation);
        let shapes = stow_types::public_cache::required_unit_shapes(
            false,
            stow_types::public_cache::UnitInvocation::Target,
            stow_types::public_cache::ExplicitSpelling::KeysAsNative,
        );
        assert_eq!(
            row.added
                .iter()
                .map(|row| row.unit_shape)
                .collect::<Vec<_>>(),
            shapes
        );
    }

    #[test]
    fn index_report_cannot_replace_a_seeded_slice() {
        let model =
            LaunchModel::from_toml(include_str!("../../../launch-model.toml")).expect("model");
        for rustc in stow_types::fixture::SEEDED_RUSTC_VERSIONS {
            let mut args = lane_args();
            args.index_publish_rustc = Some(rustc.to_owned());
            assert!(
                build_lanes(&args, &model, 1.0)
                    .err()
                    .expect("overlap")
                    .contains("overlaps")
            );
        }
    }

    fn observed_timing() -> (super::RequestTimingMs, std::sync::Arc<tokio::sync::Notify>) {
        let signal = std::sync::Arc::new(tokio::sync::Notify::new());
        (
            super::RequestTimingMs {
                body_started: Some(signal.clone()),
                ..Default::default()
            },
            signal,
        )
    }

    #[tokio::test]
    async fn request_timing_separates_delayed_headers_and_complete_body() {
        use std::time::Duration;
        for (header_delay, body_delay) in [
            (Duration::from_millis(150), Duration::ZERO),
            (Duration::ZERO, Duration::from_millis(150)),
        ] {
            let (mut timing, body_started) = observed_timing();
            let server =
                crate::test_server::Loopback::start(vec![crate::test_server::Step::Delayed {
                    header_delay,
                    body_started,
                    body_delay,
                    body: "complete response",
                }])
                .await;
            let edge = crate::Edge::for_test(server.url.clone());
            let fire = super::Fire::PublicGet(vec!["/timing".to_owned()]);
            let started = tokio::time::Instant::now();
            let outcome = tokio::time::timeout(
                Duration::from_secs(3),
                super::fire_once(&fire, &edge, &mut zenwave::client(), 0, &mut timing),
            )
            .await
            .expect("bounded response")
            .expect("planned request");
            assert!(matches!(
                outcome,
                super::Outcome::Response { status: 200, .. }
            ));
            let response = timing.response.expect("response phase");
            let body = timing.body.expect("complete body phase");
            let elapsed = started.elapsed().as_secs_f64() * 1000.0;
            assert!(
                response + body <= elapsed,
                "overlapping phases: {timing:?} in {elapsed} ms"
            );
            // The other phase can take arbitrarily long on a busy runner.
            // Only the deliberately delayed phase has a lower bound.
            if header_delay.is_zero() {
                assert!(body >= 140.0, "{timing:?}");
            } else {
                assert!(response >= 140.0, "{timing:?}");
            }
            assert_eq!(server.join().await.len(), 1);
        }
    }

    #[tokio::test]
    async fn interrupted_body_keeps_completed_phases_and_leaves_body_unfinished() {
        let server = crate::test_server::Loopback::start(vec![crate::test_server::Step::Stall {
            status: 200,
            body: "partial",
            content_length: 64,
        }])
        .await;
        let edge = crate::Edge::for_test(server.url.clone());
        let fire = super::Fire::PublicGet(vec!["/timing".to_owned()]);
        let (mut timing, body_started) = observed_timing();
        let mut client = zenwave::client();
        tokio::select! {
            _ = super::fire_once(&fire, &edge, &mut client, 0, &mut timing) => {
                panic!("stalled request completed before interruption");
            }
            observed = tokio::time::timeout(std::time::Duration::from_secs(3), body_started.notified()) => {
                observed.expect("client reached the incomplete body");
            }
        }
        assert!(timing.planning.is_some(), "{timing:?}");
        assert!(timing.response.is_some(), "{timing:?}");
        assert!(timing.body.is_none(), "{timing:?}");
        assert_eq!(server.join().await.len(), 1);
    }

    #[tokio::test]
    async fn preheat_lanes_sign_real_entrypoints() {
        use hmac::{KeyInit as _, Mac as _};
        let model =
            LaunchModel::from_toml(include_str!("../../../launch-model.toml")).expect("model");
        let args = lane_args();
        let lanes = build_lanes(&args, &model, 1.0).expect("lanes");
        let edge = crate::Edge::for_test("http://127.0.0.1:8080".to_owned());
        let release = lanes
            .iter()
            .find(|lane| lane.name == "preheat-release")
            .expect("release");
        let super::Plan::PostBytes { url, headers, body } = super::plan(&release.fire, &edge, 0)
            .await
            .expect("release request")
        else {
            panic!("signed release")
        };
        assert_eq!(url, "http://127.0.0.1:8080/api/v1/newreleases/release");
        let header = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key == name)
                .expect("header")
                .1
                .as_str()
        };
        let mut mac =
            super::Hmac::<super::Sha256>::new_from_slice(b"newreleases-secret").expect("key");
        mac.update(header("X-Newreleases-Timestamp").as_bytes());
        mac.update(b".");
        mac.update(&body);
        mac.verify_slice(&hex::decode(header("X-Newreleases-Signature")).expect("hex signature"))
            .expect("valid signature");
        let payload: serde_json::Value = serde_json::from_slice(&body).expect("release");
        assert_eq!(payload["provider"], "github");
        assert_eq!(payload["project"], "rust-lang/rust");
        assert_eq!(payload["version"], args.rustc);
        let scheduled = lanes
            .iter()
            .find(|lane| lane.name == "preheat-scheduled")
            .expect("scheduled");
        let super::Plan::Get { url, .. } = super::plan(&scheduled.fire, &edge, 0)
            .await
            .expect("scheduled request")
        else {
            panic!("native scheduled endpoint")
        };
        let query = serde_html_form::to_string([("cron", "17 0 * * *")]).expect("query");
        assert_eq!(
            url,
            format!("http://127.0.0.1:8080/cdn-cgi/local/scheduled?{query}")
        );
    }

    #[tokio::test]
    async fn truncated_success_body_is_a_transport_failure() {
        let server = crate::test_server::Loopback::start(vec![crate::test_server::Step::Stall {
            status: 200,
            body: "partial bundle",
            content_length: 64,
        }])
        .await;
        let edge = crate::Edge::for_test(server.url.clone());
        let fire = super::Fire::PublicGet(vec!["/bundle".to_owned()]);
        let mut client = zenwave::client();
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            super::fire_once(
                &fire,
                &edge,
                &mut client,
                0,
                &mut super::RequestTimingMs::default(),
            ),
        )
        .await
        .expect("body read completes within the bound")
        .expect("request planned");
        let requests = server.join().await;
        assert_eq!(requests.len(), 1, "the load driver must not retry");
        assert!(matches!(outcome, super::Outcome::Transport(_)));
    }

    #[test]
    fn stored_bundle_lane_rejects_missing_fixture() {
        let model =
            LaunchModel::from_toml(include_str!("../../../launch-model.toml")).expect("model");
        let mut args = lane_args();
        args.lanes = vec!["bundle-fetch".to_owned()];
        let lanes = build_lanes(&args, &model, 1.0).expect("miss lane");
        assert!((lanes[0].expected)(404));
        args.bundle_digest = Some(format!("sha256:{}", "a".repeat(64)));
        let lanes = build_lanes(&args, &model, 1.0).expect("stored bundle lane");
        assert!((lanes[0].expected)(200));
        assert!(!(lanes[0].expected)(404));
    }

    /// The full lane set and the Worker CPU budget table name the same
    /// lanes: a lane without a budget would be measured and never gated,
    /// a budget without a lane would gate nothing.
    #[test]
    fn every_lane_has_a_cpu_budget_and_every_budget_a_lane() {
        let model =
            LaunchModel::from_toml(include_str!("../../../launch-model.toml")).expect("model");
        let args = lane_args();
        let mut lanes: Vec<&str> = build_lanes(&args, &model, 1.0)
            .expect("lanes")
            .iter()
            .map(|lane| lane.name)
            .collect();
        let mut budgets: Vec<&str> = WORKER_CPU_BUDGETS
            .iter()
            .map(|budget| budget.lane)
            .collect();
        lanes.sort_unstable();
        budgets.sort_unstable();
        assert_eq!(lanes, budgets);
    }
}
