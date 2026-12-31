//! Bounded CI dispatch with a durable API recovery fence.

use futures_util::stream::{FuturesUnordered, StreamExt as _};
use skyzen_services::durable::DurableDb;
use std::mem::replace;

use stow_types::api::{DispatchFreezeTrigger, DispatchFreezeWorkflow, SchedulerEvent};
use stow_types::ci::{CiInterface, CiTransport, DispatchError};

use crate::errors::QueueError;
use crate::freeze::{self, AlertSink};
use crate::scheduler::{graph, queue, routes};

/// Persist the API recovery fence before any subsequent request may start.
///
/// # Errors
/// Returns the storage error if the recovery event cannot be appended.
pub async fn retain_ci_limit(
    graph: graph::LoadedGraph<'_>,
    db: &DurableDb,
    error: &DispatchError,
    now: i64,
) -> Result<bool, QueueError> {
    use stow_types::transient::RateLimit;
    let Some(limit) = error.rate_limit(now / 1_000) else {
        return Ok(false);
    };
    let wait = match limit {
        RateLimit::Wait { wait, .. } => wait,
        RateLimit::Unstated => {
            std::time::Duration::from_mins(u64::from(queue::dispatch_backoff_minutes(0)))
        }
    };
    let until = now.saturating_add(i64::try_from(wait.as_millis()).unwrap_or(i64::MAX));
    routes::commit(graph, db, &[SchedulerEvent::CiRateLimited { until }], now).await?;
    Ok(true)
}

struct ClaimOutcome {
    order: usize,
    claims: Vec<graph::Claimed>,
    result: std::result::Result<stow_types::ci::DispatchedRun, DispatchError>,
}

/// A claim reserves a whole run until the response binds its members.
/// Queue only the ids here. Expand closures within the outbound slot.
struct Pending {
    claims: std::collections::VecDeque<graph::Claimed>,
}

impl Pending {
    async fn new(db: &DurableDb, mut claims: Vec<graph::Claimed>) -> Result<Self, QueueError> {
        if claims.len() > 1 {
            let keys = claims
                .iter()
                .filter(|c| c.rebuild_group.is_some())
                .map(|c| hex::encode(stow_types::rebuild::key(&c.task_id)))
                .collect::<Vec<_>>();
            let eligible = crate::scheduler::store::rebuild_members(db, &keys).await?;
            for claim in &mut claims {
                if claim.rebuild_group.is_some()
                    && !eligible.contains(&hex::encode(stow_types::rebuild::key(&claim.task_id)))
                {
                    claim.rebuild_group = None;
                }
            }
        }
        Ok(Self {
            claims: claims.into(),
        })
    }

    fn next(&mut self, graph: graph::LoadedGraph<'_>) -> Result<Option<Submission>, QueueError> {
        let Some(first) = self.claims.pop_front() else {
            return Ok(None);
        };
        let mut payloads = vec![graph.with(|g| g.claimed_payload(&first))?];
        let group = first.rebuild_group;
        let mut claims = vec![first];
        let mut encoded = payloads[0].encode_dispatch_task();
        if let Some(group) = group
            && let Ok(single) = &encoded
        {
            let mut bytes = single.len();
            while let Some(pos) = self
                .claims
                .iter()
                .position(|c| c.rebuild_group == Some(group))
            {
                let next = graph.with(|g| g.claimed_payload(&self.claims[pos]))?;
                bytes += stow_types::api::json_len(&next)
                    .map_err(|e| QueueError::Invariant(e.to_string()))?;
                payloads.push(next);
                if !stow_types::rebuild::fits(&payloads, bytes)
                    .map_err(|e| QueueError::Invariant(e.to_string()))?
                {
                    payloads.pop();
                    break;
                }
                claims.push(self.claims.remove(pos).expect("position found"));
            }
            if claims.len() > 1 {
                match stow_types::rebuild::encode(&payloads) {
                    Ok(Some(wire)) => encoded = Ok(wire),
                    Ok(None) => {
                        return Err(QueueError::Invariant("miscounted rebuild input".into()));
                    }
                    Err(error) => {
                        tracing::error!(%error,"invalid rebuild group; validate each member independently");
                        for mut claim in claims.drain(1..).rev() {
                            claim.rebuild_group = None;
                            self.claims.push_front(claim);
                        }
                        if let Err(error) = payloads[0].verified_dependency_graph() {
                            encoded = Err(error);
                        }
                    }
                }
            }
        }
        Ok(Some(Submission {
            claims,
            encoded: encoded.map_err(|e| DispatchError::Response(format!("encode task: {e}"))),
        }))
    }
}

struct Submission {
    claims: Vec<graph::Claimed>,
    encoded: Result<String, DispatchError>,
}

async fn submit_claim<T: CiTransport>(
    backend: &CiInterface<T>,
    order: usize,
    submission: Submission,
) -> ClaimOutcome {
    let result = match submission.encoded {
        Ok(encoded) => backend.submit(&encoded).await,
        Err(error) => Err(error),
    };
    ClaimOutcome {
        order,
        claims: submission.claims,
        result,
    }
}

/// A pass can start at most as many runs as its first claim reserved.
/// Only an alarm may spend the unused reservations of a signed rebuild.
/// Each successful round spends at least one start and all graph limits
/// are checked again before the next claim.
pub struct DispatchWindow<'a, T: CiTransport, S> {
    pub graph: graph::LoadedGraph<'a>,
    pub db: &'a DurableDb,
    pub backend: &'a CiInterface<T>,
    pub sink: &'a S,
    pub settings: &'a queue::SchedulerSettings,
}

impl<T: CiTransport, S: AlertSink + Sync> DispatchWindow<'_, T, S> {
    pub async fn run(
        &self,
        bound: u32,
        now: impl Fn() -> i64 + Send + Sync,
        iso_now: impl Fn() -> String + Send + Sync,
    ) -> Result<Vec<String>, QueueError> {
        let mut available = bound;
        let mut task_ids = Vec::new();
        while available > 0 {
            let settings = self
                .graph
                .with(|graph| self.settings.with_dispatch_cap(graph.dispatch_cap()));
            let claims =
                routes::claim_pass(self.graph, self.db, &settings, now(), available).await?;
            if claims.is_empty() {
                break;
            }
            task_ids.extend(claims.iter().map(|claim| claim.task_id.clone()));
            available = dispatch_claims(
                self.graph,
                self.db,
                self.backend,
                self.sink,
                claims,
                &now,
                &iso_now,
            )
            .await?;
            if bound != u32::MAX {
                break;
            }
        }
        Ok(task_ids)
    }
}

/// At most four requests are active. Observe each completion immediately so
/// a rate-limit refusal prevents any further admission, then drain the active
/// requests and apply their results in claim order.
///
/// The first API refusal of the pass reads the dispatching workflow's `state`
/// once. When it is not `active` no further request is admitted, every
/// refused claim returns to pending through one `ClaimsRefused` row (as a
/// rate-limited one does), and after the claims settle the dispatch freeze
/// engages naming the workflow and its state. A rate-limited workflow-state
/// read engages the same `CiRateLimited` recovery fence so no further claim
/// is admitted. A refusal while the workflow is `active` stays a failed POST:
/// its claim re-queues under the dispatch backoff. The freeze's transition
/// sends the one alert and gates every later pass until an operator lifts it.
///
/// # Errors
/// Returns a payload invariant or storage error; accepted unbound runs remain
/// recoverable through the persisted claims and normal run reconciliation.
async fn dispatch_claims<T: CiTransport, S: AlertSink + Sync>(
    graph: graph::LoadedGraph<'_>,
    db: &DurableDb,
    backend: &CiInterface<T>,
    sink: &S,
    claims: Vec<graph::Claimed>,
    now: impl Fn() -> i64 + Send + Sync,
    iso_now: impl Fn() -> String + Send,
) -> Result<u32, QueueError> {
    let mut pending = Pending::new(db, claims).await?;
    let mut active = FuturesUnordered::new();
    let mut order = 0;
    while order < crate::fetch_guard::MAX_OUTBOUND_INFLIGHT {
        let Some(submission) = pending.next(graph)? else {
            break;
        };
        active.push(submit_claim(backend, order, submission));
        order += 1;
    }
    let mut outcomes = Vec::new();
    let mut state_read = false;
    let mut inactive: Option<String> = None;
    while let Some(outcome) = active.next().await {
        if let Err(error) = &outcome.result {
            retain_ci_limit(graph, db, error, now()).await?;
            if matches!(error, DispatchError::Api { .. }) && !replace(&mut state_read, true) {
                match backend.build_workflow_state().await {
                    Ok(state) if state != WORKFLOW_ACTIVE => inactive = Some(state),
                    Ok(_) => {}
                    Err(error) => {
                        retain_ci_limit(graph, db, &error, now()).await?;
                        tracing::warn!(%error, "could not read the dispatching workflow's state");
                    }
                }
            }
        }
        outcomes.push(outcome);
        if inactive.is_none()
            && !graph.with(|graph| graph.ci_waiting(now()))
            && let Some(submission) = pending.next(graph)?
        {
            active.push(submit_claim(backend, order, submission));
            order += 1;
        }
    }
    let returned = settle_round(graph, db, pending, outcomes, inactive.is_some(), &now).await?;
    if let Some(state) = inactive {
        let store = graph::GraphFreezeStore::new(graph, iso_now(), now());
        let transition = freeze::apply_transition(
            &store,
            sink,
            freeze::FreezeAction::Freeze,
            DispatchFreezeTrigger::WorkflowDisabled(DispatchFreezeWorkflow {
                workflow: stow_types::trusted_builder::WORKFLOW_FILE.to_owned(),
                state,
            }),
            &iso_now(),
        )
        .await?;
        routes::persist_freeze(db, &store, None, now()).await?;
        if let freeze::FreezeTransition::Engaged(record) = transition {
            tracing::error!(
                trigger = %freeze::summarize_trigger(&record.trigger),
                notify = %freeze::summarize_notify(&record.notify),
                "dispatch freeze engaged: the dispatching workflow is not active"
            );
        }
    }
    Ok(returned)
}

async fn settle_round(
    graph: graph::LoadedGraph<'_>,
    db: &DurableDb,
    pending: Pending,
    mut outcomes: Vec<ClaimOutcome>,
    inactive: bool,
    now: impl Fn() -> i64 + Send,
) -> Result<u32, QueueError> {
    let mut refused: Vec<_> = pending.claims.into_iter().map(wire_claim).collect();
    outcomes.sort_unstable_by_key(|outcome| outcome.order);
    let runs = outcomes.len();
    let mut bindings = Vec::new();
    let mut failures = Vec::new();
    for outcome in outcomes {
        for claim in outcome.claims {
            match &outcome.result {
                Ok(run) => bindings.push(stow_types::api::DispatchBinding {
                    task_id: claim.task_id,
                    generation: claim.generation,
                    run_id: run.workflow_run_id.to_string(),
                }),
                Err(error)
                    if error.rate_limit(now() / 1_000).is_some()
                        || (inactive && matches!(error, DispatchError::Api { .. })) =>
                {
                    refused.push(wire_claim(claim));
                }
                Err(error) => {
                    tracing::error!(task_id = %claim.task_id, %error, "failed to dispatch build");
                    failures.push(stow_types::api::DispatchFailure {
                        task_id: claim.task_id,
                        generation: claim.generation,
                        error: error.to_string(),
                    });
                }
            }
        }
    }
    // Unsubmitted members, rejected posts and lost replies end this
    // pass. Only confirmed runs return extra reservations.
    let returned = if refused.is_empty() && failures.is_empty() {
        u32::try_from(bindings.len() - runs).expect("claims bounded by free slots")
    } else {
        0
    };
    if !refused.is_empty() {
        routes::commit(
            graph,
            db,
            &[SchedulerEvent::ClaimsRefused { claims: refused }],
            now(),
        )
        .await?;
    }
    routes::settle_dispatch(graph, db, bindings, failures, now()).await?;
    Ok(returned)
}

/// The `state` GitHub reports for a workflow that dispatches.
const WORKFLOW_ACTIVE: &str = "active";

fn wire_claim(claim: graph::Claimed) -> stow_types::api::DispatchClaim {
    stow_types::api::DispatchClaim {
        task_id: claim.task_id,
        generation: claim.generation,
        attempt: claim.attempt,
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use stow_types::ci::{CiRequest, CiResponse};

    use super::*;
    use crate::scheduler::{drives::HOST_NOW_MS, fixture, store, test_db};

    fn iso() -> String {
        "2026-10-28T12:00:00Z".to_owned()
    }

    /// Records every alert the freeze transitions send.
    #[derive(Default)]
    struct Mailbox(std::sync::Mutex<Vec<(&'static str, crate::freeze::AlertDraft)>>);

    impl AlertSink for Mailbox {
        fn opened(
            &self,
            draft: &crate::freeze::AlertDraft,
        ) -> impl std::future::Future<Output = stow_types::api::ChannelOutcome> + Send {
            self.0
                .lock()
                .expect("mailbox")
                .push(("opened", draft.clone()));
            std::future::ready(stow_types::api::ChannelOutcome::Sent { message_id: None })
        }
        fn updated(
            &self,
            draft: &crate::freeze::AlertDraft,
        ) -> impl std::future::Future<Output = stow_types::api::ChannelOutcome> + Send {
            self.0
                .lock()
                .expect("mailbox")
                .push(("updated", draft.clone()));
            std::future::ready(stow_types::api::ChannelOutcome::Sent { message_id: None })
        }
        fn resolved(
            &self,
            draft: &crate::freeze::AlertDraft,
        ) -> impl std::future::Future<Output = stow_types::api::ChannelOutcome> + Send {
            self.0
                .lock()
                .expect("mailbox")
                .push(("resolved", draft.clone()));
            std::future::ready(stow_types::api::ChannelOutcome::Sent { message_id: None })
        }
    }

    /// Refuses every dispatch with a `422` and answers the workflow read
    /// with the configured `state`, counting both.
    struct Refusing {
        state: &'static str,
        posts: Arc<AtomicUsize>,
        reads: Arc<AtomicUsize>,
    }

    impl CiTransport for Refusing {
        fn send(
            &self,
            request: CiRequest,
        ) -> impl std::future::Future<Output = Result<CiResponse, DispatchError>> + Send {
            let response = if request.method == "POST" {
                self.posts.fetch_add(1, Ordering::SeqCst);
                CiResponse {
                    status: 422,
                    headers: Vec::new(),
                    body: br#"{"message":"Unprocessable"}"#.to_vec(),
                }
            } else {
                self.reads.fetch_add(1, Ordering::SeqCst);
                assert!(
                    request
                        .url
                        .ends_with("/repos/water-rs/stow/actions/workflows/build-crate.yml"),
                    "{}",
                    request.url
                );
                CiResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: format!(r#"{{"id":1,"state":"{}"}}"#, self.state).into_bytes(),
                }
            };
            std::future::ready(Ok(response))
        }
    }

    #[tokio::test]
    async fn signed_rebuild_members_share_setup_and_ordinary_claims_stay_single() {
        let db = test_db::memory_db().await.unwrap();
        let owner = graph::GraphCell::default();
        let settings = fixture::claim_settings(500, 50);
        let graph = owner.install(graph::tests::rebuild_fixture(12));
        graph.with(|g| g.rebuild_active = true);
        let claims = graph.with(|g| g.claim(&settings, 3_600_000, 12)).unwrap();
        let first = &claims[0];
        let pair = claims
            .iter()
            .filter(|c| c.rebuild_group == first.rebuild_group)
            .take(2)
            .map(|c| hex::encode(stow_types::rebuild::key(&c.task_id)))
            .collect::<Vec<_>>();
        assert_eq!(pair.len(), 2);
        crate::scheduler::store::rebuild_membership(
            &db,
            &stow_types::rebuild::Membership {
                buckets: pair,
                remove: false,
            },
        )
        .await
        .unwrap();
        let mut pending = Pending::new(&db, claims).await.unwrap();
        let mut counts = vec![];
        while let Some(submission) = pending.next(graph).unwrap() {
            let decoded = stow_types::rebuild::decode(&submission.encoded.unwrap()).unwrap();
            assert!(
                decoded
                    .iter()
                    .map(|t| &t.task_id)
                    .eq(submission.claims.iter().map(|c| &c.task_id))
            );
            counts.push(decoded.len());
        }
        assert_eq!(counts, [2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    }

    fn started(order: usize) -> CiResponse {
        CiResponse {
            status: 200,
            headers: Vec::new(),
            body: serde_json::to_vec(&serde_json::json!({
                "workflow_run_id": 900_000 + order,
                "run_url": "https://api.github.com/run",
                "html_url": "https://github.com/run",
            }))
            .expect("response"),
        }
    }

    struct Starts {
        posts: Arc<AtomicUsize>,
        sizes: Vec<usize>,
        lose: Option<usize>,
    }

    impl CiTransport for Starts {
        fn send(
            &self,
            request: CiRequest,
        ) -> impl Future<Output = Result<CiResponse, DispatchError>> + Send {
            assert_eq!(request.method, "POST");
            let order = self.posts.fetch_add(1, Ordering::SeqCst);
            let body: serde_json::Value = serde_json::from_slice(&request.body.unwrap()).unwrap();
            let tasks =
                stow_types::rebuild::decode(body["inputs"]["task"].as_str().unwrap()).unwrap();
            assert_eq!(tasks.len(), self.sizes[order]);
            std::future::ready(if self.lose == Some(order) {
                Err(DispatchError::Network("response lost".into()))
            } else {
                Ok(started(order))
            })
        }
    }

    async fn check_window(bound: u32, signed: usize, sizes: &[usize], lose: Option<usize>) {
        let db = test_db::memory_db().await.unwrap();
        let owner = graph::GraphCell::default();
        let graph = owner.install(graph::Graph::default());
        let settings = fixture::claim_settings(12, 12);
        let tree = graph::tests::rebuild_tree(12);
        let ids: Vec<_> = tree.nodes.iter().map(|node| node.task_id.clone()).collect();
        let buckets = ids
            .iter()
            .take(signed)
            .map(|id| hex::encode(stow_types::rebuild::key(id)))
            .collect();
        routes::commit_trees(graph, &db, &[tree], None, HOST_NOW_MS - 3_600_000)
            .await
            .unwrap();
        routes::commit(
            graph,
            &db,
            &[graph::tests::rate_event(Some(4))],
            HOST_NOW_MS,
        )
        .await
        .unwrap();
        store::rebuild_membership(
            &db,
            &stow_types::rebuild::Membership {
                buckets,
                remove: false,
            },
        )
        .await
        .unwrap();
        graph.with(|g| g.rebuild_active = true);
        let posts = Arc::new(AtomicUsize::new(0));
        let backend = CiInterface::github(
            "water-rs/stow",
            "token",
            crate::edge_release_tag(),
            Starts {
                posts: Arc::clone(&posts),
                sizes: sizes.to_vec(),
                lose,
            },
        );
        let claimed = DispatchWindow {
            graph,
            db: &db,
            backend: &backend,
            sink: &Mailbox::default(),
            settings: &settings,
        }
        .run(bound, || HOST_NOW_MS, iso)
        .await
        .unwrap();
        assert_eq!(posts.load(Ordering::SeqCst), sizes.len());
        assert_eq!(claimed, ids[..sizes.iter().sum::<usize>()]);
        let (cold, _) = store::restore(&db, u64::MAX).await.unwrap();
        let expected = u32::try_from(sizes.len()).unwrap();
        let active = expected - u32::from(lose.is_some());
        let check = |g: &graph::Graph| {
            assert_eq!(g.inflight().0, active);
            assert_eq!(
                g.dispatch_rate_view(HOST_NOW_MS).started_last_minute,
                expected
            );
        };
        check(&cold);
        graph.with(|g| check(g));
    }

    #[tokio::test]
    async fn the_alarm_spends_only_confirmed_rebuild_savings_in_priority_order() {
        check_window(u32::MAX, 12, &[4, 3, 2, 1], None).await;
        check_window(u32::MAX, 4, &[4, 1, 1, 1], None).await;
        check_window(u32::MAX, 1, &[1, 1, 1, 1], None).await;
    }

    #[tokio::test]
    async fn a_request_or_lost_response_stops_after_one_round() {
        check_window(4, 12, &[4], None).await;
        check_window(u32::MAX, 3, &[3, 1], Some(1)).await;
    }

    async fn refused_pass(
        state: &'static str,
    ) -> (
        DurableDb,
        graph::GraphCell,
        Vec<String>,
        Mailbox,
        (usize, usize),
    ) {
        let db = test_db::memory_db().await.expect("db");
        let owner = graph::GraphCell::default();
        let settings = fixture::claim_settings(500, 50);
        fixture::seed(&db, &owner, fixture::GATE, &settings, HOST_NOW_MS)
            .await
            .expect("seed");
        let graph = owner.loaded().expect("loaded");
        let claims = routes::claim_pass(graph, &db, &settings, HOST_NOW_MS, 12)
            .await
            .expect("claims");
        assert_eq!(claims.len(), 12);
        let ids = claims.iter().map(|claim| claim.task_id.clone()).collect();
        let (posts, reads) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let backend = CiInterface::github(
            "water-rs/stow",
            "token",
            crate::edge_release_tag(),
            Refusing {
                state,
                posts: Arc::clone(&posts),
                reads: Arc::clone(&reads),
            },
        );
        let mailbox = Mailbox::default();
        dispatch_claims(graph, &db, &backend, &mailbox, claims, || HOST_NOW_MS, iso)
            .await
            .expect("dispatch");
        let counts = (posts.load(Ordering::SeqCst), reads.load(Ordering::SeqCst));
        (db, owner, ids, mailbox, counts)
    }

    async fn all_pending(held: graph::LoadedGraph<'_>, db: &DurableDb, ids: &[String]) -> bool {
        let rows = routes::list_tasks(
            held,
            db,
            &stow_types::api::QueueSelector {
                task_ids: ids.to_vec(),
                ..Default::default()
            },
            HOST_NOW_MS,
        )
        .await
        .expect("rows");
        rows.len() == ids.len()
            && rows.iter().all(|row| {
                row.status == stow_types::api::QueueTaskStatus::Pending
                    && row.github_run_id.is_none()
            })
    }

    /// A refusal that reads a non-active workflow releases every claim,
    /// stops admission after the first round, engages the freeze once
    /// with the workflow and its state, and holds across a replay; the
    /// freeze gates dispatch until it is lifted.
    #[tokio::test]
    async fn a_disabled_workflow_freezes_dispatch_and_releases_the_claims() {
        let (db, owner, ids, mailbox, (posts, reads)) = refused_pass("disabled_manually").await;
        assert_eq!(
            posts,
            crate::fetch_guard::MAX_OUTBOUND_INFLIGHT,
            "one round"
        );
        assert_eq!(reads, 1, "the state is read once");
        {
            let sent = mailbox.0.lock().expect("mailbox");
            assert_eq!(sent.len(), 1, "one alert, on the transition");
            assert_eq!(sent[0].0, "opened");
            assert_eq!(sent[0].1.key, crate::freeze::FREEZE_INCIDENT_KEY);
            assert!(
                sent[0]
                    .1
                    .subject
                    .contains("build-crate.yml is disabled_manually"),
                "{}",
                sent[0].1.subject
            );
        }
        let live = owner.loaded().expect("loaded");
        let recovered_owner = graph::GraphCell::default();
        let recovered = routes::wake_graph(&db, &recovered_owner, u64::MAX, HOST_NOW_MS)
            .await
            .expect("replay");
        let settings = fixture::claim_settings(500, 50);
        for held in [live, recovered] {
            let record = held.with(|graph| graph.freeze().cloned()).expect("frozen");
            assert_eq!(
                record.trigger,
                DispatchFreezeTrigger::WorkflowDisabled(DispatchFreezeWorkflow {
                    workflow: "build-crate.yml".to_owned(),
                    state: "disabled_manually".to_owned(),
                })
            );
            assert!(all_pending(held, &db, &ids).await);
            assert!(
                routes::claim_pass(held, &db, &settings, HOST_NOW_MS, 12)
                    .await
                    .expect("frozen pass")
                    .is_empty(),
                "nothing is claimed while frozen"
            );
        }
        let store = graph::GraphFreezeStore::new(live, iso(), HOST_NOW_MS);
        freeze::apply_transition(
            &store,
            &mailbox,
            freeze::FreezeAction::Clear,
            DispatchFreezeTrigger::Manual {
                actor: "operator".to_owned(),
            },
            &iso(),
        )
        .await
        .expect("clear");
        routes::persist_freeze(&db, &store, Some("operator"), HOST_NOW_MS)
            .await
            .expect("persist");
        assert!(
            !routes::claim_pass(live, &db, &settings, HOST_NOW_MS, 12)
                .await
                .expect("resumed pass")
                .is_empty(),
            "dispatch resumes once the freeze is lifted"
        );
    }

    /// An active workflow can reject bad input or a revoked grant.
    /// Every claim keeps its retry delay through replay without freezing.
    #[tokio::test]
    async fn a_refusal_with_an_active_workflow_takes_the_backoff_without_freezing() {
        let (db, owner, ids, mailbox, (posts, reads)) = refused_pass("active").await;
        assert_eq!(posts, 12, "the pass is not stopped");
        assert_eq!(reads, 1, "the state is read once");
        assert!(mailbox.0.lock().expect("mailbox").is_empty());
        let live = owner.loaded().expect("loaded");
        let recovered_owner = graph::GraphCell::default();
        let recovered = routes::wake_graph(&db, &recovered_owner, u64::MAX, HOST_NOW_MS)
            .await
            .expect("replay");
        let settings = fixture::claim_settings(500, 50);
        for held in [live, recovered] {
            assert!(held.with(|graph| graph.freeze().is_none()));
            assert!(all_pending(held, &db, &ids).await);
            let reclaimed = routes::claim_pass(held, &db, &settings, HOST_NOW_MS, 12)
                .await
                .expect("same-instant pass");
            assert!(
                reclaimed.iter().all(|claim| !ids.contains(&claim.task_id)),
                "a backed-off claim is not reclaimed at once"
            );
        }
    }

    struct Limited {
        sent: Arc<AtomicUsize>,
        answered: AtomicBool,
        primary: bool,
    }

    impl CiTransport for Limited {
        async fn send(&self, _request: CiRequest) -> Result<CiResponse, DispatchError> {
            let order = self.sent.fetch_add(1, Ordering::SeqCst);
            std::future::poll_fn(|cx| {
                cx.waker().wake_by_ref();
                if self.sent.load(Ordering::SeqCst) < 4
                    || (order != 0 && !self.answered.load(Ordering::SeqCst))
                {
                    return std::task::Poll::Pending;
                }
                if order == 0 {
                    self.answered.store(true, Ordering::SeqCst);
                }
                std::task::Poll::Ready(())
            })
            .await;
            match order {
                0 => {
                    let headers = if self.primary {
                        vec![
                            ("x-ratelimit-remaining".into(), "0".into()),
                            (
                                "x-ratelimit-reset".into(),
                                (HOST_NOW_MS / 1_000 + 60).to_string(),
                            ),
                        ]
                    } else {
                        vec![("retry-after".into(), "60".into())]
                    };
                    Ok(CiResponse {
                        status: 403,
                        headers,
                        body: b"{}".to_vec(),
                    })
                }
                1 | 3 => Ok(started(order)),
                2 => Err(DispatchError::Network("response lost".into())),
                _ => panic!("request admitted after rate-limit refusal"),
            }
        }
    }

    async fn verify_limit(primary: bool) {
        let db = test_db::memory_db().await.expect("db");
        let owner = graph::GraphCell::default();
        let settings = fixture::claim_settings(500, 50);
        fixture::seed(&db, &owner, fixture::GATE, &settings, HOST_NOW_MS)
            .await
            .expect("seed");
        let graph = owner.loaded().expect("loaded");
        let claims = routes::claim_pass(graph, &db, &settings, HOST_NOW_MS, 12)
            .await
            .expect("claims");
        assert_eq!(claims.len(), 12);
        let ids: Vec<_> = claims.iter().map(|claim| claim.task_id.clone()).collect();
        let sent = Arc::new(AtomicUsize::new(0));
        let backend = CiInterface::local_ci(
            "http://ci.test",
            Limited {
                sent: Arc::clone(&sent),
                answered: AtomicBool::new(false),
                primary,
            },
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            dispatch_claims(
                graph,
                &db,
                &backend,
                &Mailbox::default(),
                claims,
                || HOST_NOW_MS,
                iso,
            ),
        )
        .await
        .expect("the first round must reach all four requests concurrently")
        .expect("dispatch");
        assert_eq!(
            sent.load(Ordering::SeqCst),
            4,
            "no admission after the refusal"
        );
        let until = HOST_NOW_MS + if primary { 62_000 } else { 60_000 };
        assert!(graph.with(|graph| graph.ci_waiting(until - 1)));
        let recovered_owner = graph::GraphCell::default();
        let recovered = routes::wake_graph(&db, &recovered_owner, u64::MAX, HOST_NOW_MS)
            .await
            .expect("replay");
        assert!(recovered.with(|graph| graph.ci_waiting(until - 1)));
        assert!(!recovered.with(|graph| graph.ci_waiting(until)));
        for held in [graph, recovered] {
            assert!(matches!(
                routes::require_ci_ready(held, until - 1),
                Err(QueueError::CiRateLimited)
            ));
            routes::require_ci_ready(held, until).expect("control dispatch resumes at deadline");
            let rows = routes::list_tasks(
                held,
                &db,
                &stow_types::api::QueueSelector {
                    task_ids: ids.clone(),
                    ..Default::default()
                },
                HOST_NOW_MS,
            )
            .await
            .expect("rows");
            let bound = rows
                .iter()
                .filter(|row| row.github_run_id.is_some())
                .count();
            assert_eq!(bound, 2, "successful in-flight responses remain bound");
            assert!(
                held.with(|graph| graph.claim_nodes(&settings, until - 1, 12))
                    .expect("blocked claim")
                    .is_empty()
            );
            assert!(
                !held
                    .with(|graph| graph.claim_nodes(&settings, until, 12))
                    .expect("resumed claim")
                    .is_empty()
            );
        }
        let (loaded, _) = store::restore(&db, u64::MAX).await.expect("load");
        assert!(loaded.ci_waiting(until - 1));
    }

    #[tokio::test]
    async fn primary_limit_stops_admission_and_survives_replay() {
        verify_limit(true).await;
    }

    #[tokio::test]
    async fn secondary_limit_stops_admission_and_survives_replay() {
        verify_limit(false).await;
    }

    /// Returns `422` on the first `workflow_dispatch` POST, succeeds on the
    /// remaining in-flight POSTs, and answers the workflow-state GET with a
    /// `429` + `Retry-After: 60`.
    struct RateLimitedStateRead {
        posts: Arc<AtomicUsize>,
        reads: Arc<AtomicUsize>,
    }

    impl CiTransport for RateLimitedStateRead {
        fn send(
            &self,
            request: CiRequest,
        ) -> impl std::future::Future<Output = Result<CiResponse, DispatchError>> + Send {
            let response = if request.method == "POST" {
                let order = self.posts.fetch_add(1, Ordering::SeqCst);
                if order == 0 {
                    CiResponse {
                        status: 422,
                        headers: Vec::new(),
                        body: br#"{"message":"Unprocessable"}"#.to_vec(),
                    }
                } else {
                    assert!(
                        order < crate::fetch_guard::MAX_OUTBOUND_INFLIGHT,
                        "claim beyond initial inflight window was admitted after rate-limited workflow-state probe"
                    );
                    CiResponse {
                        status: 200,
                        headers: Vec::new(),
                        body: serde_json::to_vec(&serde_json::json!({
                            "workflow_run_id": 910_000 + order,
                            "run_url": "https://api.github.com/run",
                            "html_url": "https://github.com/run",
                        }))
                        .expect("response"),
                    }
                }
            } else {
                self.reads.fetch_add(1, Ordering::SeqCst);
                assert!(
                    request
                        .url
                        .ends_with("/repos/water-rs/stow/actions/workflows/build-crate.yml"),
                    "{}",
                    request.url
                );
                CiResponse {
                    status: 429,
                    headers: vec![("retry-after".into(), "60".into())],
                    body: br#"{"message":"rate limit exceeded"}"#.to_vec(),
                }
            };
            std::future::ready(Ok(response))
        }
    }

    /// A `429` with `Retry-After` on the workflow-state probe engages the
    /// `CiRateLimited` recovery fence immediately, preventing any claim
    /// beyond the initial inflight window from being posted and returning
    /// those unstarted claims via `ClaimsRefused` without burning attempts.
    #[tokio::test]
    async fn rate_limited_workflow_state_probe_engages_recovery_fence_and_refuses_unstarted_claims()
    {
        let db = test_db::memory_db().await.expect("db");
        let owner = graph::GraphCell::default();
        let settings = fixture::claim_settings(500, 50);
        fixture::seed(&db, &owner, fixture::GATE, &settings, HOST_NOW_MS)
            .await
            .expect("seed");
        let graph = owner.loaded().expect("loaded");
        let claims = routes::claim_pass(graph, &db, &settings, HOST_NOW_MS, 6)
            .await
            .expect("claims");
        assert_eq!(claims.len(), 6);
        let ids: Vec<_> = claims.iter().map(|claim| claim.task_id.clone()).collect();
        let (posts, reads) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let backend = CiInterface::github(
            "water-rs/stow",
            "token",
            crate::edge_release_tag(),
            RateLimitedStateRead {
                posts: Arc::clone(&posts),
                reads: Arc::clone(&reads),
            },
        );
        let mailbox = Mailbox::default();
        dispatch_claims(graph, &db, &backend, &mailbox, claims, || HOST_NOW_MS, iso)
            .await
            .expect("dispatch");

        assert_eq!(
            posts.load(Ordering::SeqCst),
            crate::fetch_guard::MAX_OUTBOUND_INFLIGHT,
            "claims beyond initial inflight window must not be posted"
        );
        assert_eq!(
            reads.load(Ordering::SeqCst),
            1,
            "workflow state is read once"
        );
        assert!(mailbox.0.lock().expect("mailbox").is_empty());

        let until = HOST_NOW_MS + 60_000;
        assert!(graph.with(|graph| graph.ci_waiting(HOST_NOW_MS)));
        assert!(graph.with(|graph| graph.ci_waiting(until - 1)));
        assert!(!graph.with(|graph| graph.ci_waiting(until)));
        assert!(graph.with(|graph| graph.freeze().is_none()));

        let recovered_owner = graph::GraphCell::default();
        let recovered = routes::wake_graph(&db, &recovered_owner, u64::MAX, HOST_NOW_MS)
            .await
            .expect("replay");
        for held in [graph, recovered] {
            assert!(held.with(|graph| graph.ci_waiting(HOST_NOW_MS)));
            assert!(held.with(|graph| graph.ci_waiting(until - 1)));
            assert!(!held.with(|graph| graph.ci_waiting(until)));
            assert!(
                held.with(|graph| graph.claim_nodes(&settings, until - 1, 6))
                    .expect("blocked claim")
                    .is_empty(),
                "no claims admitted before recovery deadline"
            );
            let unstarted = routes::list_tasks(
                held,
                &db,
                &stow_types::api::QueueSelector {
                    task_ids: ids[crate::fetch_guard::MAX_OUTBOUND_INFLIGHT..].to_vec(),
                    ..Default::default()
                },
                HOST_NOW_MS,
            )
            .await
            .expect("unstarted rows");
            assert_eq!(unstarted.len(), 2);
            assert!(
                unstarted.iter().all(|row| {
                    row.status == stow_types::api::QueueTaskStatus::Pending
                        && row.dispatch_attempts == 0
                        && row.github_run_id.is_none()
                }),
                "unstarted claims must return to pending via ClaimsRefused without burning attempts: {unstarted:?}"
            );
            let initial = routes::list_tasks(
                held,
                &db,
                &stow_types::api::QueueSelector {
                    task_ids: ids[..crate::fetch_guard::MAX_OUTBOUND_INFLIGHT].to_vec(),
                    ..Default::default()
                },
                HOST_NOW_MS,
            )
            .await
            .expect("initial rows");
            assert_eq!(
                initial
                    .iter()
                    .filter(|row| row.github_run_id.is_some())
                    .count(),
                3,
                "successful in-flight responses remain bound"
            );
        }
    }
}
