//! The graph-and-store cores of the scheduler routes (stow#878).
//!
//! Every accepted event is appended to the log at the instant the
//! request accepted it, then applied to the in-memory graph — the same
//! `Graph::apply` a wake replays, so the live graph and a replayed one
//! agree event for event. The functions here are the platform-free
//! halves of the Durable Object handlers in `object.rs`: they take the
//! graph cell and a `DurableDb` and return typed results, so the
//! handlers add only extraction, error-to-status mapping and the alarm
//! arm, and the cost harness (`drives.rs`) prices exactly the code a
//! route runs — host and workerd alike.

use stow_types::api::{
    MutationKind, QueueSelector, SchedulerEvent, SubmissionTree, SubmitTaskIdEntry,
};

use super::backlog;
use super::graph::{
    Claimed, Fetched, FinishOutcome, Graph, GraphCell, LoadedGraph, PublishedNeeds, ReadSource,
    Reads, Room, RootProbe, ValidatedSubmission, Wanted,
};
use super::queue::{self, AlarmPlan, SchedulerSettings};
use super::store;
use crate::errors::QueueError;
use skyzen_services::durable::DurableDb;

/// Task ids per `Mutate` log event — a purge of a whole age band
/// splits so no row nears the platform's row bound.
const MUTATE_PART_IDS: usize = 4096;

/// Refuse a CI call while its durable recovery deadline is in the future.
///
/// # Errors
/// `QueueError::CiRateLimited` until the server's recovery deadline.
pub(super) fn require_ci_ready(graph: LoadedGraph<'_>, now: i64) -> Result<(), QueueError> {
    if graph.with(|graph| graph.ci_waiting(now)) {
        return Err(QueueError::CiRateLimited);
    }
    Ok(())
}

/// Append `events` to the log at `now`, then apply each to the graph.
/// The append lands first: an event is acknowledged only once it is
/// durable, and a wake replays exactly what was acknowledged. `Submit`
/// parts go through [`commit_trees`] — their apply is the merge. The
/// published rows a slice report consults are read before the append.
///
/// # Errors
/// `QueueError::Sql` when the read or the append fails; nothing is
/// applied then.
pub(super) async fn commit(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    events: &[SchedulerEvent],
    now: i64,
) -> Result<(), QueueError> {
    commit_as(graph, db, None, events, now).await
}

/// [`commit`] for a request a GitHub Actions identity authenticated:
/// the first appended row carries that run's verified `actor`
/// (stow#955) — `None` on lanes no bearer credential reached (webhook
/// forwards, the anonymous submit, the alarm).
///
/// # Errors
/// `QueueError::Sql` when the append fails; nothing is applied then.
pub(super) async fn commit_as(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    actor: Option<&str>,
    events: &[SchedulerEvent],
    now: i64,
) -> Result<(), QueueError> {
    // The published rows an event consults are read before anything
    // appends or mutates — the ordering the replay follows too.
    let needs = graph.with(|graph| {
        let mut needs = PublishedNeeds::default();
        for event in events {
            graph.event_needs(event, &mut needs);
        }
        needs
    });
    let mut base = store::read_published(db, &needs).await?;
    append(graph, db, actor, events, now).await?;
    graph.with(|graph| {
        events
            .iter()
            .try_for_each(|event| graph.apply_logged(event, now, &mut base))
    })
}

/// Append `events` to the log — the first row attributed to `actor`
/// when one authenticated the request — and count their bytes toward
/// the next snapshot's byte trigger.
async fn append(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    actor: Option<&str>,
    events: impl IntoIterator<Item: std::borrow::Borrow<SchedulerEvent>>,
    now: i64,
) -> Result<(), QueueError> {
    let appended = store::append_events(db, actor, events, now).await?;
    graph.with(|graph| graph.log_appended(appended.bytes, appended.seq));
    Ok(())
}

/// Append the `Submit` parts of every tree that changes the graph in
/// one turn, then merge each into it; returns the brand-new nodes. A
/// tree that would change nothing — a resubmission of nodes already
/// held at their earliest time, priority and downloads — appends
/// nothing because replaying it would be a no-op.
///
/// The published rows the merges consult are read first, in batched
/// statements and before anything is appended or mutated: the key of
/// every tree node the graph does not hold yet and of its dependencies.
///
/// # Errors
/// `QueueError::Sql` on a failed read or append, `QueueError::Invariant`
/// when a tree is malformed.
#[cfg(test)]
pub(super) async fn commit_trees(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    trees: &[SubmissionTree],
    actor: Option<&str>,
    now: i64,
) -> Result<(u32, Vec<String>), QueueError> {
    let mut validated = validate_trees(trees)?;
    let mut base = read_base(graph, db, &mut validated).await?;
    let all: Vec<usize> = (0..trees.len()).collect();
    merge_trees(graph, db, &validated, &all, &mut base, actor, now).await
}

fn validate_trees(trees: &[SubmissionTree]) -> Result<Vec<ValidatedSubmission<'_>>, QueueError> {
    trees.iter().map(ValidatedSubmission::new).collect()
}

/// The published rows the merges of `validated` consult, read in
/// batched statements before anything is appended or mutated.
async fn read_base(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    validated: &mut [ValidatedSubmission<'_>],
) -> Result<Fetched, QueueError> {
    let needs = graph.with(|graph| {
        graph.inherit_spellings(validated)?;
        let mut needs = PublishedNeeds::default();
        for tree in validated {
            graph.merge_needs(tree, &mut needs);
        }
        Ok::<_, QueueError>(needs)
    })?;
    store::read_published(db, &needs).await
}

/// Append the `Submit` parts of the trees at `fit` and merge them,
/// the rest of [`commit_trees`].
async fn merge_trees(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    validated: &[ValidatedSubmission<'_>],
    fit: &[usize],
    base: &mut Fetched,
    actor: Option<&str>,
    now: i64,
) -> Result<(u32, Vec<String>), QueueError> {
    let changing = graph.with(|graph| {
        fit.iter()
            .map(|&at| graph.merge_changes(&validated[at], now, base))
            .collect::<Result<Vec<_>, _>>()
    })?;
    let mut parts = Vec::new();
    for (&at, &changes) in fit.iter().zip(&changing) {
        if changes {
            parts.push(store::submission_events(&validated[at].tree));
        }
    }
    append(graph, db, actor, parts.into_iter().flatten(), now).await?;
    let (inserted, unpublished, fresh) = graph.with(|graph| {
        fit.iter().try_fold(
            (0u32, Vec::new(), Vec::new()),
            |(inserted, mut unpublished, mut fresh), &at| {
                graph
                    .merge_validated(&validated[at], now, base)
                    .map(|report| {
                        unpublished.extend(report.unpublished);
                        fresh.extend(report.digests);
                        (inserted.saturating_add(report.inserted), unpublished, fresh)
                    })
            },
        )
    })?;
    // The digest rows of the fresh slots land in the turn that appended
    // the log rows, so they always describe the slab the log ends at.
    store::write_digests(db, &fresh).await?;
    Ok((inserted, unpublished))
}

/// What a submit did with its trees.
#[derive(Debug, Default)]
pub(super) struct Submitted {
    /// Brand-new queue rows the merged trees inserted.
    pub inserted: u32,
    /// The nodes no published mask covers, of the merged trees and of
    /// the backlogged ones alike: a backlogged tree's are judged
    /// against the graph and the published rows the submit read, so
    /// the edge's miss log counts its misses once, at the submit.
    pub unpublished: Vec<String>,
    /// Indexes of the trees stored in the backlog.
    pub backlogged: Vec<usize>,
}

/// Land `trees` the way a submit does: each tree whose increment the
/// memory lines admit merges into the graph, the rest go whole into the
/// backlog (stow#1501). A submission is never refused for memory.
///
/// The increment is what the merge would add to the resident bytes, by
/// the same formula the wake checks (`Graph::merge_growth`); trees are
/// judged in order, each against the graph the earlier fitting ones
/// leave, and against the room a compaction would make ([`Room`]). The
/// published rows of every tree are read in one batch, and the merged
/// trees append their parts in one turn before the merge.
///
/// Priority holds across arrivals: while an entry of the tree's lane or
/// of a lane admitted before it waits — in the table or earlier in this
/// submit — a tree that adds anything queues behind it rather than
/// take the room that entry waits for. A tree that adds nothing always
/// merges. Trusted operations can also restore missing slots in a
/// retained tree within the same memory lines. The waiting head may
/// need that tree to finish before it can fit.
///
/// # Errors
/// As [`commit_trees`], and `QueueError::Sql` on a failed backlog write.
pub(super) async fn submit_trees(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    settings: &SchedulerSettings,
    trees: &[SubmissionTree],
    actor: Option<&str>,
    now: i64,
) -> Result<Submitted, QueueError> {
    let mut validated = validate_trees(trees)?;
    let mut base = read_base(graph, db, &mut validated).await?;
    let (fit, backlogged, waiting) = graph.with(|graph| -> Result<_, QueueError> {
        let mut room = Room::of(graph);
        let (mut fit, mut backlogged, mut waiting) = (Vec::new(), Vec::new(), Vec::new());
        let mut held_back = Vec::new();
        for (at, tree) in validated.iter().enumerate() {
            let lane = backlog::Lane::of(trees[at].source, actor);
            let mut unpublished = Vec::new();
            let growth = graph.merge_growth(tree, &mut base, &mut unpublished)?;
            let queued_ahead = graph.backlog.waits_at_or_above(lane)
                || held_back.iter().any(|&ahead| ahead <= lane);
            let adds_nothing = growth.nodes == 0 && growth.stateful == 0;
            let repair = actor.is_some()
                && matches!(
                    trees[at].source,
                    stow_types::api::SubmissionSource::Operations { .. }
                )
                && growth.nodes == 0
                && !growth.strengthens;
            if adds_nothing || ((!queued_ahead || repair) && room.take(settings, growth).is_ok()) {
                fit.push(at);
            } else {
                backlogged.push(at);
                held_back.push(lane);
                waiting.extend(unpublished);
            }
        }
        if room.compact() {
            graph.compact();
        }
        Ok((fit, backlogged, waiting))
    })?;
    let (inserted, mut unpublished) =
        merge_trees(graph, db, &validated, &fit, &mut base, actor, now).await?;
    for &at in &backlogged {
        backlog::push(graph, db, &trees[at], actor, now).await?;
    }
    unpublished.extend(waiting);
    Ok(Submitted {
        inserted,
        unpublished,
        backlogged,
    })
}

/// One admission pass over the backlog: while the head entry of the
/// first non-empty lane fits the memory lines at its increment now,
/// merge it whole and delete its rows, until the pass has moved
/// [`ADMIT_PASS_BYTES`] of stored text or the head does not fit. Lanes
/// admit in priority order, FIFO within one, and a head that does not
/// fit holds back every lane behind it, so a small preheat entry never
/// starves a large human one. Every entry is one request body at most,
/// far under the normal line, so a held-back head fits once completions
/// free its increment; only work that never frees (failed or frozen
/// nodes) can hold it, and the memory alert reports that graph.
///
/// The room counts what a compaction would reclaim ([`Room`]). A head
/// that does not fit is remembered with its predicted growth
/// (`Graph::backlog_blocked`), and a later pass reads it again only once
/// that growth may fit, a merge changes the estimate or the leading
/// lane changes. The full submission is always priced again before admission.
///
/// An entry merges, and its parts log, at the instant it was submitted,
/// so its time in the backlog counts toward its rank (priority × time
/// waited) and a wake's replay ranks it the same.
///
/// Returns the entries admitted. Run by completions, slice reports and
/// the alarm, when a published node or a compaction may have made room.
///
/// # Errors
/// `QueueError::Sql`/`Invariant` on a failed read or write, a corrupt
/// entry, or a tree the graph refuses.
pub(super) async fn admit_backlog(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    settings: &SchedulerSettings,
) -> Result<u32, QueueError> {
    let result = admit_pass(graph, db, settings).await;
    graph.with(|graph| graph.backlog_admission_failed = result.is_err());
    result
}

async fn admit_pass(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    settings: &SchedulerSettings,
) -> Result<u32, QueueError> {
    let mut admitted = 0u32;
    let mut moved = 0u64;
    while moved < ADMIT_PASS_BYTES {
        let Some(lane) = graph.with(|graph| graph.admission_lane(settings)) else {
            break;
        };
        let entry = backlog::head(db, lane).await?;
        let mut validated = [ValidatedSubmission::admitting(&entry.tree)?];
        let mut base = read_base(graph, db, &mut validated).await?;
        let fits = graph.with(|graph| -> Result<bool, QueueError> {
            let mut room = Room::of(graph);
            let growth = graph.merge_growth(&validated[0], &mut base, &mut Vec::new())?;
            match room.take(settings, growth) {
                Ok(()) => {
                    graph.backlog_blocked = None;
                    if room.compact() {
                        graph.compact();
                    }
                    Ok(true)
                }
                Err(growth) => {
                    graph.backlog_blocked = Some(backlog::Blocked { lane, growth });
                    Ok(false)
                }
            }
        })?;
        if !fits {
            break;
        }
        merge_trees(
            graph,
            db,
            &validated,
            &[0],
            &mut base,
            entry.actor.as_deref(),
            entry.submitted_ms,
        )
        .await?;
        backlog::remove(graph, db, &entry).await?;
        moved += entry.bytes();
        admitted += 1;
    }
    Ok(admitted)
}

/// `GET /memory-line`: the memory lines in force over `bindings`, and
/// the operator setting behind them. It reads no graph, so it answers
/// while the graph cannot wake; the row is read once per isolate.
///
/// # Errors
/// `QueueError::Sql` on a failed read of the row.
pub(super) async fn memory_lines(
    db: &DurableDb,
    cell: &GraphCell,
    bindings: &SchedulerSettings,
) -> Result<stow_types::api::MemoryLines, QueueError> {
    let setting = super::memory_line::current(db, cell).await?;
    Ok(bindings
        .with_memory_line(setting.as_ref())
        .memory_lines_view(setting))
}

/// `POST /memory-line`: the operator's `set`, in force from the next
/// decision on — no graph is read or woken, so it is the way to wake a
/// graph the old small line refused (a wake under a larger line tries
/// again). No bound is checked: the operator is trusted.
///
/// # Errors
/// `QueueError::Sql` on a failed write.
pub(super) async fn set_memory_lines(
    db: &DurableDb,
    cell: &GraphCell,
    bindings: &SchedulerSettings,
    set: stow_types::api::MemoryLineSet,
    actor: &str,
    set_at: String,
) -> Result<stow_types::api::MemoryLines, QueueError> {
    let setting = stow_types::api::MemoryLineSetting {
        lines: set,
        set_at,
        actor: actor.to_owned(),
    };
    super::memory_line::store(db, cell, setting.clone()).await?;
    Ok(bindings
        .with_memory_line(Some(&setting))
        .memory_lines_view(Some(setting)))
}

/// The stored text one admission pass moves at most: the request body
/// limit, the batch the memory lines' transient allowance is sized for
/// (`queue::DEFAULT_SMALL_MEMORY_LINE`), so a pass costs what one
/// submit does.
const ADMIT_PASS_BYTES: u64 = stow_types::api::REQUEST_BODY_LIMIT_BYTES as u64;

/// A pure read of the graph that mints task ids and checks published
/// masks. It runs twice: against [`Wanted`] to name the state slots it
/// mints from and the published rows it looks up, then against their
/// rows.
pub(super) trait DigestRead: Sync {
    /// What the read returns.
    type Output;

    /// Read `graph`, minting task ids from the digests and checking
    /// published masks against the rows of `source`.
    ///
    /// # Errors
    /// Whatever the read refuses, and `QueueError::Invariant` when
    /// `source` lacks a row it consults.
    fn read<D: ReadSource>(
        &self,
        graph: &Graph,
        source: &mut D,
    ) -> Result<Self::Output, QueueError>;
}

/// Run `read` over the graph twice: once to learn which state slots it
/// mints task ids from and which published rows it looks up, then —
/// after one batched read of exactly those rows — against the rows
/// themselves. `read` must be a pure read of the graph: it runs twice
/// and nothing may change between.
///
/// # Errors
/// `QueueError::Sql`/`Invariant` from the row reads, otherwise `read`'s.
pub(super) async fn with_digests<R: DigestRead>(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    read: &R,
) -> Result<R::Output, QueueError> {
    let mut wanted = Wanted::default();
    graph.with(|graph| read.read(graph, &mut wanted))?;
    let mut rows = Reads {
        digests: store::read_digests(db, &wanted.slots()).await?,
        published: store::read_published(db, wanted.published()).await?,
    };
    graph.with(|graph| read.read(graph, &mut rows))
}

struct ResidentScripts<'a>(u32, &'a str);
impl DigestRead for ResidentScripts<'_> {
    type Output = stow_types::api::script_scan::Page;
    fn read<D: ReadSource>(
        &self,
        graph: &Graph,
        source: &mut D,
    ) -> Result<Self::Output, QueueError> {
        graph.script_page(self.0, self.1, source)
    }
}

pub(super) async fn script_scan(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    scan: stow_types::api::script_scan::Scan,
) -> Result<stow_types::api::script_scan::Page, QueueError> {
    use stow_types::api::script_scan::Scan;
    match scan {
        Scan::Resident { start, version } => {
            with_digests(graph, db, &ResidentScripts(start, version.as_str())).await
        }
        Scan::Waiting(cursor) => backlog::page(db, cursor).await,
        Scan::Apply(change) => backlog::rewrite(graph, db, &change).await,
    }
}

struct ScriptProjection<'a>(&'a stow_types::api::ScriptMigration);

impl DigestRead for ScriptProjection<'_> {
    type Output = stow_types::api::ScriptMigrationReport;
    fn read<D: ReadSource>(
        &self,
        graph: &Graph,
        digests: &mut D,
    ) -> Result<Self::Output, QueueError> {
        graph.script_projection(self.0, digests)
    }
}

async fn published_replacement(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    old: &stow_types::api::QueuedScriptRoot,
    next: &stow_types::api::EnqueueRequest,
    proof: &stow_types::api::PublishedScript,
) -> Result<bool, QueueError> {
    if proof.first_requested != old.first_requested
        || proof.claim_generation != old.claim_generation
    {
        return Ok(false);
    }
    let tree = SubmissionTree::from_enqueue_requests(
        stow_types::api::SubmissionSource::Operations { priority: 0 },
        std::slice::from_ref(next),
    )
    .map_err(|e| QueueError::Invariant(e.to_string()))?;
    let mut validated = ValidatedSubmission::new(&tree)?;
    let mut base = read_base(graph, db, std::slice::from_mut(&mut validated)).await?;
    graph.with(|g| -> Result<bool, QueueError> {
        if g.freeze().is_none() {
            return Ok(false);
        }
        let mut targets = std::collections::BTreeSet::new();
        for node in &tree.nodes {
            let target = node.target.as_str();
            targets.insert(target);
            if !proof.slices.get(target).is_some_and(|&generation| {
                g.slice_generation(target, node.rustc_version.as_str()) == Some(generation)
            }) {
                return Ok(false);
            }
        }
        let mut unpublished = Vec::new();
        g.merge_growth(&validated, &mut base, &mut unpublished)?;
        Ok(proof.slices.len() == targets.len() && unpublished.is_empty())
    })
}

pub(super) async fn migrate_script(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    settings: &SchedulerSettings,
    request: stow_types::api::ScriptMigration,
    actor: &str,
    now: i64,
) -> Result<stow_types::api::ScriptMigrationReport, QueueError> {
    use stow_types::api::{ScriptMigrationReport, SubmissionSource};
    let preview = with_digests(graph, db, &ScriptProjection(&request)).await?;
    let original = request.task_id;
    let Some(old) = &preview.root else {
        return Ok(preview);
    };
    if request.published.is_some() && request.replacement.is_none() {
        return Err(QueueError::Invariant(
            "published handoff requires only a replacement".into(),
        ));
    }
    let invalid = |e: stow_types::error::Error| QueueError::Invariant(e.to_string());
    let Some(next) = request.replacement else {
        return Ok(preview);
    };
    let before = old.task.verified_dependency_graph().map_err(invalid)?;
    let after = next.resolved_dependency_graph().map_err(invalid)?;
    if next.preserve_lockfile || next.downloads != 0 || !after.adds_script_pins_to(&before) {
        return Err(QueueError::Invariant(
            "not an exact shared-script replacement".into(),
        ));
    }
    let replacement = next.task_id().map_err(invalid)?;
    if let Some(proof) = request.published {
        if !published_replacement(graph, db, old, &next, &proof).await? {
            return Ok(preview);
        }
        let event = SchedulerEvent::ScriptPublished {
            original: original.clone(),
            replacement: replacement.clone(),
        };
        commit_as(graph, db, Some(actor), &[event], now).await?;
        return Ok(ScriptMigrationReport {
            retired: Some(original),
            accepted: Some(replacement),
            ..Default::default()
        });
    }
    let Some(priority) = graph.with(|g| g.script_priority(&original, &replacement)) else {
        return Ok(preview);
    };
    // An operator transfer must not charge the human admission budget again.
    let tree =
        SubmissionTree::from_enqueue_requests(SubmissionSource::Operations { priority }, &[next])
            .map_err(invalid)?;
    let mut validated = ValidatedSubmission::new(&tree)?;
    let mut base = read_base(graph, db, std::slice::from_mut(&mut validated)).await?;
    let fits = graph.with(|g| -> Result<bool, QueueError> {
        let mut room = Room::of(g);
        let mut unpublished = Vec::new();
        let growth = g.merge_growth(&validated, &mut base, &mut unpublished)?;
        if !unpublished.contains(&replacement) || room.take(settings, growth).is_err() {
            return Ok(false);
        }
        if room.compact() {
            g.compact();
        }
        Ok(true)
    })?;
    if !fits {
        return Ok(preview);
    }
    merge_trees(graph, db, &[validated], &[0], &mut base, Some(actor), now).await?;
    let event = SchedulerEvent::ScriptHandoff {
        original,
        replacement: replacement.clone(),
    };
    commit_as(graph, db, Some(actor), &[event], now).await?;
    Ok(ScriptMigrationReport {
        accepted: Some(replacement),
        ..Default::default()
    })
}

/// The task listing of [`list_tasks`].
struct ListTasks<'a> {
    selector: &'a QueueSelector,
    now: i64,
}

impl DigestRead for ListTasks<'_> {
    type Output = Vec<stow_types::api::QueueTask>;

    fn read<D: ReadSource>(
        &self,
        graph: &Graph,
        digests: &mut D,
    ) -> Result<Self::Output, QueueError> {
        graph.list_with(self.selector, self.now, digests)
    }
}

/// The occupancy status of [`admin_status`].
struct AdminStatus<'a> {
    now: i64,
    settings: &'a SchedulerSettings,
}

impl DigestRead for AdminStatus<'_> {
    type Output = stow_types::api::AdminStatus;

    fn read<D: ReadSource>(
        &self,
        graph: &Graph,
        digests: &mut D,
    ) -> Result<Self::Output, QueueError> {
        graph.admin_status_with(self.now, self.settings, digests)
    }
}

/// The live status of one request record, for [`request_status`].
struct RequestStatus<'a> {
    request_id: &'a str,
    now: i64,
}

impl DigestRead for RequestStatus<'_> {
    type Output = Option<stow_types::api::CrateRequestStatus>;

    fn read<D: ReadSource>(
        &self,
        graph: &Graph,
        digests: &mut D,
    ) -> Result<Self::Output, QueueError> {
        queue::crate_request_status(graph, self.request_id, self.now, digests)
    }
}

/// The post-enqueue probe of a request's roots, for [`request_outcome`].
struct RootsProbe<'a> {
    ids: &'a [String],
    now: i64,
}

impl DigestRead for RootsProbe<'_> {
    type Output = RootProbe;

    fn read<D: ReadSource>(
        &self,
        graph: &Graph,
        digests: &mut D,
    ) -> Result<Self::Output, QueueError> {
        graph.probe_roots_with(self.ids, self.now, digests)
    }
}

/// The task ids a mutation's selector resolves to, for [`mutate`].
struct SelectedIds<'a> {
    op: MutationKind,
    selector: &'a QueueSelector,
    now: i64,
}

impl DigestRead for SelectedIds<'_> {
    type Output = Vec<String>;

    fn read<D: ReadSource>(
        &self,
        graph: &Graph,
        digests: &mut D,
    ) -> Result<Self::Output, QueueError> {
        graph.select_ids_with(self.op, self.selector, self.now, digests)
    }
}

/// One demand batch's pass, for [`demand`].
struct DemandBatch<'a> {
    request: &'a stow_types::api::SchedulerDemandRequest,
    settings: &'a SchedulerSettings,
    now: i64,
}

impl DigestRead for DemandBatch<'_> {
    type Output = (
        stow_types::api::SchedulerDemandReport,
        Option<SchedulerEvent>,
        AlarmPlan,
    );

    fn read<D: ReadSource>(
        &self,
        graph: &Graph,
        digests: &mut D,
    ) -> Result<Self::Output, QueueError> {
        queue::demand_pass(graph, self.request, self.now, self.settings, digests)
    }
}

/// One demand-feed hour's delivery, for [`feed_deliver`].
struct FeedDelivery<'a> {
    hour: &'a stow_types::api::DemandFeedHour,
    settings: &'a SchedulerSettings,
    now_ms: i64,
}

impl DigestRead for FeedDelivery<'_> {
    type Output = (
        stow_types::api::DemandFeedDeliverReport,
        Vec<SchedulerEvent>,
        AlarmPlan,
    );

    fn read<D: ReadSource>(
        &self,
        graph: &Graph,
        digests: &mut D,
    ) -> Result<Self::Output, QueueError> {
        super::feed::feed_deliver(graph, self.hour, self.now_ms, self.settings, digests)
    }
}

/// `POST /tasks/submit[/trusted]`: the miss-lane pending-depth cap gates
/// miss-lane trees (`enforce_pending_cap`), then every tree's parts
/// land in one turn before the merge — the single transaction the ack
/// follows.
///
/// # Errors
/// `QueueError::QueueFull` when the cap refuses the batch, otherwise
/// [`commit_trees`]'s.
pub(super) async fn submit(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    settings: &SchedulerSettings,
    trees: &[SubmissionTree],
    enforce_pending_cap: bool,
    actor: Option<&str>,
    now: i64,
) -> Result<Submitted, QueueError> {
    if enforce_pending_cap {
        let incoming: u64 = trees
            .iter()
            .map(|tree| u64::try_from(tree.nodes.len()).unwrap_or(u64::MAX))
            .sum();
        let depth = graph.with(|graph| graph.miss_pending_depth());
        if u64::from(depth).saturating_add(incoming) > u64::from(settings.max_queue_pending) {
            return Err(QueueError::QueueFull {
                pending: depth,
                cap: settings.max_queue_pending,
            });
        }
    }
    submit_trees(graph, db, settings, trees, actor, now).await
}

/// `POST /tasks/submit/ids`: the promote lane. The entries append as
/// one event; the apply raises the known nodes in place. Returns
/// `(promoted, unknown)`.
///
/// # Errors
/// `QueueError::Sql` on a failed append.
pub(super) async fn submit_ids(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    entries: &[SubmitTaskIdEntry],
    actor: Option<&str>,
    now: i64,
) -> Result<(u32, Vec<String>), QueueError> {
    let event = SchedulerEvent::SubmitIds {
        entries: entries.to_vec(),
    };
    append(graph, db, actor, std::slice::from_ref(&event), now).await?;
    Ok(graph.with(|graph| graph.submit_by_ids(entries)))
}

/// `POST /tasks/{verb}`: the selector resolves to ids against the
/// graph, the resolved ids are the logged events, and the apply is the
/// one replay runs. Returns the rows affected.
///
/// # Errors
/// `QueueError::EmptySelector`/`PurgeRequiresAge` for a selector the
/// verb refuses, `QueueError::Sql` on a failed append.
pub(super) async fn mutate(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    op: MutationKind,
    selector: &QueueSelector,
    actor: Option<&str>,
    now: i64,
) -> Result<u32, QueueError> {
    let op = match selector.completed_run {
        Some(run_id) if op == MutationKind::Retry && selector.task_ids.len() == 1 => {
            MutationKind::RetryMissing { run_id }
        }
        Some(_) => {
            return Err(QueueError::Invariant(
                "a completed run requires retry with one exact task id".into(),
            ));
        }
        None => op,
    };
    let task_ids = with_digests(graph, db, &SelectedIds { op, selector, now }).await?;
    let events: Vec<_> = task_ids
        .chunks(MUTATE_PART_IDS)
        .map(|ids| SchedulerEvent::Mutate {
            op,
            task_ids: ids.to_vec(),
        })
        .collect();
    append(graph, db, actor, &events, now).await?;
    Ok(graph.with(|graph| {
        events.iter().fold(0u32, |affected, event| match event {
            SchedulerEvent::Mutate { op, task_ids } => {
                affected.saturating_add(graph.mutate(*op, task_ids, now))
            }
            _ => affected,
        })
    }))
}

/// `POST /demand`: the batch's report, its `Demand` event (absent on an
/// exact replay) and the wake plan the folded graph now has.
///
/// # Errors
/// The batch's own validation errors, `QueueError::Sql` on a failed
/// append.
pub(super) async fn demand(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    request: &stow_types::api::SchedulerDemandRequest,
    settings: &SchedulerSettings,
    actor: Option<&str>,
    now: i64,
) -> Result<(stow_types::api::SchedulerDemandReport, AlarmPlan), QueueError> {
    let (report, event, plan) = with_digests(
        graph,
        db,
        &DemandBatch {
            request,
            settings,
            now,
        },
    )
    .await?;
    if let Some(event) = event {
        commit_as(graph, db, actor, &[event], now).await?;
    }
    Ok((report, plan))
}

/// `POST /index/published`: one `SliceReport` event per slice (or per
/// part of a multi-part report) in the body, committed in ONE append
/// (stow#940); each apply flips its matched dependency edges, a
/// multi-part full report applies with its last part, and a multi-part
/// delta streams its rows per part and advances the generation with its
/// last.
///
/// # Errors
/// `QueueError::SliceReportConflict` when a delta does not extend its
/// slice's live generation or a later part does not continue its staged
/// report, `QueueError::Invariant` on a slice named twice or
/// contradictory part metadata, `QueueError::Sql` on a failed append.
pub(super) async fn slice_reports(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    slices: Vec<stow_types::api::PublishedSlice>,
    actor: Option<&str>,
    now: i64,
) -> Result<(), QueueError> {
    // Every slice extends its live generation, or nothing appends.
    graph.with(|graph| {
        let mut seen = std::collections::BTreeSet::new();
        slices.iter().try_for_each(|slice| {
            for (rows, adding) in [(&slice.added, true), (&slice.retired, false)] {
                for row in rows {
                    row.verify_evidence(&slice.target, &slice.rustc_version, adding)
                        .map_err(|error| QueueError::Invariant(error.to_string()))?;
                }
            }
            if !slice.rustc_version.is_stable() {
                return Err(QueueError::Invariant(format!(
                    "slice report rustc version `{}` is not a stable release",
                    slice.rustc_version
                )));
            }
            if !seen.insert((slice.target.as_str(), slice.rustc_version.as_str())) {
                return Err(QueueError::Invariant(format!(
                    "slice report names {}/{} twice",
                    slice.target, slice.rustc_version
                )));
            }
            if slice.parts > 1 && slice.base_generation.is_none() {
                if !slice.retired.is_empty() {
                    return Err(QueueError::Invariant(format!(
                        "multi-part full slice report {}/{} carries retired rows",
                        slice.target, slice.rustc_version
                    )));
                }
                if slice.added.is_empty() {
                    return Err(QueueError::Invariant(format!(
                        "multi-part full slice report {}/{} part {} is empty",
                        slice.target, slice.rustc_version, slice.part
                    )));
                }
            }
            graph.check_slice_report(
                slice.target.as_str(),
                slice.rustc_version.as_str(),
                slice.base_generation,
                slice.generation,
                slice.part,
                slice.parts,
            )
        })
    })?;
    let events: Vec<SchedulerEvent> = slices
        .into_iter()
        .map(|slice| SchedulerEvent::SliceReport {
            target: slice.target,
            rustc_version: slice.rustc_version,
            base_generation: slice.base_generation,
            generation: slice.generation,
            part: slice.part,
            parts: slice.parts,
            added: slice.added,
            retired: slice.retired,
        })
        .collect();
    commit_as(graph, db, actor, &events, now).await
}

/// The `RunFinished` event a completion carries, with its parsed run
/// id. A malformed run id fails here — before any apply or append —
/// rather than persisting a row whose replay never applies.
///
/// # Errors
/// `QueueError::Invariant` on an unparseable run id.
fn run_finished_event(
    report: &stow_types::api::WorkflowRunComplete,
) -> Result<(SchedulerEvent, u64), QueueError> {
    let run_id = report.github_run_id.parse::<u64>().map_err(|error| {
        QueueError::Invariant(format!(
            "complete-run github_run_id {:?}: {error}",
            report.github_run_id
        ))
    })?;
    let event = SchedulerEvent::RunFinished {
        source_failure: report.source_failure.clone(),
        run_id: report.github_run_id.clone(),
        task_id: report.task_id.clone(),
        success: report.success,
        cancelled: report.cancelled,
        error: report.error.clone(),
        generation: report.generation,
    };
    Ok((event, run_id))
}

/// The completion's in-memory apply — split from the append so the
/// inline dispatch pass can fold the `RunFinished` row into its
/// `Claims` append: the finish frees the slot the claim then reads,
/// and both rows land in one append before any `workflow_dispatch`
/// POST and before the ack (stow#940).
fn apply_run_finished(
    graph: LoadedGraph<'_>,
    report: &stow_types::api::WorkflowRunComplete,
    run_id: u64,
    now: i64,
) -> FinishOutcome {
    graph.with(|graph| {
        graph.last_run_update_ms = Some(now);
        graph.run_finished(
            &report.task_id,
            crate::scheduler::graph::RunCompletion {
                run_id,
                success: report.success,
                cancelled: report.cancelled,
                source_failure: report.source_failure.clone(),
                error: report.error.clone(),
                generation: report.generation,
            },
            now,
        )
    })
}

/// `POST /tasks/complete-run`: one `RunFinished` row per delivery,
/// appended before the ack; its apply lands on the same turn.
///
/// # Errors
/// `QueueError::Sql` on a failed append.
pub(super) async fn complete_run(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    report: &stow_types::api::WorkflowRunComplete,
    now: i64,
) -> Result<FinishOutcome, QueueError> {
    let (event, run_id) = run_finished_event(report)?;
    append(graph, db, None, std::slice::from_ref(&event), now).await?;
    Ok(apply_run_finished(graph, report, run_id, now))
}

/// Bound in-flight claims whose persisted workflow run id is absent
/// from the active CI run listing (stow#1071).
#[cfg(any(test, target_arch = "wasm32"))]
struct MissingBoundClaims<'a> {
    indices: &'a [u32],
}

#[cfg(any(test, target_arch = "wasm32"))]
impl DigestRead for MissingBoundClaims<'_> {
    type Output = Vec<super::graph::MissingBoundClaim>;

    fn read<D: ReadSource>(
        &self,
        graph: &Graph,
        digests: &mut D,
    ) -> Result<Self::Output, QueueError> {
        graph.missing_bound_claims_with(self.indices, digests)
    }
}

/// What one lost-delivery probe pass settled (stow#1071).
#[cfg(any(test, target_arch = "wasm32"))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct ReconcileMissingOutcome {
    /// Bound claims missing from the active listing that were probed.
    pub probed: u32,
    /// Bound claims ended with their verified run conclusion.
    pub settled: u32,
    /// Bound claims whose direct probe showed they are still active.
    pub renewed: u32,
    /// Bound claims left unapplied (404, API/transport error, or
    /// records/identity verification failure).
    pub unapplied: u32,
}

#[cfg(any(test, target_arch = "wasm32"))]
enum MissingProbeResult {
    StillActive(stow_types::ci::CiRunStatus),
    Settle(stow_types::api::WorkflowRunComplete),
    SettleWithCiError {
        report: stow_types::api::WorkflowRunComplete,
        error: stow_types::ci::DispatchError,
    },
    Missing,
    CiError(stow_types::ci::DispatchError),
    Unapplied(String),
}

#[cfg(any(test, target_arch = "wasm32"))]
const BUILD_WORKFLOW_PATH: &str = ".github/workflows/build-crate.yml";

#[cfg(any(test, target_arch = "wasm32"))]
const RESOLVE_WORKFLOW_PATH: &str = ".github/workflows/resolve-request.yml";

/// Maximum completed `build-crate.yml` pages walked per batch-settle pass
/// (4 × 100 = 400 recent completed runs). Runs not found in this window fall
/// back to direct `GET /actions/runs/{id}` probes.
#[cfg(any(test, target_arch = "wasm32"))]
const MAX_COMPLETED_PAGES: usize = 4;

/// Maximum missing bound in-flight claims settled in one alarm pass. Keeps
/// combined subrequests (GHCR records verify + failure checks + refill
/// dispatches) safely within Cloudflare Workers' per-invocation subrequest
/// budget while covering a full 30 s window at 150 runs/min (75 completions)
/// with headroom so completions do not spill into per-run watchdog recovery.
#[cfg(any(test, target_arch = "wasm32"))]
const MAX_BATCH_SETTLE_PER_PASS: usize = 96;

#[cfg(any(test, target_arch = "wasm32"))]
fn validate_probed_build_run(
    claim: &super::graph::MissingBoundClaim,
    probed: &stow_types::ci::WorkflowRunDetails,
) -> Result<(), String> {
    if probed.id != claim.run_id {
        return Err(format!(
            "workflow run {} does not match bound run {}",
            probed.id, claim.run_id
        ));
    }
    if probed.path != BUILD_WORKFLOW_PATH {
        return Err(format!(
            "workflow path `{}` does not match {BUILD_WORKFLOW_PATH}",
            probed.path
        ));
    }
    if probed.event != "workflow_dispatch" {
        return Err(format!(
            "workflow event `{}` is not workflow_dispatch",
            probed.event
        ));
    }
    if probed
        .head_branch
        .parse::<stow_types::trusted_builder::ReleaseTag>()
        .is_err()
    {
        return Err(format!(
            "workflow head_branch {:?} is not a release tag",
            probed.head_branch
        ));
    }
    if !stow_types::rebuild::matches_claim(
        &probed.display_title,
        &claim.rustc_version,
        &claim.task_id,
    ) {
        return Err(format!(
            "workflow title {:?} does not match {}-{}",
            probed.display_title, claim.rustc_version, claim.task_id
        ));
    }
    Ok(())
}

#[cfg(any(test, target_arch = "wasm32"))]
fn run_conclusion_error(run: &stow_types::ci::WorkflowRunDetails) -> String {
    format!(
        "workflow run concluded `{}`{}",
        run.conclusion.as_deref().unwrap_or("<none>"),
        run.html_url
            .as_deref()
            .map_or_default(|url| format!(" ({url})"))
    )
}

#[cfg(any(test, target_arch = "wasm32"))]
async fn settle_completed_missing_claim<T, R>(
    interface: &stow_types::ci::CiInterface<T>,
    records: &R,
    claim: &super::graph::MissingBoundClaim,
    probed: &stow_types::ci::WorkflowRunDetails,
) -> MissingProbeResult
where
    T: stow_types::ci::CiTransport,
    R: crate::records_verify::RecordsVerifier,
{
    let build = stow_types::records::BuildRun {
        run_id: probed.id,
        run_attempt: probed.run_attempt,
    };
    // A shared runner can fail after publishing one or more members.
    // Verify each run-scoped tag even on cancellation. Never apply the
    // verdict of a sibling's source replay to this task.
    match probed.conclusion.as_deref() {
        conclusion if stow_types::rebuild::requires_records(&probed.display_title, conclusion) => {
            match records
                .verify_records_artifact(&claim.rustc_version, &claim.task_id, build)
                .await
            {
                Ok(crate::records_verify::RecordsVerdict::Verified) => {
                    MissingProbeResult::Settle(stow_types::api::WorkflowRunComplete {
                        task_id: claim.task_id.clone(),
                        success: true,
                        error: None,
                        cancelled: false,
                        github_run_id: probed.id.to_string(),
                        github_run_attempt: probed.run_attempt,
                        source_failure: None,
                        generation: Some(claim.generation),
                    })
                }
                Ok(crate::records_verify::RecordsVerdict::Missing) => {
                    MissingProbeResult::Settle(stow_types::api::WorkflowRunComplete {
                        task_id: claim.task_id.clone(),
                        success: false,
                        error: Some(if conclusion == Some("success") {
                            stow_types::records::missing_records_error(&claim.task_id)
                        } else {
                            run_conclusion_error(probed)
                        }),
                        cancelled: conclusion == Some("cancelled"),
                        github_run_id: probed.id.to_string(),
                        github_run_attempt: probed.run_attempt,
                        source_failure: None,
                        generation: Some(claim.generation),
                    })
                }
                Ok(crate::records_verify::RecordsVerdict::Invalid(reason)) => {
                    MissingProbeResult::Unapplied(format!(
                        "records signature/identity verification failed: {reason}"
                    ))
                }
                Err(error) => MissingProbeResult::Unapplied(format!(
                    "records verification fetch failed: {error}"
                )),
            }
        }
        Some("cancelled") => MissingProbeResult::Settle(stow_types::api::WorkflowRunComplete {
            task_id: claim.task_id.clone(),
            success: false,
            error: Some(run_conclusion_error(probed)),
            cancelled: true,
            github_run_id: probed.id.to_string(),
            github_run_attempt: probed.run_attempt,
            source_failure: None,
            generation: Some(claim.generation),
        }),
        _ => {
            let error_text = Some(run_conclusion_error(probed));
            match interface.source_failure_verification(build).await {
                Ok(source_failure) => {
                    MissingProbeResult::Settle(stow_types::api::WorkflowRunComplete {
                        task_id: claim.task_id.clone(),
                        success: false,
                        error: error_text,
                        cancelled: false,
                        github_run_id: probed.id.to_string(),
                        github_run_attempt: probed.run_attempt,
                        source_failure,
                        generation: Some(claim.generation),
                    })
                }
                Err(error) => MissingProbeResult::SettleWithCiError {
                    report: stow_types::api::WorkflowRunComplete {
                        task_id: claim.task_id.clone(),
                        success: false,
                        error: error_text,
                        cancelled: false,
                        github_run_id: probed.id.to_string(),
                        github_run_attempt: probed.run_attempt,
                        source_failure: None,
                        generation: Some(claim.generation),
                    },
                    error,
                },
            }
        }
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
async fn settle_listed_or_probe_claim<T, R>(
    interface: &stow_types::ci::CiInterface<T>,
    records: &R,
    claim: super::graph::MissingBoundClaim,
    listed_completed: Option<stow_types::ci::WorkflowRunDetails>,
) -> (super::graph::MissingBoundClaim, MissingProbeResult)
where
    T: stow_types::ci::CiTransport,
    R: crate::records_verify::RecordsVerifier,
{
    let probed = match listed_completed {
        Some(run) => run,
        None => match interface.get_run(claim.run_id).await {
            Ok(stow_types::ci::ProbedRun::Found(run)) => run,
            Ok(stow_types::ci::ProbedRun::Missing) => {
                return (claim, MissingProbeResult::Missing);
            }
            Err(error) => {
                return (claim, MissingProbeResult::CiError(error));
            }
        },
    };
    if let Err(reason) = validate_probed_build_run(&claim, &probed) {
        return (claim, MissingProbeResult::Unapplied(reason));
    }
    let result = match probed.status.as_str() {
        "queued" | "waiting" | "pending" | "requested" => {
            MissingProbeResult::StillActive(stow_types::ci::CiRunStatus::Queued)
        }
        "in_progress" => MissingProbeResult::StillActive(stow_types::ci::CiRunStatus::InProgress),
        "completed" => settle_completed_missing_claim(interface, records, &claim, &probed).await,
        other => MissingProbeResult::Unapplied(format!("unexpected workflow run status `{other}`")),
    };
    (claim, result)
}

#[cfg(any(test, target_arch = "wasm32"))]
async fn record_missing_probe_result(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    claim: &super::graph::MissingBoundClaim,
    result: MissingProbeResult,
    now: i64,
    outcome: &mut ReconcileMissingOutcome,
    to_settle: &mut Vec<stow_types::api::WorkflowRunComplete>,
) -> Result<(), QueueError> {
    outcome.probed = outcome.probed.saturating_add(1);
    match result {
        MissingProbeResult::StillActive(status) => {
            graph.with(|graph| {
                graph.renew_bound_claim_lease(
                    &claim.task_id,
                    claim.generation,
                    claim.run_id,
                    status,
                    now,
                );
            });
            outcome.renewed = outcome.renewed.saturating_add(1);
        }
        MissingProbeResult::Settle(report) => to_settle.push(report),
        MissingProbeResult::SettleWithCiError { report, error } => {
            super::dispatch::retain_ci_limit(graph, db, &error, now).await?;
            tracing::warn!(
                task_id = %claim.task_id,
                run_id = claim.run_id,
                %error,
                "source failure unverified during lost-delivery reconcile; counting infrastructure failure"
            );
            to_settle.push(report);
        }
        MissingProbeResult::Missing => {
            outcome.unapplied = outcome.unapplied.saturating_add(1);
            tracing::warn!(
                task_id = %claim.task_id,
                run_id = claim.run_id,
                generation = claim.generation,
                "probed bound workflow run returned 404 — leaving claim unapplied"
            );
        }
        MissingProbeResult::CiError(error) => {
            outcome.unapplied = outcome.unapplied.saturating_add(1);
            super::dispatch::retain_ci_limit(graph, db, &error, now).await?;
            tracing::warn!(
                task_id = %claim.task_id,
                run_id = claim.run_id,
                generation = claim.generation,
                %error,
                "direct workflow run probe failed — leaving claim unapplied"
            );
        }
        MissingProbeResult::Unapplied(reason) => {
            outcome.unapplied = outcome.unapplied.saturating_add(1);
            tracing::error!(
                task_id = %claim.task_id,
                run_id = claim.run_id,
                generation = claim.generation,
                %reason,
                "lost-delivery reconcile refused completion — leaving claim unapplied"
            );
        }
    }
    Ok(())
}

/// Settle bound in-flight claims absent from `listed` in one batched alarm
/// pass (stow#1071, stow#526, stow#1819).
///
/// First fetches recently completed `build-crate.yml` runs in bulk
/// (`?status=completed&per_page=100`, up to [`MAX_COMPLETED_PAGES`], early-
/// exiting once every missing run id is matched); any run absent from the
/// completed listing falls back to direct `GET /repos/{repo}/actions/runs/{id}`.
///
/// Cost:
/// - Steady state (0 missing bound claims): 0 SQLite statements, 0
///   rows read/written, 0 GitHub/GHCR calls.
/// - `k` missing bound claims (`1 <= k <= MAX_BATCH_SETTLE_PER_PASS`, `m <= k`
///   settled): 1 `node_digests` SELECT (`2*k` `rowsRead` on workerd)
///   plus 1 batched `event_log` append (`m` `rowsRead` + `m`
///   `rowsWritten`), 1–4 `completed` listing calls (usually 1),
///   plus 1 GHCR records manifest fetch per `success` run or 1
///   `attempts/{attempt}/jobs` fetch per non-cancelled failure, bounded to
///   [`crate::fetch_guard::MAX_OUTBOUND_INFLIGHT`].
///
/// # Errors
/// `QueueError::Sql` or `QueueError::Invariant` on a failed digest
/// read or event-log append.
#[cfg(any(test, target_arch = "wasm32"))]
pub(super) async fn reconcile_missing_runs<T, R>(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    interface: &stow_types::ci::CiInterface<T>,
    records: &R,
    listed: &[stow_types::ci::CiRunListing],
    now: i64,
) -> Result<ReconcileMissingOutcome, QueueError>
where
    T: stow_types::ci::CiTransport,
    R: crate::records_verify::RecordsVerifier,
{
    use std::collections::{HashMap, HashSet};

    use futures_util::stream::{FuturesUnordered, StreamExt as _};

    let mut indices = graph.with(|graph| graph.bound_in_flight_missing_from(listed));
    if indices.is_empty() {
        return Ok(ReconcileMissingOutcome::default());
    }
    let more = indices.len() > MAX_BATCH_SETTLE_PER_PASS;
    indices.truncate(MAX_BATCH_SETTLE_PER_PASS);
    let missing = with_digests(graph, db, &MissingBoundClaims { indices: &indices }).await?;
    if missing.is_empty() {
        return Ok(ReconcileMissingOutcome::default());
    }

    let last_generation = missing.last().expect("nonempty claim page").generation;
    let target_ids: HashSet<u64> = missing.iter().map(|claim| claim.run_id).collect();
    let completed_by_id: HashMap<u64, stow_types::ci::WorkflowRunDetails> = match interface
        .completed_build_runs(&target_ids, MAX_COMPLETED_PAGES)
        .await
    {
        Ok(runs) => runs.into_iter().map(|run| (run.id, run)).collect(),
        Err(error) => {
            super::dispatch::retain_ci_limit(graph, db, &error, now).await?;
            tracing::warn!(
                %error,
                "completed build-crate listing failed — falling back to direct run probes"
            );
            HashMap::new()
        }
    };

    let mut outcome = ReconcileMissingOutcome::default();
    let mut pending = missing.into_iter();
    let mut active = FuturesUnordered::new();
    for claim in pending
        .by_ref()
        .take(crate::fetch_guard::MAX_OUTBOUND_INFLIGHT)
    {
        let matched = completed_by_id.get(&claim.run_id).cloned();
        active.push(settle_listed_or_probe_claim(
            interface, records, claim, matched,
        ));
    }

    let mut to_settle = Vec::new();
    while let Some((claim, result)) = active.next().await {
        record_missing_probe_result(graph, db, &claim, result, now, &mut outcome, &mut to_settle)
            .await?;
        if !graph.with(|graph| graph.ci_waiting(now))
            && let Some(claim) = pending.next()
        {
            let matched = completed_by_id.get(&claim.run_id).cloned();
            active.push(settle_listed_or_probe_claim(
                interface, records, claim, matched,
            ));
        }
    }

    if !to_settle.is_empty() {
        let mut events = Vec::with_capacity(to_settle.len());
        let mut parsed = Vec::with_capacity(to_settle.len());
        for report in to_settle {
            let (event, run_id) = run_finished_event(&report)?;
            events.push(event);
            parsed.push((report, run_id));
        }
        append(graph, db, None, &events, now).await?;
        for (report, run_id) in &parsed {
            let applied = apply_run_finished(graph, report, *run_id, now);
            if !matches!(applied, FinishOutcome::Stale) {
                outcome.settled = outcome.settled.saturating_add(1);
            }
        }
    }

    if more && outcome.probed as usize == MAX_BATCH_SETTLE_PER_PASS {
        graph.with(|g| g.continue_settlement(last_generation));
    }
    Ok(outcome)
}

/// Reconcile active human requests (`accepted` / `resolving`) against recent
/// `resolve-request.yml` runs inside the scheduler alarm (stow#1819).
///
/// Cost:
/// - Steady state (0 active human requests): 0 GitHub calls, 0 SQLite I/O.
/// - Active human requests present: 1 GitHub GET (`resolve-request.yml/runs`)
///   + 1 batched `event_log` append if any request transitioned.
///
/// # Errors
/// `QueueError::Sql` on a failed append.
#[cfg(any(test, target_arch = "wasm32"))]
pub(super) async fn reconcile_active_requests<T>(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    interface: &stow_types::ci::CiInterface<T>,
    settings: &SchedulerSettings,
    now: i64,
) -> Result<u32, QueueError>
where
    T: stow_types::ci::CiTransport,
{
    use std::collections::HashMap;

    let active = graph.with(|graph| graph.active_requests());
    if active.is_empty() {
        return Ok(0);
    }
    let runs = match interface.resolve_request_runs().await {
        Ok(runs) => runs,
        Err(error) => {
            super::dispatch::retain_ci_limit(graph, db, &error, now).await?;
            tracing::warn!(%error, "resolve-request listing failed");
            return Ok(0);
        }
    };
    let mut by_key: HashMap<(u32, &str), &stow_types::ci::WorkflowRunDetails> = HashMap::new();
    for run in &runs {
        if run.path != RESOLVE_WORKFLOW_PATH
            || run.event != "workflow_dispatch"
            || run
                .head_branch
                .parse::<stow_types::trusted_builder::ReleaseTag>()
                .is_err()
        {
            continue;
        }
        if let Some((attempt, request_id)) =
            stow_types::records::parse_resolve_run_title(&run.display_title)
        {
            // Listing is newest-first; keep the most recent run for (attempt, request_id).
            by_key.entry((attempt, request_id)).or_insert(run);
        }
    }
    let stale_secs = i64::from(settings.stale_dispatch_minutes) * 60;
    let now_secs = now / 1_000;
    let mut updates: Vec<(String, stow_types::api::RequestRunUpdate)> = Vec::new();
    for (request_id, attempt, state, dispatched_at) in &active {
        if let Some(run) = by_key.get(&(*attempt, request_id.as_str())) {
            match run.status.as_str() {
                "in_progress" if state == "accepted" => {
                    updates.push((
                        request_id.clone(),
                        stow_types::api::RequestRunUpdate {
                            attempt: *attempt,
                            action: stow_types::api::RequestRunAction::InProgress,
                            conclusion: None,
                            run_id: Some(run.id.to_string()),
                            run_url: run.html_url.clone(),
                        },
                    ));
                }
                "completed" if run.conclusion.as_deref() != Some("success") => {
                    updates.push((
                        request_id.clone(),
                        stow_types::api::RequestRunUpdate {
                            attempt: *attempt,
                            action: stow_types::api::RequestRunAction::Completed,
                            conclusion: run.conclusion.clone(),
                            run_id: Some(run.id.to_string()),
                            run_url: run.html_url.clone(),
                        },
                    ));
                }
                _ => {}
            }
        } else if now_secs.saturating_sub(*dispatched_at) >= stale_secs {
            updates.push((
                request_id.clone(),
                stow_types::api::RequestRunUpdate {
                    attempt: *attempt,
                    action: stow_types::api::RequestRunAction::Completed,
                    conclusion: Some("timed_out".to_owned()),
                    run_id: None,
                    run_url: None,
                },
            ));
        }
    }
    if updates.is_empty() {
        return Ok(0);
    }
    let mut events = Vec::with_capacity(updates.len());
    for (request_id, update) in &updates {
        if let Ok(event) =
            graph.with(|graph| queue::record_request_run_update(graph, request_id, update))
        {
            events.push(event);
        }
    }
    if events.is_empty() {
        return Ok(0);
    }
    let count = u32::try_from(events.len()).unwrap_or(u32::MAX);
    commit(graph, db, &events, now).await?;
    Ok(count)
}

/// `POST /enterprise/occupancy`: in-memory dynamic yielding from the 30-minute
/// polled snapshot of non-`stow` GitHub-hosted jobs across the shared
/// enterprise (stow#1819). Costs zero SQLite reads and zero SQLite writes.
pub(super) fn enterprise_occupancy(
    graph: LoadedGraph<'_>,
    snapshot: &stow_types::api::EnterpriseOccupancySnapshot,
    now: i64,
) -> bool {
    graph.with(|graph| graph.apply_enterprise_occupancy(snapshot, now))
}

/// The wake the graph plans — see [`Graph::wake_plan`].
pub(super) fn wake_plan(
    graph: LoadedGraph<'_>,
    settings: &SchedulerSettings,
    now: i64,
) -> AlarmPlan {
    graph.with(|graph| graph.wake_plan(now, settings))
}

/// The flat log is bounded by snapshots: once the appended tail
/// crosses the threshold, write the chunked snapshot — covered prefix
/// dropped. Returns whether one was written.
///
/// The snapshot covers the whole log: every appended event was applied
/// before this turn, and the input gate admits no other request between
/// the chunk writes.
///
/// # Errors
/// `QueueError` on a failed chunk or watermark write.
pub(super) async fn snapshot_if_due(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    now_ms: i64,
) -> Result<bool, QueueError> {
    if !graph.with(|graph| graph.snapshot_due()) {
        return Ok(false);
    }
    snapshot(graph, db, now_ms).await?;
    Ok(true)
}

/// Write the snapshot now. The meter checkpoint lands inside the same
/// storage-only turn, covering every append the snapshot serialized
/// plus the isolate's unsettled counts the cell still holds.
///
/// # Errors
/// `QueueError` on a failed chunk or watermark write.
pub(super) async fn snapshot(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    now_ms: i64,
) -> Result<(), QueueError> {
    // Only compact once freed nodes cross the amortization threshold;
    // below it, incremental snapshots persist `Status::Free` slots in place.
    graph.with(Graph::maybe_compact);
    let plan = graph.with(|graph| graph.snapshot_plan());
    let meter = graph.with(|graph| graph.meter.clone());
    let written = store::write_snapshot_parts(
        db,
        &plan,
        |span, encoder| {
            graph.with(|graph| {
                if encoder.is_none() {
                    *encoder = Some(graph.snapshot_encoder(span));
                }
                encoder.as_mut().expect("encoder").next_row(graph)
            })
        },
        |after, limit| graph.with(|graph| graph.published_page(after, limit)),
        &meter,
        graph.cell(),
        now_ms,
    )
    .await?;
    graph.with(|graph| {
        graph.snapshot_written(&written.spans, plan.all);
        graph.log_since_snapshot = 0;
        graph.log_bytes_since_snapshot = 0;
    });
    Ok(())
}

/// The wake half of `object::ensure_graph`, platform-free so host
/// tests and the `wake` drive run the same sequence (stow#931):
/// [`store::wake`] loads the snapshot plus log tail, replays it and
/// writes the meter checkpoint — covering the wake's own reads and
/// every in-flight operation's unsettled counts — then `woken_at_ms`
/// stamps and the graph installs, all before any non-storage await.
/// `ensure_graph` adds the admission floor and the post-wake CI
/// reconcile on top.
///
/// # Errors
/// `QueueError` on a failed read or checkpoint write.
pub(super) async fn wake_graph<'a>(
    db: &DurableDb,
    cell: &'a GraphCell,
    budget: u64,
    now_ms: i64,
) -> Result<LoadedGraph<'a>, QueueError> {
    if let Some(loaded) = cell.loaded() {
        return Ok(loaded);
    }
    if let Some(error) = cell.oversized(budget) {
        return Err(error);
    }
    let mut graph = match store::wake(db, cell, budget, now_ms).await {
        Ok(graph) => graph,
        Err(QueueError::GraphExceedsBudget { needed, budget }) => {
            cell.record_oversize(needed, budget);
            return Err(QueueError::GraphExceedsBudget { needed, budget });
        }
        Err(error) => return Err(error),
    };
    graph.woken_at_ms = now_ms;
    Ok(cell.install(graph))
}

/// Append the `Freeze` events a transition staged — the graph already
/// applied them, so only the log write remains. `db` is the
/// operation's metered handle: the append's rows must book like every
/// other statement so a later checkpoint covers the row's seq and a
/// wake replays it exactly once (stow#931). `actor` attributes a
/// manual transition's row to the run that requested it (stow#955);
/// the automatic trips pass `None`.
///
/// # Errors
/// `QueueError::Sql` on a failed append.
pub(super) async fn persist_freeze(
    db: &DurableDb,
    store: &super::graph::GraphFreezeStore<'_>,
    actor: Option<&str>,
    now: i64,
) -> Result<(), QueueError> {
    let appended = store::append_events(db, actor, &store.take_events(), now).await?;
    store
        .cell()
        .with(|graph| graph.log_appended(appended.bytes, appended.seq));
    Ok(())
}

/// A single event for the expired subset of the in-flight set, even if
/// no new claims can be made. An empty scan does no I/O.
pub(super) async fn recover_stale_leases(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    settings: &SchedulerSettings,
    now: i64,
) -> Result<usize, QueueError> {
    let generations = graph.with(|g| g.expired_generations(settings, now));
    if generations.is_empty() {
        return Ok(0);
    }
    let count = generations.len();
    commit(
        graph,
        db,
        &[SchedulerEvent::LeasesExpired {
            generations,
            refusals: Vec::new(),
            claims: Vec::new(),
        }],
        now,
    )
    .await?;
    Ok(count)
}

/// A dispatch pass's claim half: free slots from the dispatch caps and
/// the external occupancy, then the graph's claim in rank order, with
/// the decision journaled before any `workflow_dispatch` posts.
/// `bound` caps the claim count — a completion's inline pass claims at
/// most one concurrent POST round (`u32::MAX` claims every free slot).
/// The tasks the claim refused for a disagreeing closure (stow#1481)
/// take slots of the same bound and never reach CI. A pass expiring
/// leases records refusals and claims in that same event. An empty
/// pass appends nothing.
///
/// # Errors
/// `QueueError::Invariant` when a target has no runner family,
/// `QueueError::Sql` on a failed append.
pub(super) async fn claim_pass(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    settings: &SchedulerSettings,
    now: i64,
    bound: u32,
) -> Result<Vec<Claimed>, QueueError> {
    // A pass with expiry journals the complete transition in one row.
    // Like ordinary claims, no dispatch may start before the append.
    graph.with(|graph| graph.set_floor(settings.min_dispatch_value));
    let pass = graph.with(|graph| graph.claim_nodes(settings, now, bound))?;
    if pass.is_empty() {
        return Ok(Vec::new());
    }
    // The pass's task ids are minted from their digest rows, read in
    // batched statements right after the claim.
    let slots = graph.with(|graph| graph.claim_slots(&pass));
    let mut digests = store::read_digests(db, &slots).await?;
    let minted = graph.with(|graph| graph.claimed(&pass, &mut digests))?;
    for refusal in &minted.refusals {
        tracing::warn!(
            task_id = %refusal.task_id,
            error = %refusal.error,
            "refused a task whose closure disagrees"
        );
    }
    let claims: Vec<_> = minted
        .claims
        .iter()
        .map(|claim| stow_types::api::DispatchClaim {
            task_id: claim.task_id.clone(),
            generation: claim.generation,
            attempt: claim.attempt,
        })
        .collect();
    let generations = pass.generations;
    let refusals = minted.refusals;
    let mut events = Vec::with_capacity(2);
    if generations.is_empty() {
        if !refusals.is_empty() {
            events.push(SchedulerEvent::ClosuresRefused { refusals });
        }
        if !claims.is_empty() {
            events.push(SchedulerEvent::Claims { claims });
        }
    } else {
        events.push(SchedulerEvent::LeasesExpired {
            generations,
            refusals,
            claims,
        });
    }
    append(graph, db, None, &events, now).await?;
    Ok(minted.claims)
}

/// Commit the pass's bindings and retry delays together. A replay uses
/// the same settlement time, even if the alarm wakes after a delay.
///
/// # Errors
/// `QueueError::Sql` on a failed append.
pub(super) async fn settle_dispatch(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    bindings: Vec<stow_types::api::DispatchBinding>,
    failures: Vec<stow_types::api::DispatchFailure>,
    now: i64,
) -> Result<(), QueueError> {
    let event = if !failures.is_empty() {
        SchedulerEvent::DispatchFailed { bindings, failures }
    } else if !bindings.is_empty() {
        SchedulerEvent::Bindings { bindings }
    } else {
        return Ok(());
    };
    commit(graph, db, &[event], now).await
}

/// The status a request root reports while its tree waits in the
/// backlog: pending on the human lane, with no position yet.
fn backlogged_status(node: &stow_types::api::SubmissionNode) -> stow_types::api::RequestStatus {
    stow_types::api::RequestStatus {
        task_id: node.task_id.clone(),
        crate_name: node.crate_name.clone(),
        version: node.version.clone(),
        features_json: node.features_json.clone(),
        target: node.target.clone(),
        rustc_version: node.rustc_version.clone(),
        lane: stow_types::api::TaskLane::Human,
        status: stow_types::api::QueueTaskStatus::Pending,
        human_lane_position: None,
        preserve_lockfile: node.preserve_lockfile,
        blocked_by: None,
    }
}

/// `POST /requests/{id}/outcome`: merge the report's trees (their
/// `Submit` parts append first), then settle the record. `queued_before`
/// is probed on the pre-merge graph so a root's `was_queued` reads what
/// the report found.
///
/// # Errors
/// The record's own refusals (`UnknownRequest`,
/// `RequestAttemptSuperseded`), `QueueError::Sql` on a failed append.
pub(super) async fn request_outcome(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    settings: &SchedulerSettings,
    request_id: &str,
    report: &stow_types::api::RequestOutcomeReport,
    actor: Option<&str>,
    now: i64,
) -> Result<stow_types::api::CrateRequestStatus, QueueError> {
    let (queued_before, probe) =
        if let stow_types::api::RequestOutcome::Resolved { trees, roots } = &report.outcome {
            let queued_before: std::collections::BTreeSet<String> = roots
                .iter()
                .filter_map(|root| root.task_id.as_ref())
                .filter(|&task_id| graph.with(|graph| graph.has_task(task_id)))
                .cloned()
                .collect();
            let submitted = submit_trees(graph, db, settings, trees, actor, now).await?;
            // The post-enqueue probe the per-target invariant reads.
            let ids: Vec<String> = roots
                .iter()
                .filter_map(|root| root.task_id.clone())
                .collect();
            let mut probe = with_digests(graph, db, &RootsProbe { ids: &ids, now }).await?;
            // A root whose tree waits in the backlog is queued work the
            // graph does not hold yet: it reports as a pending
            // human-lane row with no position.
            for node in submitted
                .backlogged
                .iter()
                .flat_map(|&at| &trees[at].nodes)
                .filter(|node| ids.contains(&node.task_id))
            {
                probe
                    .statuses
                    .entry(node.task_id.clone())
                    .or_insert_with(|| backlogged_status(node));
            }
            (queued_before, probe)
        } else {
            Default::default()
        };
    let (status, event) = graph.with(|graph| {
        queue::apply_request_outcome(graph, request_id, report, &queued_before, &probe)
    })?;
    if let Some(event) = event {
        commit(graph, db, &[event], now).await?;
    }
    Ok(status)
}

/// `POST /requests` admission, before the resolve run dispatches:
/// dedup on the request id and the daily-budget probe, then the
/// `Admitted` event — the durable write — appended and applied.
///
/// # Errors
/// `HumanDailyBudgetExhausted` when the day has no room,
/// `QueueError::Sql` on a failed append.
pub(super) async fn admit_request(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    settings: &SchedulerSettings,
    admission: &stow_types::api::RequestAdmission,
    dispatched_at: i64,
    now: i64,
) -> Result<queue::RequestAdmissionStep, QueueError> {
    let (step, event) =
        graph.with(|graph| queue::admit_request(graph, admission, dispatched_at, settings, now))?;
    if let Some(event) = event {
        commit(graph, db, &[event], now).await?;
    }
    Ok(step)
}

/// A resolve dispatch that failed: flip the live attempt `failed`
/// naming the error, so a later re-request can retry.
///
/// # Errors
/// `QueueError::Sql` on a failed append.
pub(super) async fn fail_request_dispatch(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    request_id: &str,
    attempt: u32,
    error: &str,
    now: i64,
) -> Result<(), QueueError> {
    if let Some(event) =
        graph.with(|graph| queue::fail_request_dispatch(graph, request_id, attempt, error))
    {
        commit(graph, db, &[event], now).await?;
    }
    Ok(())
}

/// `POST /demand-feed/begin`: open or rotate the hour's staging attempt;
/// the `Begin` event appends before the ack.
///
/// # Errors
/// The feed's contract refusals (`QueueError::Invariant`), `QueueError::Sql`
/// on a failed append.
pub(super) async fn feed_begin(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    hour: &stow_types::api::DemandFeedHour,
    actor: &str,
    now_secs: i64,
) -> Result<stow_types::api::DemandFeedBeginReport, QueueError> {
    let (report, event) = graph.with(|graph| super::feed::feed_begin(graph, hour, now_secs))?;
    commit_as(graph, db, Some(actor), &[event], now_secs * 1_000).await?;
    Ok(report)
}

/// `POST /demand-feed/page`: stage one bounded page. A replayed page of
/// the same bytes appends nothing.
///
/// # Errors
/// The feed's contract refusals, `QueueError::Sql` on a failed append.
pub(super) async fn feed_page(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    request: &stow_types::api::DemandFeedPageRequest,
    actor: &str,
    now_secs: i64,
) -> Result<(), QueueError> {
    if let Some(event) = graph.with(|graph| super::feed::feed_page(graph, request, now_secs))? {
        commit_as(graph, db, Some(actor), &[event], now_secs * 1_000).await?;
    }
    Ok(())
}

/// `POST /demand-feed/complete`: freeze the hour once its manifest
/// verifies.
///
/// # Errors
/// The feed's contract refusals, `QueueError::Sql` on a failed append.
pub(super) async fn feed_complete(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    request: &stow_types::api::DemandFeedCompleteRequest,
    actor: &str,
    now_secs: i64,
) -> Result<(), QueueError> {
    let event = graph.with(|graph| super::feed::feed_complete(graph, request, now_secs))?;
    commit_as(graph, db, Some(actor), &[event], now_secs * 1_000).await
}

/// `POST /demand-feed/cleanup`: retire one bounded chunk of the hour's
/// dead pages.
///
/// # Errors
/// The feed's contract refusals, `QueueError::Sql` on a failed append.
pub(super) async fn feed_cleanup(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    hour: &stow_types::api::DemandFeedHour,
    actor: &str,
    now_secs: i64,
) -> Result<stow_types::api::DemandFeedCleanupReport, QueueError> {
    let (report, event) = graph.with(|graph| super::feed::feed_cleanup(graph, hour, now_secs))?;
    if let Some(event) = event {
        commit_as(graph, db, Some(actor), &[event], now_secs * 1_000).await?;
    }
    Ok(report)
}

/// `POST /demand-feed/deliver`: replay the next undelivered page into
/// the demand fold; returns the report and the wake plan to arm.
///
/// # Errors
/// The feed's contract refusals, `QueueError::Sql` on a failed append.
pub(super) async fn feed_deliver(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    hour: &stow_types::api::DemandFeedHour,
    settings: &SchedulerSettings,
    actor: &str,
    now_ms: i64,
) -> Result<(stow_types::api::DemandFeedDeliverReport, AlarmPlan), QueueError> {
    let (report, events, plan) = with_digests(
        graph,
        db,
        &FeedDelivery {
            hour,
            settings,
            now_ms,
        },
    )
    .await?;
    commit_as(graph, db, Some(actor), &events, now_ms).await?;
    Ok((report, plan))
}

/// `GET /tasks`: the queue listing, the task ids of its unnamed rows
/// minted from the digest rows of exactly the nodes listed.
///
/// # Errors
/// `QueueError::Invariant` on a node whose digest row is missing,
/// `QueueError::Sql` on a failed read.
pub(super) async fn list_tasks(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    selector: &QueueSelector,
    now: i64,
) -> Result<Vec<stow_types::api::QueueTask>, QueueError> {
    with_digests(graph, db, &ListTasks { selector, now }).await
}

/// `GET /admin/status`: the occupancy counts plus the in-flight rows,
/// whose task ids come from their digest rows.
///
/// # Errors
/// As [`list_tasks`].
pub(super) async fn admin_status(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    settings: &SchedulerSettings,
    now: i64,
) -> Result<stow_types::api::AdminStatus, QueueError> {
    with_digests(graph, db, &AdminStatus { now, settings }).await
}

/// `GET /requests/{id}`: the record's live status, its stored roots
/// re-probed against the queue.
///
/// # Errors
/// As [`list_tasks`].
pub(super) async fn request_status(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    request_id: &str,
    now: i64,
) -> Result<Option<stow_types::api::CrateRequestStatus>, QueueError> {
    with_digests(graph, db, &RequestStatus { request_id, now }).await
}

/// Forced-eviction invariants (stow#878): a Durable Object evicted at
/// any point of a dispatch pass wakes into the graph its store replays
/// to, and the next pass neither loses nor doubles a dispatch.
#[cfg(test)]
mod eviction_tests {
    use super::*;
    use crate::scheduler::drives::HOST_NOW_MS;
    use crate::scheduler::fixture::{self, FixtureShape};
    use crate::scheduler::graph::GraphCell;
    use crate::scheduler::test_db;

    const SHAPE: FixtureShape = fixture::GATE;

    /// The production dispatch cap: the fixture holds 30 in flight, so
    /// 15 slots are free.
    fn settings() -> SchedulerSettings {
        SchedulerSettings {
            dispatch: queue::Dispatch::Limited(std::num::NonZeroU32::new(45).expect("45")),
            ..SchedulerSettings::default()
        }
    }

    fn ids(claims: &[Claimed]) -> Vec<(String, u64)> {
        let mut ids: Vec<_> = claims
            .iter()
            .map(|claim| (claim.task_id.clone(), claim.generation))
            .collect();
        ids.sort();
        ids
    }

    /// What a woken Durable Object holds: the store replayed.
    async fn wake(db: &DurableDb) -> GraphCell {
        let (graph, _) = store::restore(db, u64::MAX).await.expect("load");
        let cell = GraphCell::default();
        cell.install(graph);
        cell
    }

    async fn seeded() -> (DurableDb, GraphCell) {
        let db = test_db::memory_db().await.expect("memory db");
        let cell = GraphCell::default();
        fixture::seed(
            &db,
            &cell,
            SHAPE,
            &crate::scheduler::queue::SchedulerSettings::default(),
            HOST_NOW_MS,
        )
        .await
        .expect("seed");
        (db, cell)
    }

    /// Mint every live state slot's task id from its stored row and
    /// check it is the id of the node holding the slot; returns how many
    /// slots it checked.
    async fn verify_rows(db: &DurableDb, cell: LoadedGraph<'_>) -> usize {
        let slots: Vec<u32> = cell.with(|graph| graph.slots_by_key().into_values().collect());
        let mut digests = store::read_digests(db, &slots).await.expect("rows");
        let checked = cell
            .with(|graph| graph.verify_digest_rows(&mut digests))
            .expect("every live slot's row mints its node's id");
        assert_eq!(checked, slots.len());
        checked
    }

    fn local_only_tree(with_excluded_input: bool) -> (SubmissionTree, String, String) {
        use stow_types::identity::{CrateName, CrateVersion};
        let (fixture, request) = crate::scheduler::drives::script_pair().unwrap();
        let mut root = request.replacement.unwrap();
        root.crate_name = CrateName::parse("tera").unwrap();
        root.version = CrateVersion::new(semver::Version::new(1, 20, 1));
        root.host_side = false;
        let deps = &mut root.dependency_subgraph.nodes;
        deps[1].deps.clear();
        if with_excluded_input {
            deps[1].crate_name = CrateName::parse("libnghttp2-sys").unwrap();
            deps[1].version = CrateVersion::new(semver::Version::parse("0.1.13+1.68.1").unwrap());
        }
        deps[0].crate_name = CrateName::parse("slug").unwrap();
        deps[0].version = CrateVersion::new(semver::Version::new(0, 1, 6));
        let original = root.task_id().unwrap();
        let tree = SubmissionTree::from_enqueue_requests(fixture.source, &[root]).unwrap();
        let cdylib = tree
            .nodes
            .iter()
            .find(|n| n.crate_name.as_str() == "slug")
            .unwrap()
            .task_id
            .clone();
        (tree, original, cdylib)
    }

    #[tokio::test]
    async fn retry_missing_replays_once_and_preserves_rank_and_dependency_gates() {
        check_completion_reopened(false).await;
    }

    #[tokio::test]
    async fn retired_local_evidence_replays_once_and_preserves_rank_and_dependency_gates() {
        check_completion_reopened(true).await;
    }

    async fn retire_completed_evidence(
        cell: LoadedGraph<'_>,
        db: &DurableDb,
        tree: &SubmissionTree,
        task_id: &str,
        now: i64,
    ) -> GraphCell {
        let leaf = tree
            .nodes
            .iter()
            .find(|node| node.task_id == task_id)
            .unwrap();
        let evidence = crate::scheduler::graph::tests::generated_leaf_conflict(leaf);
        let report = |base_generation, added, retired| stow_types::api::PublishedSlice {
            target: leaf.target.clone(),
            rustc_version: leaf.rustc_version.clone(),
            base_generation,
            generation: base_generation.unwrap_or(0) + 1,
            part: 0,
            parts: 1,
            added,
            retired,
        };
        let full = report(None, vec![evidence.clone()], Vec::new());
        slice_reports(cell, db, vec![full], None, now)
            .await
            .unwrap();
        snapshot(cell, db, now).await.unwrap();
        let restored = wake(db).await;
        let cold = restored.loaded().unwrap();
        let delta = report(Some(1), Vec::new(), vec![evidence]);
        slice_reports(cold, db, vec![delta.clone()], None, now + 1)
            .await
            .unwrap();
        assert!(matches!(
            slice_reports(cold, db, vec![delta], None, now + 1).await,
            Err(QueueError::SliceReportConflict(_))
        ));
        restored
    }

    async fn retry_completed_missing(
        cell: LoadedGraph<'_>,
        db: &DurableDb,
        exact: &QueueSelector,
        now: i64,
    ) {
        let retry = async |selector: &QueueSelector| {
            mutate(cell, db, MutationKind::Retry, selector, Some("ops"), now).await
        };
        assert_eq!(retry(exact).await.unwrap(), 0);
        let mut selector = exact.clone();
        selector.completed_run = std::num::NonZeroU64::new(41);
        assert_eq!(retry(&selector).await.unwrap(), 0);
        selector.completed_run = std::num::NonZeroU64::new(42);
        let mut broad = selector.clone();
        broad.task_ids.push(exact.task_ids[0].clone());
        assert!(retry(&broad).await.is_err());
        broad.task_ids.clear();
        assert!(retry(&broad).await.is_err());
        assert!(
            mutate(cell, db, MutationKind::Cancel, &selector, None, now)
                .await
                .is_err()
        );
        assert_eq!(retry(&selector).await.unwrap(), 1);
        assert_eq!(retry(&selector).await.unwrap(), 0);
    }

    async fn check_completion_reopened(retire_evidence: bool) {
        use stow_types::api::QueueTaskStatus;
        let db = test_db::memory_db().await.unwrap();
        let owner = wake(&db).await;
        let cell = owner.loaded().unwrap();
        let (fixture, request) = crate::scheduler::drives::script_pair().unwrap();
        let tree =
            SubmissionTree::from_enqueue_requests(fixture.source, &[request.replacement.unwrap()])
                .unwrap();
        commit_trees(cell, &db, std::slice::from_ref(&tree), None, HOST_NOW_MS)
            .await
            .unwrap();
        let now = HOST_NOW_MS + 10_000;
        let claims = claim_pass(cell, &db, &settings(), now, 2).await.unwrap();
        let [claim] = claims.as_slice() else {
            panic!("only the leaf can run")
        };
        let task_id = claim.task_id.clone();
        let binding = stow_types::api::DispatchBinding {
            task_id: task_id.clone(),
            generation: claim.generation,
            run_id: "42".into(),
        };
        settle_dispatch(cell, &db, vec![binding], Vec::new(), now + 1)
            .await
            .unwrap();
        let done = stow_types::api::WorkflowRunComplete {
            task_id: task_id.clone(),
            success: true,
            error: None,
            cancelled: false,
            github_run_id: "42".into(),
            github_run_attempt: 1,
            source_failure: None,
            generation: Some(claim.generation),
        };
        complete_run(cell, &db, &done, now + 2).await.unwrap();
        let exact = QueueSelector {
            task_ids: vec![task_id.clone()],
            ..Default::default()
        };
        let before = list_tasks(cell, &db, &exact, now + 3)
            .await
            .unwrap()
            .remove(0);
        assert_eq!(before.status, QueueTaskStatus::Completed);
        let restored;
        let cell = if retire_evidence {
            restored = retire_completed_evidence(cell, &db, &tree, &task_id, now + 3).await;
            restored.loaded().unwrap()
        } else {
            retry_completed_missing(cell, &db, &exact, now + 4).await;
            cell
        };
        let replay = wake(&db).await;
        for graph in [cell, replay.loaded().unwrap()] {
            let after = list_tasks(graph, &db, &exact, now + 5)
                .await
                .unwrap()
                .remove(0);
            assert_eq!(after.status, QueueTaskStatus::Pending);
            assert_eq!(after.github_run_id, None);
            assert_eq!(before.first_requested_at, after.first_requested_at);
            assert_eq!(before.value, after.value);
            assert_eq!(before.lane, after.lane);
            assert_eq!(before.demand, after.demand);
            assert_eq!(before.dispatch_attempts, after.dispatch_attempts);
        }
        let next = claim_pass(replay.loaded().unwrap(), &db, &settings(), now + 120_000, 2)
            .await
            .unwrap();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].task_id, task_id);
        assert!(next[0].generation > claim.generation);
    }

    #[tokio::test]
    async fn divergent_generated_inputs_block_only_their_consumers_after_replay() {
        use stow_types::api::QueueTaskStatus;
        use stow_types::identity::{CrateName, CrateVersion, FeaturesJson};
        let db = test_db::memory_db().await.unwrap();
        let owner = wake(&db).await;
        let graph = owner.loaded().unwrap();
        let (fixture, request) = crate::scheduler::drives::script_pair().unwrap();
        let mut root = request.replacement.unwrap();
        root.host_side = false;
        root.dependency_subgraph.nodes[1].deps.clear();
        let node = &mut root.dependency_subgraph.nodes[0];
        node.crate_name = CrateName::parse("libnghttp2-sys").unwrap();
        node.version = CrateVersion::new(semver::Version::parse("0.1.13+1.68.1").unwrap());
        node.features_json = FeaturesJson::default();
        let tree = SubmissionTree::from_enqueue_requests(fixture.source, &[root]).unwrap();
        let leaf = tree
            .nodes
            .iter()
            .find(|n| n.crate_name.as_str() == "libnghttp2-sys")
            .unwrap();
        let evidence = crate::scheduler::graph::tests::generated_leaf_conflict(leaf);
        let report = |base_generation, added, retired| SchedulerEvent::SliceReport {
            target: leaf.target.clone(),
            rustc_version: leaf.rustc_version.clone(),
            base_generation,
            generation: base_generation.unwrap_or(0) + 1,
            part: 0,
            parts: 1,
            added,
            retired,
        };
        let selector = QueueSelector {
            task_ids: tree.nodes.iter().map(|n| n.task_id.clone()).collect(),
            ..Default::default()
        };
        commit_trees(
            graph,
            &db,
            std::slice::from_ref(&tree),
            Some("ops"),
            HOST_NOW_MS,
        )
        .await
        .unwrap();
        commit(
            graph,
            &db,
            &[report(None, vec![evidence.clone()], Vec::new())],
            HOST_NOW_MS,
        )
        .await
        .unwrap();
        let now = HOST_NOW_MS + 10_000;
        let claims = claim_pass(graph, &db, &settings(), now, u32::MAX)
            .await
            .unwrap();
        assert_eq!(claims.len(), 1);
        assert!(claims[0].task_id.starts_with("libc-"));
        let replay = wake(&db).await;
        for cell in [graph, replay.loaded().unwrap()] {
            let rows = list_tasks(cell, &db, &selector, now).await.unwrap();
            assert_eq!(rows.len(), 3);
            let row = |name: &str| rows.iter().find(|r| r.crate_name.as_str() == name).unwrap();
            assert_eq!(row("libc").status, QueueTaskStatus::Dispatched);
            assert_eq!(row("libnghttp2-sys").status, QueueTaskStatus::Pending);
            assert_eq!(row("libnghttp2-sys").error, "");
            assert_eq!(row("cc").status, QueueTaskStatus::Pending);
        }
        let cell = replay.loaded().unwrap();
        commit(
            cell,
            &db,
            &[report(Some(1), Vec::new(), vec![evidence])],
            now,
        )
        .await
        .unwrap();
        let restored = wake(&db).await;
        let claims = claim_pass(
            restored.loaded().unwrap(),
            &db,
            &settings(),
            now + 1,
            u32::MAX,
        )
        .await
        .unwrap();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].task_id, leaf.task_id);
    }

    #[tokio::test]
    async fn recorded_script_split_replays_children_unchanged() {
        check_script_split(false).await;
    }

    #[tokio::test]
    async fn recorded_input_retirement_replays_children_unchanged() {
        check_script_split(true).await;
    }

    async fn check_script_split(with_excluded_input: bool) {
        let (db, owner) = seeded().await;
        let graph = owner.loaded().unwrap();
        let (tree, original, cdylib) = local_only_tree(with_excluded_input);
        let selector = QueueSelector {
            task_ids: tree.nodes.iter().map(|n| n.task_id.clone()).collect(),
            ..Default::default()
        };
        commit_trees(graph, &db, &[tree], Some("ops"), HOST_NOW_MS)
            .await
            .unwrap();
        let initial = list_tasks(graph, &db, &selector, HOST_NOW_MS)
            .await
            .unwrap();
        assert_eq!(initial.len(), 3);
        let request = serde_json::json!({
            "task_id": original,
            "split": {"inputs": [cdylib], "retained": []}
        });
        assert!(serde_json::from_value::<stow_types::api::ScriptMigration>(request).is_err());

        // Only replay can encounter these events now. Exercise both log
        // shapes with a real graph and verify the surviving digest rows.
        let event = if with_excluded_input {
            SchedulerEvent::ScriptInputsRetired {
                original: original.clone(),
                inputs: std::collections::BTreeSet::from([cdylib]),
            }
        } else {
            SchedulerEvent::ScriptSplit {
                original: original.clone(),
                cdylib,
            }
        };
        commit_as(graph, &db, Some("ops"), &[event], HOST_NOW_MS)
            .await
            .unwrap();
        let expected: Vec<_> = initial
            .into_iter()
            .filter(|row| row.task_id != original)
            .collect();
        let restored = wake(&db).await;
        for live in [graph, restored.loaded().unwrap()] {
            assert_eq!(
                list_tasks(live, &db, &selector, HOST_NOW_MS).await.unwrap(),
                expected
            );
            verify_rows(&db, live).await;
        }
    }

    fn script_outputs(
        next: &stow_types::api::EnqueueRequest,
    ) -> Vec<stow_types::api::PublishedSliceRow> {
        use stow_types::api::PublishedSliceRow;
        use stow_types::public_cache::{UnitInvocation, required_unit_shapes};
        let resolved = next.resolved_dependency_graph().unwrap();
        let mut rows = Vec::new();
        for (at, node) in resolved.nodes().iter().enumerate() {
            let key = &node.identity;
            for unit_shape in required_unit_shapes(
                key.host_side,
                UnitInvocation::Native,
                node.explicit_spelling,
            ) {
                rows.push(PublishedSliceRow {
                    local_build: None,
                    crate_name: key.crate_name.clone(),
                    version: key.version.clone(),
                    features_json: key.features_json.clone(),
                    node_profile: key.profile.clone(),
                    unit_shape,
                    dependency_identity: resolved.dependency_identity(at).unwrap().clone(),
                });
            }
        }
        rows
    }

    fn script_report(
        graph: LoadedGraph<'_>,
        next: &stow_types::api::EnqueueRequest,
        added: Vec<stow_types::api::PublishedSliceRow>,
        retired: Vec<stow_types::api::PublishedSliceRow>,
    ) -> SchedulerEvent {
        let live =
            graph.with(|g| g.slice_generation(next.target.as_str(), next.rustc_version.as_str()));
        SchedulerEvent::SliceReport {
            target: next.target.clone(),
            rustc_version: next.rustc_version.clone(),
            base_generation: live,
            generation: live.unwrap_or(0) + 1,
            part: 0,
            parts: 1,
            added,
            retired,
        }
    }

    fn script_consumer(next: &stow_types::api::EnqueueRequest) -> stow_types::api::EnqueueRequest {
        use stow_types::api::SubgraphNode;
        use stow_types::identity::CrateName;
        use stow_types::public_cache::ExplicitSpelling;

        let mut parent = next.clone();
        let deps = &mut parent.dependency_subgraph;
        let slot = u32::try_from(deps.nodes.len()).unwrap();
        deps.nodes.push(SubgraphNode {
            crate_name: next.crate_name.clone(),
            version: next.version.clone(),
            features_json: next.features_json.clone(),
            host_side: next.host_side,
            profile: next.profile.clone(),
            keys_apart: next.explicit_spelling == ExplicitSpelling::KeysApart,
            deps: deps.root_deps.clone(),
        });
        deps.root_deps.push(slot);
        parent.crate_name = CrateName::parse("libz-sys").unwrap();
        parent
    }

    #[tokio::test]
    async fn script_transfer_restores_a_withdrawn_replacement_held_by_a_consumer() {
        use crate::scheduler::drives::script_pair;
        let db = test_db::memory_db().await.unwrap();
        let owner = wake(&db).await;
        let graph = owner.loaded().unwrap();
        let (tree, request) = script_pair().unwrap();
        let next = request.replacement.as_ref().unwrap();
        let replacement = next.task_id().unwrap();
        let old_host = tree
            .nodes
            .iter()
            .find(|node| node.host_side && node.task_id != request.task_id)
            .unwrap()
            .task_id
            .clone();
        let parent = script_consumer(next);
        let parent_id = parent.task_id().unwrap();
        let consumer = SubmissionTree::from_enqueue_requests(tree.source, &[parent]).unwrap();
        let select = QueueSelector {
            task_ids: vec![
                request.task_id.clone(),
                replacement.clone(),
                parent_id.clone(),
            ],
            ..Default::default()
        };
        commit_trees(graph, &db, &[tree, consumer], Some("ops"), HOST_NOW_MS)
            .await
            .unwrap();
        let rows = script_outputs(next);
        let missing = rows
            .iter()
            .find(|row| row.crate_name == next.crate_name)
            .unwrap()
            .clone();
        let publish = script_report(graph, next, rows, Vec::new());
        commit(graph, &db, &[publish], HOST_NOW_MS).await.unwrap();
        let now = HOST_NOW_MS + 1000;
        let before = list_tasks(graph, &db, &select, now).await.unwrap();
        assert_eq!(before.len(), 2);
        let old = before
            .iter()
            .find(|row| row.task_id == request.task_id)
            .unwrap();
        let config = settings();
        let migrate = || migrate_script(graph, &db, &config, script_pair().unwrap().1, "ops", now);
        assert!(migrate().await.unwrap().accepted.is_none());
        assert_eq!(list_tasks(graph, &db, &select, now).await.unwrap(), before);

        let withdraw = script_report(graph, next, Vec::new(), vec![missing.clone()]);
        commit(graph, &db, &[withdraw], now).await.unwrap();
        assert_eq!(
            migrate().await.unwrap().accepted.as_ref(),
            Some(&replacement)
        );
        let replay = wake(&db).await;
        for live in [graph, replay.loaded().unwrap()] {
            let rows = list_tasks(live, &db, &select, now).await.unwrap();
            assert_eq!(rows.len(), 2);
            assert!(rows.iter().any(|row| row.task_id == parent_id));
            let new = rows.iter().find(|row| row.task_id == replacement).unwrap();
            assert_eq!(new.first_requested_at, old.first_requested_at);
            assert_eq!(new.value, old.value);
            assert_eq!(new.lane, old.lane);
            assert_eq!(new.demand, old.demand);
            verify_rows(&db, live).await;
        }
        let live = replay.loaded().unwrap();
        let claims = claim_pass(live, &db, &config, now, u32::MAX).await.unwrap();
        // The old host dependency keeps its own queue slot. The consumer
        // must wait for the missing output, even after a cold reload.
        assert_eq!(claims.len(), 2, "{claims:?}");
        assert!(claims.iter().any(|c| c.task_id == old_host), "{claims:?}");
        assert!(
            claims.iter().any(|c| c.task_id == replacement),
            "{claims:?}"
        );
        let repair = script_report(live, next, vec![missing], Vec::new());
        commit(live, &db, &[repair], now).await.unwrap();
        let claims = claim_pass(live, &db, &config, now + 1, u32::MAX)
            .await
            .unwrap();
        assert_eq!(claims.len(), 1, "{claims:?}");
        assert_eq!(claims[0].task_id, parent_id);
    }

    #[tokio::test]
    async fn published_script_handoff_checks_every_shape_and_replays_only_retirement() {
        use crate::scheduler::drives::script_pair;
        use stow_types::api::PublishedScript;
        let (db, owner) = seeded().await;
        let graph = owner.loaded().unwrap();
        let (tree, request) = script_pair().unwrap();
        let next = request.replacement.unwrap();
        let original = request.task_id;
        let id = next.task_id().unwrap();
        let selector = QueueSelector {
            task_ids: vec![original.clone(), id.clone()],
            ..Default::default()
        };
        commit_trees(graph, &db, &[tree], Some("ops"), HOST_NOW_MS)
            .await
            .unwrap();
        let config = settings();
        let migrate = |generation, claim| {
            let (_, mut req) = script_pair().unwrap();
            req.published = Some(PublishedScript {
                first_requested: HOST_NOW_MS,
                claim_generation: claim,
                slices: std::collections::BTreeMap::from([(next.target.to_string(), generation)]),
            });
            migrate_script(graph, &db, &config, req, "ops", HOST_NOW_MS)
        };
        let mut rows = script_outputs(&next);
        let report = |added| script_report(graph, &next, added, Vec::new());
        let generation = || {
            graph.with(|g| {
                g.slice_generation(next.target.as_str(), next.rustc_version.as_str())
                    .unwrap()
            })
        };
        let missing = rows.pop().unwrap();
        commit(graph, &db, &[report(rows)], HOST_NOW_MS)
            .await
            .unwrap();
        let partial = generation();
        assert!(migrate(partial, 0).await.unwrap().retired.is_none());
        super::attribution_tests::manual(&db, graph, crate::freeze::FreezeAction::Freeze, "ops")
            .await;
        assert!(migrate(partial, 0).await.unwrap().retired.is_none());
        commit(graph, &db, &[report(vec![missing])], HOST_NOW_MS)
            .await
            .unwrap();
        assert!(migrate(partial, 0).await.unwrap().retired.is_none());
        assert!(migrate(generation(), 1).await.unwrap().retired.is_none());
        let result = migrate(generation(), 0).await.unwrap();
        assert_eq!(result.retired, Some(original));
        assert_eq!(result.accepted, Some(id));
        assert!(migrate(generation(), 0).await.unwrap().retired.is_none());
        let restored = wake(&db).await;
        for live in [graph, restored.loaded().unwrap()] {
            assert_eq!(
                list_tasks(live, &db, &selector, HOST_NOW_MS).await.unwrap(),
                [] as [stow_types::api::QueueTask; 0]
            );
            verify_rows(&db, live).await;
        }
    }

    async fn exhaust_build(graph: LoadedGraph<'_>, db: &DurableDb, id: &str, start: i64) {
        use stow_types::api::{DispatchBinding, DispatchClaim};
        for attempt in 1..=queue::MAX_BUILD_ATTEMPTS {
            let now = start + i64::from(attempt) * 1000;
            let generation = u64::try_from(now).unwrap();
            let run_id = generation.to_string();
            let claim = DispatchClaim {
                task_id: id.to_owned(),
                generation,
                attempt,
            };
            let binding = DispatchBinding {
                task_id: id.to_owned(),
                generation,
                run_id: run_id.clone(),
            };
            let events = [
                SchedulerEvent::Claims {
                    claims: vec![claim],
                },
                SchedulerEvent::Bindings {
                    bindings: vec![binding],
                },
                SchedulerEvent::RunFinished {
                    run_id,
                    task_id: id.to_owned(),
                    success: false,
                    cancelled: false,
                    source_failure: None,
                    error: Some(format!("failed run {generation}")),
                    generation: Some(generation),
                },
            ];
            commit(graph, db, &events, now).await.unwrap();
        }
    }

    #[tokio::test]
    async fn script_migration_retains_the_later_exhausted_run_across_evictions() {
        check_exhausted_handoff(stow_types::api::SubmissionSource::CacheMiss, true).await;
    }

    #[tokio::test]
    async fn untouched_script_requests_share_later_attempts_across_evictions() {
        use stow_types::api::SubmissionSource;
        for source in [SubmissionSource::Preheat, SubmissionSource::CacheMiss] {
            check_exhausted_handoff(source, false).await;
        }
    }

    async fn check_exhausted_handoff(source: stow_types::api::SubmissionSource, both_failed: bool) {
        use crate::scheduler::drives::script_pair;
        use stow_types::api::{QueueTaskStatus, SubmissionSource};
        let (db, owner) = seeded().await;
        let graph = owner.loaded().unwrap();
        let (mut tree, request) = script_pair().unwrap();
        tree.source = source;
        let next = request.replacement.as_ref().unwrap();
        let id = next.task_id().unwrap();
        let destination = if both_failed {
            SubmissionSource::HumanRequest
        } else {
            SubmissionSource::Operations {
                priority: queue::source_priority(source),
            }
        };
        let replacement =
            SubmissionTree::from_enqueue_requests(destination, std::slice::from_ref(next)).unwrap();
        let selector = QueueSelector {
            task_ids: tree
                .nodes
                .iter()
                .chain(&replacement.nodes)
                .map(|n| n.task_id.clone())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let later = HOST_NOW_MS + 60_000;
        let now = later + 60_000;
        commit_trees(graph, &db, &[tree], None, HOST_NOW_MS)
            .await
            .unwrap();
        if both_failed {
            exhaust_build(graph, &db, &request.task_id, HOST_NOW_MS).await;
        }
        commit_trees(graph, &db, &[replacement], None, later)
            .await
            .unwrap();
        exhaust_build(graph, &db, &id, later).await;
        let restored = wake(&db).await;
        let live = restored.loaded().unwrap();
        let count = verify_rows(&db, live).await;
        let mut rows = list_tasks(live, &db, &selector, now).await.unwrap();
        assert_eq!(rows.len(), selector.task_ids.len());
        let old = rows.remove(
            rows.iter()
                .position(|t| t.task_id == request.task_id)
                .unwrap(),
        );
        let new = rows.iter_mut().find(|t| t.task_id == id).unwrap();
        if !both_failed {
            assert_eq!(old.status, QueueTaskStatus::Pending);
            assert_eq!(old.dispatch_attempts, 0);
            assert!(old.github_run_id.is_none());
        }
        for row in std::iter::once(&*new).chain(both_failed.then_some(&old)) {
            assert_eq!(row.status, QueueTaskStatus::Failed);
            assert_eq!(row.attempt, queue::MAX_BUILD_ATTEMPTS + 1);
            assert_eq!(row.dispatch_attempts, queue::MAX_BUILD_ATTEMPTS);
            assert!(row.github_run_id.is_some());
        }
        assert_ne!(old.github_run_id, new.github_run_id);
        assert_ne!(old.error, new.error);
        new.first_requested_at = old.first_requested_at;
        new.created_at = old.created_at;
        new.demand += old.demand;
        let report = migrate_script(live, &db, &settings(), request, "ops", now)
            .await
            .unwrap();
        assert_eq!(report.accepted.as_ref(), Some(&id));
        let after = wake(&db).await;
        rows.sort_by(|a, b| a.task_id.cmp(&b.task_id));
        for cell in [live, after.loaded().unwrap()] {
            let mut actual = list_tasks(cell, &db, &selector, now).await.unwrap();
            actual.sort_by(|a, b| a.task_id.cmp(&b.task_id));
            assert_eq!(actual, rows);
            assert_eq!(verify_rows(&db, cell).await, count - 1);
        }
    }

    #[tokio::test]
    async fn script_migration_keeps_rank_and_replays_once() {
        use crate::scheduler::drives::script_pair;
        use stow_types::api::ScriptMigration;
        let (db, owner) = seeded().await;
        let graph = owner.loaded().unwrap();
        let (tree, request) = script_pair().unwrap();
        let next = request.replacement.as_ref().unwrap().task_id().unwrap();
        let original = request.task_id.clone();
        let selector = QueueSelector {
            task_ids: vec![original.clone(), next.clone()],
            ..Default::default()
        };
        commit_trees(graph, &db, &[tree], Some("ops"), HOST_NOW_MS)
            .await
            .unwrap();
        let before = list_tasks(graph, &db, &selector, HOST_NOW_MS)
            .await
            .unwrap();
        let [old] = before.as_slice() else {
            panic!("expected one original")
        };
        assert_eq!(old.value, "7");
        let later = HOST_NOW_MS + 60_000;
        let read = ScriptMigration {
            published: None,
            task_id: original.clone(),
            replacement: None,
        };
        let preview = migrate_script(graph, &db, &settings(), read, "ops", later)
            .await
            .unwrap();
        assert_eq!(preview.root.unwrap().task.task_id, original);
        let outcome = migrate_script(graph, &db, &settings(), request, "ops", later)
            .await
            .unwrap();
        assert_eq!(outcome.accepted.as_ref(), Some(&next));
        let (_, again) = script_pair().unwrap();
        assert!(
            migrate_script(graph, &db, &settings(), again, "ops", later)
                .await
                .unwrap()
                .accepted
                .is_none()
        );
        let restored = wake(&db).await;
        for live in [graph, restored.loaded().unwrap()] {
            let after = list_tasks(live, &db, &selector, later).await.unwrap();
            let [new] = after.as_slice() else {
                panic!("expected one replacement")
            };
            assert_eq!(new.task_id, next);
            assert_eq!(new.first_requested_at, old.first_requested_at);
            assert_eq!(new.value, old.value);
            assert_eq!(new.lane, old.lane);
            verify_rows(&db, live).await;
        }
    }

    #[tokio::test]
    async fn script_migration_refuses_a_full_queue_and_retained_or_cancelled_roots() {
        use crate::scheduler::drives::script_pair;
        use stow_types::api::ScriptMigration;
        let (db, owner) = seeded().await;
        let graph = owner.loaded().unwrap();
        let (tree, request) = script_pair().unwrap();
        let original = request.task_id.clone();
        let child = tree
            .nodes
            .iter()
            .find(|n| n.host_side && n.task_id != original)
            .unwrap()
            .task_id
            .clone();
        commit_trees(graph, &db, &[tree], Some("ops"), HOST_NOW_MS)
            .await
            .unwrap();
        let count = verify_rows(&db, graph).await;
        let full = SchedulerSettings {
            memory_line_bytes: 0,
            small_memory_line_bytes: 0,
            ..settings()
        };
        let migrate =
            |request, settings| migrate_script(graph, &db, settings, request, "ops", HOST_NOW_MS);
        let child_report = migrate(
            ScriptMigration {
                published: None,
                task_id: child,
                replacement: None,
            },
            &full,
        )
        .await
        .unwrap();
        assert!(child_report.root.is_none());
        assert_eq!(child_report.consumers, std::slice::from_ref(&original));
        assert!(migrate(request, &full).await.unwrap().accepted.is_none());
        assert_eq!(verify_rows(&db, graph).await, count);
        let selector = QueueSelector {
            task_ids: vec![original],
            ..Default::default()
        };
        assert_eq!(
            mutate(
                graph,
                &db,
                MutationKind::Cancel,
                &selector,
                Some("ops"),
                HOST_NOW_MS
            )
            .await
            .unwrap(),
            1
        );
        let (_, again) = script_pair().unwrap();
        let normal = settings();
        assert!(migrate(again, &normal).await.unwrap().accepted.is_none());
        assert_eq!(
            verify_rows(&db, wake(&db).await.loaded().unwrap()).await,
            count
        );
    }

    #[tokio::test]
    async fn script_migration_merges_pending_requests_without_restarting_the_wait() {
        use crate::scheduler::drives::script_pair;
        use stow_types::api::SubmissionSource;
        let (db, owner) = seeded().await;
        let graph = owner.loaded().unwrap();
        let (mut tree, request) = script_pair().unwrap();
        tree.source = SubmissionSource::CacheMiss;
        let replacement = SubmissionTree::from_enqueue_requests(
            SubmissionSource::Operations { priority: 500 },
            std::slice::from_ref(request.replacement.as_ref().unwrap()),
        )
        .unwrap();
        let next = request.replacement.as_ref().unwrap().task_id().unwrap();
        let selector = QueueSelector {
            task_ids: vec![request.task_id.clone(), next.clone()],
            ..Default::default()
        };
        commit_trees(graph, &db, &[tree], None, HOST_NOW_MS)
            .await
            .unwrap();
        let old = list_tasks(graph, &db, &selector, HOST_NOW_MS)
            .await
            .unwrap()
            .remove(0);
        let later = HOST_NOW_MS + 60_000;
        commit_trees(graph, &db, &[replacement], Some("ops"), later)
            .await
            .unwrap();
        let report = migrate_script(graph, &db, &settings(), request, "ops", later)
            .await
            .unwrap();
        assert_eq!(report.accepted, Some(next));
        let restored = wake(&db).await;
        let after = list_tasks(restored.loaded().unwrap(), &db, &selector, later)
            .await
            .unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].first_requested_at, old.first_requested_at);
        assert_eq!(after[0].lane, old.lane);
        assert_eq!(after[0].value, "500");
    }

    /// Slots free up as nodes publish and the next merge reuses the
    /// lowest of them, an eviction replays the same allocation, and
    /// through all of it every live slot's row mints its own node's id.
    #[tokio::test]
    async fn digest_rows_follow_their_slots_through_reuse_and_eviction() {
        let (db, owner) = seeded().await;
        let live = owner.loaded().expect("seeded");
        let base = SHAPE.queue_rows;
        let fresh = |lo: u32| {
            let tree = fixture::fresh_tree(base + lo, base + lo + 299);
            std::slice::from_ref(&tree).to_vec()
        };
        let publish = |lo: u32, hi: u32| {
            move |cell: LoadedGraph<'_>| cell.with(|graph| fixture::slice_reports(graph, lo, hi))
        };
        assert!(verify_rows(&db, live).await > 0);
        // Fresh nodes, a partly covered block among them.
        commit_trees(live, &db, &fresh(1), None, HOST_NOW_MS)
            .await
            .expect("first wave");
        verify_rows(&db, live).await;
        // Publishing frees slots; the next wave reuses the lowest.
        let events = publish(1, 40)(live);
        commit(live, &db, &events, HOST_NOW_MS)
            .await
            .expect("publish");
        let before = live.with(|graph| graph.slots_by_key().len());
        commit_trees(live, &db, &fresh(301), None, HOST_NOW_MS)
            .await
            .expect("reusing wave");
        let after = live.with(|graph| graph.slots_by_key().len());
        assert_eq!(after, before + 300, "the wave added 300 live slots");
        verify_rows(&db, live).await;
        // Evict mid-stream: the woken graph holds the same slot for
        // every node, and the rows describe it.
        let woken_owner = wake(&db).await;
        let woken = woken_owner.loaded().expect("woken");
        assert_eq!(
            live.with(|graph| graph.slots_by_key()),
            woken.with(|graph| graph.slots_by_key()),
            "replay allocates the slots the live graph did"
        );
        verify_rows(&db, woken).await;
        // The woken graph carries on: more frees, more reuse.
        let events = publish(41, 80)(woken);
        commit(woken, &db, &events, HOST_NOW_MS)
            .await
            .expect("publish on the woken graph");
        commit_trees(woken, &db, &fresh(601), None, HOST_NOW_MS)
            .await
            .expect("wave on the woken graph");
        verify_rows(&db, woken).await;
        let second = wake(&db).await;
        assert_eq!(
            woken.with(|graph| graph.slots_by_key()),
            second
                .loaded()
                .expect("woken")
                .with(|graph| graph.slots_by_key()),
            "a second eviction agrees too"
        );
        verify_rows(&db, second.loaded().expect("woken")).await;
    }

    /// The ids among `ids` the index reports published, answered the way
    /// a route does: the graph names its needs, the table is read, the
    /// graph answers from the overlay and the rows read.
    async fn answers(
        db: &DurableDb,
        cell: LoadedGraph<'_>,
        ids: &[String],
    ) -> std::collections::BTreeSet<String> {
        let mut needs = PublishedNeeds::default();
        cell.with(|graph| graph.published_of_with(ids, &mut needs))
            .expect("needs");
        let mut base = store::read_published(db, &needs).await.expect("read");
        cell.with(|graph| graph.published_of_with(ids, &mut base))
            .expect("answers")
    }

    /// Rows of the `published` table holding a live mask.
    async fn table_rows(db: &DurableDb) -> i64 {
        db.query("SELECT count(*) FROM published WHERE mask <> 0")
            .fetch_scalar()
            .await
            .expect("count")
    }

    /// Node ids of the published block the slice-report tests use: past
    /// every node the seed or any tree here merges, so no graph node
    /// shadows a row.
    fn block(lo: u32, hi: u32) -> Vec<String> {
        (lo..=hi)
            .map(|n| stow_types::fixture::fixture_task_id(u64::from(n)))
            .collect()
    }

    /// A slice report followed by an eviction before any snapshot: the
    /// woken graph replays the report into its overlay and answers the
    /// masks and holds the queue the live graph does.
    #[tokio::test]
    async fn a_slice_report_replays_into_the_overlay_before_any_snapshot() {
        let (db, owner) = seeded().await;
        let live = owner.loaded().expect("seeded");
        let (lo, hi) = (SHAPE.queue_rows + 3000, SHAPE.queue_rows + 3039);
        let events = live.with(|graph| fixture::slice_reports(graph, lo, hi));
        commit(live, &db, &events, HOST_NOW_MS)
            .await
            .expect("report");
        let ids = block(lo - 20, hi + 20);
        let expected = block(lo, hi).into_iter().collect();
        assert_eq!(answers(&db, live, &ids).await, expected);
        assert!(live.with(|graph| graph.published_overlay_len()) > 0);
        let woken_owner = wake(&db).await;
        let woken = woken_owner.loaded().expect("woken");
        assert_eq!(answers(&db, woken, &ids).await, expected);
        assert_eq!(
            live.with(|graph| graph.shape_by_key()),
            woken.with(|graph| graph.shape_by_key())
        );
        assert_eq!(
            live.with(|graph| graph.status().pending),
            woken.with(|graph| graph.status().pending)
        );
    }

    /// The same after a snapshot: the table holds the rows and the
    /// overlay is empty.
    #[tokio::test]
    async fn a_snapshot_moves_the_overlay_into_the_table() {
        let (db, owner) = seeded().await;
        let live = owner.loaded().expect("seeded");
        let (lo, hi) = (SHAPE.queue_rows + 3000, SHAPE.queue_rows + 3039);
        let before = table_rows(&db).await;
        let events = live.with(|graph| fixture::slice_reports(graph, lo, hi));
        commit(live, &db, &events, HOST_NOW_MS)
            .await
            .expect("report");
        assert_eq!(table_rows(&db).await, before, "the report writes no row");
        snapshot(live, &db, HOST_NOW_MS).await.expect("snapshot");
        assert_eq!(live.with(|graph| graph.published_overlay_len()), 0);
        assert_eq!(
            table_rows(&db).await,
            before + i64::from(hi - lo + 1),
            "one row per published node"
        );
        let ids = block(lo - 20, hi + 20);
        let expected = block(lo, hi).into_iter().collect();
        assert_eq!(answers(&db, live, &ids).await, expected);
        let woken_owner = wake(&db).await;
        let woken = woken_owner.loaded().expect("woken");
        assert_eq!(woken.with(|graph| graph.published_overlay_len()), 0);
        assert_eq!(answers(&db, woken, &ids).await, expected);
        assert_eq!(
            live.with(|graph| graph.shape_by_key()),
            woken.with(|graph| graph.shape_by_key())
        );
    }

    /// A slice report and then a tree gating on a node it published,
    /// both in the tail: the replay reads the same masks the live merge
    /// did, so the woken graph holds the same edges and states.
    #[tokio::test]
    async fn a_tail_report_and_a_tree_on_its_node_replay_to_the_same_edges() {
        let (db, owner) = seeded().await;
        let live = owner.loaded().expect("seeded");
        let published = SHAPE.queue_rows + 3000;
        let events = live.with(|graph| fixture::slice_reports(graph, published, published + 9));
        commit(live, &db, &events, HOST_NOW_MS)
            .await
            .expect("report");
        // The owner sits on its dependency's target, outside the report.
        let targets = u32::try_from(stow_types::api::CI_TARGET_TRIPLES.len()).expect("fits u32");
        let tree = SubmissionTree {
            source: stow_types::api::SubmissionSource::CacheMiss,
            roots: Vec::new(),
            nodes: vec![
                fixture::fixture_node(published + 5, Vec::new()),
                fixture::fixture_node(published + 5 + 100 * targets, vec![0]),
            ],
        };
        commit_trees(live, &db, std::slice::from_ref(&tree), None, HOST_NOW_MS)
            .await
            .expect("tree");
        let woken_owner = wake(&db).await;
        let woken = woken_owner.loaded().expect("woken");
        assert_eq!(
            live.with(|graph| graph.shape_by_key()),
            woken.with(|graph| graph.shape_by_key()),
            "the woken graph holds the live graph's edges and states"
        );

        // Retire the retained dependency, then exercise the same submit
        // path twice. Only the first merge should append a new queue row.
        let mut reports =
            live.with(|graph| fixture::slice_reports(graph, published + 5, published + 5));
        let [SchedulerEvent::SliceReport { added, retired, .. }] = reports.as_mut_slice() else {
            panic!("one slice report");
        };
        std::mem::swap(added, retired);
        commit(live, &db, &reports, HOST_NOW_MS)
            .await
            .expect("withdraw");
        for count in [1, 0] {
            let (inserted, _) =
                commit_trees(live, &db, std::slice::from_ref(&tree), None, HOST_NOW_MS)
                    .await
                    .expect("resubmit");
            assert_eq!(inserted, count);
        }
        let restored = wake(&db).await;
        let restored = restored.loaded().expect("replayed");
        assert_eq!(
            live.with(|graph| graph.shape_by_key()),
            restored.with(|graph| graph.shape_by_key())
        );
        assert_eq!(
            verify_rows(&db, live).await,
            verify_rows(&db, restored).await
        );
    }

    /// A full report dropping members that exist only in the table
    /// retires them: the overlay carries the retirement and the next
    /// snapshot deletes the rows.
    #[tokio::test]
    async fn a_full_report_retires_members_held_only_in_the_table() {
        use stow_types::api::PublishedSlice;
        let (db, owner) = seeded().await;
        let live = owner.loaded().expect("seeded");
        let slice = |added| PublishedSlice {
            target: stow_types::identity::TargetTriple::parse(
                stow_types::api::CI_TARGET_TRIPLES[8],
            )
            .expect("target"),
            rustc_version: stow_types::identity::WireRustcVersion::parse("1.84.0").expect("rustc"),
            base_generation: None,
            generation: 1,
            part: 0,
            parts: 1,
            added,
            retired: Vec::new(),
        };
        let before = table_rows(&db).await;
        slice_reports(
            live,
            &db,
            vec![slice(fixture::full_slice_report())],
            None,
            HOST_NOW_MS,
        )
        .await
        .expect("full report");
        snapshot(live, &db, HOST_NOW_MS).await.expect("snapshot");
        assert_eq!(
            table_rows(&db).await,
            before + 50,
            "50 members in the table"
        );
        assert_eq!(live.with(|graph| graph.published_overlay_len()), 0);
        // The report that follows drops every member; none is in memory.
        slice_reports(live, &db, vec![slice(Vec::new())], None, HOST_NOW_MS)
            .await
            .expect("empty full report");
        assert_eq!(
            live.with(|graph| graph.published_overlay_len()),
            50,
            "the overlay carries the 50 retirements"
        );
        let woken_owner = wake(&db).await;
        assert_eq!(
            woken_owner
                .loaded()
                .expect("woken")
                .with(|graph| graph.published_overlay_len()),
            50,
            "the replay retires the same members"
        );
        snapshot(live, &db, HOST_NOW_MS).await.expect("snapshot");
        assert_eq!(table_rows(&db).await, before, "the rows are deleted");
    }

    /// A lookup the overlay and the fetched base both lack is a defect
    /// of the caller's needs, not an absent row.
    #[tokio::test]
    async fn a_lookup_outside_the_overlay_and_the_base_is_an_invariant_error() {
        let (_db, owner) = seeded().await;
        let live = owner.loaded().expect("seeded");
        let ids = block(SHAPE.queue_rows + 3000, SHAPE.queue_rows + 3003);
        let outcome = live.with(|graph| {
            graph.published_of_with(&ids, &mut crate::scheduler::graph::Fetched::default())
        });
        assert!(
            matches!(outcome, Err(QueueError::Invariant(_))),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn expired_leases_survive_wake_without_a_following_claim() {
        let (db, owner) = seeded().await;
        let live = owner.loaded().unwrap();
        let settings = settings();
        let now = HOST_NOW_MS + 86_400_000 + i64::from(settings.stale_dispatch_minutes) * 60_000;
        let count = live.with(|g| g.inflight().0);
        assert!(count > 0);
        let generations = live.with(|g| g.expired_generations(&settings, now));
        assert_eq!(
            recover_stale_leases(live, &db, &settings, now)
                .await
                .unwrap(),
            generations.len()
        );
        assert_eq!(live.with(|g| g.inflight().0), 0);
        let restored = wake(&db).await;
        let woken = restored.loaded().unwrap();
        assert_eq!(woken.with(|g| g.inflight().0), 0);
        assert_eq!(
            recover_stale_leases(woken, &db, &settings, now)
                .await
                .unwrap(),
            0
        );
        let fresh = claim_pass(woken, &db, &settings, now, 1).await.unwrap();
        assert_eq!(fresh.len(), 1);
        assert_eq!(woken.with(|g| g.expire_leases(&generations, now)), 0);
        assert_eq!(woken.with(|g| g.inflight().0), 1);
        let second = wake(&db).await;
        assert_eq!(second.loaded().unwrap().with(|g| g.inflight().0), 1);
    }

    #[tokio::test]
    async fn expired_full_capacity_is_reclaimed_before_the_claim_budget() {
        for bound in [1, u32::MAX] {
            let (db, owner) = seeded().await;
            let cell = owner.loaded().expect("seeded");
            let settings = SchedulerSettings {
                dispatch: queue::Dispatch::Limited(std::num::NonZeroU32::new(30).expect("30")),
                ..settings()
            };
            assert_eq!(cell.with(|graph| graph.free_slots(&settings).0), 0);
            let now =
                HOST_NOW_MS + 86_400_000 + i64::from(settings.stale_dispatch_minutes) * 60_000;
            let claims = claim_pass(cell, &db, &settings, now, bound)
                .await
                .expect("expired pass");
            assert!(
                !claims.is_empty(),
                "expired claims must free this pass's budget"
            );
            assert!(claims.len() <= bound as usize);
            assert!(claims.len() <= 30);
            let woken_owner = wake(&db).await;
            let woken = woken_owner.loaded().expect("woken");
            let after_wake = claim_pass(woken, &db, &settings, now, bound)
                .await
                .expect("woken pass");
            let live = claim_pass(cell, &db, &settings, now, bound)
                .await
                .expect("live pass");
            assert_eq!(ids(&after_wake), ids(&live));
            assert!(
                ids(&after_wake)
                    .iter()
                    .all(|claim| !ids(&claims).contains(claim))
            );
        }
    }

    /// Evicted after the `Claims` row landed and before any dispatch
    /// POST: the woken object holds those claims as dispatched, so its
    /// next pass takes only further tasks — no double dispatch.
    #[tokio::test]
    async fn an_eviction_after_the_claim_row_never_doubles_a_dispatch() {
        let (db, owner) = seeded().await;
        let cell = owner.loaded().expect("seeded");
        let settings = settings();
        let first = claim_pass(cell, &db, &settings, HOST_NOW_MS, u32::MAX)
            .await
            .expect("first pass");
        assert!(!first.is_empty(), "the fixture leaves free slots");
        let woken_owner = wake(&db).await;
        let woken = woken_owner.loaded().expect("woken");
        let (before, after) = (
            cell.with(|graph| graph.inflight()),
            woken.with(|graph| graph.inflight()),
        );
        assert_eq!(before, after, "the replayed graph holds the same claims");
        let second = claim_pass(woken, &db, &settings, HOST_NOW_MS, u32::MAX)
            .await
            .expect("second pass");
        let taken = ids(&first);
        assert!(
            ids(&second).iter().all(|claim| !taken.contains(claim)),
            "a claimed task was claimed again after the wake"
        );
        let live = claim_pass(cell, &db, &settings, HOST_NOW_MS, u32::MAX)
            .await
            .expect("live second pass");
        assert_eq!(
            ids(&second),
            ids(&live),
            "the woken pass equals the pass of the object that never slept"
        );
    }

    /// Evicted before the `Claims` row landed (the claim only in
    /// memory): the store holds no trace, and the woken pass claims
    /// exactly what the lost pass had — nothing is lost.
    #[tokio::test]
    async fn an_eviction_before_the_claim_row_loses_nothing() {
        let (db, owner) = seeded().await;
        let cell = owner.loaded().expect("seeded");
        let settings = settings();
        let woken_owner = wake(&db).await;
        let woken = woken_owner.loaded().expect("woken");
        let lost = claim_pass(cell, &db, &settings, HOST_NOW_MS, u32::MAX)
            .await
            .expect("pass");
        // Rewind the store to before the pass: drop the claim row.
        db.query("DELETE FROM event_log WHERE seq = (SELECT MAX(seq) FROM event_log)")
            .execute()
            .await
            .expect("drop the claim row");
        let again = claim_pass(woken, &db, &settings, HOST_NOW_MS, u32::MAX)
            .await
            .expect("woken pass");
        assert!(!lost.is_empty(), "the fixture leaves free slots");
        assert_eq!(ids(&lost), ids(&again));
    }
}

/// The stow#940 inline-dispatch contract: the request that frees a
/// slot or releases work runs the pass itself — a completion,
/// `index/published` and the request outcome claim at most one
/// `MAX_OUTBOUND_INFLIGHT` round — and the `RunFinished` row folds into
/// the `Claims` append. Anything claimable past the bound arms the
/// alarm at `now`; the dispatch-cap set, the freeze clear and the queue
/// mutations run no pass and leave every claim to the alarm.
#[cfg(test)]
mod inline_dispatch_tests {
    use super::*;
    use crate::scheduler::drives::HOST_NOW_MS;
    use crate::scheduler::fixture::{self, FixtureShape};
    use crate::scheduler::graph::GraphCell;
    use crate::scheduler::test_db;
    use stow_types::api::WorkflowRunComplete;

    const SHAPE: FixtureShape = fixture::GATE;

    /// A completion's inline claim bound: one concurrent POST round.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "MAX_OUTBOUND_INFLIGHT is the small constant 4"
    )]
    const BOUND: u32 = crate::fetch_guard::MAX_OUTBOUND_INFLIGHT as u32;

    /// The production dispatch cap: the fixture holds 30 in flight, so
    /// 15 slots are free.
    fn settings() -> SchedulerSettings {
        SchedulerSettings {
            dispatch: queue::Dispatch::Limited(std::num::NonZeroU32::new(45).expect("45")),
            ..SchedulerSettings::default()
        }
    }

    async fn seeded() -> (DurableDb, GraphCell) {
        let db = test_db::memory_db().await.expect("memory db");
        let cell = seed(&db).await;
        (db, cell)
    }

    async fn seed(db: &DurableDb) -> GraphCell {
        let cell = GraphCell::default();
        fixture::seed(
            db,
            &cell,
            SHAPE,
            &crate::scheduler::queue::SchedulerSettings::default(),
            HOST_NOW_MS,
        )
        .await
        .expect("seed");
        cell
    }

    /// What a woken Durable Object holds: the store replayed.
    async fn wake(db: &DurableDb) -> GraphCell {
        let (graph, _) = store::restore(db, u64::MAX).await.expect("load");
        let cell = GraphCell::default();
        cell.install(graph);
        cell
    }

    async fn log_rows(db: &DurableDb) -> i64 {
        db.query("SELECT COUNT(*) FROM event_log")
            .fetch_scalar::<i64>()
            .await
            .expect("row count")
    }

    /// A completion for the fixture's `k`-th bound in-flight run.
    fn report(k: u32) -> WorkflowRunComplete {
        let run = SHAPE.in_flight_run(k);
        WorkflowRunComplete {
            source_failure: None,
            github_run_attempt: 1,
            task_id: run.task_id,
            success: true,
            error: None,
            cancelled: false,
            github_run_id: run.run_id.to_string(),
            generation: None,
        }
    }

    /// A completion whose freed slot is all the pass can take: the cap
    /// leaves exactly the round's bound free, the claim takes them in
    /// the same turn the finish lands — `RunFinished` and `Claims` in
    /// ONE append — and nothing claimable remains, so the wake plan
    /// arms no immediate re-fire.
    #[tokio::test]
    async fn a_completion_claims_inline_and_arms_no_immediate_wake() {
        let (db, owner) = seeded().await;
        let cell = owner.loaded().expect("seeded");
        let settings = SchedulerSettings {
            dispatch: queue::Dispatch::Limited(std::num::NonZeroU32::new(33).expect("33")),
            ..settings()
        };
        // A finished reconcile marks `reconcile_attempted_at`, so only the
        // lease clocks arm the plan.
        cell.with(|graph| graph.reconcile_runs(&[], HOST_NOW_MS));
        let before = log_rows(&db).await;
        let report = report(0);
        assert_eq!(
            complete_run(cell, &db, &report, HOST_NOW_MS)
                .await
                .expect("completion"),
            FinishOutcome::Applied
        );
        let claims = claim_pass(cell, &db, &settings, HOST_NOW_MS, BOUND)
            .await
            .expect("inline pass");
        assert_eq!(
            claims.len(),
            usize::try_from(BOUND).expect("bound"),
            "the pass claims the freed slot plus the three left by the cap"
        );
        assert_eq!(
            log_rows(&db).await - before,
            2,
            "`RunFinished` lands before the pass, then `Claims`"
        );
        match wake_plan(cell, &settings, HOST_NOW_MS) {
            AlarmPlan::At(at) => assert!(
                at > HOST_NOW_MS,
                "nothing remains claimable, so no immediate re-fire"
            ),
            AlarmPlan::Delete => {}
        }
    }

    /// A completion with more claimable than one round: the pass
    /// dispatches the bound and the wake plan arms the alarm at `now`
    /// for the remainder.
    #[tokio::test]
    async fn a_completion_past_the_round_arms_the_alarm_at_now() {
        let (db, owner) = seeded().await;
        let cell = owner.loaded().expect("seeded");
        let settings = settings();
        let report = report(0);
        assert_eq!(
            complete_run(cell, &db, &report, HOST_NOW_MS)
                .await
                .expect("completion"),
            FinishOutcome::Applied
        );
        let claims = claim_pass(cell, &db, &settings, HOST_NOW_MS, BOUND)
            .await
            .expect("inline pass");
        assert_eq!(
            claims.len(),
            usize::try_from(BOUND).expect("bound"),
            "the bound holds at one concurrent round"
        );
        assert_eq!(
            wake_plan(cell, &settings, HOST_NOW_MS),
            AlarmPlan::At(HOST_NOW_MS),
            "the claimable remainder arms the alarm at now"
        );
    }

    fn failed_post(claim: &Claimed) -> stow_types::api::DispatchFailure {
        stow_types::api::DispatchFailure {
            task_id: claim.task_id.clone(),
            generation: claim.generation,
            error: "network error".to_owned(),
        }
    }

    fn listed(cell: LoadedGraph<'_>, claim: &Claimed) -> stow_types::api::QueueTask {
        cell.with(|graph| {
            graph.list(
                &stow_types::api::QueueSelector {
                    task_ids: vec![claim.task_id.clone()],
                    ..stow_types::api::QueueSelector::default()
                },
                HOST_NOW_MS,
            )
        })
        .expect("listed")
        .remove(0)
    }

    #[tokio::test]
    async fn mixed_dispatch_replays_one_row_and_fences_late_failures() {
        let (db, log) = test_db::counting_memory_db().await.expect("counting db");
        let owner = seed(&db).await;
        let cell = owner.loaded().expect("seeded");
        let claims = claim_pass(cell, &db, &settings(), HOST_NOW_MS, BOUND)
            .await
            .expect("claims");
        let [bound, failed, newer, ..] = &claims[..] else {
            panic!("expected three claims")
        };
        let binding = stow_types::api::DispatchBinding {
            task_id: bound.task_id.clone(),
            generation: bound.generation,
            run_id: "4242".to_owned(),
        };
        let mut stale = failed_post(newer);
        stale.generation -= 1;
        log.lock().expect("statements").clear();
        settle_dispatch(
            cell,
            &db,
            vec![binding],
            vec![failed_post(failed), stale],
            HOST_NOW_MS,
        )
        .await
        .expect("settle");
        {
            let statements = log.lock().expect("statements");
            assert_eq!(statements.len(), 1);
            assert_eq!(statements[0].rows_written, 1);
            assert_eq!(statements[0].rows_read, 1);
        }
        settle_dispatch(
            cell,
            &db,
            Vec::new(),
            vec![failed_post(bound)],
            HOST_NOW_MS + 1,
        )
        .await
        .expect("late failure");
        let restored = wake(&db).await;
        let cold = restored.loaded().expect("restored");
        for claim in &claims {
            assert_eq!(listed(cold, claim), listed(cell, claim));
        }
        assert_eq!(listed(cold, bound).github_run_id.as_deref(), Some("4242"));
        assert_eq!(
            listed(cold, newer).status,
            stow_types::api::QueueTaskStatus::Dispatched
        );
        let retry = listed(cold, failed);
        assert_eq!(retry.status, stow_types::api::QueueTaskStatus::Pending);
        assert_eq!(retry.error, "network error");
        assert_eq!(retry.dispatch_attempts, 1);
    }

    #[tokio::test]
    async fn a_failed_append_leaves_the_claim_untouched() {
        let (db, owner) = seeded().await;
        let cell = owner.loaded().expect("seeded");
        let claims = claim_pass(cell, &db, &settings(), HOST_NOW_MS, 1)
            .await
            .expect("claim");
        let before = listed(cell, &claims[0]);
        let missing_log = test_db::memory_db_raw().await.expect("empty database");
        settle_dispatch(
            cell,
            &missing_log,
            Vec::new(),
            vec![failed_post(&claims[0])],
            HOST_NOW_MS,
        )
        .await
        .expect_err("missing log");
        assert_eq!(listed(cell, &claims[0]), before);
    }

    /// A failed `workflow_dispatch` POST in an inline pass re-queues
    /// its claim under the dispatch backoff: the row returns to
    /// `pending`, no pass at the same instant reclaims it, and the
    /// wake plan arms at the `not_before`, not sooner.
    #[tokio::test]
    async fn a_failed_post_in_an_inline_pass_takes_the_backoff() {
        let (db, owner) = seeded().await;
        let cell = owner.loaded().expect("seeded");
        let settings = settings();
        cell.with(|graph| graph.reconcile_runs(&[], HOST_NOW_MS));
        let claims = claim_pass(cell, &db, &settings, HOST_NOW_MS, BOUND)
            .await
            .expect("inline pass");
        let failed_ids: std::collections::BTreeSet<&str> =
            claims.iter().map(|claim| claim.task_id.as_str()).collect();
        let failures = claims.iter().map(failed_post).collect();
        settle_dispatch(cell, &db, Vec::new(), failures, HOST_NOW_MS)
            .await
            .expect("settle");
        let restored = wake(&db).await;
        let cold = restored.loaded().expect("restored");
        for claim in &claims {
            assert_eq!(listed(cold, claim), listed(cell, claim));
            assert_eq!(
                listed(cold, claim).status,
                stow_types::api::QueueTaskStatus::Pending
            );
        }
        let second = claim_pass(cell, &db, &settings, HOST_NOW_MS, u32::MAX)
            .await
            .expect("same-instant pass");
        assert!(
            second
                .iter()
                .all(|claim| !failed_ids.contains(claim.task_id.as_str())),
            "a claim under its not_before is not reclaimed"
        );
        match wake_plan(cell, &settings, HOST_NOW_MS) {
            AlarmPlan::At(armed) => assert!(
                armed > HOST_NOW_MS,
                "the backoff arms the alarm at not_before"
            ),
            plan @ AlarmPlan::Delete => {
                panic!("a backed-off claim arms a wake: {plan:?}");
            }
        }
    }

    /// A frozen dispatch claims nothing inline — the folded
    /// `RunFinished` still lands, alone, in one append.
    #[tokio::test]
    async fn a_frozen_dispatch_claims_nothing_inline() {
        let (db, owner) = seeded().await;
        let cell = owner.loaded().expect("seeded");
        let settings = SchedulerSettings {
            dispatch: queue::Dispatch::Paused,
            ..settings()
        };
        let before = log_rows(&db).await;
        let report = report(0);
        assert_eq!(
            complete_run(cell, &db, &report, HOST_NOW_MS)
                .await
                .expect("completion"),
            FinishOutcome::Applied
        );
        let claims = claim_pass(cell, &db, &settings, HOST_NOW_MS, BOUND)
            .await
            .expect("frozen pass");
        assert!(claims.is_empty(), "a frozen dispatch claims nothing");
        assert_eq!(
            log_rows(&db).await - before,
            1,
            "the completion still lands its `RunFinished` row"
        );
    }

    /// The slice-report pass claims every free slot — the release
    /// route's bound is the dispatch cap, never the completion round.
    #[tokio::test]
    async fn a_slice_report_claims_every_free_slot() {
        let (db, owner) = seeded().await;
        let cell = owner.loaded().expect("seeded");
        let settings = settings();
        let free = cell.with(|graph| graph.free_slots(&settings)).0;
        let claims = claim_pass(cell, &db, &settings, HOST_NOW_MS, u32::MAX)
            .await
            .expect("slice-report pass");
        assert_eq!(
            claims.len(),
            usize::try_from(free).expect("free slots"),
            "every free slot claimed in one pass"
        );
        assert!(
            claims.len() > usize::try_from(BOUND).expect("bound"),
            "the pass is not held to the completion's round"
        );
    }

    /// A delta that leaves a gap is refused before anything appends,
    /// and a woken graph replays the generation each accepted report
    /// set (stow#1049).
    #[tokio::test]
    async fn a_slice_report_gap_is_refused_and_generations_replay() {
        let (db, owner) = seeded().await;
        let cell = owner.loaded().expect("seeded");
        let slice = |base_generation, generation| stow_types::api::PublishedSlice {
            target: stow_types::identity::TargetTriple::parse(
                stow_types::api::CI_TARGET_TRIPLES[8],
            )
            .expect("target"),
            rustc_version: stow_types::identity::WireRustcVersion::parse("1.84.0").expect("rustc"),
            base_generation,
            generation,
            part: 0,
            parts: 1,
            added: fixture::full_slice_report(),
            retired: Vec::new(),
        };
        let before = log_rows(&db).await;
        let error = slice_reports(cell, &db, vec![slice(Some(4), 5)], None, HOST_NOW_MS)
            .await
            .expect_err("a delta on an unreported slice");
        assert!(
            matches!(error, QueueError::SliceReportConflict(_)),
            "{error}"
        );
        assert_eq!(
            log_rows(&db).await,
            before,
            "a refused report appends nothing"
        );
        slice_reports(cell, &db, vec![slice(None, 4)], None, HOST_NOW_MS)
            .await
            .expect("a full report");
        slice_reports(cell, &db, vec![slice(Some(4), 5)], None, HOST_NOW_MS)
            .await
            .expect("the next delta");
        let woken_owner = wake(&db).await;
        let woken = woken_owner.loaded().expect("woken");
        let live = woken
            .with(|graph| graph.slice_generation(stow_types::api::CI_TARGET_TRIPLES[8], "1.84.0"));
        assert_eq!(live, Some(5));

        let mut nightly = slice(None, 1);
        nightly.rustc_version =
            stow_types::identity::WireRustcVersion::parse("1.101.0-nightly").expect("rustc");
        let error = slice_reports(cell, &db, vec![nightly], None, HOST_NOW_MS)
            .await
            .expect_err("non-stable slice report must be refused");
        assert!(matches!(error, QueueError::Invariant(_)), "{error}");
    }

    /// A run's three full slice reports of 4,000, 3,000 and 2,500 rows -
    /// distinct identities at production's row width, so the run is over
    /// one request body and its first slice over one part.
    fn oversized_run(rustc: &str, generations: [i64; 3]) -> Vec<stow_types::api::PublishedSlice> {
        use stow_types::api::{PublishedSlice, PublishedSliceRow};
        use stow_types::public_cache::{UnitInvocation, UnitKind, UnitShape, UnitSide};

        let row = |slice: usize, i: usize| PublishedSliceRow {
            local_build: None,
            crate_name: format!("report-{slice}-crate-{i}").parse().expect("crate"),
            version: "1.0.0".parse().expect("version"),
            features_json: stow_types::identity::FeaturesJson::default(),
            unit_shape: UnitShape {
                side: UnitSide::Target,
                invocation: UnitInvocation::Native,
                kind: UnitKind::Linked,
            },
            dependency_identity: format!("{:064x}", slice * 100_000 + i)
                .parse()
                .expect("digest"),
            node_profile: stow_types::node_profile::NodeProfile::Dev,
        };
        [4_000, 3_000, 2_500]
            .into_iter()
            .zip(generations)
            .enumerate()
            .map(|(at, (rows, generation))| PublishedSlice {
                target: stow_types::identity::TargetTriple::parse(
                    stow_types::api::CI_TARGET_TRIPLES[at],
                )
                .expect("target"),
                rustc_version: stow_types::identity::WireRustcVersion::parse(rustc).expect("rustc"),
                base_generation: None,
                generation,
                part: 0,
                parts: 1,
                added: (0..rows).map(|i| row(at, i)).collect(),
                retired: Vec::new(),
            })
            .collect()
    }

    /// A run's full report well over the request-body limit, with a
    /// slice larger than one part, lands as bounded log rows in the
    /// bodies the client splits it into: nothing applies before a
    /// slice's last part, a wake in the middle of the report (after a
    /// snapshot) resumes it, and every slice ends at its generation.
    #[tokio::test]
    async fn a_full_report_over_the_body_limit_lands_in_parts() {
        use stow_types::api::{
            PublishedRunReport, PublishedSlice, REQUEST_BODY_LIMIT_BYTES, SLICE_REPORT_PART_BYTES,
        };

        const RUSTC: &str = "1.99.1";
        const GENERATIONS: [i64; 3] = [10, 11, 12];
        let slices = oversized_run(RUSTC, GENERATIONS);
        let whole = |slice: &PublishedSlice| serde_json::to_vec(slice).expect("encode").len();
        assert!(
            slices.iter().map(whole).sum::<usize>() > REQUEST_BODY_LIMIT_BYTES,
            "the report is over one request body"
        );
        assert!(
            whole(&slices[0]) > SLICE_REPORT_PART_BYTES,
            "one slice is over one part"
        );
        let bodies = PublishedRunReport::into_bodies(
            slices.clone(),
            SLICE_REPORT_PART_BYTES,
            REQUEST_BODY_LIMIT_BYTES,
        )
        .expect("split");
        assert!(bodies.len() > 2);
        for body in &bodies {
            assert!(serde_json::to_vec(body).expect("encode").len() <= REQUEST_BODY_LIMIT_BYTES);
        }

        let (db, mut owner) = seeded().await;
        let generation = |owner: &GraphCell, at: usize| {
            owner
                .loaded()
                .expect("loaded")
                .with(|graph| graph.slice_generation(stow_types::api::CI_TARGET_TRIPLES[at], RUSTC))
        };
        let staged = |owner: &GraphCell| {
            owner
                .loaded()
                .expect("loaded")
                .with(|g| g.staged_part_count())
        };
        for (at, body) in bodies.into_iter().enumerate() {
            slice_reports(
                owner.loaded().expect("loaded"),
                &db,
                body.slices,
                None,
                HOST_NOW_MS,
            )
            .await
            .expect("a part of the report");
            if at == 0 {
                // The first body leaves slice 0 staged and unapplied;
                // the isolate is evicted after a snapshot, and the
                // woken one resumes the report.
                assert!(staged(&owner) > 0);
                assert_eq!(generation(&owner, 0), None);
                let before = staged(&owner);
                snapshot(owner.loaded().expect("loaded"), &db, HOST_NOW_MS)
                    .await
                    .expect("snapshot");
                owner = wake(&db).await;
                assert_eq!(staged(&owner), before, "the staged parts survive the wake");
            }
        }
        for (at, generation_at) in GENERATIONS.into_iter().enumerate() {
            assert_eq!(generation(&owner, at), Some(generation_at), "slice {at}");
        }
        assert_eq!(staged(&owner), 0);
        let widest: i64 = db
            .query("SELECT max(length(event)) FROM event_log")
            .fetch_scalar()
            .await
            .expect("widest row");
        assert!(
            widest < i64::try_from(SLICE_REPORT_PART_BYTES * 2).expect("bound"),
            "a log row is a part, not a slice: {widest}"
        );
        // A snapshot after the completion rewrites the staged rows
        // away; a final wake replays the rest into the same state.
        snapshot(owner.loaded().expect("loaded"), &db, HOST_NOW_MS)
            .await
            .expect("snapshot");
        let woken = wake(&db).await;
        for (at, generation_at) in GENERATIONS.into_iter().enumerate() {
            assert_eq!(generation(&woken, at), Some(generation_at), "slice {at}");
        }
        assert_eq!(staged(&woken), 0);
    }

    fn delta_test_slice(
        target: &str,
        rustc: &str,
        base_generation: Option<i64>,
        generation: i64,
        parts: (u32, u32),
        added: std::ops::Range<usize>,
        retired: std::ops::Range<usize>,
    ) -> stow_types::api::PublishedSlice {
        use stow_types::api::PublishedSliceRow;
        use stow_types::public_cache::{UnitInvocation, UnitKind, UnitShape, UnitSide};

        let row = |i: usize| PublishedSliceRow {
            local_build: None,
            crate_name: format!("delta-crate-{i:05}").parse().expect("crate"),
            version: "1.0.0".parse().expect("version"),
            features_json: stow_types::identity::FeaturesJson::default(),
            unit_shape: UnitShape {
                side: UnitSide::Host,
                invocation: UnitInvocation::Native,
                kind: UnitKind::Linked,
            },
            dependency_identity: format!("{:064x}", 900_000 + i).parse().expect("digest"),
            node_profile: stow_types::node_profile::NodeProfile::Dev,
        };
        stow_types::api::PublishedSlice {
            target: target.parse().expect("target"),
            rustc_version: rustc.parse().expect("rustc"),
            base_generation,
            generation,
            part: parts.0,
            parts: parts.1,
            added: added.map(row).collect(),
            retired: retired.map(row).collect(),
        }
    }

    /// stow#1614: a delta over `SLICE_REPORT_PART_BYTES` supersedes an
    /// incomplete staged full report (persisted across a snapshot),
    /// reads its retired rows from the `published` table on each part,
    /// survives a mid-delta snapshot without retaining row vectors in
    /// `staged_slices`, and advances the generation with its last part.
    #[tokio::test]
    async fn a_multi_part_delta_supersedes_staged_full_and_lands_in_parts() {
        use stow_types::api::{
            PublishedRunReport, REQUEST_BODY_LIMIT_BYTES, SLICE_REPORT_PART_BYTES,
        };

        const RUSTC: &str = "1.100.0";
        let target = stow_types::api::CI_TARGET_TRIPLES[4];
        let (db, mut owner) = seeded().await;
        let base = delta_test_slice(target, RUSTC, None, 292, (0, 1), 0..20, 0..0);
        slice_reports(
            owner.loaded().expect("loaded"),
            &db,
            vec![base],
            None,
            HOST_NOW_MS,
        )
        .await
        .expect("base 292");
        snapshot(owner.loaded().expect("loaded"), &db, HOST_NOW_MS)
            .await
            .expect("flush base to published table");

        let part0 = delta_test_slice(target, RUSTC, None, 293, (0, 4), 20..60, 0..0);
        slice_reports(
            owner.loaded().expect("loaded"),
            &db,
            vec![part0],
            None,
            HOST_NOW_MS,
        )
        .await
        .expect("stage interrupted full part 0");
        snapshot(owner.loaded().expect("loaded"), &db, HOST_NOW_MS)
            .await
            .expect("snapshot staged full part 0");
        owner = wake(&db).await;
        assert_eq!(
            owner
                .loaded()
                .expect("loaded")
                .with(|g| g.staged_part_count()),
            1
        );

        let delta = delta_test_slice(target, RUSTC, Some(292), 293, (0, 1), 100..4_100, 0..10);
        assert!(serde_json::to_vec(&delta).expect("encode").len() > SLICE_REPORT_PART_BYTES);
        let bodies = PublishedRunReport::into_bodies(
            vec![delta],
            SLICE_REPORT_PART_BYTES,
            REQUEST_BODY_LIMIT_BYTES,
        )
        .expect("split delta");
        assert!(bodies.len() > 1);
        for (at, body) in bodies.into_iter().enumerate() {
            slice_reports(
                owner.loaded().expect("loaded"),
                &db,
                body.slices,
                None,
                HOST_NOW_MS,
            )
            .await
            .expect("delta part");
            if at == 0 {
                assert_eq!(
                    owner
                        .loaded()
                        .expect("loaded")
                        .with(|g| g.slice_generation(target, RUSTC)),
                    Some(292)
                );
                snapshot(owner.loaded().expect("loaded"), &db, HOST_NOW_MS)
                    .await
                    .expect("snapshot mid-delta");
                owner = wake(&db).await;
            }
        }
        let generation = |c: &GraphCell| {
            c.loaded()
                .expect("loaded")
                .with(|g| g.slice_generation(target, RUSTC))
        };
        let staged = |c: &GraphCell| c.loaded().expect("loaded").with(|g| g.staged_part_count());
        assert_eq!((generation(&owner), staged(&owner)), (Some(293), 0));
        snapshot(owner.loaded().expect("loaded"), &db, HOST_NOW_MS)
            .await
            .expect("final snapshot");
        let woken = wake(&db).await;
        assert_eq!((generation(&woken), staged(&woken)), (Some(293), 0));
    }

    /// A bounded claim is a prefix of the unbounded claim — the bound
    /// never reorders the rank.
    #[tokio::test]
    async fn a_bounded_claim_keeps_the_rank_order() {
        let (db_bound, owner_bound) = seeded().await;
        let bound_cell = owner_bound.loaded().expect("seeded");
        let (db_free, owner_free) = seeded().await;
        let free_cell = owner_free.loaded().expect("seeded");
        let settings = settings();
        let bounded = claim_pass(bound_cell, &db_bound, &settings, HOST_NOW_MS, BOUND)
            .await
            .expect("bounded pass");
        let unbounded = claim_pass(free_cell, &db_free, &settings, HOST_NOW_MS, u32::MAX)
            .await
            .expect("unbounded pass");
        let bounded_ids: Vec<&str> = bounded.iter().map(|c| c.task_id.as_str()).collect();
        let prefix: Vec<&str> = unbounded
            .iter()
            .take(bounded.len())
            .map(|c| c.task_id.as_str())
            .collect();
        assert_eq!(bounded_ids, prefix, "the bound truncates, never reorders");
    }

    /// Evicted after the completion's combined append and before the
    /// `Bindings` row: the woken graph replays the finish and the
    /// claims as dispatched-unbound — its next pass takes only fresh
    /// tasks, and the completion that arrives for one binds that
    /// replayed claim exactly once.
    #[tokio::test]
    async fn an_eviction_between_the_combined_append_and_bindings_builds_once() {
        let (db, owner) = seeded().await;
        let cell = owner.loaded().expect("seeded");
        let settings = settings();
        let report = report(0);
        assert_eq!(
            complete_run(cell, &db, &report, HOST_NOW_MS)
                .await
                .expect("completion"),
            FinishOutcome::Applied
        );
        let claims = claim_pass(cell, &db, &settings, HOST_NOW_MS, BOUND)
            .await
            .expect("inline pass");
        assert!(!claims.is_empty());
        let woken_owner = wake(&db).await;
        let woken = woken_owner.loaded().expect("woken");
        // The replayed claims stay claimed: the woken pass takes only
        // the tasks the first pass left.
        let second = claim_pass(woken, &db, &settings, HOST_NOW_MS, u32::MAX)
            .await
            .expect("woken pass");
        let taken: std::collections::BTreeSet<&str> =
            claims.iter().map(|claim| claim.task_id.as_str()).collect();
        assert!(
            second
                .iter()
                .all(|claim| !taken.contains(claim.task_id.as_str())),
            "a replayed claim was claimed again"
        );
        // The completion for one of the replayed claims binds and
        // finishes it — one build, once.
        let again = woken.with(|graph| {
            graph.run_finished(
                &claims[0].task_id,
                crate::scheduler::graph::RunCompletion {
                    run_id: 9_999,
                    success: true,
                    cancelled: false,
                    source_failure: None,
                    error: None,
                    generation: None,
                },
                HOST_NOW_MS,
            )
        });
        assert!(
            matches!(again, FinishOutcome::Applied),
            "the replayed claim binds its completion once: {again:?}"
        );
    }

    /// The finish is durable before the pass can fail: `RunFinished`
    /// lands alone, so even a pass that never runs leaves a row a
    /// woken object replays into a finished node (stow#940).
    #[tokio::test]
    async fn a_completion_is_durable_before_any_pass() {
        let (db, owner) = seeded().await;
        let cell = owner.loaded().expect("seeded");
        let before = log_rows(&db).await;
        let report = report(0);
        assert_eq!(
            complete_run(cell, &db, &report, HOST_NOW_MS)
                .await
                .expect("completion"),
            FinishOutcome::Applied
        );
        assert_eq!(
            log_rows(&db).await - before,
            1,
            "the finish appends alone, before the pass"
        );
        let woken_owner = wake(&db).await;
        let woken = woken_owner.loaded().expect("woken");
        let status = woken.with(|graph| {
            graph
                .list(
                    &stow_types::api::QueueSelector {
                        task_ids: vec![report.task_id.clone()],
                        ..stow_types::api::QueueSelector::default()
                    },
                    HOST_NOW_MS,
                )
                .map(|tasks| tasks[0].status)
        });
        assert_eq!(
            status.expect("listed"),
            stow_types::api::QueueTaskStatus::Completed,
            "a wake replays the completion even without a pass"
        );
    }

    /// A completion's inline pass never reconciles: the run listing
    /// stays undone and `wake_plan` arms the alarm for it, so the
    /// webhook answers inside GitHub's delivery window (stow#940).
    #[tokio::test]
    async fn a_due_reconcile_arms_the_alarm_for_a_completion() {
        let (db, owner) = seeded().await;
        let cell = owner.loaded().expect("seeded");
        let settings = settings();
        let report = report(0);
        assert_eq!(
            complete_run(cell, &db, &report, HOST_NOW_MS)
                .await
                .expect("completion"),
            FinishOutcome::Applied
        );
        claim_pass(cell, &db, &settings, HOST_NOW_MS, BOUND)
            .await
            .expect("inline pass");
        // The seeded graph never reconciled, so the listing is due and
        // the completion's skipped reconcile arms the alarm at now.
        assert_eq!(
            wake_plan(cell, &settings, HOST_NOW_MS),
            AlarmPlan::At(HOST_NOW_MS),
            "a due reconcile arms the alarm, not the webhook"
        );
    }
}

/// stow#955: every mutation a workflow identity requested is
/// attributed in the log to that run's verified actor, and a manual
/// freeze's record names it — both surviving a wake.
#[cfg(test)]
mod attribution_tests {
    use super::*;
    use crate::scheduler::drives::HOST_NOW_MS;
    use crate::scheduler::fixture;
    use crate::scheduler::graph::{Graph, GraphCell, GraphFreezeStore};
    use crate::scheduler::test_db;
    use stow_types::api::{
        ChannelOutcome, DispatchFreezeTrigger, FreezeTransitionEvent, SubmissionSource,
    };

    #[derive(skyzen::FromRow)]
    struct Row {
        event: String,
    }

    /// Each log row's `actor`, in append order.
    async fn row_actors(db: &DurableDb) -> Vec<Option<String>> {
        db.query("SELECT event FROM event_log ORDER BY seq")
            .fetch_all::<Row>()
            .await
            .expect("rows")
            .iter()
            .map(|row| {
                serde_json::from_str::<serde_json::Value>(&row.event).expect("row json")["actor"]
                    .as_str()
                    .map(str::to_owned)
            })
            .collect()
    }

    async fn woken(db: &DurableDb) -> GraphCell {
        let (graph, _) = store::restore(db, u64::MAX).await.expect("load");
        let cell = GraphCell::default();
        cell.install(graph);
        cell
    }

    struct Sink;

    impl crate::freeze::AlertSink for Sink {
        fn opened(
            &self,
            _draft: &crate::freeze::AlertDraft,
        ) -> impl std::future::Future<Output = ChannelOutcome> + Send {
            core::future::ready(ChannelOutcome::Sent { message_id: None })
        }
        fn updated(
            &self,
            _draft: &crate::freeze::AlertDraft,
        ) -> impl std::future::Future<Output = ChannelOutcome> + Send {
            core::future::ready(ChannelOutcome::Sent { message_id: None })
        }
        fn resolved(
            &self,
            _draft: &crate::freeze::AlertDraft,
        ) -> impl std::future::Future<Output = ChannelOutcome> + Send {
            core::future::ready(ChannelOutcome::Sent { message_id: None })
        }
    }

    /// One manual transition as `write_dispatch_freeze` runs it.
    pub(super) async fn manual(
        db: &DurableDb,
        cell: LoadedGraph<'_>,
        action: crate::freeze::FreezeAction,
        actor: &str,
    ) {
        let store = GraphFreezeStore::new(cell, "2026-10-28T12:00:00Z".to_owned(), HOST_NOW_MS);
        crate::freeze::apply_transition(
            &store,
            &Sink,
            action,
            DispatchFreezeTrigger::Manual {
                actor: actor.to_owned(),
            },
            "2026-10-28T12:00:00Z",
        )
        .await
        .expect("transition");
        persist_freeze(db, &store, Some(actor), HOST_NOW_MS)
            .await
            .expect("persist");
    }

    #[tokio::test]
    async fn a_manual_freeze_names_who_engaged_and_who_cleared_it() {
        let db = test_db::memory_db().await.expect("db");
        let owner = GraphCell::default();
        let cell = owner.install(Graph::default());
        manual(
            &db,
            cell,
            crate::freeze::FreezeAction::Freeze,
            "octo-engager",
        )
        .await;

        let engaged = woken(&db).await;
        let record = engaged
            .loaded()
            .expect("woken")
            .with(|graph| graph.freeze().cloned())
            .expect("frozen after the wake");
        assert_eq!(
            record.trigger,
            DispatchFreezeTrigger::Manual {
                actor: "octo-engager".to_owned()
            }
        );

        manual(
            &db,
            cell,
            crate::freeze::FreezeAction::Clear,
            "octo-clearer",
        )
        .await;
        assert_eq!(
            row_actors(&db).await,
            vec![
                Some("octo-engager".to_owned()),
                Some("octo-clearer".to_owned())
            ],
            "the engage and the clear rows each name their own run"
        );
        let cleared = woken(&db).await;
        let transitions = cleared
            .loaded()
            .expect("woken")
            .with(|graph| graph.freeze_transitions());
        let last = transitions.first().expect("newest first: the clear");
        assert_eq!(last.event, FreezeTransitionEvent::Cleared);
        assert_eq!(
            last.trigger,
            Some(DispatchFreezeTrigger::Manual {
                actor: "octo-engager".to_owned()
            }),
            "a cleared line still echoes the trigger it cleared"
        );
    }

    /// A trusted submit and a queue mutation attribute their first row;
    /// a no-op mutation appends nothing at all.
    #[tokio::test]
    async fn trusted_mutations_attribute_their_first_row() {
        let db = test_db::memory_db().await.expect("db");
        let owner = GraphCell::default();
        let cell = owner.install(Graph::default());
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![0],
            nodes: vec![fixture::fixture_node(9_000_000, Vec::new())],
        };
        let task_id = tree.nodes[0].task_id.clone();
        commit_trees(
            cell,
            &db,
            std::slice::from_ref(&tree),
            Some("octo-submitter"),
            1,
        )
        .await
        .expect("submit");
        let cancel = QueueSelector {
            task_ids: vec![task_id],
            ..QueueSelector::default()
        };
        let cancelled = mutate(
            cell,
            &db,
            MutationKind::Cancel,
            &cancel,
            Some("octo-operator"),
            HOST_NOW_MS,
        )
        .await
        .expect("cancel");
        assert_eq!(cancelled, 1);
        let unknown = QueueSelector {
            task_ids: vec!["no-such-task".to_owned()],
            ..QueueSelector::default()
        };
        mutate(
            cell,
            &db,
            MutationKind::Cancel,
            &unknown,
            Some("octo-operator"),
            HOST_NOW_MS,
        )
        .await
        .expect("no-op cancel");
        assert_eq!(
            row_actors(&db).await,
            vec![
                Some("octo-submitter".to_owned()),
                Some("octo-operator".to_owned())
            ]
        );
    }
}

/// The miss lane's pending cap bounds the miss lane alone (stow#1058).
#[cfg(test)]
mod miss_cap_tests {
    use super::*;
    use crate::scheduler::drives::HOST_NOW_MS;
    use crate::scheduler::fixture;
    use crate::scheduler::graph::GraphCell;
    use crate::scheduler::test_db;
    use stow_types::api::SubmissionSource;

    /// Fixture rows far outside the seeded range, so every node is new.
    const FIRST_ROW: u32 = 6_000_000;

    fn tree(source: SubmissionSource, first: u32, nodes: u32) -> SubmissionTree {
        SubmissionTree {
            source,
            roots: Vec::new(),
            nodes: (first..first + nodes)
                .map(|n| fixture::fixture_node(n, Vec::new()))
                .collect(),
        }
    }

    /// A preheat backlog far above the cap leaves a CLI miss admitted
    /// and pending; the cap still refuses a miss batch past its own
    /// lane's depth.
    #[tokio::test]
    async fn preheat_backlog_does_not_count_against_the_miss_cap() {
        let db = test_db::memory_db().await.expect("db");
        let owner = GraphCell::default();
        let cell = owner.install(Graph::default());
        let settings = SchedulerSettings {
            max_queue_pending: 3,
            ..SchedulerSettings::default()
        };
        let backlog = tree(SubmissionSource::Preheat, FIRST_ROW, 50);
        submit(cell, &db, &settings, &[backlog], false, None, HOST_NOW_MS)
            .await
            .expect("preheat backlog");
        assert!(cell.with(|graph| graph.status().pending) > settings.max_queue_pending);

        let miss = tree(SubmissionSource::CacheMiss, FIRST_ROW + 100, 3);
        let admitted = submit(cell, &db, &settings, &[miss], true, None, HOST_NOW_MS)
            .await
            .expect("a miss is admitted under a preheat backlog");
        assert_eq!(admitted.inserted, 3);
        assert_eq!(cell.with(|graph| graph.miss_pending_depth()), 3);

        let over = tree(SubmissionSource::CacheMiss, FIRST_ROW + 200, 1);
        let refused = submit(cell, &db, &settings, &[over], true, None, HOST_NOW_MS)
            .await
            .expect_err("the miss lane's own depth still hits the cap");
        assert!(matches!(
            refused,
            QueueError::QueueFull { pending: 3, cap: 3 }
        ));
    }
}

/// The snapshot trigger is events OR bytes, whichever comes first: a
/// wake replays at most the byte threshold of log, whatever the
/// submissions weigh (stow#878 §3.3).
#[cfg(test)]
mod snapshot_trigger_tests {
    use super::*;
    use crate::scheduler::drives::HOST_NOW_MS;
    use crate::scheduler::fixture;
    use crate::scheduler::graph::GraphCell;
    use crate::scheduler::test_db;
    use stow_types::api::SubmissionSource;

    /// Fixture rows far outside the seeded range, so every node is new.
    const FIRST_ROW: u32 = 5_000_000;

    fn tree(first: u32, nodes: u32) -> SubmissionTree {
        SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: Vec::new(),
            nodes: (first..first + nodes)
                .map(|n| fixture::fixture_node(n, Vec::new()))
                .collect(),
        }
    }

    async fn tail_bytes(db: &DurableDb) -> u64 {
        let (covered, _, _) = store::snapshot_state(db).await.expect("watermark");
        db.query("SELECT COALESCE(SUM(LENGTH(event)), 0) FROM event_log WHERE seq > ?")
            .bind(covered)
            .fetch_scalar::<i64>()
            .await
            .map(|bytes| u64::try_from(bytes).expect("non-negative"))
            .expect("tail size")
    }

    #[tokio::test]
    async fn overlapping_validated_submissions_replay_and_resubmit_without_writes() {
        let db = test_db::memory_db().await.expect("db");
        let owner = GraphCell::default();
        let cell = owner.install(Graph::default());
        let trees = [tree(FIRST_ROW, 3), tree(FIRST_ROW + 1, 3)];
        let (inserted, unpublished) = commit_trees(cell, &db, &trees, None, HOST_NOW_MS)
            .await
            .expect("overlapping submit");
        assert_eq!(inserted, 4);
        assert_eq!(unpublished.len(), 6);
        let before = tail_bytes(&db).await;
        assert!(before > 0);
        let (replayed, _) = store::restore(&db, u64::MAX).await.expect("load");
        assert_eq!(replayed.status().pending, 4);
        let replay_owner = GraphCell::default();
        let replay_cell = replay_owner.install(replayed);
        let (inserted, replay_unpublished) =
            commit_trees(replay_cell, &db, &trees, None, HOST_NOW_MS + 1)
                .await
                .expect("resubmit after replay");
        assert_eq!(inserted, 0);
        assert_eq!(replay_unpublished, unpublished);
        assert_eq!(tail_bytes(&db).await, before);
    }

    #[tokio::test]
    async fn an_invalid_later_tree_changes_neither_graph_nor_log() {
        let db = test_db::memory_db().await.expect("db");
        let owner = GraphCell::default();
        let cell = owner.install(Graph::default());
        let mut invalid_id = tree(FIRST_ROW + 10, 1);
        invalid_id.nodes[0].task_id = "invalid".to_owned();
        let mut invalid_root = tree(FIRST_ROW + 10, 1);
        invalid_root.roots = vec![1];
        let mut invalid_dep = tree(FIRST_ROW + 10, 1);
        invalid_dep.nodes[0].deps = vec![1];
        for invalid in [invalid_id, invalid_root, invalid_dep] {
            let trees = [tree(FIRST_ROW, 3), invalid];
            assert!(matches!(
                commit_trees(cell, &db, &trees, None, HOST_NOW_MS).await,
                Err(QueueError::Invariant(_))
            ));
            assert_eq!(cell.with(|graph| graph.status().pending), 0);
            assert_eq!(tail_bytes(&db).await, 0);
        }
    }

    /// Submissions of any weight leave a tail of at most the byte
    /// threshold at the end of every turn, long before the event count
    /// is near its own.
    #[tokio::test]
    async fn the_tail_stays_under_the_byte_threshold_whatever_a_submission_weighs() {
        for (nodes, turns) in [(1_000u32, 80u32), (4_096, 40), (12_000, 40)] {
            let db = test_db::memory_db().await.expect("db");
            let owner = GraphCell::default();
            let cell = owner.install(Graph::default());
            let mut snapshots = 0u32;
            let mut widest = 0u64;
            for turn in 0..turns {
                let tree = tree(FIRST_ROW + turn * nodes, nodes);
                commit_trees(cell, &db, std::slice::from_ref(&tree), None, 1)
                    .await
                    .expect("submit");
                if snapshot_if_due(cell, &db, HOST_NOW_MS)
                    .await
                    .expect("snapshot")
                {
                    snapshots += 1;
                }
                let tail = tail_bytes(&db).await;
                widest = widest.max(tail);
                assert!(
                    tail <= store::SNAPSHOT_BYTE_THRESHOLD,
                    "{nodes}-node turns left {tail} bytes of tail after turn {turn}"
                );
                assert!(cell.with(|graph| graph.log_since_snapshot) <= 96);
            }
            assert!(snapshots >= 1, "{nodes}-node turns never snapshotted");
            // A wake of this store replays that tail into the same graph.
            let (woken, events) = store::restore(&db, u64::MAX).await.expect("load");
            eprintln!("tail events {events} bytes {}", tail_bytes(&db).await);
            assert_eq!(woken.sizes(), cell.with(|graph| graph.sizes()));
            eprintln!("{nodes}-node submissions: widest tail {widest} B, {snapshots} snapshots");
        }
    }

    /// One submission of the full production wave (275,000 nodes, about
    /// 140 MB of log): the turn's snapshot drops it, so the wake replays
    /// no tail and holds the compact graph, inside 128 MiB.
    #[tokio::test]
    async fn a_wake_after_a_full_wave_submission_replays_no_wave() {
        const WAVE: u32 = 275_000;
        let db = test_db::memory_db().await.expect("db");
        let owner = GraphCell::default();
        let cell = owner.install(Graph::default());
        let wave = tree(FIRST_ROW, WAVE);
        commit_trees(cell, &db, std::slice::from_ref(&wave), None, 1)
            .await
            .expect("submit the wave");
        assert!(
            cell.with(|graph| graph.log_bytes_since_snapshot) > 100 << 20,
            "the wave is over 100 MiB of log"
        );
        assert!(
            snapshot_if_due(cell, &db, HOST_NOW_MS)
                .await
                .expect("snapshot")
        );
        assert_eq!(tail_bytes(&db).await, 0);
        drop(wave);
        let (woken, events) = store::restore(&db, u64::MAX).await.expect("load");
        assert_eq!(events, 0);
        assert_eq!(woken.sizes().0, u64::from(WAVE));
        let heap = woken.heap_bytes();
        eprintln!("woken wave graph: {heap} B of arenas for {WAVE} nodes");
        assert!(heap < 128 << 20);
    }
}

/// The memory lines and the backlog (stow#1501).
#[cfg(test)]
mod backlog_tests {
    use super::*;
    use crate::scheduler::backlog::Lane;
    use crate::scheduler::drives::HOST_NOW_MS;
    use crate::scheduler::fixture;
    use crate::scheduler::graph::{GraphCell, PublishedNeeds};
    use crate::scheduler::test_db;
    use stow_types::api::SubmissionSource;

    /// Fixture rows far outside the seeded range, so every node is new.
    const FIRST_ROW: u32 = 7_000_000;

    /// `nodes` nodes from position `first`, each depending on the one
    /// before. Position `p` is fixture row `q * targets`, `q` being `p`
    /// stepped over the multiples of ten: every node sits on one target
    /// — a closure holds one (stow#1593), and the fixture spreads rows
    /// over the targets by `n % targets` — and none is host-side, whose
    /// edges onto target-side rows no resolve produces (stow#1566),
    /// while chains at overlapping positions share their nodes.
    fn chain(source: SubmissionSource, first: u32, nodes: u32) -> SubmissionTree {
        let targets = u32::try_from(stow_types::api::CI_TARGET_TRIPLES.len()).expect("fits u32");
        SubmissionTree {
            source,
            roots: vec![0],
            nodes: (0..nodes)
                .map(|k| {
                    let deps = if k == 0 { Vec::new() } else { vec![k - 1] };
                    let position = first + k;
                    // Positions start at 1: the step skips every tenth.
                    let row = position + (position - 1) / 9;
                    fixture::fixture_node(row * targets, deps)
                })
                .collect(),
        }
    }

    /// Lines no increment fits under: everything waits.
    fn full() -> SchedulerSettings {
        SchedulerSettings {
            memory_line_bytes: 0,
            small_memory_line_bytes: 0,
            ..SchedulerSettings::default()
        }
    }

    fn live() -> GraphCell {
        let owner = GraphCell::default();
        owner.install(Graph::default());
        owner
    }

    async fn put(
        cell: LoadedGraph<'_>,
        db: &DurableDb,
        settings: &SchedulerSettings,
        trees: &[SubmissionTree],
    ) -> Submitted {
        submit_trees(cell, db, settings, trees, None, HOST_NOW_MS)
            .await
            .expect("submit")
    }

    fn nodes_held(cell: LoadedGraph<'_>) -> u64 {
        cell.with(|graph| graph.sizes().0)
    }

    /// The `Submit` parts the log holds, as `(source, first node)`.
    async fn log_sources(db: &DurableDb) -> Vec<(SubmissionSource, String)> {
        store::log_page(db, 0, 1_000)
            .await
            .expect("log")
            .into_iter()
            .filter_map(|(_, logged)| match logged.event {
                SchedulerEvent::Submit {
                    source,
                    part: 0,
                    nodes,
                    ..
                } => Some((source, nodes[0].task_id.clone())),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn only_a_trusted_retained_repair_can_restore_slots_ahead_of_the_backlog() {
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let settings = SchedulerSettings::default();
        let source = SubmissionSource::Operations { priority: 37 };
        let mut tree = chain(source, FIRST_ROW, 3);
        tree.roots = vec![2];
        let trees = std::slice::from_ref(&tree);
        assert_eq!(put(cell, &db, &settings, trees).await.inserted, 3);
        let targets = u32::try_from(stow_types::api::CI_TARGET_TRIPLES.len()).unwrap();
        let leaf = (FIRST_ROW + (FIRST_ROW - 1) / 9) * targets;
        for retire in [false, true] {
            let mut events = cell.with(|graph| fixture::slice_reports(graph, leaf, leaf));
            if retire {
                let [SchedulerEvent::SliceReport { added, retired, .. }] = events.as_mut_slice()
                else {
                    panic!("expected a single leaf report");
                };
                std::mem::swap(added, retired);
            }
            commit(cell, &db, &events, HOST_NOW_MS).await.unwrap();
        }
        assert_eq!(cell.with(|g| g.status().pending), 2);
        let ahead = chain(source, FIRST_ROW + 100, 3);
        let earlier = HOST_NOW_MS - 17;
        backlog::push(cell, &db, &ahead, Some("first"), earlier)
            .await
            .unwrap();
        let actor = Some("operations");
        let repair = |batch, limits| submit_trees(cell, &db, limits, batch, actor, HOST_NOW_MS);
        let mut stronger = tree.clone();
        stronger.nodes[0].explicit_spelling = stow_types::public_cache::ExplicitSpelling::KeysApart;
        let mut preheat = tree.clone();
        preheat.source = SubmissionSource::Preheat;
        let mixed = chain(source, FIRST_ROW, 4);
        let waiting = [stronger, preheat, mixed];
        assert_eq!(
            repair(&waiting, &settings).await.unwrap().backlogged,
            [0, 1, 2]
        );
        assert_eq!(put(cell, &db, &settings, trees).await.backlogged, [0]);
        let no_room = full();
        assert_eq!(repair(trees, &no_room).await.unwrap().backlogged, [0]);
        let before = cell.with(|g| g.backlog);
        let small = SchedulerSettings {
            memory_line_bytes: 0,
            ..settings
        };
        assert_eq!(repair(trees, &small).await.unwrap().inserted, 1);
        let duplicate = repair(trees, &small).await.unwrap();
        assert_eq!(duplicate.inserted, 0);
        assert_eq!(duplicate.backlogged, [] as [usize; 0]);
        assert_eq!(cell.with(|g| g.backlog), before);
        let (restored, _) = store::restore(&db, u64::MAX).await.unwrap();
        assert_eq!(restored.status().pending, 3);
        assert_eq!(restored.backlog, before);
        let head = backlog::head(&db, Lane::Operations).await.unwrap();
        assert_eq!(head.tree, ahead);
        assert_eq!(head.actor.as_deref(), Some("first"));
        assert_eq!(head.submitted_ms, earlier);
    }

    #[tokio::test]
    async fn a_higher_lane_can_supply_the_entire_blocked_head() {
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let mut tree = chain(SubmissionSource::Preheat, FIRST_ROW, 1);
        put(cell, &db, &full(), std::slice::from_ref(&tree)).await;
        assert_eq!(admit_backlog(cell, &db, &full()).await.unwrap(), 0);
        assert_eq!(cell.with(|g| g.admission_lane(&full())), None);
        tree.source = SubmissionSource::CacheMiss;
        let higher = put(cell, &db, &SchedulerSettings::default(), &[tree]).await;
        assert_eq!(higher.inserted, 1);
        assert_eq!(admit_backlog(cell, &db, &full()).await.unwrap(), 1);
        assert_eq!(cell.with(|g| g.backlog.entries()), 0);
        assert_eq!(log_sources(&db).await.len(), 1);
        let (restored, _) = store::restore(&db, u64::MAX).await.unwrap();
        assert_eq!(restored.backlog.entries(), 0);
        assert_eq!(restored.status().pending, 1);
        assert_eq!(restored.shape_by_key(), cell.with(|g| g.shape_by_key()));
    }

    #[tokio::test]
    async fn publishing_an_absent_head_saves_its_state_slot() {
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let head = chain(SubmissionSource::Preheat, FIRST_ROW, 1);
        let validated = ValidatedSubmission::new(&head).unwrap();
        let mut growth = cell.with(|graph| {
            graph
                .merge_growth(&validated, &mut PublishedNeeds::default(), &mut Vec::new())
                .unwrap()
        });
        assert_eq!(growth.stateful, 1);
        growth.stateful = 0;
        let bytes = cell.with(|graph| graph.resident_counts().grown(growth, 0).bytes());
        let settings = SchedulerSettings {
            memory_line_bytes: bytes,
            small_memory_line_bytes: bytes,
            ..SchedulerSettings::default()
        };
        put(cell, &db, &settings, &[head]).await;
        assert_eq!(admit_backlog(cell, &db, &settings).await.unwrap(), 0);
        assert_eq!(cell.with(|g| g.admission_lane(&settings)), None);
        let targets = u32::try_from(stow_types::api::CI_TARGET_TRIPLES.len()).unwrap();
        let leaf = (FIRST_ROW + (FIRST_ROW - 1) / 9) * targets;
        let events = cell.with(|graph| fixture::slice_reports(graph, leaf, leaf));
        commit(cell, &db, &events, HOST_NOW_MS).await.unwrap();
        assert_eq!(admit_backlog(cell, &db, &settings).await.unwrap(), 1);
        assert_eq!(cell.with(|g| g.backlog.entries()), 0);
        assert_eq!(cell.with(|g| g.status().pending), 0);
    }

    #[tokio::test]
    async fn a_blocked_head_reuses_the_next_vacant_state() {
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let source = SubmissionSource::Preheat;
        // Fill a state arena chunk. The first node remains referenced
        // when published, so only its state slot becomes available.
        let mut tree = chain(source, FIRST_ROW, 1024);
        tree.roots = vec![1023];
        commit_trees(cell, &db, &[tree], None, HOST_NOW_MS)
            .await
            .unwrap();
        let head = chain(source, FIRST_ROW + 1024, 1);
        let at = HOST_NOW_MS - 17;
        backlog::push(cell, &db, &head, None, at).await.unwrap();
        let validated = ValidatedSubmission::new(&head).unwrap();
        let growth = cell.with(|graph| {
            graph
                .merge_growth(&validated, &mut PublishedNeeds::default(), &mut Vec::new())
                .unwrap()
        });
        let bytes = cell.with(|graph| graph.resident_counts().grown(growth, 1).bytes());
        let settings = SchedulerSettings {
            memory_line_bytes: bytes,
            small_memory_line_bytes: bytes,
            ..SchedulerSettings::default()
        };
        assert_eq!(admit_backlog(cell, &db, &settings).await.unwrap(), 0);
        assert_eq!(cell.with(|g| g.admission_lane(&settings)), None);
        let targets = u32::try_from(stow_types::api::CI_TARGET_TRIPLES.len()).unwrap();
        let leaf = (FIRST_ROW + (FIRST_ROW - 1) / 9) * targets;
        let events = cell.with(|graph| fixture::slice_reports(graph, leaf, leaf));
        commit(cell, &db, &events, HOST_NOW_MS).await.unwrap();
        assert_eq!(cell.with(|g| g.vacant_states()), 1);
        assert!(cell.with(|g| Room::of(g).take(&settings, growth).is_ok()));
        assert_eq!(admit_backlog(cell, &db, &settings).await.unwrap(), 1);
        assert_eq!(cell.with(|g| g.backlog.entries()), 0);
        let (restored, _) = store::restore(&db, u64::MAX).await.unwrap();
        assert_eq!(
            restored.shape_by_key(),
            cell.with(|graph| graph.shape_by_key())
        );
        assert_eq!(restored.backlog.entries(), 0);
        assert_eq!(restored.status().pending, 1024);
    }

    #[tokio::test]
    async fn stronger_spelling_waits_for_room_and_replays_once() {
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let settings = SchedulerSettings::default();
        let mut tree = chain(SubmissionSource::Preheat, FIRST_ROW, 3);
        tree.roots = vec![2];
        let submitted = put(cell, &db, &settings, std::slice::from_ref(&tree)).await;
        assert_eq!(submitted.inserted, 3);
        // The first fixture row of this chain is the native-only leaf.
        let targets = u32::try_from(stow_types::api::CI_TARGET_TRIPLES.len()).unwrap();
        let leaf = (FIRST_ROW + (FIRST_ROW - 1) / 9) * targets;
        let events = cell.with(|graph| fixture::slice_reports(graph, leaf, leaf));
        commit(cell, &db, &events, HOST_NOW_MS).await.unwrap();
        assert_eq!(cell.with(|graph| graph.status().pending), 2);
        // Fill a byte of the state bitmap so reactivation adds a byte.
        let filler = chain(SubmissionSource::Preheat, FIRST_ROW + 3, 6);
        assert_eq!(put(cell, &db, &settings, &[filler]).await.inserted, 6);
        assert_eq!(cell.with(|graph| graph.vacant_states()), 0);
        tree.nodes[0].explicit_spelling = stow_types::public_cache::ExplicitSpelling::KeysApart;
        let trees = std::slice::from_ref(&tree);
        let waiting = put(cell, &db, &full(), trees).await;
        assert_eq!(waiting.backlogged, [0]);
        assert_eq!(cell.with(|graph| graph.status().pending), 8);
        assert_eq!(admit_backlog(cell, &db, &settings).await.unwrap(), 1);
        assert_eq!(cell.with(|graph| graph.status().pending), 9);
        let (restored, _) = store::restore(&db, u64::MAX).await.unwrap();
        assert_eq!(
            cell.with(|graph| graph.shape_by_key()),
            restored.shape_by_key()
        );
        let replay = GraphCell::default();
        let before = log_sources(&db).await;
        let same = put(replay.install(restored), &db, &full(), trees).await;
        assert_eq!(same.backlogged, [] as [usize; 0]);
        assert_eq!(same.inserted, 0);
        assert_eq!(log_sources(&db).await, before);
    }

    /// The increment the merge predicts is what it adds: nodes, edges,
    /// strings, text and states exactly, ready entries as an upper
    /// bound.
    #[tokio::test]
    async fn the_predicted_growth_is_what_a_merge_adds() {
        let db = test_db::memory_db().await.expect("db");
        let owner = live();
        let cell = owner.loaded().expect("loaded");
        // Hold some nodes first, so the strings the tree shares with
        // them are not new.
        commit_trees(
            cell,
            &db,
            &[chain(SubmissionSource::Preheat, FIRST_ROW, 30)],
            None,
            1,
        )
        .await
        .expect("first");
        let tree = chain(SubmissionSource::CacheMiss, FIRST_ROW + 20, 60);
        let before = cell.with(|graph| graph.resident_counts());
        let vacant = cell.with(|graph| graph.vacant_states());
        let mut predicted_unpublished = Vec::new();
        let growth = cell.with(|graph| {
            let validated = ValidatedSubmission::new(&tree).expect("valid");
            graph
                .merge_growth(
                    &validated,
                    &mut PublishedNeeds::default(),
                    &mut predicted_unpublished,
                )
                .expect("growth")
        });
        // Rows 20..30 are held already.
        assert_eq!(growth.nodes, 50);
        let (_, unpublished) = commit_trees(cell, &db, &[tree], None, 2)
            .await
            .expect("merge");
        assert_eq!(
            predicted_unpublished, unpublished,
            "the growth names the misses the merge reports"
        );
        let after = cell.with(|graph| graph.resident_counts());
        let predicted = before.grown(growth, vacant);
        assert_eq!(
            (
                after.nodes,
                after.states,
                after.edges,
                after.strings,
                after.text
            ),
            (
                predicted.nodes,
                predicted.states,
                predicted.edges,
                predicted.strings,
                predicted.text
            )
        );
        assert!(after.ready <= predicted.ready);
    }

    async fn store_test_frame(
        db: &DurableDb,
        seq: i64,
        event: &SchedulerEvent,
        level: flate2::Compression,
    ) {
        let frame = backlog::compress(&store::encode_event(event).unwrap(), level).unwrap();
        db.query("UPDATE backlog SET event = ? WHERE seq = ?")
            .bind(frame)
            .bind(seq)
            .execute()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn repacking_waiting_entries_preserves_priority_and_survives_admission() {
        use stow_types::api::BacklogRepack;
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let tree = chain(
            SubmissionSource::Operations {
                priority: queue::REQUEST_PRIORITY,
            },
            FIRST_ROW,
            2049,
        );
        let submitted = HOST_NOW_MS - 37;
        backlog::push(cell, &db, &tree, Some("operations"), submitted)
            .await
            .unwrap();
        let logical = cell.with(|g| g.backlog);
        let mut parts = store::submission_events(&tree);
        let first = parts.next().unwrap();
        let mut bad = parts.next().unwrap();
        let second = bad.clone();
        store_test_frame(&db, 1, &first, flate2::Compression::fast()).await;
        if let SchedulerEvent::Submit { parts, .. } = &mut bad {
            *parts += 1;
        }
        store_test_frame(&db, 2, &bad, flate2::Compression::none()).await;
        let apply = BacklogRepack {
            after: 0,
            apply: true,
        };
        assert!(backlog::head(&db, Lane::PriorityOperations).await.is_err());
        assert!(backlog::repack(&db, apply).await.is_err());
        store_test_frame(&db, 2, &second, flate2::Compression::none()).await;
        // Starting halfway through a submission would lose its actor.
        assert!(
            backlog::repack(&db, BacklogRepack { after: 1, ..apply })
                .await
                .is_err()
        );
        let preview = backlog::repack(
            &db,
            BacklogRepack {
                apply: false,
                ..apply
            },
        )
        .await
        .unwrap();
        assert_eq!(preview.checked, 3);
        assert!(preview.smaller >= 2 && preview.packed < preview.original);
        let report = backlog::repack(&db, apply).await.unwrap();
        assert_eq!(report, preview);
        let repeated = backlog::repack(&db, apply).await.unwrap();
        assert_eq!(repeated.after, report.after);
        assert_eq!(repeated.smaller, 0);
        assert_eq!(repeated.original, report.packed);
        assert_eq!(backlog::load_tally(&db).await.unwrap(), logical);
        assert_eq!(cell.with(|g| g.backlog), logical);

        let later = chain(SubmissionSource::Preheat, FIRST_ROW + 3000, 2);
        backlog::push(cell, &db, &later, None, HOST_NOW_MS)
            .await
            .unwrap();
        let held = backlog::head(&db, Lane::PriorityOperations).await.unwrap();
        assert_eq!(held.actor.as_deref(), Some("operations"));
        assert_eq!(held.submitted_ms, submitted);
        assert_eq!(held.tree, tree);
        backlog::remove(cell, &db, &held).await.unwrap();
        let next = backlog::repack(
            &db,
            BacklogRepack {
                after: report.after,
                ..apply
            },
        )
        .await
        .unwrap();
        assert_eq!(next.checked, 1);
        assert_eq!(next.smaller, 0);
        assert!(next.done);
        assert_eq!(backlog::head(&db, Lane::Preheat).await.unwrap().tree, later);
    }

    #[tokio::test]
    async fn backlog_cursor_does_not_skip_the_first_entry_after_a_page() {
        use stow_types::api::BacklogRepack;
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let small = chain(SubmissionSource::Preheat, FIRST_ROW, 1);
        for _ in 0..=store::LOG_PAGE_ROWS {
            backlog::push(cell, &db, &small, None, HOST_NOW_MS)
                .await
                .unwrap();
        }
        let page = BacklogRepack {
            after: 0,
            apply: true,
        };
        let a = backlog::repack(&db, page).await.unwrap();
        assert_eq!(a.checked, u64::from(store::LOG_PAGE_ROWS));
        assert!(!a.done);
        let b = backlog::repack(
            &db,
            BacklogRepack {
                after: a.after,
                ..page
            },
        )
        .await
        .unwrap();
        assert_eq!(b.after, a.after + 1);
        assert_eq!(b.checked, 1);
        assert!(b.done);
    }

    #[tokio::test]
    async fn compressed_backlog_preserves_multipart_trees_and_admission_metadata() {
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let tree = chain(
            SubmissionSource::Operations { priority: 37 },
            FIRST_ROW,
            2049,
        );
        let actor = "operations";
        let at = HOST_NOW_MS - 17;
        super::backlog::push(cell, &db, &tree, Some(actor), at)
            .await
            .unwrap();
        let initial = cell.with(|g| g.backlog);
        let later = chain(SubmissionSource::Preheat, FIRST_ROW + 3000, 3);
        super::backlog::push(cell, &db, &later, None, HOST_NOW_MS)
            .await
            .unwrap();
        let tally = super::backlog::load_tally(&db).await.unwrap();
        assert_eq!(tally, cell.with(|g| g.backlog));
        assert_eq!(tally.entries(), 2);
        let entry = super::backlog::head(&db, Lane::Operations).await.unwrap();
        assert_eq!(entry.tree, tree);
        assert_eq!(entry.actor.as_deref(), Some(actor));
        assert_eq!(entry.submitted_ms, at);
        assert_eq!(entry.bytes(), initial.bytes());
        let next = super::backlog::head(&db, Lane::Preheat).await.unwrap();
        assert_eq!(next.tree, later);
        assert_eq!(
            admit_backlog(cell, &db, &SchedulerSettings::default())
                .await
                .unwrap(),
            2
        );
        assert_eq!(cell.with(|g| g.backlog.entries()), 0);
        assert_eq!(super::backlog::load_tally(&db).await.unwrap().bytes(), 0);
    }

    fn script_tree_with_nodes(len: usize) -> SubmissionTree {
        let (mut tree, request) = crate::scheduler::drives::script_pair().unwrap();
        let mut unrelated = request.replacement.unwrap();
        unrelated.dependency_subgraph.nodes.clear();
        unrelated.dependency_subgraph.root_deps.clear();
        for i in tree.nodes.len()..len {
            unrelated.crate_name =
                stow_types::identity::CrateName::parse(format!("other-{i}")).unwrap();
            tree.roots.push(u32::try_from(tree.nodes.len()).unwrap());
            tree.nodes.extend(
                SubmissionTree::from_enqueue_requests(
                    tree.source,
                    std::slice::from_ref(&unrelated),
                )
                .unwrap()
                .nodes,
            );
        }
        tree.nodes[2].downloads = 472;
        tree
    }

    #[tokio::test]
    async fn script_scan_validates_and_keeps_paged_multipart_work() {
        use crate::scheduler::drives::waiting_change;
        use stow_types::api::script_scan::{Page, Scan};
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        // One node past the stored part boundary.
        let tree = script_tree_with_nodes(1025);
        backlog::push(cell, &db, &tree, Some("ops"), HOST_NOW_MS)
            .await
            .unwrap();
        let later = chain(SubmissionSource::Preheat, FIRST_ROW, 3);
        backlog::push(cell, &db, &later, None, HOST_NOW_MS + 1)
            .await
            .unwrap();
        let read = |scan| script_scan(cell, &db, scan);
        let Page::Waiting(Some(entry)) = read(Scan::Waiting(0)).await.unwrap() else {
            panic!()
        };
        assert_eq!(entry.last, entry.first + 1);
        let change = waiting_change(&entry).unwrap();
        let expected = entry.rewritten(&change).unwrap();
        for pins in [
            vec![(1, 2)],
            vec![(1, 0)],
            vec![(2, 3)],
            vec![(3, 4)],
            vec![(2, usize::MAX)],
        ] {
            let mut invalid = change.clone();
            invalid.pins = pins.into_iter().collect();
            assert!(read(Scan::Apply(invalid)).await.is_err());
        }
        let mut missing = change.clone();
        missing.roots.clear();
        assert!(read(Scan::Apply(missing)).await.is_err());
        let Page::Waiting(Some(mut actual)) = read(Scan::Apply(change.clone())).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(actual.tree, expected);
        assert_eq!(actual.tree.nodes[2].downloads, 472);
        assert_eq!(actual.tree.nodes[3..], tree.nodes[3..]);
        assert_eq!(actual.tree.roots, tree.roots);
        actual.tree = tree;
        assert_eq!(actual, entry);
        assert!(matches!(
            read(Scan::Apply(change)).await.unwrap(),
            Page::Changed
        ));
        let Page::Waiting(Some(next)) = read(Scan::Waiting(entry.last)).await.unwrap() else {
            panic!()
        };
        assert_eq!(next.tree, later);
        assert!(matches!(
            read(Scan::Waiting(next.last)).await.unwrap(),
            Page::Waiting(None)
        ));
        let tally = backlog::load_tally(&db).await.unwrap();
        assert_eq!(tally, cell.with(|g| g.backlog));
        assert_eq!(tally.entries(), 2);
        assert_eq!(
            backlog::head(&db, Lane::Operations).await.unwrap().tree,
            expected
        );
        assert_eq!(
            admit_backlog(cell, &db, &SchedulerSettings::default())
                .await
                .unwrap(),
            2
        );
        assert_eq!(backlog::load_tally(&db).await.unwrap().bytes(), 0);
    }

    #[tokio::test]
    async fn script_scan_rejects_a_change_in_part_count_before_writing() {
        use crate::scheduler::drives::waiting_change;
        use stow_types::api::script_scan::{Page, Scan};

        // A standalone host adds a variant. A pinned host already present
        // as another root lets the same repair remove a slot instead.
        let mut full = script_tree_with_nodes(1024);
        full.roots.push(2);
        let mut over = script_tree_with_nodes(1024);
        over.nodes.push(pinned_tree().nodes[2].clone());
        over.roots.push(1024);
        for (tree, expected) in [(full, 1025), (over, 1024)] {
            let db = test_db::memory_db().await.unwrap();
            let owner = live();
            let cell = owner.loaded().unwrap();
            let read = |scan| script_scan(cell, &db, scan);
            backlog::push(cell, &db, &tree, Some("ops"), HOST_NOW_MS)
                .await
                .unwrap();
            let Page::Waiting(Some(original)) = read(Scan::Waiting(0)).await.unwrap() else {
                panic!()
            };

            assert_eq!(original.first == original.last, tree.nodes.len() == 1024);
            let tally = backlog::load_tally(&db).await.unwrap();
            let change = waiting_change(&original).unwrap();
            assert_eq!(original.rewritten(&change).unwrap().nodes.len(), expected);
            assert!(matches!(
                read(Scan::Apply(change)).await,
                Err(QueueError::Invariant(reason)) if reason == "waiting part count changed"
            ));
            let Page::Waiting(Some(unchanged)) = read(Scan::Waiting(0)).await.unwrap() else {
                panic!()
            };
            assert_eq!(unchanged, original);
            assert_eq!(backlog::load_tally(&db).await.unwrap(), tally);
            assert_eq!(cell.with(|g| g.backlog), tally);
        }
    }

    #[test]
    fn a_dependency_requested_as_a_root_keeps_its_requirements_in_either_order() {
        use stow_types::public_cache::ExplicitSpelling::KeysApart;
        let (tree, migration) = crate::scheduler::drives::script_pair().unwrap();
        let mut parent = migration.replacement.unwrap();
        parent.dependency_subgraph.nodes[0].keys_apart = false;
        let mut child = parent.clone();
        let target = &parent.dependency_subgraph.nodes[0];
        child.crate_name = target.crate_name.clone();
        child.version = target.version.clone();
        child.host_side = target.host_side;
        child.dependency_subgraph.nodes.clear();
        child.dependency_subgraph.root_deps.clear();
        child.downloads = 71;
        child.preserve_lockfile = true;
        let mut requests = [parent, child];
        for index in [1, 0] {
            let result = SubmissionTree::from_enqueue_requests(tree.source, &requests).unwrap();
            assert_eq!(result.nodes.len(), 3);
            let node = &result.nodes[result.roots[index] as usize];
            assert_eq!(node.task_id, tree.nodes[1].task_id);
            assert_eq!(node.downloads, 71);
            assert_eq!(node.explicit_spelling, KeysApart);
            assert!(node.preserve_lockfile);
            assert!(!result.nodes[result.roots[1 - index] as usize].preserve_lockfile);
            requests.reverse();
        }
    }

    fn pinned_tree() -> SubmissionTree {
        let (tree, migration) = crate::scheduler::drives::script_pair().unwrap();
        SubmissionTree::from_enqueue_requests(tree.source, &[migration.replacement.unwrap()])
            .unwrap()
    }

    #[test]
    fn waiting_pins_share_converging_nodes_in_either_root_order() {
        use crate::scheduler::drives::{script_pair, waiting_change};
        use stow_types::api::script_scan::Waiting;
        use stow_types::public_cache::ExplicitSpelling::{KeysApart, KeysAsNative};

        let (mut tree, _) = script_pair().unwrap();
        let pinned = pinned_tree();
        tree.nodes.push(pinned.nodes[2].clone());
        let mut parent = pinned.nodes[0].clone();
        parent.deps = vec![1, 3];
        tree.nodes.push(parent);
        tree.nodes[2].downloads = 71;
        tree.nodes[2].explicit_spelling = KeysAsNative;
        tree.nodes[3].explicit_spelling = KeysApart;
        tree.nodes[4].downloads = 39;
        for roots in [
            vec![0, 3, 4],
            vec![4, 3, 0],
            vec![0, 3, 2, 4],
            vec![4, 3, 0, 2],
            vec![2, 0, 3, 4],
        ] {
            tree.roots = roots;
            let mut entry = Waiting {
                first: 1,
                last: 1,
                actor: None,
                submitted_ms: HOST_NOW_MS,
                tree: tree.clone(),
            };
            let change = waiting_change(&entry).unwrap();
            entry.tree = entry.rewritten(&change).unwrap();
            entry.verified().unwrap();
            assert!(entry.rewritten(&change).is_err());
            let result = &entry.tree;
            assert_eq!(result.roots.len(), tree.roots.len());
            assert_eq!(result.nodes.len(), 3 + usize::from(tree.roots.contains(&2)));
            for (&old, &new) in tree.roots.iter().zip(&result.roots) {
                let n = &result.nodes[new as usize];
                match old {
                    0 | 4 => {
                        assert_eq!(n.task_id, change.roots[&0]);
                        assert_eq!(n.downloads, 39);
                        assert_eq!(
                            result.nodes[n.deps[1] as usize].task_id,
                            tree.nodes[3].task_id
                        );
                    }
                    2 => assert_eq!(n, &tree.nodes[2]),
                    3 => {
                        assert_eq!(n.task_id, tree.nodes[3].task_id);
                        assert_eq!(n.downloads, 71);
                        assert_eq!(n.explicit_spelling, KeysApart);
                        assert_eq!(result.nodes[n.deps[0] as usize], tree.nodes[1]);
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    #[test]
    fn waiting_pin_preserves_a_standalone_host_and_its_consumers() {
        use crate::scheduler::drives::{script_pair, waiting_change};
        use stow_types::api::script_scan::Waiting;
        let (mut tree, request) = script_pair().unwrap();
        let mut other = request.replacement.unwrap();
        other.crate_name = stow_types::identity::CrateName::parse("host-consumer").unwrap();
        other.dependency_subgraph.nodes.remove(0);
        other.dependency_subgraph.nodes[0].deps.clear();
        other.dependency_subgraph.root_deps = vec![0];
        let second = SubmissionTree::from_enqueue_requests(tree.source, &[other]).unwrap();
        tree.nodes.push(second.nodes[0].clone());
        tree.nodes[3].deps = vec![2];
        tree.nodes[2].downloads = 71;
        for roots in [vec![0, 2, 3], vec![3, 2, 0]] {
            tree.roots = roots;
            let entry = Waiting {
                first: 1,
                last: 1,
                actor: None,
                submitted_ms: HOST_NOW_MS,
                tree: tree.clone(),
            };
            let change = waiting_change(&entry).unwrap();
            let result = entry.rewritten(&change).unwrap();
            assert_eq!(result.nodes.len(), 5);
            for (&original, &next) in tree.roots.iter().zip(&result.roots) {
                let n = &result.nodes[next as usize];
                match original {
                    0 => assert_eq!(n.task_id, change.roots[&0]),
                    2 => assert_eq!(n, &tree.nodes[2]),
                    3 => {
                        assert_eq!(n.task_id, tree.nodes[3].task_id);
                        assert_eq!(result.nodes[n.deps[0] as usize], tree.nodes[2]);
                    }
                    _ => unreachable!(),
                }
            }
            let mut after = entry;
            after.tree = result;
            after.verified().unwrap();
            assert!(after.rewritten(&change).is_err());
        }
    }

    #[test]
    fn waiting_pins_follow_each_roots_own_dependency_slots() {
        use crate::scheduler::drives::{script_pair, waiting_change};
        use stow_types::api::script_scan::Waiting;
        use stow_types::public_cache::ExplicitSpelling::{KeysApart, KeysAsNative};

        let (mut tree, _) = script_pair().unwrap();
        // The second copy puts the host before the target in storage.
        tree.nodes.extend([
            tree.nodes[0].clone(),
            tree.nodes[2].clone(),
            tree.nodes[1].clone(),
            tree.nodes[2].clone(),
        ]);
        tree.nodes[3].deps = vec![5, 4];
        tree.nodes[2].explicit_spelling = KeysAsNative;
        tree.nodes[2].downloads = 71;
        tree.nodes[5].downloads = 39;
        tree.nodes[3].downloads = 27;
        tree.nodes[6].downloads = 11;
        for roots in [vec![0, 3, 6, 0], vec![6, 3, 0, 3]] {
            tree.roots = roots;
            let mut entry = Waiting {
                first: 1,
                last: 1,
                actor: None,
                submitted_ms: HOST_NOW_MS,
                tree: tree.clone(),
            };
            let mut change = waiting_change(&entry).unwrap();
            change.pins = [(6, 5)].into();
            assert!(entry.rewritten(&change).is_err());
            change.roots.insert(3, change.roots[&0].clone());
            let expected = entry.rewritten(&change).unwrap();
            change.pins = [(2, 1)].into();
            assert_eq!(entry.rewritten(&change).unwrap(), expected);
            change.pins.insert(4, 5);
            assert!(entry.rewritten(&change).is_err());
            change.pins.remove(&4);
            entry.tree = expected;
            entry.verified().unwrap();
            assert!(entry.rewritten(&change).is_err());
            let result = &entry.tree;
            assert_eq!(result.nodes.len(), 4);
            assert_eq!(tree.roots.len(), result.roots.len());
            for (&old, &new) in tree.roots.iter().zip(&result.roots) {
                let node = &result.nodes[new as usize];
                if old == 6 {
                    assert_eq!(node, &tree.nodes[6]);
                    continue;
                }
                assert_eq!(node.task_id, change.roots[&(old as usize)]);
                assert_eq!(node.downloads, 27);
                let target = &result.nodes[node.deps[0] as usize];
                let host = &result.nodes[node.deps[1] as usize];
                assert_eq!(target, &tree.nodes[5]);
                assert_eq!(host.downloads, 71);
                assert_eq!(host.explicit_spelling, KeysApart);
                assert_eq!(host.deps, [node.deps[0]]);
            }
        }
    }

    #[test]
    fn waiting_pins_reject_ambiguous_unreachable_and_corrupt_copies() {
        use crate::scheduler::drives::{script_pair, waiting_change};
        use stow_types::api::script_scan::Waiting;
        let (mut tree, _) = script_pair().unwrap();
        tree.nodes.push(tree.nodes[2].clone());
        let mut entry = Waiting {
            first: 1,
            last: 1,
            actor: None,
            submitted_ms: HOST_NOW_MS,
            tree,
        };
        let reject = |entry: &Waiting, reason: &str| {
            let change = waiting_change(entry).unwrap();
            assert!(
                entry
                    .rewritten(&change)
                    .unwrap_err()
                    .to_string()
                    .contains(reason)
            );
        };
        reject(&entry, "unreachable waiting node");
        entry.tree.nodes[0].deps.push(3);
        reject(&entry, "ambiguous dependency");
        entry.tree.nodes[0].deps.pop();
        entry.tree.roots.push(3);
        entry.tree.nodes[3].task_id = entry.tree.nodes[1].task_id.clone();
        reject(&entry, "invalid waiting identity");
    }

    #[test]
    fn script_scan_requires_every_affected_root_and_the_original_envelope() {
        use crate::scheduler::drives::{script_pair, waiting_change};
        use stow_types::api::script_scan::Waiting;
        let (mut tree, request) = script_pair().unwrap();
        let mut other = request.replacement.unwrap();
        other.crate_name = stow_types::identity::CrateName::parse("other").unwrap();
        let replacement = other.task_id().unwrap();
        other.dependency_subgraph.nodes[1].deps.clear();
        let second = SubmissionTree::from_enqueue_requests(tree.source, &[other]).unwrap();
        tree.nodes.push(second.nodes[0].clone());
        tree.roots.push(3);
        let mut entry = Waiting {
            first: 1,
            last: 1,
            actor: Some("ops".into()),
            submitted_ms: HOST_NOW_MS,
            tree,
        };
        let mut change = waiting_change(&entry).unwrap();
        assert!(entry.rewritten(&change).is_err());
        change.roots.insert(3, replacement);
        let expected = entry.rewritten(&change).unwrap();
        assert_eq!(expected.nodes[3].task_id, change.roots[&3]);
        entry.submitted_ms += 1;
        assert!(entry.rewritten(&change).is_err());
        entry.submitted_ms -= 1;
        entry.actor = None;
        assert!(entry.rewritten(&change).is_err());
        entry.tree.nodes[2].preserve_lockfile = true;
        change.before = entry.digest().unwrap();
        assert!(entry.rewritten(&change).is_err());
        entry.tree.nodes[2].preserve_lockfile = false;
        entry.tree.nodes[0].task_id = expected.nodes[0].task_id.clone();
        change.before = entry.digest().unwrap();
        assert!(entry.rewritten(&change).is_err());
    }

    #[tokio::test]
    async fn script_scan_considers_every_target_profile_in_either_order() {
        use stow_types::api::script_scan::{Page, Scan};
        use stow_types::node_profile::NodeProfile;

        for reverse in [false, true] {
            let db = test_db::memory_db().await.unwrap();
            let owner = live();
            let cell = owner.loaded().unwrap();
            let (tree, request) = crate::scheduler::drives::script_pair().unwrap();
            let mut root = request.replacement.unwrap();
            root.host_side = false;
            let deps = &mut root.dependency_subgraph;
            deps.nodes[1].deps.clear();
            let mut other = deps.nodes[0].clone();
            other.profile = NodeProfile::Release;
            deps.nodes.push(other);
            deps.root_deps.push(2);
            if reverse {
                deps.nodes.swap(0, 2);
            }
            let version = root.rustc_version.clone();
            let id = root.task_id().unwrap();
            let mixed = SubmissionTree::from_enqueue_requests(tree.source, &[root]).unwrap();
            let report = put(cell, &db, &SchedulerSettings::default(), &[mixed]).await;
            assert_eq!(report.inserted, 4);
            let (cold, _) = store::restore(&db, u64::MAX).await.unwrap();
            let journal = GraphCell::default();
            for active in [cell, journal.install(cold)] {
                let scan = Scan::Resident {
                    start: 0,
                    version: version.clone(),
                };
                let Page::Resident { ids, next } = script_scan(active, &db, scan).await.unwrap()
                else {
                    panic!("expected resident page")
                };
                assert_eq!(ids, std::slice::from_ref(&id));
                assert_eq!(next, None);
            }
        }
    }

    #[tokio::test]
    async fn script_migration_cannot_drop_explicit_outputs_on_either_handoff() {
        use crate::scheduler::drives::script_pair;
        use stow_types::api::PublishedScript;
        use stow_types::public_cache::ExplicitSpelling;

        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let (tree, _) = script_pair().unwrap();
        let settings = SchedulerSettings::default();
        let submitted = put(cell, &db, &settings, &[tree]).await;
        assert_eq!(submitted.inserted, 3);
        let before = cell.with(|g| g.shape_by_key());
        let rows = store::log_page(&db, 0, 100).await.unwrap().len();
        for published in [false, true] {
            for root in [false, true] {
                let (_, mut req) = script_pair().unwrap();
                let next = req.replacement.as_mut().unwrap();
                if root {
                    next.explicit_spelling = ExplicitSpelling::KeysAsNative;
                } else {
                    next.dependency_subgraph.nodes[0].keys_apart = false;
                }
                req.published = published.then(|| PublishedScript {
                    first_requested: HOST_NOW_MS,
                    claim_generation: 0,
                    slices: std::collections::BTreeMap::from([(next.target.to_string(), 1)]),
                });
                let error = migrate_script(cell, &db, &settings, req, "ops", HOST_NOW_MS)
                    .await
                    .unwrap_err();
                let QueueError::Invariant(reason) = error else {
                    panic!("expected an invalid replacement, got {error}");
                };
                assert_eq!(reason, "not an exact shared-script replacement");
            }
        }
        assert_eq!(store::log_page(&db, 0, 100).await.unwrap().len(), rows);
        assert_eq!(cell.with(|g| g.shape_by_key()), before);
        let (cold, _) = store::restore(&db, u64::MAX).await.unwrap();
        assert_eq!(cold.shape_by_key(), before);
    }

    #[tokio::test]
    async fn script_scan_respects_compiler_and_skips_already_pinned_roots() {
        use stow_types::api::script_scan::{Page, Scan};
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let (tree, request) = crate::scheduler::drives::script_pair().unwrap();
        let version = tree.nodes[0].rustc_version.clone();
        put(cell, &db, &SchedulerSettings::default(), &[tree]).await;
        let scan = |version, start| script_scan(cell, &db, Scan::Resident { version, start });
        let Page::Resident { ids, next } = scan(version.clone(), 0).await.unwrap() else {
            panic!()
        };
        assert_eq!(ids, std::slice::from_ref(&request.task_id));
        assert_eq!(next, None);
        let other = stow_types::identity::WireRustcVersion::parse("1.99.1").unwrap();
        for (v, from) in [(other, 0), (version.clone(), 1)] {
            let Page::Resident { ids, .. } = scan(v, from).await.unwrap() else {
                panic!()
            };
            assert_eq!(ids, [] as [std::string::String; 0]);
        }
        let applied = migrate_script(
            cell,
            &db,
            &SchedulerSettings::default(),
            request,
            "ops",
            HOST_NOW_MS,
        )
        .await
        .unwrap();
        assert!(applied.accepted.is_some());
        let Page::Resident { ids, .. } = scan(version, 0).await.unwrap() else {
            panic!()
        };
        assert_eq!(ids, [] as [std::string::String; 0]);
    }

    /// What fits merges; what does not is stored whole and the graph
    /// is untouched. A submission that adds nothing merges whatever the
    /// occupancy, and a small one goes in between the lines.
    #[tokio::test]
    async fn an_overflowing_tree_is_backlogged_and_a_resubmission_is_not() {
        let db = test_db::memory_db().await.expect("db");
        let owner = live();
        let cell = owner.loaded().expect("loaded");
        let tree = chain(SubmissionSource::Preheat, FIRST_ROW, 40);

        let waiting = put(cell, &db, &full(), std::slice::from_ref(&tree)).await;
        assert_eq!(waiting.backlogged, [0]);
        assert_eq!(waiting.inserted, 0);
        assert_eq!(
            waiting.unpublished.len(),
            40,
            "a backlogged tree names its misses at the submit"
        );
        assert_eq!(nodes_held(cell), 0);
        assert_eq!(
            log_sources(&db).await,
            [] as [(stow_types::api::SubmissionSource, std::string::String); 0]
        );
        let tally = cell.with(|graph| graph.backlog);
        assert_eq!((tally.entries(), tally.lane_entries(Lane::Preheat)), (1, 1));
        assert!(tally.bytes() > 0);

        // Room now, but its own lane waits: it queues behind its entry,
        // and admission lands that entry whole.
        let behind = put(
            cell,
            &db,
            &SchedulerSettings::default(),
            std::slice::from_ref(&tree),
        )
        .await;
        assert_eq!(behind.backlogged, [0]);
        assert_eq!(
            admit_backlog(cell, &db, &SchedulerSettings::default())
                .await
                .expect("admit"),
            2
        );
        assert_eq!(nodes_held(cell), 40);

        // The same tree again adds nothing: it merges though no
        // increment fits the lines.
        let again = put(cell, &db, &full(), std::slice::from_ref(&tree)).await;
        assert_eq!(again.backlogged, [] as [usize; 0]);
        assert_eq!(again.inserted, 0);

        // Between the lines: the normal line sits at the graph's size,
        // so only a small increment goes in.
        let resident = cell.with(|graph| graph.resident_bytes());
        let lines = SchedulerSettings {
            memory_line_bytes: resident,
            small_memory_line_bytes: resident + (1 << 20),
            small_increment_bytes: 64 * 1024,
            ..SchedulerSettings::default()
        };
        let small = chain(SubmissionSource::CacheMiss, FIRST_ROW + 1_000, 3);
        assert_eq!(
            put(cell, &db, &lines, &[small]).await.backlogged,
            [] as [usize; 0]
        );
        let large = chain(SubmissionSource::CacheMiss, FIRST_ROW + 2_000, 2_000);
        assert_eq!(put(cell, &db, &lines, &[large]).await.backlogged, [0]);
    }

    /// Admission runs the human lane first, then operations, the CLI and
    /// preheat, each lane first in first out.
    #[tokio::test]
    async fn admission_follows_the_entry_point_priority() {
        let db = test_db::memory_db().await.expect("db");
        let owner = live();
        let cell = owner.loaded().expect("loaded");
        let at = |k: u32| FIRST_ROW + 100 * k;
        let arrivals = [
            chain(SubmissionSource::Preheat, at(0), 2),
            chain(SubmissionSource::CacheMiss, at(1), 2),
            chain(SubmissionSource::InexactHit, at(2), 2),
            chain(SubmissionSource::Operations { priority: 9 }, at(3), 2),
            chain(SubmissionSource::HumanRequest, at(4), 2),
            chain(SubmissionSource::Preheat, at(5), 2),
        ];
        for tree in &arrivals {
            assert_eq!(
                put(cell, &db, &full(), std::slice::from_ref(tree))
                    .await
                    .backlogged,
                [0]
            );
        }
        assert_eq!(cell.with(|graph| graph.backlog.entries()), 6);

        let admitted = admit_backlog(cell, &db, &SchedulerSettings::default())
            .await
            .expect("admit");
        assert_eq!(admitted, 6);
        let order: Vec<_> = log_sources(&db)
            .await
            .into_iter()
            .map(|(_, first)| first)
            .collect();
        let expected: Vec<_> = [4, 3, 1, 2, 0, 5]
            .into_iter()
            .map(|k| arrivals[k].nodes[0].task_id.clone())
            .collect();
        assert_eq!(order, expected);
        assert_eq!(cell.with(|graph| graph.backlog.entries()), 0);
        assert_eq!(cell.with(|graph| graph.backlog.bytes()), 0);
        let rows = db
            .query("SELECT COUNT(*) FROM backlog")
            .fetch_scalar::<i64>()
            .await
            .expect("count");
        assert_eq!(rows, 0);
    }

    #[tokio::test]
    async fn priority_operations_pass_bulk_only_with_room_and_a_verified_actor() {
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let roomy = SchedulerSettings::default();
        let low = SubmissionSource::Operations {
            priority: queue::REQUEST_PRIORITY - 1,
        };
        let high = SubmissionSource::Operations {
            priority: queue::REQUEST_PRIORITY,
        };
        let bulk = chain(low, FIRST_ROW, 1);
        let project = chain(high, FIRST_ROW + 1, 1);
        let actor = Some("operations");
        let waiting = submit_trees(cell, &db, &full(), &[bulk], actor, HOST_NOW_MS)
            .await
            .unwrap();
        assert_eq!(waiting.backlogged, [0]);
        let unauthenticated = put(cell, &db, &roomy, &[chain(high, FIRST_ROW + 2, 1)]).await;
        assert_eq!(unauthenticated.backlogged, [0]);
        let new = submit_trees(cell, &db, &roomy, &[project], actor, HOST_NOW_MS)
            .await
            .unwrap();
        assert_eq!(new.inserted, 1);
        let tally = backlog::load_tally(&db).await.unwrap();
        assert_eq!(tally.lane_entries(Lane::Operations), 2);
        assert_eq!(tally.entries(), 2);
        assert_eq!(nodes_held(cell), 1);
    }

    #[tokio::test]
    async fn priority_operations_keep_fifo_between_human_and_bulk_across_a_cold_wake() {
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let actor = Some("operations");
        let at = HOST_NOW_MS - 1000;
        let project = SubmissionSource::Operations {
            priority: queue::REQUEST_PRIORITY,
        };
        let bulk = SubmissionSource::Operations {
            priority: queue::INEXACT_PRIORITY,
        };
        let trees = [
            chain(bulk, FIRST_ROW, 1),
            chain(project, FIRST_ROW + 1, 1),
            chain(SubmissionSource::HumanRequest, FIRST_ROW + 2, 1),
            chain(project, FIRST_ROW + 3, 1),
        ];
        let waiting = submit_trees(cell, &db, &full(), &trees[..3], actor, at)
            .await
            .unwrap();
        assert_eq!(waiting.backlogged, [0, 1, 2]);
        let roomy = SchedulerSettings::default();
        let last = submit_trees(cell, &db, &roomy, &trees[3..], actor, HOST_NOW_MS)
            .await
            .unwrap();
        assert_eq!(last.backlogged, [0]);
        assert_eq!(admit_backlog(cell, &db, &full()).await.unwrap(), 0);
        let (restored, _) = store::restore(&db, u64::MAX).await.unwrap();
        assert_eq!(restored.backlog.lane_entries(Lane::PriorityOperations), 2);
        let head = backlog::head(&db, Lane::PriorityOperations).await.unwrap();
        assert_eq!(head.tree, trees[1]);
        assert_eq!(head.actor.as_deref(), actor);
        assert_eq!(head.submitted_ms, at);
        let replay = GraphCell::default();
        let active = replay.install(restored);
        assert_eq!(admit_backlog(active, &db, &roomy).await.unwrap(), 4);
        assert_eq!(
            log_sources(&db).await,
            [2, 1, 3, 0].map(|k| (trees[k].source, trees[k].nodes[0].task_id.clone()))
        );
        assert_eq!(
            backlog::load_tally(&db).await.unwrap(),
            backlog::Tally::default()
        );
    }

    /// A tree stored in several parts is admitted whole or not at all.
    #[tokio::test]
    async fn a_multi_part_tree_is_admitted_whole() {
        let db = test_db::memory_db().await.expect("db");
        let owner = live();
        let cell = owner.loaded().expect("loaded");
        // Three parts of `SUBMIT_PART_NODES` nodes at most.
        let tree = chain(SubmissionSource::HumanRequest, FIRST_ROW, 2_500);
        assert_eq!(
            put(cell, &db, &full(), std::slice::from_ref(&tree))
                .await
                .backlogged,
            [0]
        );
        let parts = db
            .query("SELECT COUNT(*) FROM backlog")
            .fetch_scalar::<i64>()
            .await
            .expect("count");
        assert_eq!(parts, 3);

        // Room for part of it: nothing merges, the entry stays whole.
        let some = SchedulerSettings {
            memory_line_bytes: 200 * 1024,
            small_memory_line_bytes: 200 * 1024,
            ..SchedulerSettings::default()
        };
        assert_eq!(admit_backlog(cell, &db, &some).await.expect("admit"), 0);
        assert_eq!(nodes_held(cell), 0);
        assert_eq!(cell.with(|graph| graph.backlog.entries()), 1);

        let admitted = admit_backlog(cell, &db, &SchedulerSettings::default())
            .await
            .expect("admit");
        assert_eq!(admitted, 1);
        assert_eq!(nodes_held(cell), 2_500);
        // Its three parts landed in the log, so a wake rebuilds it.
        let (woken, _) = store::restore(&db, u64::MAX).await.expect("wake");
        assert_eq!(woken.sizes().0, 2_500);
    }

    /// Nodes merge by task id whether they arrive from the graph or the
    /// backlog: a tree in the backlog whose nodes the graph took in the
    /// meantime, or that the backlog holds twice, adds each node once.
    #[tokio::test]
    async fn nodes_merge_by_task_id_across_the_graph_and_the_backlog() {
        let db = test_db::memory_db().await.expect("db");
        let owner = live();
        let cell = owner.loaded().expect("loaded");
        let tree = chain(SubmissionSource::Preheat, FIRST_ROW, 25);
        put(cell, &db, &full(), std::slice::from_ref(&tree)).await;
        put(cell, &db, &full(), std::slice::from_ref(&tree)).await;
        assert_eq!(cell.with(|graph| graph.backlog.entries()), 2);
        // A different entry point lands the same nodes straight away.
        let miss = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            ..tree.clone()
        };
        assert_eq!(
            put(cell, &db, &SchedulerSettings::default(), &[miss])
                .await
                .inserted,
            25
        );
        assert_eq!(nodes_held(cell), 25);

        let admitted = admit_backlog(cell, &db, &SchedulerSettings::default())
            .await
            .expect("admit");
        assert_eq!(admitted, 2);
        assert_eq!(nodes_held(cell), 25);
    }

    /// A graph over the line fails its wake with the named error before
    /// its rows decode, and the backlog's tally survives a wake.
    #[tokio::test]
    async fn a_graph_over_the_line_fails_to_wake_by_name() {
        let db = test_db::memory_db().await.expect("db");
        let owner = live();
        let cell = owner.loaded().expect("loaded");
        commit_trees(
            cell,
            &db,
            &[chain(SubmissionSource::Preheat, FIRST_ROW, 3_000)],
            None,
            1,
        )
        .await
        .expect("merge");
        put(
            cell,
            &db,
            &full(),
            &[chain(SubmissionSource::Preheat, FIRST_ROW + 5_000, 5)],
        )
        .await;
        let needed = cell.with(|graph| graph.resident_bytes());
        snapshot(cell, &db, HOST_NOW_MS).await.expect("snapshot");

        let error = store::restore(&db, needed / 2)
            .await
            .expect_err("over the line");
        assert!(
            matches!(error, QueueError::GraphExceedsBudget { budget, .. } if budget == needed / 2),
            "{error}"
        );
        let (woken, _) = store::restore(&db, needed).await.expect("within the line");
        assert_eq!(woken.sizes().0, 3_000);
        let held = cell.with(|graph| graph.backlog);
        assert_eq!(woken.backlog, held);
        assert_eq!(held.entries(), 1);
    }

    /// Priority holds across arrivals: a tree that adds anything queues
    /// behind a waiting entry of its own lane or a higher one, while a
    /// higher lane goes straight past lower waiting entries when it
    /// fits, and a tree that adds nothing always merges.
    #[tokio::test]
    async fn a_new_submission_queues_behind_a_waiting_entry_of_its_lane_or_above() {
        let db = test_db::memory_db().await.expect("db");
        let owner = live();
        let cell = owner.loaded().expect("loaded");
        let roomy = SchedulerSettings::default();
        let held = chain(SubmissionSource::Preheat, FIRST_ROW, 5);
        put(cell, &db, &roomy, std::slice::from_ref(&held)).await;

        // A human entry waits; a small preheat tree may not take the
        // room it needs, though the lines would admit the preheat tree.
        let human = chain(SubmissionSource::HumanRequest, FIRST_ROW + 100, 5);
        assert_eq!(put(cell, &db, &full(), &[human]).await.backlogged, [0]);
        let preheat = chain(SubmissionSource::Preheat, FIRST_ROW + 200, 3);
        let queued = put(cell, &db, &roomy, std::slice::from_ref(&preheat)).await;
        assert_eq!(queued.backlogged, [0]);
        assert_eq!(nodes_held(cell), 5);
        // Nodes the graph holds add nothing: they merge past the wait.
        assert_eq!(
            put(cell, &db, &roomy, std::slice::from_ref(&held))
                .await
                .backlogged,
            [] as [usize; 0]
        );
        // Admission lands the human entry first, then the preheat tree.
        assert_eq!(admit_backlog(cell, &db, &roomy).await.expect("admit"), 2);
        let order: Vec<_> = log_sources(&db)
            .await
            .into_iter()
            .map(|(source, _)| source)
            .collect();
        assert_eq!(
            order[order.len() - 2..],
            [SubmissionSource::HumanRequest, SubmissionSource::Preheat]
        );

        // Only preheat waits: a human tree that fits goes straight in.
        let waiting = chain(SubmissionSource::Preheat, FIRST_ROW + 300, 3);
        assert_eq!(put(cell, &db, &full(), &[waiting]).await.backlogged, [0]);
        let first = chain(SubmissionSource::HumanRequest, FIRST_ROW + 400, 3);
        let landed = put(cell, &db, &roomy, &[first]).await;
        assert_eq!(landed.backlogged, [] as [usize; 0]);
        assert_eq!(landed.inserted, 3);
    }

    #[tokio::test]
    async fn an_older_backlog_entry_advances_a_resident_request_even_when_only_its_age_changes() {
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let actor = Some("operations");
        let original = HOST_NOW_MS - 60_000;
        let bulk = chain(SubmissionSource::Preheat, FIRST_ROW, 3);
        let mut priority = bulk.clone();
        priority.source = SubmissionSource::Operations {
            priority: queue::REQUEST_PRIORITY,
        };
        let later = HOST_NOW_MS - 10_000;
        let settings = SchedulerSettings::default();
        let pending = submit_trees(cell, &db, &full(), &[bulk], actor, original)
            .await
            .unwrap();
        assert_eq!(pending.backlogged, [0]);
        let inserted = submit_trees(
            cell,
            &db,
            &settings,
            std::slice::from_ref(&priority),
            actor,
            later,
        )
        .await
        .unwrap();
        assert_eq!(inserted.inserted, 3);
        let selector = QueueSelector::default();
        let mut expected = list_tasks(cell, &db, &selector, HOST_NOW_MS).await.unwrap();
        let mut reference = Graph::default();
        reference.merge(&priority, original).unwrap();
        let submitted = &reference.list(&selector, HOST_NOW_MS).unwrap()[0].first_requested_at;
        for row in &mut expected {
            row.first_requested_at.clone_from(submitted);
            row.created_at.clone_from(&row.first_requested_at);
        }
        assert_eq!(admit_backlog(cell, &db, &settings).await.unwrap(), 1);
        let duplicate = submit_trees(cell, &db, &settings, &[priority], actor, HOST_NOW_MS)
            .await
            .unwrap();
        assert_eq!(duplicate.inserted, 0);
        assert_eq!(duplicate.backlogged, [] as [usize; 0]);
        let stamps: Vec<_> = store::log_page(&db, 0, 100)
            .await
            .unwrap()
            .into_iter()
            .map(|(_, entry)| entry.at)
            .collect();
        assert_eq!(stamps, [later, original]);
        let (cold, _) = store::restore(&db, u64::MAX).await.unwrap();
        snapshot(cell, &db, HOST_NOW_MS).await.unwrap();
        let (snap, _) = store::restore(&db, u64::MAX).await.unwrap();
        let journal = GraphCell::default();
        let saved = GraphCell::default();
        for active in [cell, journal.install(cold), saved.install(snap)] {
            assert_eq!(
                list_tasks(active, &db, &selector, HOST_NOW_MS)
                    .await
                    .unwrap(),
                expected
            );
            assert_eq!(
                active.with(|g| g.admin_status(HOST_NOW_MS).unwrap().oldest_pending_seconds),
                Some(60)
            );
        }
    }

    /// An admitted entry merges and logs at its submission instant, so
    /// its time in the backlog counts toward its rank — as a graph that
    /// took the tree at once ranks it, and as a wake replays it.
    #[tokio::test]
    async fn an_admitted_entry_ranks_from_its_submission_time() {
        const SUBMITTED: i64 = HOST_NOW_MS - 3_600_000;
        let db = test_db::memory_db().await.expect("db");
        let owner = live();
        let cell = owner.loaded().expect("loaded");
        let tree = chain(SubmissionSource::CacheMiss, FIRST_ROW, 4);
        submit_trees(
            cell,
            &db,
            &full(),
            std::slice::from_ref(&tree),
            None,
            SUBMITTED,
        )
        .await
        .expect("submit");
        assert_eq!(
            admit_backlog(cell, &db, &SchedulerSettings::default())
                .await
                .expect("admit"),
            1
        );
        let requested = |graph: &Graph| {
            let mut at: Vec<_> = graph
                .list(&QueueSelector::default(), HOST_NOW_MS)
                .expect("list")
                .into_iter()
                .map(|task| (task.task_id, task.first_requested_at))
                .collect();
            at.sort();
            at
        };
        let control_db = test_db::memory_db().await.expect("db");
        let control_owner = live();
        let control = control_owner.loaded().expect("loaded");
        commit_trees(control, &control_db, &[tree], None, SUBMITTED)
            .await
            .expect("merge");
        let admitted = cell.with(|graph| requested(graph));
        assert_eq!(admitted, control.with(|graph| requested(graph)));
        let logged: Vec<i64> = store::log_page(&db, 0, 100)
            .await
            .expect("log")
            .into_iter()
            .map(|(_, logged)| logged.at)
            .collect();
        assert_eq!(logged, [SUBMITTED]);
        let (woken, _) = store::restore(&db, u64::MAX).await.expect("wake");
        assert_eq!(requested(&woken), admitted);
    }

    /// The memory lines are an operator setting: the bindings apply
    /// until a `set`, which the store keeps across a cold isolate, and
    /// neither read nor set wakes the graph.
    #[tokio::test]
    async fn the_memory_lines_are_a_stored_operator_setting() {
        let db = test_db::memory_db().await.expect("db");
        let cell = GraphCell::default();
        let bindings = SchedulerSettings::default();
        let before = memory_lines(&db, &cell, &bindings).await.expect("read");
        assert_eq!(before.setting, None);
        assert_eq!(before.small_line_bytes, bindings.small_memory_line_bytes);
        let set = stow_types::api::MemoryLineSet {
            normal_line_bytes: 1,
            small_line_bytes: 2,
            small_increment_bytes: 3,
        };
        let after = set_memory_lines(&db, &cell, &bindings, set, "ops", "now".to_owned())
            .await
            .expect("set");
        assert_eq!(
            (
                after.normal_line_bytes,
                after.small_line_bytes,
                after.small_increment_bytes
            ),
            (1, 2, 3)
        );
        assert!(cell.loaded().is_none(), "no wake");
        let cold = GraphCell::default();
        let reread = memory_lines(&db, &cold, &bindings).await.expect("reread");
        assert_eq!(reread, after);
        assert_eq!(
            bindings
                .with_memory_line(reread.setting.as_ref())
                .small_memory_line_bytes,
            2
        );
    }

    #[tokio::test]
    async fn admission_resumes_after_restore_and_each_bounded_pass_without_dispatch() {
        let db = test_db::memory_db().await.unwrap();
        let owner = live();
        let cell = owner.loaded().unwrap();
        let tree = chain(SubmissionSource::Preheat, FIRST_ROW, 1024);
        let push = async || {
            backlog::push(cell, &db, &tree, None, HOST_NOW_MS)
                .await
                .unwrap();
        };
        while cell.with(|g| g.backlog.bytes()) < ADMIT_PASS_BYTES {
            push().await;
        }
        push().await;
        let waiting = cell.with(|g| g.backlog.entries());
        let (restored, _) = store::restore(&db, u64::MAX).await.unwrap();
        let replay = GraphCell::default();
        let cell = replay.install(restored);
        let settings = SchedulerSettings {
            dispatch: queue::Dispatch::Paused,
            ..SchedulerSettings::default()
        };
        let plan = || wake_plan(cell, &settings, HOST_NOW_MS);
        assert_eq!(plan(), AlarmPlan::At(HOST_NOW_MS));
        assert_eq!(
            admit_backlog(cell, &db, &settings).await.unwrap(),
            waiting - 1
        );
        assert_eq!(plan(), AlarmPlan::At(HOST_NOW_MS));
        assert_eq!(admit_backlog(cell, &db, &settings).await.unwrap(), 1);
        assert_eq!(plan(), AlarmPlan::Delete);
    }

    /// A head that does not fit is read once: later passes leave the
    /// table alone until the room it needed exists. The rows are
    /// deleted behind the tally's back, so a read would fail.
    #[tokio::test]
    async fn a_blocked_head_is_read_again_only_once_its_room_exists() {
        let db = test_db::memory_db().await.expect("db");
        let owner = live();
        let cell = owner.loaded().expect("loaded");
        let tree = chain(SubmissionSource::Preheat, FIRST_ROW, 40);
        put(cell, &db, &full(), std::slice::from_ref(&tree)).await;
        assert_eq!(admit_backlog(cell, &db, &full()).await.expect("pass"), 0);
        let blocked = cell
            .with(|graph| graph.backlog_blocked)
            .expect("the head is remembered");
        assert_eq!(blocked.lane, Lane::Preheat);
        assert_eq!(blocked.growth.nodes, tree.nodes.len());
        assert_eq!(wake_plan(cell, &full(), HOST_NOW_MS), AlarmPlan::Delete);
        let plan = || wake_plan(cell, &SchedulerSettings::default(), HOST_NOW_MS);
        assert_eq!(plan(), AlarmPlan::At(HOST_NOW_MS));
        db.query("DELETE FROM backlog")
            .execute()
            .await
            .expect("delete");
        assert_eq!(
            admit_backlog(cell, &db, &full())
                .await
                .expect("no read while blocked"),
            0
        );
        let error = admit_backlog(cell, &db, &SchedulerSettings::default())
            .await
            .expect_err("room exists: the head is read");
        assert!(matches!(error, QueueError::Invariant(_)), "{error}");
        assert_eq!(plan(), AlarmPlan::Delete);
    }

    /// A wake that finds the graph over the line is remembered: the
    /// next wake under that line fails without a statement, and a reset
    /// or a larger line reads the store again.
    #[tokio::test]
    async fn a_wake_over_the_line_is_remembered_until_a_reset() {
        let (db, statements) = test_db::counting_memory_db().await.expect("db");
        let ran = || statements.lock().expect("log").len();
        let owner = live();
        let cell = owner.loaded().expect("loaded");
        commit_trees(
            cell,
            &db,
            &[chain(SubmissionSource::Preheat, FIRST_ROW, 3_000)],
            None,
            1,
        )
        .await
        .expect("merge");
        let needed = cell.with(|graph| graph.resident_bytes());
        snapshot(cell, &db, HOST_NOW_MS).await.expect("snapshot");

        let woken = GraphCell::default();
        let over = |woke: Result<LoadedGraph<'_>, QueueError>| {
            matches!(woke, Err(QueueError::GraphExceedsBudget { .. }))
        };
        assert!(
            over(wake_graph(&db, &woken, needed / 2, HOST_NOW_MS).await),
            "over the line"
        );
        let before = ran();
        assert!(
            over(wake_graph(&db, &woken, needed / 4, HOST_NOW_MS).await),
            "remembered under a smaller line"
        );
        assert_eq!(ran(), before, "answered without a statement");
        // A reset forgets it: the store is read again.
        woken.clear();
        assert!(over(wake_graph(&db, &woken, needed / 2, HOST_NOW_MS).await));
        assert!(ran() > before);
        // So does a larger line.
        let loaded = wake_graph(&db, &woken, needed, HOST_NOW_MS)
            .await
            .expect("within the larger line");
        assert_eq!(loaded.with(|graph| graph.sizes().0), 3_000);
    }

    /// The operator view reports the resident bytes, the lines and the
    /// backlog.
    #[tokio::test]
    async fn the_admin_status_reports_the_memory_and_the_backlog() {
        let db = test_db::memory_db().await.expect("db");
        let owner = live();
        let cell = owner.loaded().expect("loaded");
        commit_trees(
            cell,
            &db,
            &[chain(SubmissionSource::Preheat, FIRST_ROW, 100)],
            None,
            1,
        )
        .await
        .expect("merge");
        put(
            cell,
            &db,
            &full(),
            &[chain(SubmissionSource::Preheat, FIRST_ROW + 500, 5)],
        )
        .await;
        let memory = cell.with(|graph| graph.admin_status(2).expect("status").memory);
        assert_eq!(
            memory.resident_bytes,
            cell.with(|graph| graph.resident_bytes())
        );
        assert!(memory.resident_bytes > 0);
        let defaults = SchedulerSettings::default();
        assert_eq!(memory.normal_line_bytes, defaults.memory_line_bytes);
        assert_eq!(memory.small_line_bytes, defaults.small_memory_line_bytes);
        assert_eq!(memory.backlog_entries, 1);
        assert!(memory.backlog_bytes > 0);
    }

    use stow_types::api::WorkflowRunComplete;
    use stow_types::fixture::FixtureShape;

    const RECONCILE_SHAPE: FixtureShape = super::super::fixture::GATE;

    async fn seeded_for_reconcile() -> (DurableDb, GraphCell) {
        let db = test_db::memory_db().await.expect("db");
        let cell = GraphCell::default();
        super::super::fixture::seed(
            &db,
            &cell,
            RECONCILE_SHAPE,
            &SchedulerSettings::default(),
            HOST_NOW_MS,
        )
        .await
        .expect("seed fixture");
        (db, cell)
    }

    struct StubMissingTransport {
        responses: std::collections::HashMap<u64, (u16, Vec<u8>)>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl stow_types::ci::CiTransport for StubMissingTransport {
        fn send(
            &self,
            request: stow_types::ci::CiRequest,
        ) -> impl std::future::Future<
            Output = Result<stow_types::ci::CiResponse, stow_types::ci::DispatchError>,
        > {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let run_id = request
                .url
                .rsplit('/')
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let response = if let Some((status, body)) = self.responses.get(&run_id) {
                stow_types::ci::CiResponse {
                    status: *status,
                    headers: Vec::new(),
                    body: body.clone(),
                }
            } else {
                stow_types::ci::CiResponse {
                    status: 404,
                    headers: Vec::new(),
                    body: br#"{"message":"Not Found"}"#.to_vec(),
                }
            };
            std::future::ready(Ok(response))
        }
    }

    struct MapRecordsVerifier {
        verdicts: std::collections::HashMap<String, crate::records_verify::RecordsVerdict>,
    }

    impl crate::records_verify::RecordsVerifier for MapRecordsVerifier {
        type Error = std::convert::Infallible;

        fn verify_records_artifact(
            &self,
            _rustc_version: &str,
            task_id: &str,
            _build: stow_types::records::BuildRun,
        ) -> impl std::future::Future<Output = Result<crate::records_verify::RecordsVerdict, Self::Error>>
        {
            std::future::ready(Ok(self
                .verdicts
                .get(task_id)
                .cloned()
                .unwrap_or(crate::records_verify::RecordsVerdict::Missing)))
        }
    }

    #[tokio::test]
    async fn signed_rebuild_failed_run_settles_only_members_with_valid_records() {
        use crate::records_verify::RecordsVerdict;
        use base64::Engine as _;
        use stow_types::ci::{CiInterface, WorkflowRunDetails};
        let interface = CiInterface::github(
            "water-rs/stow",
            "tok",
            crate::edge_release_tag(),
            StubMissingTransport {
                responses: std::collections::HashMap::new(),
                calls: std::sync::atomic::AtomicUsize::new(0),
            },
        );
        let verifier = MapRecordsVerifier {
            verdicts: std::collections::HashMap::from([
                ("good".into(), RecordsVerdict::Verified),
                (
                    "invalid".into(),
                    RecordsVerdict::Invalid("wrong signature".into()),
                ),
            ]),
        };
        let keys = ["good", "invalid", "absent"].map(stow_types::rebuild::key);
        let keys = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(keys.as_flattened());
        let mut run = WorkflowRunDetails {
            id: 99,
            display_title: format!("1.91.1-rb-x86_64_unknown_linux_gnu-{keys}"),
            path: BUILD_WORKFLOW_PATH.into(),
            event: "workflow_dispatch".into(),
            head_branch: crate::edge_release_tag().to_string(),
            status: "completed".into(),
            conclusion: Some("failure".into()),
            run_attempt: 1,
            html_url: None,
        };
        for conclusion in ["failure", "cancelled", "success"] {
            run.conclusion = Some(conclusion.into());
            for id in ["good", "invalid", "absent", "unrelated"] {
                let claim = crate::scheduler::graph::MissingBoundClaim {
                    task_id: id.into(),
                    rustc_version: "1.91.1".into(),
                    generation: 8,
                    run_id: 99,
                };
                let mut wrong_run = run.clone();
                wrong_run.id = 100;
                assert!(validate_probed_build_run(&claim, &wrong_run).is_err());
                let mut pending = run.clone();
                pending.status = "queued".into();
                pending.display_title = stow_types::trusted_builder::WORKFLOW_NAME.into();
                assert!(validate_probed_build_run(&claim, &pending).is_err());
                let checked = validate_probed_build_run(&claim, &run);
                if id == "unrelated" {
                    assert!(checked.is_err());
                    continue;
                }
                checked.unwrap();
                let result =
                    settle_completed_missing_claim(&interface, &verifier, &claim, &run).await;
                if id == "invalid" {
                    assert!(matches!(result, MissingProbeResult::Unapplied(_)));
                    continue;
                }
                let MissingProbeResult::Settle(report) = result else {
                    panic!("missing member verdict")
                };
                assert_eq!(report.task_id, id);
                assert_eq!(report.success, id == "good");
                assert_eq!(
                    report.cancelled,
                    id == "absent" && conclusion == "cancelled"
                );
                assert!(report.source_failure.is_none());
            }
        }
    }

    fn completed_run_json(
        run_id: u64,
        rustc: &str,
        task_id: &str,
        status: &str,
        conclusion: Option<&str>,
    ) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "id": run_id,
            "display_title": format!("{rustc}-{task_id}"),
            "status": status,
            "conclusion": conclusion,
            "run_attempt": 1,
            "path": ".github/workflows/build-crate.yml",
            "event": "workflow_dispatch",
            "head_branch": crate::EDGE_RELEASE_TAG,
            "html_url": format!("https://github.com/water-rs/stow/actions/runs/{run_id}"),
        }))
        .expect("serialize run")
    }

    /// stow#1071: a bound claim whose `completed` delivery was lost is
    /// probed directly and ended with its verified conclusion within one
    /// reconcile without waiting for the stale lease; steady state (no
    /// missing bound claims) makes zero probes.
    #[tokio::test]
    async fn lost_delivery_reconcile_ends_finished_bound_claim_within_one_reconcile() {
        let (db, owner) = seeded_for_reconcile().await;
        let cell = owner.loaded().expect("seeded");
        let run0 = RECONCILE_SHAPE.in_flight_run(0);

        // Steady state: every bound run is present in the active listing.
        let all_listed: Vec<stow_types::ci::CiRunListing> = (0..FixtureShape::IN_FLIGHT_ROWS)
            .map(|k| {
                let run = RECONCILE_SHAPE.in_flight_run(k);
                stow_types::ci::CiRunListing {
                    workflow_run_id: run.run_id,
                    title: format!("{}-{}", run.rustc_version, run.task_id),
                    family: stow_types::ci::family_of_task_id(&run.task_id),
                    status: stow_types::ci::CiRunStatus::InProgress,
                }
            })
            .collect();
        let transport = StubMissingTransport {
            responses: std::collections::HashMap::new(),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let interface = stow_types::ci::CiInterface::github(
            "water-rs/stow",
            "tok",
            crate::edge_release_tag(),
            transport,
        );
        let verifier = MapRecordsVerifier {
            verdicts: std::collections::HashMap::new(),
        };
        let steady =
            reconcile_missing_runs(cell, &db, &interface, &verifier, &all_listed, HOST_NOW_MS)
                .await
                .expect("steady reconcile");
        assert_eq!(steady, ReconcileMissingOutcome::default());

        // Drop run 0 from the active listing (lost `completed` webhook).
        let (inflight_before, _) = cell.with(|graph| graph.inflight());
        let listed_without_0 = &all_listed[1..];
        let mut responses = std::collections::HashMap::new();
        responses.insert(
            run0.run_id,
            (
                200,
                completed_run_json(
                    run0.run_id,
                    run0.rustc_version,
                    &run0.task_id,
                    "completed",
                    Some("success"),
                ),
            ),
        );
        let mut verdicts = std::collections::HashMap::new();
        verdicts.insert(
            run0.task_id.clone(),
            crate::records_verify::RecordsVerdict::Verified,
        );
        let interface = stow_types::ci::CiInterface::github(
            "water-rs/stow",
            "tok",
            crate::edge_release_tag(),
            StubMissingTransport {
                responses,
                calls: std::sync::atomic::AtomicUsize::new(0),
            },
        );
        let verifier = MapRecordsVerifier { verdicts };
        let outcome = reconcile_missing_runs(
            cell,
            &db,
            &interface,
            &verifier,
            listed_without_0,
            HOST_NOW_MS + 1_000,
        )
        .await
        .expect("reconcile missing");
        assert_eq!(
            outcome,
            ReconcileMissingOutcome {
                probed: 1,
                settled: 1,
                renewed: 0,
                unapplied: 0,
            }
        );
        let (inflight_after, _) = cell.with(|graph| graph.inflight());
        assert_eq!(
            inflight_after + 1,
            inflight_before,
            "lost completed delivery frees its dispatch slot within one reconcile"
        );
    }

    /// stow#526: a completion carrying an older dispatch generation never
    /// finishes a later retry of the same task — even when the retry has
    /// not yet bound its own run id.
    #[expect(
        clippy::too_many_lines,
        reason = "exercises claim, bind, cancel, retry, stale rejection, park, and bind completion in sequence"
    )]
    #[tokio::test]
    async fn generation_fence_blocks_prior_dispatch_from_finishing_retry() {
        let db = test_db::memory_db().await.expect("db");
        let owner = live();
        let cell = owner.loaded().expect("loaded");
        let tree = chain(SubmissionSource::Preheat, FIRST_ROW, 1);
        let task_id = tree.nodes[0].task_id.clone();
        commit_trees(cell, &db, &[tree], None, 1_000)
            .await
            .expect("submit");
        let settings = SchedulerSettings::default();
        let claims1 = claim_pass(cell, &db, &settings, 10_000, 1)
            .await
            .expect("claim 1");
        assert_eq!(claims1.len(), 1);
        let gen1 = claims1[0].generation;
        settle_dispatch(
            cell,
            &db,
            vec![stow_types::api::DispatchBinding {
                task_id: task_id.clone(),
                generation: gen1,
                run_id: "100".to_owned(),
            }],
            Vec::new(),
            11_000,
        )
        .await
        .expect("bind gen1");

        // Requeue gen 1 (e.g. cancelled) and claim retry gen 2 (still unbound!).
        complete_run(
            cell,
            &db,
            &WorkflowRunComplete {
                task_id: task_id.clone(),
                success: false,
                error: Some("cancelled".to_owned()),
                cancelled: true,
                github_run_id: "100".to_owned(),
                github_run_attempt: 1,
                source_failure: None,
                generation: Some(gen1),
            },
            12_000,
        )
        .await
        .expect("cancel gen1");
        let claims2 = claim_pass(cell, &db, &settings, 20_000, 1)
            .await
            .expect("claim 2");
        assert_eq!(claims2.len(), 1);
        let gen2 = claims2[0].generation;
        assert!(gen2 > gen1);

        // Prior run 100 (gen1) arrives late while gen2 is still unbound:
        // generation fence MUST reject it as Stale!
        let stale = complete_run(
            cell,
            &db,
            &WorkflowRunComplete {
                task_id: task_id.clone(),
                success: true,
                error: None,
                cancelled: false,
                github_run_id: "100".to_owned(),
                github_run_attempt: 1,
                source_failure: None,
                generation: Some(gen1),
            },
            21_000,
        )
        .await
        .expect("stale complete");
        assert_eq!(stale, FinishOutcome::Stale);
        assert_eq!(cell.with(|graph| graph.status().completed), 0);
        assert_eq!(cell.with(|graph| graph.status().dispatched), 1);

        // Current generation gen2 arrives before its binding lands: parks
        // cleanly and completes as soon as its binding settles.
        let parked = complete_run(
            cell,
            &db,
            &WorkflowRunComplete {
                task_id: task_id.clone(),
                success: true,
                error: None,
                cancelled: false,
                github_run_id: "200".to_owned(),
                github_run_attempt: 1,
                source_failure: None,
                generation: Some(gen2),
            },
            22_000,
        )
        .await
        .expect("gen2 complete");
        assert_eq!(parked, FinishOutcome::Parked);
        settle_dispatch(
            cell,
            &db,
            vec![stow_types::api::DispatchBinding {
                task_id,
                generation: gen2,
                run_id: "200".to_owned(),
            }],
            Vec::new(),
            23_000,
        )
        .await
        .expect("bind gen2");
        assert_eq!(cell.with(|graph| graph.status().completed), 1);
    }

    /// stow#526 / stow#1071: invalid records, 404 missing runs, and 500
    /// API errors leave their claims unapplied while independent sibling
    /// claims still settle or renew in the same pass.
    #[expect(
        clippy::too_many_lines,
        reason = "exercises valid, invalid, 404, 500, and still-running claims in one reconcile pass"
    )]
    #[tokio::test]
    async fn lost_delivery_reconcile_isolates_invalid_records_missing_runs_and_api_errors() {
        let (db, owner) = seeded_for_reconcile().await;
        let cell = owner.loaded().expect("seeded");
        let all_listed: Vec<stow_types::ci::CiRunListing> = (0..FixtureShape::IN_FLIGHT_ROWS)
            .map(|k| {
                let run = RECONCILE_SHAPE.in_flight_run(k);
                stow_types::ci::CiRunListing {
                    workflow_run_id: run.run_id,
                    title: format!("{}-{}", run.rustc_version, run.task_id),
                    family: stow_types::ci::family_of_task_id(&run.task_id),
                    status: stow_types::ci::CiRunStatus::InProgress,
                }
            })
            .collect();
        let r0 = RECONCILE_SHAPE.in_flight_run(0); // valid signed success -> settle
        let r1 = RECONCILE_SHAPE.in_flight_run(1); // invalid signature -> unapplied
        let _r2 = RECONCILE_SHAPE.in_flight_run(2); // 404 missing -> unapplied
        let r3 = RECONCILE_SHAPE.in_flight_run(3); // 500 API error -> unapplied
        let r4 = RECONCILE_SHAPE.in_flight_run(4); // still in_progress -> renewed

        let mut responses = std::collections::HashMap::new();
        responses.insert(
            r0.run_id,
            (
                200,
                completed_run_json(
                    r0.run_id,
                    r0.rustc_version,
                    &r0.task_id,
                    "completed",
                    Some("success"),
                ),
            ),
        );
        responses.insert(
            r1.run_id,
            (
                200,
                completed_run_json(
                    r1.run_id,
                    r1.rustc_version,
                    &r1.task_id,
                    "completed",
                    Some("success"),
                ),
            ),
        );
        // r2 absent -> 404
        responses.insert(r3.run_id, (500, br#"{"message":"Server Error"}"#.to_vec()));
        responses.insert(
            r4.run_id,
            (
                200,
                completed_run_json(
                    r4.run_id,
                    r4.rustc_version,
                    &r4.task_id,
                    "in_progress",
                    None,
                ),
            ),
        );

        let mut verdicts = std::collections::HashMap::new();
        verdicts.insert(
            r0.task_id.clone(),
            crate::records_verify::RecordsVerdict::Verified,
        );
        verdicts.insert(
            r1.task_id.clone(),
            crate::records_verify::RecordsVerdict::Invalid("bad fulcio identity".to_owned()),
        );

        let interface = stow_types::ci::CiInterface::github(
            "water-rs/stow",
            "tok",
            crate::edge_release_tag(),
            StubMissingTransport {
                responses,
                calls: std::sync::atomic::AtomicUsize::new(0),
            },
        );
        let verifier = MapRecordsVerifier { verdicts };
        let (inflight_before, _) = cell.with(|graph| graph.inflight());
        let outcome = reconcile_missing_runs(
            cell,
            &db,
            &interface,
            &verifier,
            &all_listed[5..],
            HOST_NOW_MS + 2_000,
        )
        .await
        .expect("reconcile batch");

        assert_eq!(
            outcome,
            ReconcileMissingOutcome {
                probed: 5,
                settled: 1,
                renewed: 1,
                unapplied: 3,
            }
        );
        let (inflight_after, _) = cell.with(|graph| graph.inflight());
        assert_eq!(
            inflight_after + 1,
            inflight_before,
            "only the verified run settled; invalid/404/500/running stay in flight"
        );
    }

    /// Transport serving workflow-runs listings (`?status=completed` and
    /// `resolve-request.yml/runs`) plus direct `actions/runs/{id}` fallback,
    /// recording every request URL so tests assert batch-listing short-circuits
    /// per-run probes (stow#1819).
    struct BatchListingTransport {
        completed_pages: Vec<Vec<u8>>,
        resolve_runs_body: Vec<u8>,
        fallback_runs: std::collections::HashMap<u64, (u16, Vec<u8>)>,
        urls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl stow_types::ci::CiTransport for BatchListingTransport {
        fn send(
            &self,
            request: stow_types::ci::CiRequest,
        ) -> impl std::future::Future<
            Output = Result<stow_types::ci::CiResponse, stow_types::ci::DispatchError>,
        > {
            self.urls
                .lock()
                .expect("urls lock")
                .push(request.url.clone());
            let response = if request.url.contains("resolve-request.yml/runs") {
                stow_types::ci::CiResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: self.resolve_runs_body.clone(),
                }
            } else if request.url.contains("status=completed") {
                let page = request
                    .url
                    .split("&page=")
                    .nth(1)
                    .and_then(|rest| rest.split('&').next())
                    .and_then(|n| n.parse::<usize>().ok())
                    .unwrap_or(1);
                let body = self
                    .completed_pages
                    .get(page.saturating_sub(1))
                    .cloned()
                    .unwrap_or_else(|| br#"{"workflow_runs":[]}"#.to_vec());
                stow_types::ci::CiResponse {
                    status: 200,
                    headers: Vec::new(),
                    body,
                }
            } else {
                let run_id = request
                    .url
                    .rsplit('/')
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                if let Some((status, body)) = self.fallback_runs.get(&run_id) {
                    stow_types::ci::CiResponse {
                        status: *status,
                        headers: Vec::new(),
                        body: body.clone(),
                    }
                } else {
                    stow_types::ci::CiResponse {
                        status: 404,
                        headers: Vec::new(),
                        body: br#"{"message":"Not Found"}"#.to_vec(),
                    }
                }
            };
            std::future::ready(Ok(response))
        }
    }

    fn completed_listing_row(
        run_id: u64,
        rustc: &str,
        task_id: &str,
        conclusion: Option<&str>,
    ) -> serde_json::Value {
        serde_json::json!({
            "id": run_id,
            "display_title": format!("{rustc}-{task_id}"),
            "status": "completed",
            "conclusion": conclusion,
            "run_attempt": 1,
            "path": ".github/workflows/build-crate.yml",
            "event": "workflow_dispatch",
            "head_branch": crate::EDGE_RELEASE_TAG,
            "html_url": format!("https://github.com/water-rs/stow/actions/runs/{run_id}"),
            "head_repository": { "full_name": stow_types::trusted_builder::REPOSITORY },
        })
    }

    /// stow#1819: `reconcile_missing_runs` settles multiple finished builds from
    /// one `?status=completed` listing page without issuing per-run `GET
    /// /actions/runs/{id}` calls, while still verifying signed GHCR records on
    /// `success` and falling back to direct `get_run` only for runs absent from
    /// the listing.
    #[tokio::test]
    async fn batch_completed_listing_settles_without_per_run_probes() {
        let (db, owner) = seeded_for_reconcile().await;
        let cell = owner.loaded().expect("seeded");
        let all_listed: Vec<stow_types::ci::CiRunListing> = (0..FixtureShape::IN_FLIGHT_ROWS)
            .map(|k| {
                let run = RECONCILE_SHAPE.in_flight_run(k);
                stow_types::ci::CiRunListing {
                    workflow_run_id: run.run_id,
                    title: format!("{}-{}", run.rustc_version, run.task_id),
                    family: stow_types::ci::family_of_task_id(&run.task_id),
                    status: stow_types::ci::CiRunStatus::InProgress,
                }
            })
            .collect();
        let r0 = RECONCILE_SHAPE.in_flight_run(0); // in completed listing (success + verified)
        let r1 = RECONCILE_SHAPE.in_flight_run(1); // in completed listing (cancelled)
        let r2 = RECONCILE_SHAPE.in_flight_run(2); // absent from completed listing -> direct get_run

        let page1 = serde_json::to_vec(&serde_json::json!({
            "workflow_runs": [
                completed_listing_row(r0.run_id, r0.rustc_version, &r0.task_id, Some("success")),
                completed_listing_row(r1.run_id, r1.rustc_version, &r1.task_id, Some("cancelled")),
            ]
        }))
        .expect("page1");
        let mut fallback_runs = std::collections::HashMap::new();
        fallback_runs.insert(
            r2.run_id,
            (
                200,
                completed_run_json(
                    r2.run_id,
                    r2.rustc_version,
                    &r2.task_id,
                    "completed",
                    Some("cancelled"),
                ),
            ),
        );
        let urls_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let transport = BatchListingTransport {
            completed_pages: vec![page1],
            resolve_runs_body: br#"{"workflow_runs":[]}"#.to_vec(),
            fallback_runs,
            urls: std::sync::Arc::clone(&urls_log),
        };
        let interface = stow_types::ci::CiInterface::github(
            "water-rs/stow",
            "tok",
            crate::edge_release_tag(),
            transport,
        );
        let mut verdicts = std::collections::HashMap::new();
        verdicts.insert(
            r0.task_id.clone(),
            crate::records_verify::RecordsVerdict::Verified,
        );
        let verifier = MapRecordsVerifier { verdicts };

        let outcome = reconcile_missing_runs(
            cell,
            &db,
            &interface,
            &verifier,
            &all_listed[3..],
            HOST_NOW_MS + 2_000,
        )
        .await
        .expect("batch reconcile");
        assert_eq!(
            outcome,
            ReconcileMissingOutcome {
                probed: 3,
                settled: 3,
                renewed: 0,
                unapplied: 0,
            }
        );
        // Only r2 needed a direct `actions/runs/{id}` fallback; r0 and r1 were
        // settled purely from the single `?status=completed` listing page.
        let urls = urls_log.lock().expect("urls").clone();
        assert!(
            !urls
                .iter()
                .any(|u| u.ends_with(&format!("/actions/runs/{}", r0.run_id))),
            "r0 must not fall back to direct get_run: {urls:?}"
        );
        assert!(
            !urls
                .iter()
                .any(|u| u.ends_with(&format!("/actions/runs/{}", r1.run_id))),
            "r1 must not fall back to direct get_run: {urls:?}"
        );
        assert!(
            urls.iter()
                .any(|u| u.ends_with(&format!("/actions/runs/{}", r2.run_id))),
            "r2 missing from listing must fall back to direct get_run: {urls:?}"
        );
    }

    /// stow#1819: `reconcile_active_requests` drives `accepted -> resolving` and
    /// `resolving -> failed` directly from `resolve-request.yml/runs` without
    /// any `workflow_run` webhook.
    #[tokio::test]
    async fn active_requests_reconcile_from_resolve_runs_listing() {
        let (db, owner) = seeded_for_reconcile().await;
        let settings = SchedulerSettings::default();
        let cell = owner.loaded().expect("loaded");
        let req_id = stow_types::api::request_id("serde", "1.0.219", "[]", "1.99.1");
        let admission = stow_types::api::RequestAdmission {
            request_id: req_id.clone(),
            crate_name: "serde".parse().expect("crate"),
            version: "1.0.219".parse().expect("version"),
            features_json: stow_types::identity::FeaturesJson::default(),
            rustc_version: "1.99.1".parse().expect("rustc"),
            max_closure: 500,
        };
        let admitted = admit_request(cell, &db, &settings, &admission, 1_000, 1_000)
            .await
            .expect("admit");
        let queue::RequestAdmissionStep::Dispatch { attempt, .. } = admitted else {
            panic!("expected fresh dispatch admission");
        };
        assert_eq!(attempt, 1);

        let title = stow_types::records::resolve_run_title(1, &req_id);
        let in_progress_body = serde_json::to_vec(&serde_json::json!({
            "workflow_runs": [{
                "id": 77_001,
                "display_title": title,
                "status": "in_progress",
                "conclusion": null,
                "run_attempt": 1,
                "path": ".github/workflows/resolve-request.yml",
                "event": "workflow_dispatch",
                "head_branch": crate::EDGE_RELEASE_TAG,
                "html_url": "https://github.com/water-rs/stow/actions/runs/77001",
                "head_repository": { "full_name": stow_types::trusted_builder::REPOSITORY },
            }]
        }))
        .expect("in_progress body");
        let iface_running = stow_types::ci::CiInterface::github(
            "water-rs/stow",
            "tok",
            crate::edge_release_tag(),
            BatchListingTransport {
                completed_pages: Vec::new(),
                resolve_runs_body: in_progress_body,
                fallback_runs: std::collections::HashMap::new(),
                urls: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            },
        );
        let applied = reconcile_active_requests(cell, &db, &iface_running, &settings, 2_000)
            .await
            .expect("reconcile running");
        assert_eq!(applied, 1);
        let status = request_status(cell, &db, &req_id, 2_000)
            .await
            .expect("status")
            .expect("exists");
        assert_eq!(status.status, stow_types::api::CrateRequestPhase::Resolving);
        assert_eq!(status.github_run_id.as_deref(), Some("77001"));

        let failed_body = serde_json::to_vec(&serde_json::json!({
            "workflow_runs": [{
                "id": 77_001,
                "display_title": title,
                "status": "completed",
                "conclusion": "failure",
                "run_attempt": 1,
                "path": ".github/workflows/resolve-request.yml",
                "event": "workflow_dispatch",
                "head_branch": crate::EDGE_RELEASE_TAG,
                "html_url": "https://github.com/water-rs/stow/actions/runs/77001",
                "head_repository": { "full_name": stow_types::trusted_builder::REPOSITORY },
            }]
        }))
        .expect("failed body");
        let iface_failed = stow_types::ci::CiInterface::github(
            "water-rs/stow",
            "tok",
            crate::edge_release_tag(),
            BatchListingTransport {
                completed_pages: Vec::new(),
                resolve_runs_body: failed_body,
                fallback_runs: std::collections::HashMap::new(),
                urls: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            },
        );
        let applied = reconcile_active_requests(cell, &db, &iface_failed, &settings, 3_000)
            .await
            .expect("reconcile failed");
        assert_eq!(applied, 1);
        let status = request_status(cell, &db, &req_id, 3_000)
            .await
            .expect("status")
            .expect("exists");
        assert_eq!(status.status, stow_types::api::CrateRequestPhase::Failed);
    }
}
