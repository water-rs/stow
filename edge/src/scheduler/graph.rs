//! The scheduler's in-memory dependency graph (stow#878).
//!
//! Nodes, edges, per-node state and the ready set live here and nowhere
//! else: every accepted event mutates this structure and lands in the
//! flat log before it is acknowledged (`store.rs`); a wake rebuilds the
//! whole structure from a snapshot plus the log tail.
//!
//! Layout is sized against the 128 MiB object bound (`target/878-plan.md`
//! §2): a node is one fixed 44-byte record in an arena, identified by
//! the 16-byte hash of its task id, its strings interned once as three-byte
//! ids; its task id is never stored but minted from those fields and
//! the dependency digest, which lives in storage by state slot
//! (`digests.rs`) and never in memory. The queue state of a node that
//! has not published rides a 24-byte slab entry, freed on publish; the
//! published unit-shape masks live in storage by slice and key
//! (`published.rs`), the graph holding only the changes since the last
//! snapshot; the
//! fields few nodes carry (a retry count among them) sit in a side
//! table. Edges are flat `u32` arrays — forward spans per node
//! plus a CSR reverse index — and the ready set holds node indexes
//! only, ordered at claim time. A published node stays only while a
//! retained node still depends on it (dispatch payloads carry dependency
//! identities) and is dropped, with its edges, once its last dependent
//! is gone; a compaction squeezes the dropped records out. Every
//! derived index (id and identity tables, reverse edges, ready set,
//! counters) is rebuilt on load; the snapshot carries only the
//! irreducible state.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use orx_split_vec::{Collection, PinnedVec};
use stow_types::api::{
    BuildTaskPayload, PublishedSliceRow, RunnerFamily, SchedulerEvent, SubgraphNode,
    SubmissionNode, SubmissionTree, SubmitTaskIdEntry, TaskSubgraph, runner_family,
};
use stow_types::ci::{CiRunListing, CiRunStatus};
use stow_types::node_profile::NodeProfile;
use stow_types::public_cache::{ExplicitSpelling, UnitShape};
use stow_types::task_graph::{TaskIdFields, canonical_task_id};

use crate::errors::QueueError;
use crate::scheduler::queue;

mod arena;
mod digests;
mod edges;
mod index;
mod node;
mod occupancy;
mod profiles;
mod published;
mod snapshot;
mod sparse;
mod vacant;

use arena::Arena;
pub use digests::{Digest, DigestSource, Digests, FreshDigest, Reads, Wanted};
use edges::Edges;
use index::{Interner, IxTable, PackedId, Priorities, hash_of};
/// One bound in-flight claim absent from the active CI run listing (stow#1071).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingBoundClaim {
    /// Task id minted from `node_digests`.
    pub task_id: String,
    /// Stable rustc version the node builds for.
    pub rustc_version: String,
    /// Claimed dispatch generation that owns `run_id`.
    pub generation: u64,
    /// Persisted GitHub Actions workflow run id.
    pub run_id: u64,
}

pub use node::RunCompletion;
use node::{Coverage, Extra, FIRST_ATTEMPT, Flags, Lane, NO_STATE, Node, State, Status};
pub(super) use occupancy::{Growth, ResidentCounts, Room};
pub use published::{
    Fetched, PublishedNeeds, PublishedRow, PublishedSource, ReadSource, slice_column,
};
use sparse::SparseDemand;
use vacant::VacantSlots;

pub use snapshot::{
    ChunkSpan, SNAPSHOT_EPOCH_SHIFT, SNAPSHOT_SPAN_ROWS, STATEMENT_ROWS, SnapshotLoader,
    SnapshotPlan, SpanEncoder,
};

// Four bits represent the two Cargo invocation spellings and two emit
// modes. A proof is disjoint from all four and never satisfies an edge.
const LOCAL_BUILD_MASK: u8 = 1 << 4;

const fn servable(mask: u8) -> u8 {
    if mask & LOCAL_BUILD_MASK != 0 {
        0
    } else {
        mask
    }
}

/// One published slice row's contribution to a dep key's shape mask.
const fn shape_bit(shape: UnitShape) -> u8 {
    1 << (shape.invocation.to_int() * 2 + shape.kind.to_int())
}

/// The shapes a node itself must publish before it leaves memory — the
/// same set `required_unit_shapes` computes for the node's own build.
fn node_published_mask(host_side: bool, target: &str, explicit: ExplicitSpelling) -> u8 {
    let invocation = if host_side
        || runner_family(target).is_some_and(|family| family.host_triple() == target)
    {
        stow_types::public_cache::UnitInvocation::Native
    } else {
        stow_types::public_cache::UnitInvocation::Target
    };
    let mut mask = 0u8;
    for shape in stow_types::public_cache::required_unit_shapes(host_side, invocation, explicit) {
        mask |= shape_bit(shape);
    }
    mask
}

/// Configured nodes have one exact invocation, irrespective of which
/// other spellings a default node would cover at the same target.
fn configured_mask(host: bool, profile: &NodeProfile) -> Option<u8> {
    use stow_types::public_cache::{UnitKind, UnitSide};
    let invocation = profile.effective()?.invocation();
    let linked = UnitShape {
        side: if host {
            UnitSide::Host
        } else {
            UnitSide::Target
        },
        invocation,
        kind: UnitKind::Linked,
    };
    let mut mask = shape_bit(linked);
    if !host {
        mask |= shape_bit(UnitShape {
            kind: UnitKind::Unlinked,
            ..linked
        });
    }
    Some(mask)
}

/// The 16-byte key a task id keys the published-shape map by: the
/// leading bytes of the BLAKE3 hash of its canonical string.
pub type IdKey = [u8; 16];

/// An index slice: its target and rustc ids.
pub type SliceId = (u8, u8);

/// One part of a slice report, as a log row carries it.
#[derive(Debug, Clone, Copy)]
pub struct SliceReportPart<'a> {
    /// The slice's compilation target.
    pub target: &'a str,
    /// The slice's rustc.
    pub rustc_version: &'a str,
    /// The delta's base generation; `None` on a full report.
    pub base_generation: Option<i64>,
    /// The generation the report publishes.
    pub generation: i64,
    /// This part's index.
    pub part: u32,
    /// The report's part count.
    pub parts: u32,
    /// The rows this part adds.
    pub added: &'a [PublishedSliceRow],
    /// The rows this part retires.
    pub retired: &'a [PublishedSliceRow],
}

impl<'a> SliceReportPart<'a> {
    /// The part a logged `SliceReport` event carries.
    ///
    /// # Panics
    /// On any other event kind.
    #[must_use]
    pub fn of(event: &'a SchedulerEvent) -> Self {
        let SchedulerEvent::SliceReport {
            target,
            rustc_version,
            base_generation,
            generation,
            part,
            parts,
            added,
            retired,
        } = event
        else {
            unreachable!("a slice report part reads a SliceReport event");
        };
        Self {
            target: target.as_str(),
            rustc_version: rustc_version.as_str(),
            base_generation: *base_generation,
            generation: *generation,
            part: *part,
            parts: *parts,
            added,
            retired,
        }
    }
}

/// A reported slice as [`Graph::slice_generations`] lists it.
pub struct HeldSlice {
    /// The slice's target, by name.
    pub target: String,
    /// The slice's rustc, by name.
    pub rustc_version: String,
    /// The generation the slice last applied.
    pub generation: i64,
    /// The generation of the multi-part report staged for the slice, if any.
    pub staged_generation: Option<i64>,
}

/// The parts received so far of one slice's multi-part report.
///
/// A full report (`base_generation` `None`) folds each part's `added` rows
/// straight into `masks` (`IdKey -> unit-shape mask`) so no raw
/// `PublishedSliceRow` strings accumulate in memory across parts, then
/// replaces the slice's membership with the last part; a delta
/// (`base_generation` `Some`) applies each part's `retired` and `added`
/// rows as it arrives and keeps `masks` empty until the last part advances
/// the generation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StagedSlice {
    /// Base generation every part of a delta names; `None` for a full report.
    base_generation: Option<i64>,
    /// The generation every part of the report names.
    generation: i64,
    /// The part count every part of the report names.
    parts: u32,
    /// Consecutive parts received so far (`0..received`).
    received: u32,
    /// Folded `(IdKey -> unit-shape mask)` accumulated across the parts of a
    /// multi-part full report; empty for a multi-part delta.
    masks: BTreeMap<IdKey, u8>,
}

/// The identity of one canonical task id.
#[derive(Debug, Clone, Copy)]
struct IdKeys {
    /// Key of the id index and the published-shape map.
    key: IdKey,
}

impl IdKeys {
    fn of(task_id: &str) -> Self {
        Self {
            key: stow_types::rebuild::key(task_id),
        }
    }

    /// The id index's probe hash of `key`: its first four bytes.
    fn probe(key: &IdKey) -> u64 {
        u64::from(u32::from_le_bytes([key[0], key[1], key[2], key[3]]))
    }
}

/// What the graph derives once per target triple it has seen.
#[derive(Debug)]
struct TargetInfo {
    name: Box<str>,
    /// Derived from node transitions, rebuilt from the snapshot's nodes.
    counts: [u32; Status::COUNT],
    pending_blocked: u32,
    /// The runner family the target builds on.
    family: Option<RunnerFamily>,

    /// The unit shapes a node of this target must publish, indexed by
    /// `[host_side][explicit_spelling]`.
    own_masks: [[u8; 2]; 2],
}

impl TargetInfo {
    fn new(name: &str) -> Self {
        let mask = |host: bool, explicit: bool| {
            node_published_mask(
                host,
                name,
                if explicit {
                    ExplicitSpelling::KeysApart
                } else {
                    ExplicitSpelling::KeysAsNative
                },
            )
        };
        Self {
            name: name.into(),
            counts: [0; Status::COUNT],
            pending_blocked: 0,
            family: runner_family(name),
            own_masks: [
                [mask(false, false), mask(false, true)],
                [mask(true, false), mask(true, true)],
            ],
        }
    }
}

/// One operand class's candidate in a claim's k-way merge: its claim
/// key (rank, then request instant, then arrival — descending) and the
/// node index.
/// One ready queue: rank class → age-ordered `(first_requested, ix)`.
///
/// A class is the node's rank operand (its priority) and its profile,
/// so the operator's release multiplier scales a whole class at claim
/// time and never re-keys the queue (stow#1012).
type ReadyClasses = BTreeMap<ReadyClass, BTreeSet<(i64, u32)>>;

/// The key of one ready queue: `(operand, release)`. Custom profiles inherit the base weight.
type ReadyClass = (i64, bool);

type Candidate = ((i128, std::cmp::Reverse<i64>, std::cmp::Reverse<u32>), u32);

/// The class a failed attempt is counted under — the error's first
/// line, capped so a stack dump cannot explode the class list, or
/// `unknown` for a failure that carried no error (`None` on success
/// or cancellation, which the freeze window never counts).
fn failure_class_of(success: bool, error: Option<&str>) -> Option<String> {
    const MAX_PREFIX_CHARS: usize = 200;
    if success {
        return None;
    }
    Some(
        error
            .and_then(|error| error.lines().next())
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map_or_else(
                || "unknown".to_owned(),
                |line| line.chars().take(MAX_PREFIX_CHARS).collect(),
            ),
    )
}
/// The scheduler's self-counted billed rows (stow#931): the one-row
/// `meter` table checkpoints the day totals at each wake and snapshot;
/// this is the in-memory copy the metering backend's settle folds
/// into. `seq` is the last `event_log` seq whose append cost the
/// totals already cover — replay re-counts only rows past it.
#[derive(Debug, Default, Clone)]
pub struct Meter {
    /// UTC day (`YYYY-MM-DD`) the counters apply to.
    pub day: String,
    /// Rows the DO read today.
    pub rows_read: u64,
    /// Rows the DO wrote today.
    pub rows_written: u64,
    /// The last `event_log` seq the totals cover — the checkpoint's
    /// `seq` column.
    pub seq: i64,
    /// Per-operation ledger for the budget probe — `ops` carries
    /// `(statements, rows_read, rows_written)`. It rides the snapshot
    /// head alone: per-op counts cannot be re-counted on replay
    /// (stow#928).
    pub ops: BTreeMap<String, (u64, u64, u64)>,
}

impl Meter {
    /// Roll the counters at a UTC-day boundary — the daily budget the
    /// breaker evaluates is per UTC day. Forward only: an event or a
    /// settle stamped on an earlier day than the meter's belongs to a
    /// day the meter no longer tracks, and rolling back would zero
    /// today's restored totals (stow#931).
    pub fn roll_to(&mut self, day: &str) {
        if self.day.as_str() < day {
            day.clone_into(&mut self.day);
            self.rows_read = 0;
            self.rows_written = 0;
        }
    }

    /// Book billed rows against the day.
    pub const fn add(&mut self, rows_read: u64, rows_written: u64) {
        self.rows_read += rows_read;
        self.rows_written += rows_written;
    }

    /// Book one operation's billed rows under its ledger entry.
    pub fn record(&mut self, op: &str, rows_read: u64, rows_written: u64) {
        self.add(rows_read, rows_written);
        let slot = self.ops.entry(op.to_owned()).or_default();
        slot.0 += 1;
        slot.1 += rows_read;
        slot.2 += rows_written;
    }

    /// Re-count one replayed log row at its append's billed cost — one
    /// written row plus the `RETURNING seq` read (stow#931). Rows at or
    /// under `seq` are already inside the checkpointed totals; rows
    /// past it died with the isolate that booked them, so the wake
    /// books them again. A row stamped on an earlier day than the
    /// meter's was still billed after the checkpoint that set `seq` —
    /// its append ran on or after the restored day — so it books on
    /// the meter's current day, the same convention `settle` uses,
    /// and `roll_to` keeps the restored day from ever moving
    /// backwards.
    pub fn replayed(&mut self, at_ms: i64, seq: i64) {
        if seq <= self.seq {
            return;
        }
        self.seq = seq;
        let day = utc_day(at_ms);
        self.roll_to(&day);
        self.add(1, 1);
    }
}

/// The UTC day (`YYYY-MM-DD`) of a unix-ms instant — the meter's key.
pub fn utc_day(ms: i64) -> String {
    format_utc(ms)[..10].to_owned()
}

/// One demand-feed hour — the `demand_feed_hours` row plus its
/// `demand_feed_pages` staging, replayed through `Feed` events
/// (stow#878 stage 7).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FeedSession {
    /// The generation stamp — the begin's unix-second attempt id,
    /// monotonically bumped on rotate.
    pub generation: i64,
    /// `staging` | `complete` | `delivered`.
    pub state: String,
    /// Pages staged under the live generation.
    pub staged_pages: u32,
    /// Entries staged under the live generation.
    pub staged_entries: u32,
    /// Pages the delivery has already folded into `Demand` events —
    /// `deliver` applies page `applied_pages` next.
    pub applied_pages: u32,
    /// The declared page count the `Complete` barrier recorded.
    pub page_count: u32,
    /// The declared entry total the `Complete` barrier recorded.
    pub entry_count: i64,
    /// Staged pages — `staged[i]` is page `i`'s wire entries; the
    /// deliver loop folds page `applied_pages` next. Emptied on the
    /// terminal `Deliver`.
    pub staged: Vec<Vec<stow_types::api::SchedulerDemandEntry>>,
    /// Ordered page hashes — the complete-manifest check's material.
    pub page_hashes: Vec<String>,
    /// Ordered chain hashes — `chain[i]` is blake3(chain[i-1] +
    /// `page_hashes[i]`) — the manifest's last element.
    pub chain_hashes: Vec<String>,
}

/// One completed attempt — the `attempt_outcomes_v2` /
/// `attempt_outcome_buckets` equivalent, folded in-place at event
/// apply and pruned by the freeze window at read (stow#878 stage 7).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AttemptOutcome {
    /// The task's interned id resolved to its string.
    pub task_id: String,
    /// The minted generation the attempt ran under.
    pub generation_id: String,
    /// The attempt that ran.
    pub attempt: u32,
    /// The CI target the trip tallies on.
    pub target: String,
    /// `Some(first error line)` on failure, `None` on success.
    pub failure_class: Option<String>,
    /// Verified source failures stay in history but do not enter the breaker.
    pub source_failure: Option<stow_types::api::SourceFailureVerification>,
    /// The platform run id, when the binding carried one.
    pub run_id: String,
    /// When the completion landed (unix ms).
    pub finished_at_ms: i64,
}

/// The ring's bound — the window filter happens at read, so the cap
/// only bounds memory.
const ATTEMPT_OUTCOME_CAP: usize = 4_096;

/// One request-lane record — the `requests` table's row carried in
/// memory and replayed through `Request` events (stow#878 stage 7).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RequestRecord {
    /// The admission the first attempt stored.
    pub admission: Box<stow_types::api::RequestAdmission>,
    /// The live attempt — `RunUpdated`/`Outcome` events fence on it.
    pub attempt: u32,
    /// The unix-second dispatch stamp.
    pub dispatched_at: i64,
    /// `accepted` | `resolving` | `enqueued` | `failed`.
    pub state: String,
    /// The resolve run's title/id once `in_progress` lands.
    pub run_id: Option<String>,
    /// The resolve run's URL once `in_progress` lands.
    pub run_url: Option<String>,
    /// The serialized stored roots once `enqueued`.
    pub outcome_json: Option<String>,
    /// The failure reason once `failed`.
    pub error: Option<String>,
}

/// The rolling window of the dispatch-rate bound (stow#1568): the rate
/// is runs per minute.
const DISPATCH_RATE_WINDOW_MS: i64 = 60_000;

/// Ephemeral snapshot of active external enterprise GitHub-hosted jobs
/// reported on a 30-minute polling cadence (stow#1819). Kept in memory with a
/// 45-minute TTL so a halted poller never permanently holds back scheduler
/// capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EnterpriseOccupancyState {
    total: u32,
    macos: u32,
    has_queued: bool,
    observed_at: i64,
}

/// The whole in-memory graph. Nothing here serializes whole: the
/// snapshot (`snapshot.rs`) walks it one byte-bounded chunk at a time,
/// and a wake decodes it one chunk at a time — neither side ever holds
/// the graph's image in memory (stow#878 review).
#[derive(Debug, Default)]
pub struct Graph {
    /// Crate names, versions and feature lists, each stored once.
    intern: Interner,
    profiles: profiles::Profiles,
    /// Every target triple the graph holds a node for; a node's
    /// `target` byte indexes it.
    targets: Vec<TargetInfo>,
    /// Likewise the rustc versions.
    rustcs: Vec<Box<str>>,
    /// Task-id probe index over `nodes`, keyed by `Node::key`.
    /// Freed nodes stay in it until the next compaction and are
    /// skipped.
    ids: IxTable,
    /// Identity probe index — `(crate, version, features, target,
    /// rustc)` of every node, either side, any digest: the demand
    /// feed's root lookup.
    idents: IxTable,
    /// The node arena. Indexes are stable between compactions and
    /// compactions keep creation order.
    nodes: Arena<Node>,
    /// Edges of the freed nodes in `nodes`: what the next compaction
    /// drops from the edge arrays along with them (stow#1501).
    free_edges: usize,
    /// Derived queue-state candidates; published and free nodes have no entry.
    /// Rebuilt with the identity indexes after loading or renumbering nodes.
    by_status: [fixedbitset::FixedBitSet; Status::COUNT],
    /// Queue state of the nodes that have not published.
    states: Arena<State>,
    /// Zero demand needs no backing page; indexed by stable state slot.
    demand: SparseDemand,
    /// Vacant `states` slots, one bit each; the lowest is reused before
    /// the slab grows.
    free_states: VacantSlots,
    /// Full priority values shared by state rank classes.
    priorities: Priorities,
    /// Sparse fields keyed by stable state slot, so node compaction never
    /// rekeys or copies this table; see [`Extra`].
    extras: HashMap<u32, Extra>,
    /// Forward edges and the reverse index.
    edges: Edges,
    /// The published unit-shape masks changed since the last snapshot;
    /// the `published` table holds the rest as of the snapshot's
    /// watermark. A read consults this before the table.
    published: published::Overlay,
    /// How many task ids hold a non-zero published mask. Carried in the
    /// snapshot's head and adjusted at each transition to or from zero,
    /// so the occupancy reports never read the table.
    published_ids: u64,
    /// The generation of the index each reported slice last applied.
    slice_generations: BTreeMap<SliceId, i64>,
    /// The incomplete multi-part full reports, one per slice: staged
    /// as their parts arrive and applied only with the last, so no
    /// reader sees a partially applied membership.
    staged_slices: BTreeMap<SliceId, StagedSlice>,
    /// Dispatchable pending nodes, one age-ordered queue per rank
    /// operand (the node's priority, stow#879): `operand →
    /// BTreeSet<(first_requested, ix)>`. Within a class the oldest
    /// node ranks highest, so a claim reads only each class's oldest
    /// eligible entry — O(classes) per pick instead of an O(ready)
    /// re-rank, and the operand re-keys only when a merge raises the
    /// priority.
    ///
    /// Split by runner family where a family has its own dispatch cap:
    /// this holds every node outside the macOS family, `ready_macos`
    /// the macOS ones, so a claim pass leaves a full family's queue
    /// untouched (stow#1052). Both are derived from node state and
    /// rebuilt by the same `refresh_ready` calls on replay — neither
    /// is persisted.
    ready: ReadyClasses,
    /// The macOS family's share of the ready set.
    ready_macos: ReadyClasses,
    /// Time-deferred dispatchable nodes (`not_before > promoted_through`),
    /// ordered by `(not_before, ix)` so `promote_deferred(now)` pops only due
    /// entries and `wake_plan` reads the earliest wake without scanning
    /// (stow#597). Kept disjoint from `ready` / `ready_macos` so `claim`
    /// never walks past backoff entries. Derived from node state and rebuilt
    /// on load — not persisted.
    deferred: BTreeSet<(i64, u32)>,
    /// The macOS family's share of the time-deferred set.
    deferred_macos: BTreeSet<(i64, u32)>,
    /// Highest `now` passed to [`Self::promote_deferred`], derived in memory
    /// (never persisted): dispatchable nodes with `not_before <=
    /// promoted_through` sit in `ready`/`ready_macos`, while those with
    /// `not_before > promoted_through` sit in `deferred`/`deferred_macos`.
    promoted_through: i64,
    /// Dispatched and running nodes.
    inflight: BTreeSet<u32>,
    /// Nodes per [`Status`].
    counts: [u32; Status::COUNT],
    /// Pending nodes whose blocked flag is set. With `counts`,
    /// `human_pending` and `pending_ages` it is the pending index
    /// [`Graph::index_pending`] keeps, so the status reads never walk
    /// the arena (stow#932).
    pending_blocked: u32,
    /// Pending nodes on the miss lane — what `STOW_MAX_QUEUE_PENDING`
    /// bounds, so preheat, operations and human backlog never count
    /// against a CLI miss.
    pending_miss: u32,
    /// Pending nodes on the human lane: `GET /status`'s
    /// `human_pending` is its length, and a human node's lane position
    /// compares only these.
    human_pending: BTreeSet<u32>,
    /// Pending nodes per `first_requested` instant, which never changes
    /// while a node holds queue state: the oldest pending request is
    /// its first key.
    pending_ages: BTreeMap<i64, u32>,
    /// External `build-crate.yml` runs (stow#877): run id → family bit.
    external_runs: HashMap<u64, u8>,
    /// Latest polled snapshot of non-`stow` GitHub-hosted jobs across the
    /// shared enterprise (stow#1819).
    enterprise_occupancy: Option<EnterpriseOccupancyState>,
    /// The CI API recovery deadline in epoch milliseconds.
    ci_not_before: i64,
    /// The dispatch freeze record while engaged.
    freeze: Option<stow_types::api::DispatchFreezeRecord>,
    /// The recent freeze transitions, oldest first, bounded by
    /// [`FREEZE_HISTORY`] — the `GET /dispatch-freeze` log.
    freeze_history: std::collections::VecDeque<stow_types::api::DispatchFreezeTransition>,
    /// The admission floor (`min_dispatch_value`).
    floor: i64,
    /// The operator's dispatch-cap setting (stow#1039): replaces the
    /// deploy bindings' `STOW_MAX_CONCURRENT_JOBS` /
    /// `STOW_MAX_CONCURRENT_MACOS_JOBS` at claim time until the next
    /// `set`. `None` until the first one.
    dispatch_cap: Option<stow_types::api::DispatchCapSetting>,
    /// The operator's dispatch-rate setting (stow#1568): the most runs
    /// the claim pass starts per rolling minute. `None` until the
    /// first `set`; a setting naming no bound lifts it.
    dispatch_rate: Option<stow_types::api::DispatchRateSetting>,
    /// The instants (epoch ms, ascending) of the claims the last
    /// [`DISPATCH_RATE_WINDOW_MS`] holds — the rate bound's window.
    /// Every claim records its instant, replay included, and each
    /// record drops the ones that left the window, so the deque is
    /// O(claims in a minute) — at most the setting while one binds —
    /// and never scales with stored data.
    recent_claims: std::collections::VecDeque<i64>,
    /// The operator's release-priority setting (stow#1012): the
    /// multiplier release-profile nodes rank under. `None` until the
    /// first `set`, when [`queue::DEFAULT_RELEASE_PRIORITY_PERCENT`]
    /// applies.
    release_priority: Option<stow_types::api::ReleasePrioritySetting>,
    /// The operator's minimum-CLI-version setting (stow#1605): the
    /// oldest CLI whose reports the anonymous submit lane queues.
    /// `None` until the first `set`, when
    /// [`queue::DEFAULT_MIN_CLI_VERSION`] applies.
    min_cli_version: Option<stow_types::api::MinCliVersionSetting>,
    /// The operator's DO SQL cost-budget override: `None` until the
    /// first `set`, when deploy bindings apply.
    cost_budget: Option<stow_types::api::CostBudgetSetting>,

    /// Completions and failures per UTC hour and target byte — the
    /// admin status's trailing-day tally, since a published node keeps
    /// no state to count.
    outcome_hours: BTreeMap<(i64, u8), (u32, u32)>,
    /// The next claim generation — monotonic, snapshot-carried.
    next_generation: u64,
    /// When the run listing was last attempted, succeeded or not —
    /// memory only: a wake reconciles at once. A failed attempt counts
    /// too, so a failing listing waits out the interval instead of
    /// re-arming the alarm at once (stow#940).
    reconcile_attempted_at: i64,
    /// Last examined generation of an incomplete sweep. A wake scans
    /// outstanding claims from the beginning, with no persisted cursor.
    settlement_after: Option<u64>,
    /// Recovered from indexed operator metadata on wake, outside snapshots.
    pub(super) rebuild_active: bool,
    /// Generations this isolate's dispatch pass claimed but has not
    /// yet settled (stow#940) — in memory only, so a woken graph
    /// parks nothing: a completion for a replayed dispatched-unbound
    /// claim binds the run and finishes the claim outright.
    settling: HashSet<u64>,
    /// The instant the last `workflow_run` delivery was accepted —
    /// the event's own `at` (stow#860). `None` until the first
    /// delivery; every delivery event's apply stamps it (`RunFinished`,
    /// `ExternalRunStarted`, `Request` `RunUpdated`, and the bare
    /// `RunUpdate` marker the own-run `in_progress` channel appends).
    pub last_run_update_ms: Option<i64>,
    /// The request lane's records — the `requests` table's rows,
    /// replayed by `Request` events (stow#878 stage 7).
    pub requests: std::collections::BTreeMap<String, RequestRecord>,
    /// Human-lane daily spend the `human_daily_task_budget` row held —
    /// `(unix-day index, task_count)`, the same UTC-day rollover
    /// `date('now')` gave the table.
    pub human_budget: (i64, i64),
    /// The sliding-window evidence the dispatch-freeze trip reads —
    /// every applied run outcome, capped; the window filter happens
    /// at read so replay needs no setting.
    pub(super) attempt_outcomes: std::collections::VecDeque<AttemptOutcome>,
    /// Derived minute/target counts over exactly the retained breaker history.
    attempt_minutes: BTreeMap<i64, BTreeMap<String, (u64, u64)>>,
    /// Demand-feed hours by `YYYY-MM-DDTHH` — staging sessions carry
    /// their pages until `Deliver` folds them.
    pub feed_sessions: std::collections::BTreeMap<String, FeedSession>,
    /// `batch_id` → `(input_hash, touched_count)` — the `demand_batches`
    /// dedup the `/demand` route's replay guard reads.
    pub demand_batches: std::collections::BTreeMap<String, (String, i64)>,
    /// The delivered-hour cursor — `settings`' `watermark` key. Begin
    /// and deliver both fence on the canonical successor.
    pub feed_watermark: Option<String>,
    /// The in-memory billed-row counters.
    pub meter: Meter,
    /// When this graph was loaded — the wake that built it, unix ms. In
    /// memory only: the probe ledger reports it so a reader can tell a
    /// reload, which drops every ledger booking since the snapshot.
    pub woken_at_ms: i64,
    /// The submissions the backlog holds (stow#1501): in memory only,
    /// read from `store_meta` at the wake and moved with every write
    /// to the table, so the status reads and the admission pass never
    /// scan it.
    pub(super) backlog: super::backlog::Tally,
    /// The backlog head the last admission pass found too large, so a
    /// pass reads it again only once the room it needed exists.
    pub(super) backlog_blocked: Option<super::backlog::Blocked>,
    /// A failed pass waits for the next independent admission event.
    /// Re-arming immediately on a corrupt head would loop forever.
    pub(super) backlog_admission_failed: bool,
    /// The fixture size the budget probe last seeded this store at —
    /// `None` until a seed runs. It rides the snapshot head so `rearm`
    /// and the probe read it from the graph: a `store_meta` row would
    /// bill a statement outside every checkpoint, which the meter's
    /// replay cannot re-count (stow#931).
    pub seeded_rows: Option<u32>,
    /// Log rows appended — or replayed — since the last snapshot; the
    /// trigger `SNAPSHOT_EVENT_THRESHOLD` reads.
    pub log_since_snapshot: u64,
    /// JSON bytes of those rows - the byte trigger
    /// `SNAPSHOT_BYTE_THRESHOLD` reads. Zero after a snapshot (it covers
    /// the whole log), recounted from the tail rows on replay.
    pub log_bytes_since_snapshot: u64,
    /// The chunks the next snapshot rewrites (stow#902): in memory
    /// only — a load and a snapshot write both clear it, and the
    /// replayed tail marks its own changes. `all` once a compaction
    /// renumbered the arena.
    dirty: snapshot::Dirty,
    /// Interned strings the persisted chunks already cover — the
    /// interner's only dirty mark, since it only appends between compactions.
    intern_committed: usize,
    /// Persisted `snapshot_chunks` sub-row count per span as of the
    /// last wake or committed snapshot: in memory only — an incremental
    /// snapshot skips the stale-tail `DELETE` for any span whose write
    /// emits at least as many rows as the store already holds.
    snapshot_span_rows: HashMap<ChunkSpan, i64>,
    /// Unit tests that drive a graph without a store read digests from
    /// here, filled by every merge; production reads the rows.
    #[cfg(test)]
    test_digests: HashMap<u32, Digest>,
    /// The `published` table of a unit test that drives a graph without
    /// a store: the rows a snapshot would have written.
    #[cfg(test)]
    test_published: HashMap<IdKey, (SliceId, u8)>,
}

/// Freeze transitions the graph keeps for `GET /dispatch-freeze`.
const FREEZE_HISTORY: usize = 25;

/// One claimed node, ready for payload build and dispatch.
#[derive(Debug)]
pub struct Claimed {
    /// The task id (re-materialized from the interner).
    pub task_id: String,
    /// Only first dispatches can share a runner. Retries retain source replay.
    pub rebuild_group: Option<(u8, u8)>,
    /// The minted generation.
    pub generation: u64,
    /// The attempt cycle.
    pub attempt: u32,
}

/// One node a claim pass took, before its task id is minted: the id
/// needs the digest row of the node's state slot, which only the
/// caller can read.
#[derive(Debug, Clone, Copy)]
pub struct ClaimedNode {
    ix: u32,
    generation: u64,
    attempt: u32,
}

/// What one claim pass took, before any task id is minted: the nodes it
/// claimed and the ones it refused for a closure their run could only
/// fail on (stow#1481, stow#1593), which settled `failed` in the pass
/// and never reach CI.
#[derive(Debug, Default)]
pub struct ClaimPass {
    /// Old claims released before computing the dispatch budget.
    pub generations: BTreeSet<u64>,
    claims: Vec<ClaimedNode>,
    refusals: Vec<u32>,
}

impl ClaimPass {
    /// Whether the pass took nothing — nothing to mint or log.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.claims.is_empty() && self.refusals.is_empty() && self.generations.is_empty()
    }
}

/// A claim pass with its task ids minted — the rows its log events
/// carry.
#[derive(Debug, Default)]
pub struct MintedPass {
    /// The claims, in claim order.
    pub claims: Vec<Claimed>,
    /// The refusals, in pass order.
    pub refusals: Vec<stow_types::api::ClosureRefusal>,
}

/// A tree whose shape and identity keys have been checked. The borrow
/// keeps those facts valid across the log append and subsequent merge.
pub(super) struct ValidatedSubmission<'a> {
    pub(super) tree: std::borrow::Cow<'a, SubmissionTree>,
    ids: Vec<IdKeys>,
    /// Existing, met edges proving a retained node still has all its shapes.
    covered: std::collections::HashSet<IdKey>,
}

impl<'a> ValidatedSubmission<'a> {
    /// A tree arriving at a submit route: its shape and identity, stable
    /// rustc versions, a closure that agrees (stow#1470), no target-side
    /// node keyed at a triple other than its owner's (stow#1593), and
    /// context edges one build of each closure mints (stow#1566) — a tree
    /// breaking any could only fail on a runner.
    pub(super) fn new(tree: &'a SubmissionTree) -> Result<Self, QueueError> {
        // The shape check first: the agreement walk needs deps in range.
        let validated = Self::admitting(tree)?;
        tree.ensure_stable_rustc_versions()
            .and_then(|()| tree.ensure_closure_agreement())
            .and_then(|()| tree.ensure_target_side_keys())
            .and_then(|()| tree.ensure_context_coherence())
            .map_err(|error| QueueError::Invariant(error.to_string()))?;
        Ok(validated)
    }

    /// Normalize incoming and backlogged trees before the log append.
    /// Replay uses the exact requirements that were logged.
    pub(super) fn admitting(tree: &'a SubmissionTree) -> Result<Self, QueueError> {
        let mut validated = Self::logged(tree)?;
        validated.tree = tree
            .with_required_spellings()
            .map_err(|error| QueueError::Invariant(error.to_string()))?;
        Ok(validated)
    }

    /// A tree the log already accepted: its shape and identity only. A
    /// `Submit` row older than the closure checks may break one; it
    /// replays as accepted, and the claim pass refuses the task it
    /// carries (stow#1481, stow#1593).
    pub(super) fn logged(tree: &'a SubmissionTree) -> Result<Self, QueueError> {
        Ok(Self {
            covered: std::collections::HashSet::new(),
            tree: std::borrow::Cow::Borrowed(tree),
            ids: Graph::validate_tree(tree)?,
        })
    }
}

/// What a merge changed.
#[derive(Debug, Default)]
pub struct MergeReport {
    /// Brand-new nodes.
    pub inserted: u32,
    /// Nodes already present (updated or skipped).
    pub merged: u32,
    /// Task ids of the nodes the published mask does not cover — the
    /// miss set the submit's caller logs (stow#886).
    pub unpublished: Vec<String>,
    /// The dependency digests of the fresh nodes that took a state
    /// slot, by slot, in insertion order: the rows the submit's caller
    /// writes in the turn that appended the submission. A node born
    /// published takes no slot and has none.
    pub digests: Vec<FreshDigest>,
}

/// What one run-finished event resolved to.
#[derive(Debug, PartialEq, Eq)]
pub enum FinishOutcome {
    /// Applied to a bound run.
    Applied,
    /// Parked — the run's binding has not landed yet.
    Parked,
    /// An external run's completion was consumed.
    External,
    /// No live state named this run (stale delivery).
    Stale,
}

/// What one in-progress delivery resolved to.
#[derive(Debug, PartialEq, Eq)]
pub enum StartOutcome {
    /// A dispatched run moved to `running` (bound on delivery if its
    /// binding had not yet landed).
    Applied,
    /// A run the scheduler did not dispatch — tracked as external.
    External,
    /// A repeated or unknown delivery.
    Stale,
}

/// The 32 bytes a dependency identity's 64 hex digits spell.
fn digest_bytes(identity: &stow_types::identity::DependencyIdentity) -> [u8; 32] {
    let mut digest = [0u8; 32];
    hex::decode_to_slice(identity.as_str(), &mut digest)
        .expect("a dependency identity is 64 lowercase hex digits");
    digest
}

/// The canonical task id a submission node's identity columns spell.
fn minted_id(sub: &SubmissionNode) -> String {
    canonical_task_id(&TaskIdFields {
        crate_name: sub.crate_name.as_str(),
        version: &sub.version.to_string(),
        features_json: &sub.features_json.raw(),
        target: sub.target.as_str(),
        rustc_version: sub.rustc_version.as_str(),
        dependency_identity: sub.dependency_identity.as_str(),
        host_side: sub.host_side,
        profile: sub.profile.clone(),
    })
}

/// The identity-index hash of a node's five-field identity.
fn ident_hash(
    crate_name: PackedId,
    version: PackedId,
    features: PackedId,
    target: u8,
    rustc: u8,
) -> u64 {
    hash_of(&(crate_name, version, features, target, rustc))
}

/// A node to insert.
struct NewNode<'a> {
    crate_name: &'a str,
    version: &'a str,
    features: &'a str,
    profile: &'a NodeProfile,
    target: &'a str,
    rustc: &'a str,
    keys: IdKeys,
    flags: Flags,
    local_build: bool,
    /// `None` inserts the node already published.
    state: Option<State>,
}

/// Node-slab, index and bookkeeping primitives.
const OPERATOR_CANCELLATION: &str = "cancelled by operator";

impl Graph {
    fn node(&self, ix: u32) -> &Node {
        &self.nodes[ix as usize]
    }

    fn profile(&self, ix: u32) -> NodeProfile {
        let flags = self.node(ix).flags;
        if flags.configured() {
            self.profiles.at(ix).clone()
        } else if flags.release() {
            NodeProfile::Release
        } else {
            NodeProfile::Dev
        }
    }

    fn node_mut(&mut self, ix: u32) -> &mut Node {
        self.touch(ix);
        &mut self.nodes[ix as usize]
    }

    /// The queue state of an unpublished node.
    fn state(&self, ix: u32) -> &State {
        let slot = self.node(ix).state;
        assert_ne!(
            slot, NO_STATE,
            "node {ix} is published and holds no queue state"
        );
        &self.states[slot as usize]
    }

    fn state_mut(&mut self, ix: u32) -> &mut State {
        self.touch(ix);
        let slot = self.node(ix).state;
        assert_ne!(
            slot, NO_STATE,
            "node {ix} is published and holds no queue state"
        );
        &mut self.states[slot as usize]
    }

    /// Grow the slab to `len` slots, `filler` holding the new ones.
    fn fill_states(&mut self, len: usize, filler: State) {
        while self.states.len() < len {
            self.states.push(filler);
        }
    }

    /// [`Self::fill_states`] with a state no node reads, for slots the
    /// snapshot names no node for.
    fn pad_states(&mut self, len: usize) {
        if self.states.len() >= len {
            return;
        }
        let filler = match self.states.get(0) {
            Some(state) => *state,
            None => State::new(0, 0, self.priorities.intern(0), 0),
        };
        self.fill_states(len, filler);
    }

    /// Place a state in the lowest vacant slot, or past the slab's end
    /// when none is. The choice depends on the set of vacant slots
    /// alone, so a graph rebuilt from a snapshot and the log tail
    /// allocates the slots the live one did — the `node_digests` rows
    /// are keyed by them.
    fn alloc_state(&mut self, state: State) -> u32 {
        if let Some(slot) = self.free_states.take_lowest() {
            self.states[slot as usize] = state;
            slot
        } else {
            self.states.push(state);
            u32::try_from(self.states.len() - 1).expect("state slab holds fewer than 2^32 entries")
        }
    }

    /// The edge range of a node's forward span.
    fn edge_range(&self, ix: u32) -> std::ops::Range<usize> {
        let node = self.node(ix);
        let start = node.edges_start as usize;
        start..start + usize::from(node.edges_len)
    }

    /// The nodes `ix` depends on, once per edge.
    fn deps_of(&self, ix: u32) -> impl Iterator<Item = u32> + '_ {
        self.edge_range(ix).map(|edge| self.edges.dep(edge))
    }

    /// The nodes holding an edge onto `ix`, deduplicated and alive.
    fn dependents_of(&self, ix: u32) -> Vec<u32> {
        let mut owners = self.edges.owners_of(ix);
        owners.sort_unstable();
        owners.dedup();
        owners.retain(|&owner| self.node(owner).status != Status::Free);
        owners
    }

    /// A node's rank operand: its priority — what the rank multiplies
    /// by time waited and what the admission floor compares (stow#879).
    fn operand_of(&self, ix: u32) -> i64 {
        self.priorities.at(self.state(ix).priority)
    }

    /// The node's claim rank: `operand × (now − first_requested)`,
    /// exact in i128 (stow#879).
    fn rank_at(&self, ix: u32, now: i64) -> i128 {
        let (operand, profile) = self.ready_class_of(ix);
        self.rank_of_class(operand, profile, self.state(ix).first_requested, now)
    }

    /// The rank class a node queues under.
    fn ready_class_of(&self, ix: u32) -> ReadyClass {
        (self.operand_of(ix), self.node(ix).flags.release())
    }

    /// The claim rank of a node of `(operand, profile)` first requested
    /// at `first`: `operand × weight(profile) × waited`, exact in i128.
    /// The weight is the profile's share of the priority scale — the
    /// dev profile's is the whole scale, the release profile's is the
    /// operator's multiplier (stow#1012) — so every rank carries the
    /// same constant factor and dev ranks order as `operand × waited`.
    fn rank_of_class(&self, operand: i64, profile: bool, first: i64, now: i64) -> i128 {
        i128::from(operand)
            * i128::from(queue::profile_weight(
                profile,
                self.release_priority_percent(),
            ))
            * i128::from(now.saturating_sub(first).max(0))
    }

    /// Whether the node's weighted value, `priority × weight / 100`,
    /// reaches the admission floor — the value the rank multiplies by
    /// time waited (stow#1012). Compared cross-multiplied, so the dev
    /// weight (the whole scale) reduces to `priority >= floor`.
    fn meets_floor(&self, ix: u32) -> bool {
        let (operand, profile) = self.ready_class_of(ix);
        let weight = queue::profile_weight(profile, self.release_priority_percent());
        let weighted = i128::from(operand) * i128::from(weight);
        let floor = i128::from(self.floor) * i128::from(queue::PRIORITY_SCALE);
        weighted >= floor
    }

    /// Whether a node may dispatch apart from its age/backoff gate.
    fn dispatchable(&self, ix: u32) -> bool {
        let node = self.node(ix);
        node.status == Status::Pending
            && !node.coverage.incomplete()
            && !node.flags.blocked()
            && (node.flags.lane() == Lane::Human || self.meets_floor(ix))
    }

    /// Drop a node's entry from `ready` / `ready_macos` alone, whatever
    /// class it sits in. Call before changing priority or request time.
    fn remove_from_ready_classes(&mut self, ix: u32) {
        if !self.node(ix).status.has_state() {
            return;
        }
        let class_key = self.ready_class_of(ix);
        let key = (self.state(ix).first_requested, ix);
        let ready = if self.is_macos(ix) {
            &mut self.ready_macos
        } else {
            &mut self.ready
        };
        if let Some(class) = ready.get_mut(&class_key) {
            class.remove(&key);
            if class.is_empty() {
                ready.remove(&class_key);
            }
        }
    }

    /// Insert a dispatchable node into `ready` / `ready_macos` under its
    /// current rank class.
    fn insert_into_ready_classes(&mut self, ix: u32) {
        let class = self.ready_class_of(ix);
        let first = self.state(ix).first_requested;
        let ready = if self.is_macos(ix) {
            &mut self.ready_macos
        } else {
            &mut self.ready
        };
        ready.entry(class).or_default().insert((first, ix));
    }

    /// Drop a node's entry from `deferred` / `deferred_macos` using its
    /// current `not_before` timestamp.
    fn remove_from_deferred(&mut self, ix: u32) {
        if !self.node(ix).status.has_state() {
            return;
        }
        let not_before = self.not_before_of(ix);
        if not_before == 0 {
            return;
        }
        let deferred = if self.is_macos(ix) {
            &mut self.deferred_macos
        } else {
            &mut self.deferred
        };
        deferred.remove(&(not_before, ix));
    }

    /// Drop a node's ready-set and deferred-set entries, whatever class it
    /// sits in. Remove the old key before changing priority, request time
    /// or the retry deadline.
    fn remove_ready(&mut self, ix: u32) {
        self.remove_from_ready_classes(ix);
        self.remove_from_deferred(ix);
    }

    /// Whether the node builds on the macOS runner family.
    fn is_macos(&self, ix: u32) -> bool {
        self.targets[usize::from(self.node(ix).target)].family == Some(RunnerFamily::MacOs)
    }

    /// Whether any node is dispatchable (immediately ready or time-deferred).
    pub(super) const fn has_ready(&self) -> bool {
        !(self.ready.is_empty()
            && self.ready_macos.is_empty()
            && self.deferred.is_empty()
            && self.deferred_macos.is_empty())
    }

    /// The earliest `not_before` among currently time-deferred nodes, if any.
    fn earliest_deferred_ms(&self) -> Option<i64> {
        [
            self.deferred.first().map(|&(not_before, _)| not_before),
            self.deferred_macos
                .first()
                .map(|&(not_before, _)| not_before),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Every ready queue entry set, both families (excludes time-deferred
    /// nodes sitting in `deferred` / `deferred_macos`).
    fn ready_sets(&self) -> impl Iterator<Item = &BTreeSet<(i64, u32)>> {
        self.ready.values().chain(self.ready_macos.values())
    }

    /// Dispatchable nodes across both families (ready + time-deferred) — a
    /// sum of queue lengths, never a walk of the arena.
    fn ready_count(&self) -> u32 {
        let count = self.ready_sets().map(BTreeSet::len).sum::<usize>()
            + self.deferred.len()
            + self.deferred_macos.len();
        u32::try_from(count).expect("the ready sets index arena indexes, fewer than 2^32")
    }

    /// Promote every time-deferred node whose `not_before <= now` into
    /// `ready` / `ready_macos` before claiming (stow#597).
    fn promote_deferred(&mut self, now: i64) {
        self.promoted_through = self.promoted_through.max(now);
        for macos in [false, true] {
            loop {
                let next = if macos {
                    self.deferred_macos.first().copied()
                } else {
                    self.deferred.first().copied()
                };
                let Some((not_before, ix)) = next else {
                    break;
                };
                if not_before > now {
                    break;
                }
                if macos {
                    self.deferred_macos.pop_first();
                } else {
                    self.deferred.pop_first();
                }
                if self.dispatchable(ix) {
                    self.insert_into_ready_classes(ix);
                }
            }
        }
    }

    /// Re-evaluate a node's ready-set and deferred-set membership: enters it
    /// into `deferred` when dispatchable with `not_before > promoted_through`,
    /// into `ready` when dispatchable and due, and leaves both otherwise.
    fn refresh_ready(&mut self, ix: u32) {
        if self.dispatchable(ix) {
            let not_before = self.not_before_of(ix);
            if not_before > self.promoted_through {
                self.remove_from_ready_classes(ix);
                let deferred = if self.is_macos(ix) {
                    &mut self.deferred_macos
                } else {
                    &mut self.deferred
                };
                deferred.insert((not_before, ix));
            } else {
                self.remove_from_deferred(ix);
                self.insert_into_ready_classes(ix);
            }
        } else {
            self.remove_ready(ix);
        }
    }

    /// Move a node to `to`, keeping the per-status counters and the
    /// in-flight set.
    fn set_status(&mut self, ix: u32, to: Status) {
        self.touch(ix);
        let from = self.nodes[ix as usize].status;
        if from == to {
            return;
        }
        self.index_pending(ix, false);
        self.nodes[ix as usize].status = to;
        if from.has_state() {
            self.by_status[from.index()].set(ix as usize, false);
        }
        self.index_status(ix, to);
        self.index_pending(ix, true);
        self.counts[from.index()] -= 1;
        self.counts[to.index()] += 1;
        let target = &mut self.targets[usize::from(self.nodes[ix as usize].target)];
        target.counts[from.index()] -= 1;
        target.counts[to.index()] += 1;
        if from.in_flight() {
            self.inflight.remove(&ix);
        }
        if to.in_flight() {
            self.inflight.insert(ix);
        }
    }

    fn index_status(&mut self, ix: u32, status: Status) {
        if status.has_state() {
            let entries = &mut self.by_status[status.index()];
            entries.grow(self.nodes.len());
            entries.insert(ix as usize);
        }
    }

    /// Add (`on`) or withdraw a node's share of the pending index —
    /// `pending_blocked`, `human_pending` and `pending_ages` — from its
    /// current status and flags; nothing for a node that is not
    /// pending. Every change to a node's status or flags withdraws the
    /// share first and adds it again after.
    fn index_pending(&mut self, ix: u32, on: bool) {
        let node = self.node(ix);
        if node.status != Status::Pending {
            return;
        }
        let blocked = u32::from(node.flags.blocked());
        let target = usize::from(node.target);
        let human = node.flags.lane() == Lane::Human;
        let miss = u32::from(node.flags.lane() == Lane::Miss);
        let first = self.state(ix).first_requested;
        if on {
            self.pending_blocked += blocked;
            self.targets[target].pending_blocked += blocked;
            self.pending_miss += miss;
            if human {
                self.human_pending.insert(ix);
            }
            *self.pending_ages.entry(first).or_default() += 1;
        } else {
            self.pending_blocked -= blocked;
            self.targets[target].pending_blocked -= blocked;
            self.pending_miss -= miss;
            if human {
                assert!(
                    self.human_pending.remove(&ix),
                    "pending human node {ix} is missing from the human index"
                );
            }
            let std::collections::btree_map::Entry::Occupied(mut held) =
                self.pending_ages.entry(first)
            else {
                panic!("pending node {ix}'s request instant {first} is missing from the age index");
            };
            *held.get_mut() -= 1;
            if *held.get() == 0 {
                held.remove();
            }
        }
    }

    /// Edit a node's flags, keeping the pending index.
    fn edit_flags(&mut self, ix: u32, edit: impl FnOnce(&mut Flags)) {
        self.index_pending(ix, false);
        edit(&mut self.node_mut(ix).flags);
        self.index_pending(ix, true);
    }

    /// Run `edit` on the node's extra fields, creating the entry on
    /// demand and dropping it again when nothing is left set. Keeps the
    /// deferred-set index consistent whenever `not_before` changes.
    fn edit_extra<R>(&mut self, ix: u32, edit: impl FnOnce(&mut Extra) -> R) -> R {
        self.touch(ix);
        let slot = self.node(ix).state;
        assert_ne!(slot, NO_STATE, "sparse state requires an unpublished node");
        let old_not_before = self.extras.get(&slot).map_or(0, |extra| extra.not_before);
        let extra = self.extras.entry(slot).or_default();
        let result = edit(extra);
        let new_not_before = extra.not_before;
        if extra.is_blank() {
            self.extras.remove(&slot);
        }
        if old_not_before != new_not_before {
            if old_not_before != 0 {
                let deferred = if self.is_macos(ix) {
                    &mut self.deferred_macos
                } else {
                    &mut self.deferred
                };
                deferred.remove(&(old_not_before, ix));
            }
            if self.dispatchable(ix) {
                self.refresh_ready(ix);
            }
        }
        result
    }

    fn demand_of(&self, ix: u32) -> i64 {
        self.demand.get(self.node(ix).state)
    }

    fn run_id_of(&self, ix: u32) -> u64 {
        self.extras
            .get(&self.node(ix).state)
            .map_or(0, |extra| extra.run_id)
    }

    fn generation_of(&self, ix: u32) -> u64 {
        self.extras
            .get(&self.node(ix).state)
            .map_or(0, |extra| extra.generation)
    }

    fn claimed_at_of(&self, ix: u32) -> i64 {
        self.extras
            .get(&self.node(ix).state)
            .map_or(0, |extra| extra.claimed_at)
    }

    /// The instant the claim's lease measures from — its own stamp,
    /// pushed forward by each `status` reconcile that lists its run
    /// (stow#943). `claimed_at` alone stays the claim time the admin
    /// status shows; every lease check goes through here.
    fn lease_since_of(&self, ix: u32) -> i64 {
        self.extras
            .get(&self.node(ix).state)
            .map_or(0, |extra| extra.claimed_at.max(extra.lease_at))
    }

    fn not_before_of(&self, ix: u32) -> i64 {
        self.extras
            .get(&self.node(ix).state)
            .map_or(0, |extra| extra.not_before)
    }

    /// The build attempt cycle; [`FIRST_ATTEMPT`] for a node no run has
    /// counted against.
    fn attempt_of(&self, ix: u32) -> u8 {
        self.extras
            .get(&self.node(ix).state)
            .map_or(FIRST_ATTEMPT, |extra| extra.attempt)
    }

    /// Dispatches claimed for the node.
    fn dispatch_attempts_of(&self, ix: u32) -> u16 {
        self.extras
            .get(&self.node(ix).state)
            .map_or(0, |extra| extra.dispatch_attempts)
    }

    fn error_of(&self, ix: u32) -> Option<&str> {
        self.extras
            .get(&self.node(ix).state)
            .and_then(|extra| extra.error.as_deref())
    }

    /// This node's own required published shapes.
    fn own_mask(&self, ix: u32) -> u8 {
        let node = self.node(ix);
        if node.flags.configured() {
            return configured_mask(node.flags.host(), self.profiles.at(ix))
                .expect("configured profile");
        }
        self.targets[usize::from(node.target)].own_masks[usize::from(node.flags.host())]
            [usize::from(node.flags.explicit())]
    }

    fn target_id(&mut self, name: &str) -> Result<u8, QueueError> {
        if let Some(at) = self.targets.iter().position(|target| &*target.name == name) {
            return Ok(u8::try_from(at).expect("target ids fit u8"));
        }
        let id = u8::try_from(self.targets.len()).map_err(|_| {
            QueueError::Invariant("the graph holds more than 256 distinct targets".into())
        })?;
        self.targets.push(TargetInfo::new(name));
        Ok(id)
    }

    fn rustc_id(&mut self, name: &str) -> Result<u8, QueueError> {
        if let Some(at) = self.rustcs.iter().position(|rustc| &**rustc == name) {
            return Ok(u8::try_from(at).expect("rustc ids fit u8"));
        }
        let id = u8::try_from(self.rustcs.len()).map_err(|_| {
            QueueError::Invariant("the graph holds more than 256 distinct rustc versions".into())
        })?;
        self.rustcs.push(name.into());
        Ok(id)
    }

    fn target_lookup(&self, name: &str) -> Option<u8> {
        let at = self
            .targets
            .iter()
            .position(|target| &*target.name == name)?;
        Some(u8::try_from(at).expect("target ids fit u8"))
    }

    fn rustc_lookup(&self, name: &str) -> Option<u8> {
        let at = self.rustcs.iter().position(|rustc| &**rustc == name)?;
        Some(u8::try_from(at).expect("rustc ids fit u8"))
    }

    /// Mint a node's canonical task id from its interned fields and the
    /// dependency digest `digests` holds for its state slot.
    ///
    /// # Errors
    /// `QueueError::Invariant` for a published or free node, which
    /// holds no state slot and so no digest row, and when `digests`
    /// lacks the node's row.
    fn mint(&self, ix: u32, digests: &mut impl DigestSource) -> Result<String, QueueError> {
        let node = self.node(ix);
        if node.state == NO_STATE {
            return Err(QueueError::Invariant(format!(
                "task id of node {ix} ({:?}) minted without a state slot",
                node.status
            )));
        }
        let digest = digests.digest(node.state)?;
        Ok(canonical_task_id(&TaskIdFields {
            crate_name: self.intern.at(node.crate_name),
            version: self.intern.at(node.version),
            features_json: self.intern.at(node.features),
            target: &self.targets[usize::from(node.target)].name,
            rustc_version: &self.rustcs[usize::from(node.rustc)],
            dependency_identity: &hex::encode(digest),
            host_side: node.flags.host(),
            profile: self.profile(ix),
        }))
    }

    /// [`Self::mint`], proving the id belongs to the node: a digest row
    /// is keyed by state slot, so a row describing another occupant
    /// mints an id that hashes to another key.
    ///
    /// # Errors
    /// As [`Self::mint`], and `QueueError::Invariant` when the minted id
    /// does not hash to the node's own key.
    fn mint_owned(&self, ix: u32, digests: &mut impl DigestSource) -> Result<String, QueueError> {
        let id = self.mint(ix, digests)?;
        let node = self.node(ix);
        if IdKeys::of(&id).key == node.key {
            Ok(id)
        } else {
            Err(QueueError::Invariant(format!(
                "the digest row of state slot {} mints {id}, not node {ix} ({} {})",
                node.state,
                self.intern.at(node.crate_name),
                self.intern.at(node.version),
            )))
        }
    }

    /// The live node whose canonical task id hashes to `key`.
    fn find_key(&self, key: IdKey) -> Option<u32> {
        self.ids.candidates(IdKeys::probe(&key)).find(|&ix| {
            let node = self.node(ix);
            node.key == key && node.status != Status::Free
        })
    }

    /// Look up a node index by task id string.
    fn node_ix(&self, task_id: &str) -> Option<u32> {
        self.find_key(IdKeys::of(task_id).key)
    }

    /// Append a node and index it.
    fn insert_node(&mut self, new: &NewNode<'_>) -> Result<u32, QueueError> {
        let ix = u32::try_from(self.nodes.len())
            .map_err(|_| QueueError::Invariant("node count overflows u32".into()))?;
        self.touch(ix);
        let crate_name = self.intern.intern(new.crate_name);
        let version = self.intern.intern(new.version);
        let features = self.intern.intern(new.features);
        self.profiles.insert(ix, new.profile, &mut self.intern);
        let target = self.target_id(new.target)?;
        let rustc = self.rustc_id(new.rustc)?;
        let status = if new.state.is_some() {
            Status::Pending
        } else {
            Status::Published
        };
        let state = new.state.map_or(NO_STATE, |state| self.alloc_state(state));
        self.nodes.push(Node {
            key: new.keys.key,
            crate_name,
            version,
            features,
            state,
            edges_start: u32::try_from(self.edges.len())
                .map_err(|_| QueueError::Invariant("edge count overflows u32".into()))?,
            refs: 0,
            edges_len: 0,
            coverage: Coverage::new(new.local_build),
            target,
            rustc,
            status,
            flags: new.flags,
        });
        self.counts[status.index()] += 1;
        self.index_status(ix, status);
        self.targets[usize::from(target)].counts[status.index()] += 1;
        self.index_pending(ix, true);
        let nodes = &self.nodes;
        self.ids.insert(IdKeys::probe(&new.keys.key), ix, |held| {
            IdKeys::probe(&nodes[held as usize].key)
        });
        self.idents.insert(
            ident_hash(crate_name, version, features, target, rustc),
            ix,
            |held| {
                let node = &nodes[held as usize];
                ident_hash(
                    node.crate_name,
                    node.version,
                    node.features,
                    node.target,
                    node.rustc,
                )
            },
        );
        Ok(ix)
    }

    /// A node becomes published: its queue state goes, and the node
    /// itself goes with it unless a retained node still depends on it.
    fn publish(&mut self, ix: u32) {
        if !self.node(ix).status.has_state() {
            return;
        }
        self.remove_ready(ix);
        self.set_status(ix, Status::Published);
        let slot = std::mem::replace(&mut self.node_mut(ix).state, NO_STATE);
        self.free_states.release(slot);
        self.demand.set(slot, 0);
        self.extras.remove(&slot);
        if self.node(ix).refs == 0 {
            self.release(ix);
        }
    }

    /// Free a published node nothing retained depends on, and every
    /// published node that only it kept alive.
    fn release(&mut self, ix: u32) {
        let mut work = vec![ix];
        while let Some(ix) = work.pop() {
            debug_assert_eq!(self.node(ix).status, Status::Published);
            self.set_status(ix, Status::Free);
            self.free_edges += usize::from(self.node(ix).edges_len);
            for edge in self.edge_range(ix) {
                let dep = self.edges.dep(edge);
                let held = self.node_mut(dep);
                held.refs -= 1;
                if held.refs == 0 && held.status == Status::Published {
                    work.push(dep);
                }
            }
        }
    }

    /// Squeeze the freed records out once they are an eighth of the
    /// arena.
    pub(crate) fn maybe_compact(&mut self) {
        let dead = self.counts[Status::Free.index()] as usize;
        if dead >= COMPACT_FLOOR && dead * 8 >= self.nodes.len() {
            self.compact();
        }
    }

    /// Drop every freed node and its edges in place. Creation order
    /// survives, so the claim's arrival tie-break is unchanged, and the
    /// derived indexes are rebuilt over the new indexes.
    pub(crate) fn compact(&mut self) {
        /// Remap entry of a dropped node.
        const GONE: u32 = u32::MAX;
        let dead = self.counts[Status::Free.index()];
        if dead == 0 {
            return;
        }
        // Every index renumbers: the next snapshot rewrites all chunks.
        self.dirty.all = true;
        let mut remap = vec![GONE; self.nodes.len()];
        let mut kept = 0u32;
        for (at, node) in self.nodes.iter().enumerate() {
            if node.status != Status::Free {
                remap[at] = kept;
                kept += 1;
            }
        }
        self.edges.compact(
            self.nodes
                .iter()
                .filter(|node| node.status != Status::Free)
                .map(|node| (node.edges_start as usize, usize::from(node.edges_len))),
            &remap,
        );
        let mut priorities = Priorities::default();
        let mut write = 0usize;
        let mut edges_end = 0u32;
        for read in 0..self.nodes.len() {
            if self.nodes[read].status == Status::Free {
                continue;
            }
            let mut node = self.nodes[read];
            if node.state != NO_STATE {
                let state = &mut self.states[node.state as usize];
                state.priority = priorities.intern(self.priorities.at(state.priority));
            }
            node.edges_start = edges_end;
            edges_end += u32::from(node.edges_len);
            self.nodes[write] = node;
            write += 1;
        }
        self.nodes.truncate(write);
        self.profiles.retain_nodes(&remap, GONE);
        self.intern.compact(&mut self.nodes, &mut self.profiles);
        self.priorities = priorities;
        for ready in [&mut self.ready, &mut self.ready_macos] {
            *ready = std::mem::take(ready)
                .into_iter()
                .map(|(operand, class)| {
                    (
                        operand,
                        class
                            .into_iter()
                            .map(|(first, ix)| (first, remap[ix as usize]))
                            .collect(),
                    )
                })
                .collect();
        }
        for deferred in [&mut self.deferred, &mut self.deferred_macos] {
            *deferred = std::mem::take(deferred)
                .into_iter()
                .map(|(not_before, ix)| (not_before, remap[ix as usize]))
                .collect();
        }
        self.inflight = self
            .inflight
            .iter()
            .map(|&ix| remap[ix as usize])
            .collect::<BTreeSet<_>>();
        self.human_pending = self
            .human_pending
            .iter()
            .map(|&ix| remap[ix as usize])
            .collect::<BTreeSet<_>>();
        self.counts[Status::Free.index()] = 0;
        self.free_edges = 0;
        for target in &mut self.targets {
            target.counts[Status::Free.index()] = 0;
        }
        self.rebuild_indexes_over_nodes();
    }

    /// Rebuild the id and identity tables and the reverse edges over
    /// the current arena. `ids` and `idents` index every slot `0..n`
    /// (including freed ones, which lookups skip) so `IxTable`'s
    /// dense `0..used` growth invariant holds; reverse edges index
    /// only live nodes.
    fn rebuild_indexes_over_nodes(&mut self) {
        self.by_status = Default::default();
        for ix in 0..u32::try_from(self.nodes.len()).expect("node indexes fit u32") {
            self.index_status(ix, self.node(ix).status);
        }
        let nodes = &self.nodes;
        self.ids.clear_for(nodes.len());
        self.idents.clear_for(nodes.len());
        for (at, node) in nodes.iter().enumerate() {
            let ix = u32::try_from(at).expect("node indexes fit u32");
            self.ids.insert(IdKeys::probe(&node.key), ix, |held| {
                IdKeys::probe(&nodes[held as usize].key)
            });
            self.idents.insert(
                ident_hash(
                    node.crate_name,
                    node.version,
                    node.features,
                    node.target,
                    node.rustc,
                ),
                ix,
                |held| {
                    let node = &nodes[held as usize];
                    ident_hash(
                        node.crate_name,
                        node.version,
                        node.features,
                        node.target,
                        node.rustc,
                    )
                },
            );
        }
        self.edges.rebuild_reverse(
            nodes.len(),
            nodes
                .iter()
                .enumerate()
                .filter(|(_, node)| node.status != Status::Free)
                .map(|(at, node)| {
                    (
                        u32::try_from(at).expect("node indexes fit u32"),
                        node.edges_start as usize,
                        usize::from(node.edges_len),
                    )
                }),
        );
    }
}

/// Freed nodes below which a compaction is never worth its pass.
pub(super) const COMPACT_FLOOR: usize = 1_024;

/// Merge, publish and the claim gate.
impl Graph {
    /// Task identity excludes invocation spelling. A new parent can
    /// reference a stronger occurrence in this batch or the live graph.
    /// Every tree carries its complete closure, so applying these seeds
    /// before walking parents also covers shared ancestors.
    pub(super) fn inherit_spellings(
        &self,
        trees: &mut [ValidatedSubmission<'_>],
    ) -> Result<(), QueueError> {
        let mut explicit = std::collections::HashSet::new();
        if trees.len() > 1 {
            for tree in trees.iter() {
                for (sub, keys) in tree.tree.nodes.iter().zip(&tree.ids) {
                    if !sub.host_side && sub.explicit_spelling == ExplicitSpelling::KeysApart {
                        explicit.insert(keys.key);
                    }
                }
            }
        }
        for tree in trees {
            let mut changed = false;
            for (index, keys) in tree.ids.iter().enumerate() {
                let sub = &tree.tree.nodes[index];
                if !sub.host_side
                    && sub.explicit_spelling != ExplicitSpelling::KeysApart
                    && (explicit.contains(&keys.key)
                        || self
                            .find_key(keys.key)
                            .is_some_and(|ix| self.node(ix).flags.explicit()))
                {
                    tree.tree.to_mut().nodes[index].explicit_spelling = ExplicitSpelling::KeysApart;
                    changed = true;
                }
            }
            if changed
                && let std::borrow::Cow::Owned(updated) = tree
                    .tree
                    .with_required_spellings()
                    .map_err(|error| QueueError::Invariant(error.to_string()))?
            {
                tree.tree = std::borrow::Cow::Owned(updated);
            }
        }
        Ok(())
    }

    /// Only target libraries inherit a target dependency's spelling. Walk
    /// the reverse index up to the first host or already explicit owner.
    fn spelling_closure(&self, mut changed: BTreeSet<u32>) -> BTreeSet<u32> {
        let mut work: Vec<_> = changed.iter().copied().collect();
        while let Some(dep) = work.pop() {
            for owner in self.dependents_of(dep) {
                let flags = self.node(owner).flags;
                if !flags.host() && !flags.explicit() && changed.insert(owner) {
                    work.push(owner);
                }
            }
        }
        changed
    }

    /// The published rows a merge of `validated` reads, added to
    /// `needs`: the key of every tree node the graph does not hold yet
    /// and every dependency of such a node, plus retained publications
    /// for which no met edge proves coverage. The overlay answers keys
    /// changed since the last snapshot without a read. A caller reads
    /// them from the table and hands the answer to
    /// [`Self::merge_validated`] against the graph as it stands now.
    pub(super) fn merge_needs(
        &self,
        validated: &mut ValidatedSubmission<'_>,
        needs: &mut PublishedNeeds,
    ) {
        let ValidatedSubmission { tree, ids, covered } = validated;
        // A slice report maintains the met bits even after a dependency
        // leaves the queue. Reuse those proofs on duplicate trees. Bound
        // the walk by the submitted edges, including for bare task copies.
        for (sub, keys) in tree.nodes.iter().zip(ids.iter()) {
            let Some(owner) = self.find_key(keys.key) else {
                continue;
            };
            if sub.deps.is_empty() || sub.deps.len() != usize::from(self.node(owner).edges_len) {
                continue;
            }
            for edge in self.edge_range(owner) {
                let dep = self.edges.dep(edge);
                if self.edges.met(edge) && self.node(dep).status == Status::Published {
                    let own = self.own_mask(dep);
                    if self.edges.required(edge) & own == own {
                        covered.insert(self.node(dep).key);
                    }
                }
            }
        }
        let mut strengthened = BTreeSet::new();
        let slice_of = |sub: &SubmissionNode| {
            self.slice_lookup(sub.target.as_str(), sub.rustc_version.as_str())
        };
        for (sub, keys) in tree.nodes.iter().zip(ids.iter()) {
            if let Some(ix) = self.find_key(keys.key) {
                if self.strengthens(ix, sub) {
                    // A met native edge proves nothing about the newly
                    // required target shape.
                    strengthened.insert(ix);
                } else if self.node(ix).status == Status::Published && !covered.contains(&keys.key)
                {
                    self.want_published(needs, keys.key, || slice_of(sub));
                }
                continue;
            }
            self.want_published(needs, keys.key, || slice_of(sub));
            for &dep in &sub.deps {
                let dep_sub = &tree.nodes[dep as usize];
                self.want_published(needs, ids[dep as usize].key, || slice_of(dep_sub));
            }
        }
        for ix in self.spelling_closure(strengthened) {
            let node = self.node(ix);
            covered.remove(&node.key);
            if node.refs != 0 || node.status == Status::Published {
                self.want_published(needs, node.key, || Some((node.target, node.rustc)));
            }
        }
    }

    /// Ask the table for `key` unless the changes since the last
    /// snapshot answer it.
    fn want_published(
        &self,
        needs: &mut PublishedNeeds,
        key: IdKey,
        slice: impl FnOnce() -> Option<SliceId>,
    ) {
        if self.published.get(&key).is_none() {
            needs.want_key(key, slice());
        }
    }

    /// The mask of `key`: the changes since the last snapshot first,
    /// then the table's row as `base` read it.
    ///
    /// # Errors
    /// `QueueError::Invariant` when neither holds it.
    fn published_mask(
        &self,
        key: &IdKey,
        base: &mut impl PublishedSource,
        slice: impl FnOnce() -> Option<SliceId>,
    ) -> Result<u8, QueueError> {
        self.published
            .get(key)
            .map_or_else(|| base.mask(key, slice), Ok)
    }

    fn strengthens(&self, ix: u32, sub: &SubmissionNode) -> bool {
        !sub.host_side
            && !self.node(ix).flags.configured()
            && !self.node(ix).flags.explicit()
            && sub.explicit_spelling == ExplicitSpelling::KeysApart
    }

    // Owners keep a published dependency alive after the index retires it.
    // Reuse its edges, but restore queue state only on a validated submission
    // that supplies its dependency digest again.
    fn needs_rebuild(
        &self,
        ix: u32,
        sub: &SubmissionNode,
        key: &IdKey,
        base: &mut impl PublishedSource,
    ) -> Result<bool, QueueError> {
        let node = self.node(ix);
        if node.status != Status::Published {
            return Ok(false);
        }
        let mask = self.published_mask(key, base, || Some((node.target, node.rustc)))?;
        let own = if self.strengthens(ix, sub) {
            self.targets[usize::from(node.target)].own_masks[0][1]
        } else {
            self.own_mask(ix)
        };
        Ok(servable(mask) & own != own)
    }

    /// The slice the index files `target` and `rustc` under, when the
    /// graph has held both; a slice it never held was never reported
    /// and has no rows.
    fn slice_lookup(&self, target: &str, rustc: &str) -> Option<SliceId> {
        self.target_lookup(target).zip(self.rustc_lookup(rustc))
    }

    /// The slice a task id is filed under: its `<target>-<rustc>`
    /// segments, which sit right before the `-d<digest>` segment.
    fn slice_of_task_id(&self, task_id: &str) -> Option<SliceId> {
        let digest_at = task_id.rmatch_indices("-d").find_map(|(at, _)| {
            let digest = task_id[at + 2..].split('-').next().unwrap_or_default();
            (digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .then_some(at)
        })?;
        let mut segments = task_id[..digest_at].rsplit('-');
        let rustc = segments.next()?;
        let target = segments.next()?;
        let target = self
            .targets
            .iter()
            .position(|info| stow_types::api::task_id_segment(&info.name) == target)?;
        let rustc = self
            .rustcs
            .iter()
            .position(|name| stow_types::api::task_id_segment(name) == rustc)?;
        Some((
            u8::try_from(target).expect("target ids fit u8"),
            u8::try_from(rustc).expect("rustc ids fit u8"),
        ))
    }

    /// Merge one submission tree by task id. `now` is unix ms.
    ///
    /// A node id commits to its subtree: an existing id's edge set is
    /// never rewritten. Spelling requirements, downloads and priority
    /// can increase. New nodes are born gated; each edge's `met`
    /// answers against the published-shape masks at insert. A node
    /// whose own shapes are already published is born published: it
    /// stays only as long as a node of this tree depends on it.
    /// `base` holds the rows [`Self::merge_needs`] named, read from the
    /// table before anything mutated.
    ///
    /// # Errors
    /// `QueueError::Invariant` on a malformed tree (a root or dep index
    /// out of range, or a task id that does not re-derive from its
    /// identity columns), and when `base` lacks a row the merge reads.
    pub(super) fn merge_validated(
        &mut self,
        validated: &ValidatedSubmission<'_>,
        now: i64,
        base: &mut impl PublishedSource,
    ) -> Result<MergeReport, QueueError> {
        let ValidatedSubmission { tree, ids, covered } = validated;
        let lane = Lane::from_source(tree.source);
        let priority = queue::source_priority(tree.source);
        let mut report = MergeReport::default();
        // Pass 1: find or insert every node by task id.
        let mut node_ixs = Vec::with_capacity(tree.nodes.len());
        let mut is_fresh = Vec::with_capacity(tree.nodes.len());
        let mut fresh = Vec::new();
        let mut strengthened = BTreeSet::new();
        for (sub, keys) in tree.nodes.iter().zip(ids) {
            if let Some(ix) = self.find_key(keys.key) {
                if self.strengthens(ix, sub) {
                    self.edit_flags(ix, Flags::require_explicit);
                    strengthened.insert(ix);
                }
                if !covered.contains(&keys.key) && self.needs_rebuild(ix, sub, &keys.key, base)? {
                    let priority_id = self.priorities.intern(priority);
                    let slot = self.alloc_state(State::new(now, now, priority_id, sub.downloads));
                    let node = self.node_mut(ix);
                    node.state = slot;
                    node.flags.set_lane(lane);
                    self.set_status(ix, Status::Pending);
                    self.refresh_blocked(ix);
                    report
                        .digests
                        .push((slot, digest_bytes(&sub.dependency_identity)));
                    report.inserted += 1;
                    report.unpublished.push(sub.task_id.clone());
                    node_ixs.push(ix);
                    is_fresh.push(false);
                    continue;
                }
                report.merged += 1;
                if self.node(ix).status.has_state() {
                    self.merge_request(
                        ix,
                        now,
                        priority,
                        sub.downloads,
                        self.node(ix).flags.lane(),
                    );
                }
                node_ixs.push(ix);
                is_fresh.push(false);
                if self.node(ix).status != Status::Published {
                    report.unpublished.push(sub.task_id.clone());
                }
                continue;
            }
            let ix = self.insert_new(sub, *keys, lane, priority, now, base)?;
            let slot = self.node(ix).state;
            if slot != NO_STATE {
                report
                    .digests
                    .push((slot, digest_bytes(&sub.dependency_identity)));
            }
            node_ixs.push(ix);
            is_fresh.push(true);
            fresh.push(ix);
            if self.node(ix).status == Status::Pending {
                report.inserted += 1;
                report.unpublished.push(sub.task_id.clone());
            } else {
                report.merged += 1;
            }
        }
        // An earlier lane or a retained repair can supply nodes, interned
        // strings or state slots the waiting head no longer needs to add.
        if !fresh.is_empty() || report.inserted != 0 {
            self.backlog_blocked = None;
        }
        if lane == Lane::Human {
            // Human-lane spend folds in here so replay re-charges
            // identically: a human-source merge pays one task per
            // fresh insert (the graph never promotes or resurrects on
            // a remerge — stow#878 stage 7).
            let today = now.div_euclid(86_400_000);
            if self.human_budget.0 != today {
                self.human_budget = (today, 0);
            }
            self.human_budget.1 += i64::from(report.inserted);
        }
        // Recheck existing edges before linking fresh owners. Ancestors
        // outside this tree have no submitted digest to restore a slot
        // from. Their stronger gates persist until a subsequent submission
        // supplies it or the missing shapes publish.
        for owner in self.require_explicit_closure(strengthened) {
            self.strengthen_edges(owner, base)?;
        }
        // Pass 2: edges for the fresh nodes only — an existing id's
        // subtree is committed by its first submission.
        for (sub_at, sub) in tree.nodes.iter().enumerate() {
            if is_fresh[sub_at] {
                self.merge_edges(tree, ids, &node_ixs, sub, node_ixs[sub_at], base)?;
            }
        }
        // A node born published that nothing in the tree depends on
        // has nothing left to keep.
        for ix in fresh {
            let node = self.node(ix);
            if node.status == Status::Published && node.refs == 0 {
                self.release(ix);
            }
        }
        self.maybe_compact();
        #[cfg(test)]
        self.test_digests.extend(report.digests.iter().copied());
        Ok(report)
    }

    /// The tree's shape and identity check: roots and deps in range, every task id the
    /// canonical id of its identity columns. Returns each node's probe
    /// keys.
    fn validate_tree(tree: &SubmissionTree) -> Result<Vec<IdKeys>, QueueError> {
        let len = tree.nodes.len();
        if let Some(root) = tree.roots.iter().find(|&&root| root as usize >= len) {
            return Err(QueueError::Invariant(format!(
                "submission root index {root} out of range ({len} nodes)"
            )));
        }
        if let Some(dep) = tree
            .nodes
            .iter()
            .flat_map(|sub| &sub.deps)
            .find(|&&dep| dep as usize >= len)
        {
            return Err(QueueError::Invariant(format!(
                "submission dep index {dep} out of range ({len} nodes)"
            )));
        }
        tree.nodes
            .iter()
            .map(|sub| {
                let minted = minted_id(sub);
                if minted != sub.task_id {
                    return Err(QueueError::Invariant(format!(
                        "submission task id {} does not re-derive from its identity columns ({minted})",
                        sub.task_id
                    )));
                }
                Ok(IdKeys::of(&sub.task_id))
            })
            .collect()
    }

    /// Insert a node no live node holds the id of; born published when
    /// the index already serves its own shapes.
    fn insert_new(
        &mut self,
        sub: &SubmissionNode,
        keys: IdKeys,
        lane: Lane,
        priority: i64,
        now: i64,
        base: &mut impl PublishedSource,
    ) -> Result<u32, QueueError> {
        let explicit = sub.explicit_spelling == ExplicitSpelling::KeysApart;
        let published = self.published_mask(&keys.key, base, || {
            self.slice_lookup(sub.target.as_str(), sub.rustc_version.as_str())
        })?;
        let target = self.target_id(sub.target.as_str())?;
        let own = configured_mask(sub.host_side, &sub.profile).unwrap_or_else(|| {
            self.targets[usize::from(target)].own_masks[usize::from(sub.host_side)]
                [usize::from(explicit)]
        });
        let state = (servable(published) & own != own)
            .then(|| State::new(now, now, self.priorities.intern(priority), sub.downloads));
        self.insert_node(&NewNode {
            local_build: published & LOCAL_BUILD_MASK != 0,
            crate_name: sub.crate_name.as_str(),
            version: &sub.version.to_string(),
            features: &sub.features_json.raw(),
            profile: &sub.profile,
            target: sub.target.as_str(),
            rustc: sub.rustc_version.as_str(),
            keys,
            flags: Flags::new(
                sub.host_side,
                explicit,
                sub.preserve_lockfile,
                lane,
                &sub.profile,
            ),
            state,
        })
    }

    fn changes_rank(&self, ix: u32, requested: i64, priority: i64) -> bool {
        requested < self.state(ix).first_requested || priority > self.operand_of(ix)
    }

    /// Admission order can differ from submission order across backlog
    /// lanes. The oldest request and highest priority belong to the node,
    /// independently of which tree got room first.
    fn merge_request(
        &mut self,
        ix: u32,
        requested: i64,
        priority: i64,
        downloads: u64,
        lane: Lane,
    ) {
        let saved = *self.state(ix);
        let change_lane = lane != self.node(ix).flags.lane();
        if change_lane || self.changes_rank(ix, requested, priority) {
            self.remove_ready(ix);
            let reindex = change_lane || requested < saved.first_requested;
            if reindex {
                self.index_pending(ix, false);
            }
            let priority = self.priorities.intern(priority.max(self.operand_of(ix)));
            let state = self.state_mut(ix);
            state.first_requested = requested.min(saved.first_requested);
            state.priority = priority;
            state.downloads = downloads.max(saved.downloads);
            if change_lane {
                self.node_mut(ix).flags.set_lane(lane);
            }
            if reindex {
                self.index_pending(ix, true);
            }
            self.refresh_ready(ix);
        } else if downloads > saved.downloads {
            self.state_mut(ix).downloads = downloads;
        }
    }

    /// Whether the submit changes the graph, including a request time
    /// that arrives out of order. Later duplicates need no log row.
    pub(super) fn merge_changes(
        &self,
        validated: &ValidatedSubmission<'_>,
        now: i64,
        base: &mut impl PublishedSource,
    ) -> Result<bool, QueueError> {
        let ValidatedSubmission { tree, ids, covered } = validated;
        let priority = queue::source_priority(tree.source);
        for (sub, keys) in tree.nodes.iter().zip(ids) {
            let Some(ix) = self.find_key(keys.key) else {
                return Ok(true);
            };
            if self.strengthens(ix, sub)
                || (!covered.contains(&keys.key) && self.needs_rebuild(ix, sub, &keys.key, base)?)
            {
                return Ok(true);
            }
            if !self.node(ix).status.has_state() {
                continue;
            }
            if sub.downloads > self.state(ix).downloads || self.changes_rank(ix, now, priority) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn edge_requirement(&self, owner: u32, dep: u32) -> u8 {
        // A native build can run Cargo's explicit compile-time pass even
        // when its library keys as native. Its build dependencies must
        // cover both invocations. A cross build only runs with --target.
        let parent = self.node(owner);
        let child = self.node(dep);
        if child.flags.host() && !parent.flags.host() && parent.target != child.target {
            return shape_bit(UnitShape {
                side: stow_types::public_cache::UnitSide::Host,
                invocation: stow_types::public_cache::UnitInvocation::Target,
                kind: stow_types::public_cache::UnitKind::Linked,
            });
        }
        self.own_mask(dep)
    }

    /// Every edge onto a strengthened target needs a new proof, even
    /// when the owner itself is a host or already requires both spellings.
    fn require_explicit_closure(&mut self, seeds: BTreeSet<u32>) -> BTreeSet<u32> {
        let mut owners = BTreeSet::new();
        for ix in self.spelling_closure(seeds) {
            if !self.node(ix).flags.explicit() {
                self.edit_flags(ix, Flags::require_explicit);
            }
            owners.extend(self.dependents_of(ix));
        }
        owners
    }

    fn strengthen_edges(
        &mut self,
        owner: u32,
        base: &mut impl PublishedSource,
    ) -> Result<(), QueueError> {
        let mut changed = false;
        for edge in self.edge_range(owner) {
            let dep = self.edges.dep(edge);
            let required = self.edge_requirement(owner, dep);
            if self.edges.required(edge) & required == required {
                continue;
            }
            let child = self.node(dep);
            let mask =
                self.published_mask(&child.key, base, || Some((child.target, child.rustc)))?;
            self.edges.set_requirement(edge, required);
            if self.edges.met(edge) && servable(mask) & required != required {
                self.edges.set_met(edge, false);
                changed = true;
            }
            self.touch_edge(u32::try_from(edge).expect("edge indexes fit u32"));
        }
        if changed {
            self.refresh_closure(owner);
            self.refresh_blocked(owner);
        }
        Ok(())
    }

    /// One fresh node's edge list — `merge`'s second pass.
    fn merge_edges(
        &mut self,
        tree: &SubmissionTree,
        ids: &[IdKeys],
        node_ixs: &[u32],
        sub: &SubmissionNode,
        owner: u32,
        base: &mut impl PublishedSource,
    ) -> Result<(), QueueError> {
        let edges_start = u32::try_from(self.edges.len())
            .map_err(|_| QueueError::Invariant("edge count overflows u32".into()))?;
        let mut blocked = false;
        for &dep_at in &sub.deps {
            let dep_sub = &tree.nodes[dep_at as usize];
            let dep_ix = node_ixs[dep_at as usize];
            let required = self.edge_requirement(owner, dep_ix);
            let published = self.published_mask(&ids[dep_at as usize].key, base, || {
                self.slice_lookup(dep_sub.target.as_str(), dep_sub.rustc_version.as_str())
            })?;
            let met = servable(published) & required == required;
            let edge = self.edges.push(owner, dep_ix, required, met)?;
            self.touch_edge(edge);
            self.node_mut(dep_ix).refs += 1;
            // A fresh node is blocked when an unmet dep is a live
            // failed node.
            blocked |= !met && self.node(dep_ix).status == Status::Failed;
        }
        let edges_len = u16::try_from(self.edges.len() - edges_start as usize).map_err(|_| {
            QueueError::Invariant(format!("task {} has more than 65535 edges", sub.task_id))
        })?;
        let node = self.node_mut(owner);
        node.edges_start = edges_start;
        node.edges_len = edges_len;
        self.edit_flags(owner, |flags| flags.set_blocked(blocked));
        if self.edges.reverse_stale() {
            self.rebuild_reverse();
        }
        self.refresh_closure(owner);
        self.refresh_ready(owner);
        Ok(())
    }

    /// A met edge proves only its direct shapes. A published node can
    /// lose part of its subtree before its own slice changes. Propagate
    /// transitions through retained owners, even those without queue
    /// state. This bit is derived, so it never dirties a snapshot span.
    fn refresh_closure(&mut self, ix: u32) {
        let incomplete = self.missing_input(ix);
        if self.node(ix).coverage.incomplete() == incomplete {
            return;
        }
        self.nodes[ix as usize].coverage.set_incomplete(incomplete);
        let mut work = vec![ix];
        while let Some(dep) = work.pop() {
            for owner in self.dependents_of(dep) {
                if self.node(owner).coverage.incomplete() == incomplete {
                    continue;
                }
                // Losing any input closes the gate. Reopening it needs
                // every path, including other branches of a diamond.
                if incomplete || !self.missing_input(owner) {
                    self.nodes[owner as usize]
                        .coverage
                        .set_incomplete(incomplete);
                    self.refresh_ready(owner);
                    work.push(owner);
                }
            }
        }
    }

    fn missing_input(&self, ix: u32) -> bool {
        self.node(ix).coverage.local()
            || self.edge_range(ix).any(|edge| {
                !self.edges.met(edge) || self.node(self.edges.dep(edge)).coverage.incomplete()
            })
    }

    /// Rebuild the reverse edges over the live arena.
    fn rebuild_reverse(&mut self) {
        let nodes = &self.nodes;
        self.edges.rebuild_reverse(
            nodes.len(),
            nodes.iter().enumerate().map(|(at, node)| {
                (
                    u32::try_from(at).expect("node indexes fit u32"),
                    node.edges_start as usize,
                    usize::from(node.edges_len),
                )
            }),
        );
    }

    /// Whether a slice report part extends its slice. A delta applies
    /// only on top of exactly the generation it was diffed against and
    /// publishes the next one; its part 0 supersedes any incomplete
    /// staged report, and each later part continues the staged delta in
    /// order. A full report's part 0 replaces the set, supersedes any
    /// staged report and restarts the sequence; each later part extends
    /// the staged full report its metadata names, in order.
    ///
    /// # Errors
    /// `QueueError::SliceReportConflict` naming the live or staged
    /// state; `QueueError::Invariant` on part metadata that
    /// contradicts itself or the staged report's.
    pub fn check_slice_report(
        &self,
        target: &str,
        rustc_version: &str,
        base_generation: Option<i64>,
        generation: i64,
        part: u32,
        parts: u32,
    ) -> Result<(), QueueError> {
        if parts == 0 || part >= parts {
            return Err(QueueError::Invariant(format!(
                "slice report part {part} of {parts} is out of range"
            )));
        }
        let staged = self
            .target_lookup(target)
            .zip(self.rustc_lookup(rustc_version))
            .and_then(|slice| self.staged_slices.get(&slice));
        if let Some(base) = base_generation {
            let live = self.slice_generation(target, rustc_version);
            if live != Some(base) {
                return Err(QueueError::SliceReportConflict(format!(
                    "slice report base generation {base} conflicts with the live generation {}",
                    live.map_or_else(|| "none".to_owned(), |live| live.to_string()),
                )));
            }
            if generation != base + 1 {
                return Err(QueueError::SliceReportConflict(format!(
                    "slice report generation {generation} is not the generation after its base {base}"
                )));
            }
        }
        if part == 0 {
            return Ok(());
        }
        let Some(staged) = staged else {
            return Err(QueueError::SliceReportConflict(format!(
                "slice report part {part} of {parts} has no staged earlier part"
            )));
        };
        if staged.base_generation != base_generation || staged.generation != generation {
            return Err(QueueError::SliceReportConflict(format!(
                "slice report generation {generation} (base {base_generation:?}) part {part} \
                 does not continue the staged generation {} (base {:?})",
                staged.generation, staged.base_generation
            )));
        }
        if staged.parts != parts {
            return Err(QueueError::Invariant(format!(
                "slice report generation {generation} changed its part count from {} to {parts}",
                staged.parts
            )));
        }
        if staged.received != part {
            return Err(QueueError::SliceReportConflict(format!(
                "slice report part {part} arrived where part {} was next",
                staged.received
            )));
        }
        Ok(())
    }

    /// Parts held in staged, incomplete reports.
    #[cfg(test)]
    pub fn staged_part_count(&self) -> usize {
        self.staged_slices
            .values()
            .map(|staged| staged.received as usize)
            .sum()
    }

    /// The generation a slice last applied, if it was ever reported.
    pub fn slice_generation(&self, target: &str, rustc_version: &str) -> Option<i64> {
        let slice = self
            .target_lookup(target)
            .zip(self.rustc_lookup(rustc_version))?;
        self.slice_generations.get(&slice).copied()
    }

    /// The generation each reported slice last applied, by name, and the
    /// generation of the full report staged for it, if any.
    pub fn slice_generations(&self) -> Vec<HeldSlice> {
        self.slice_generations
            .iter()
            .map(|(&slice, &generation)| HeldSlice {
                target: self.targets[usize::from(slice.0)].name.to_string(),
                rustc_version: self.rustcs[usize::from(slice.1)].to_string(),
                generation,
                staged_generation: self
                    .staged_slices
                    .get(&slice)
                    .map(|staged| staged.generation),
            })
            .collect()
    }

    /// The published rows applying `report` reads, added to `needs`.
    ///
    /// Every part of a delta reads the key of each row it adds or
    /// retires; a full report reads its slice's members, and only with
    /// its last part — the earlier parts stage and read nothing. Keys
    /// the changes since the last snapshot answer are left out, and a
    /// slice the graph has never held has no rows to read.
    pub fn slice_report_needs(&self, report: &SliceReportPart<'_>, needs: &mut PublishedNeeds) {
        let known = self.slice_lookup(report.target, report.rustc_version);
        if report.base_generation.is_none() {
            if report.part + 1 == report.parts
                && let Some(slice) = known
            {
                needs.want_slice(slice);
            }
            return;
        }
        for row in report.retired.iter().chain(report.added) {
            let (keys, _) = Self::slice_row_key(report.target, report.rustc_version, row);
            self.want_published(needs, keys.key, || known);
        }
    }

    /// Apply a published-slice report: a delta adds and retires unit
    /// shapes; a full report (`base_generation` unset) makes `added`
    /// the slice's whole set, retiring every shape the slice held that
    /// it no longer lists. Flips the edges they touch and drops nodes
    /// whose own shapes are served. Returns the number of edge flips.
    /// `base` holds the rows [`Self::slice_report_needs`] named.
    ///
    /// # Errors
    /// `QueueError::Invariant` when `base` lacks a row the report reads.
    ///
    /// # Panics
    /// When the graph holds more than 256 targets or rustcs — the same
    /// bound every node insert enforces.
    fn apply_single_part(
        &mut self,
        of: &ReportSlice<'_>,
        report: &SliceReportPart<'_>,
        base: &mut impl PublishedSource,
    ) -> Result<u32, QueueError> {
        if report.base_generation.is_none() {
            let mut next = BTreeMap::new();
            for row in report.added {
                let (keys, bit) = Self::slice_row_key(of.target, of.rustc, row);
                *next.entry(keys.key).or_default() |= bit;
            }
            return self.apply_full_slice_masks(of, report.generation, next, base);
        }
        self.slice_generations.insert(of.id, report.generation);
        let flips = self.apply_delta_rows(of, report.retired, report.added, base)?;
        self.maybe_compact();
        Ok(flips)
    }

    fn apply_delta_rows(
        &mut self,
        of: &ReportSlice<'_>,
        retired: &[PublishedSliceRow],
        added: &[PublishedSliceRow],
        base: &mut impl PublishedSource,
    ) -> Result<u32, QueueError> {
        let mut flips = 0;
        for row in retired {
            flips += self.apply_slice_row(of, row, false, base)?;
        }
        for row in added {
            flips += self.apply_slice_row(of, row, true, base)?;
        }
        Ok(flips)
    }

    /// Apply one validated part of a slice report. A single-part report
    /// applies at once, dropping any staged report it supersedes. Part 0
    /// of a multi-part full report stages its rows, each later part
    /// joins it, and the last applies the whole membership; each part of
    /// a multi-part delta applies its rows on arrival, stages an empty
    /// cursor slot, and advances `slice_generations` on the last part.
    /// Returns the edge flips.
    ///
    /// `base` holds the rows [`Self::slice_report_needs`] named.
    ///
    /// # Errors
    /// `QueueError::Invariant` when `base` lacks a row the report reads.
    ///
    /// # Panics
    /// When a later part does not continue its staged report -
    /// [`Self::check_slice_report`] refuses that before it is logged,
    /// so a logged row that does is a corrupt log.
    pub fn apply_slice_report_part_with(
        &mut self,
        report: &SliceReportPart<'_>,
        base: &mut impl PublishedSource,
    ) -> Result<u32, QueueError> {
        let SliceReportPart {
            target,
            rustc_version,
            base_generation,
            generation,
            part,
            parts,
            added,
            retired,
        } = *report;
        let known = self.slice_lookup(target, rustc_version);
        let slice = (
            self.target_id(target).expect("target ids fit u8"),
            self.rustc_id(rustc_version).expect("rustc ids fit u8"),
        );
        let of = ReportSlice {
            id: slice,
            known,
            target,
            rustc: rustc_version,
        };
        if parts == 1 {
            if self.staged_slices.remove(&slice).is_some() {
                self.touch_staged(slice);
            }
            return self.apply_single_part(&of, report, base);
        }
        if part == 0 {
            self.staged_slices.insert(
                slice,
                StagedSlice {
                    base_generation,
                    generation,
                    parts,
                    received: 1,
                    masks: BTreeMap::new(),
                },
            );
        } else {
            let staged = self
                .staged_slices
                .get_mut(&slice)
                .expect("a later slice report part follows its staged part 0");
            assert!(
                staged.base_generation == base_generation
                    && staged.generation == generation
                    && staged.parts == parts
                    && staged.received == part,
                "slice report part {part} of {parts} (generation {generation}, base {base_generation:?}) \
                 does not continue the staged {}/{} (generation {}, base {:?})",
                staged.received,
                staged.parts,
                staged.generation,
                staged.base_generation
            );
            staged.received += 1;
        }
        if base_generation.is_none() {
            assert!(
                retired.is_empty() && !added.is_empty(),
                "a multi-part full slice report carries non-empty added rows and no retired rows"
            );
            let staged = self
                .staged_slices
                .get_mut(&slice)
                .expect("staged full slice just inserted or validated");
            for row in added {
                let (keys, bit) = Self::slice_row_key(target, rustc_version, row);
                *staged.masks.entry(keys.key).or_default() |= bit;
            }
        }
        self.touch_staged(slice);
        if base_generation.is_some() {
            let flips = self.apply_delta_rows(&of, retired, added, base)?;
            if part + 1 == parts {
                self.staged_slices.remove(&slice);
                self.slice_generations.insert(of.id, generation);
            }
            self.maybe_compact();
            return Ok(flips);
        }
        if part + 1 < parts {
            return Ok(0);
        }
        let staged = self.staged_slices.remove(&slice).expect("staged report");
        self.apply_full_slice_masks(&of, generation, staged.masks, base)
    }

    fn apply_full_slice_masks(
        &mut self,
        of: &ReportSlice<'_>,
        generation: i64,
        next: BTreeMap<IdKey, u8>,
        base: &mut impl PublishedSource,
    ) -> Result<u32, QueueError> {
        self.slice_generations.insert(of.id, generation);
        let flips = self.replace_slice_masks(of, next, base)?;
        self.maybe_compact();
        Ok(flips)
    }

    /// A full report: `next` becomes the slice's whole set. Cost is the
    /// report's keys plus the slice's own members, which `base` holds as
    /// the table's rows under the slice, overridden by the changes since
    /// the last snapshot.
    fn replace_slice_masks(
        &mut self,
        of: &ReportSlice<'_>,
        next: BTreeMap<IdKey, u8>,
        base: &mut impl PublishedSource,
    ) -> Result<u32, QueueError> {
        // A slice the graph never held has no rows to list.
        let mut held: HashMap<IdKey, u8> = if of.known.is_some() {
            base.members(of.id)?.into_iter().collect()
        } else {
            HashMap::new()
        };
        held.extend(
            self.published
                .members(of.id)
                .map(|(key, mask)| (*key, mask)),
        );
        let mut flips = 0;
        for (&key, &mask) in &held {
            if mask != 0 && !next.contains_key(&key) {
                flips += self.set_published(of.id, key, mask, 0);
            }
        }
        for (key, mask) in next {
            let old = held.get(&key).copied().unwrap_or(0);
            flips += self.set_published(of.id, key, old, mask);
        }
        Ok(flips)
    }

    /// A slice row's published-map key and shape bit.
    fn slice_row_key(target: &str, rustc: &str, row: &PublishedSliceRow) -> (IdKeys, u8) {
        let task_id = canonical_task_id(&TaskIdFields {
            crate_name: row.crate_name.as_str(),
            version: &row.version.to_string(),
            features_json: &row.features_json.raw(),
            target,
            rustc_version: rustc,
            dependency_identity: row.dependency_identity.as_str(),
            host_side: row.unit_shape.side == stow_types::public_cache::UnitSide::Host,
            profile: row.node_profile.clone(),
        });
        (
            IdKeys::of(&task_id),
            if row.local_build.is_some() {
                LOCAL_BUILD_MASK
            } else {
                shape_bit(row.unit_shape)
            },
        )
    }

    fn apply_slice_row(
        &mut self,
        of: &ReportSlice<'_>,
        row: &PublishedSliceRow,
        added: bool,
        base: &mut impl PublishedSource,
    ) -> Result<u32, QueueError> {
        let (keys, bit) = Self::slice_row_key(of.target, of.rustc, row);
        let old = self.published_mask(&keys.key, base, || of.known)?;
        let mask = if added { old | bit } else { old & !bit };
        Ok(self.set_published(of.id, keys.key, old, mask))
    }

    fn update_coverage(&mut self, owner: u32, ix: u32, mask: u8) -> u32 {
        let mut flips = 0;
        for edge in self.edge_range(owner) {
            if self.edges.dep(edge) != ix {
                continue;
            }
            let required = self.edges.required(edge);
            let met = mask & required == required;
            if self.edges.met(edge) == met {
                continue;
            }
            self.edges.set_met(edge, met);
            self.touch_edge(u32::try_from(edge).expect("edge indexes fit u32"));
            flips += 1;
        }
        flips
    }

    /// Set one task id's published mask — `old` is the mask it held —
    /// flip the edges that depend on it and release the node when its
    /// own shapes are covered.
    fn set_published(&mut self, slice: SliceId, key: IdKey, old: u8, mask: u8) -> u32 {
        if mask != old {
            self.published.set(slice, key, mask);
            match (servable(old) != 0, servable(mask) != 0) {
                (false, true) => self.published_ids += 1,
                (true, false) => self.published_ids -= 1,
                _ => {}
            }
        }
        let held = self.find_key(key);
        // A new shape for an absent or retained published node can save
        // one rebuild slot. Keep a lower bound until the next exact read.
        // A queued node already has a slot, so settling it costs no read.
        if servable(mask) & !servable(old) != 0
            && held.is_none_or(|ix| self.node(ix).status == Status::Published)
            && let Some(blocked) = &mut self.backlog_blocked
        {
            blocked.growth.stateful = blocked.growth.stateful.saturating_sub(1);
        }
        let Some(ix) = held else {
            return 0;
        };
        let local_build = mask & LOCAL_BUILD_MASK != 0;
        let mask = servable(mask);
        let covered = mask != 0 && self.node(ix).status.has_state() && {
            let own = self.own_mask(ix);
            mask & own == own
        };
        if self.node(ix).coverage.local() != local_build {
            self.node_mut(ix).coverage.set_local(local_build);
            // The successful run may have published only local evidence.
            // When it expires, re-evaluate the same request unless this
            // report already supplies every required shape.
            if !local_build && !covered && self.node(ix).status == Status::Completed {
                self.reset_completion(ix, FIRST_ATTEMPT);
            }
            self.refresh_closure(ix);
            self.refresh_ready(ix);
        }
        let mut flips = 0;
        let was_failed = self.node(ix).status == Status::Failed;
        let owners = self.dependents_of(ix);
        let mut touched = Vec::new();
        for &owner in &owners {
            let changed = self.update_coverage(owner, ix, mask);
            flips += changed;
            if changed != 0 {
                touched.push(owner);
            }
        }
        // A live node whose own published shapes are now covered
        // leaves the queue.
        if covered {
            self.publish(ix);
        }
        // Edges flipped or the dep left `failed`: recompute blocked
        // from the dependencies still failed.
        let recompute = if was_failed { &owners } else { &touched };
        for &owner in recompute {
            self.refresh_closure(owner);
            self.refresh_blocked(owner);
        }
        flips
    }

    /// The ids among `ids` for which the index reports shapes while the
    /// graph no longer holds a node — a node that published and was
    /// freed. Only the ids the graph holds no node for are looked up.
    ///
    /// # Errors
    /// `QueueError::Invariant` when `base` lacks a row it is asked for.
    pub fn published_of_with(
        &self,
        ids: &[String],
        base: &mut impl PublishedSource,
    ) -> Result<BTreeSet<String>, QueueError> {
        let mut published = BTreeSet::new();
        for id in ids {
            if self.node_ix(id).is_some() {
                continue;
            }
            let mask =
                self.published_mask(&IdKeys::of(id).key, base, || self.slice_of_task_id(id))?;
            if servable(mask) != 0 {
                published.insert(id.clone());
            }
        }
        Ok(published)
    }
}

/// The slice a report part applies to, as it stood before the part
/// interned its target and rustc.
struct ReportSlice<'a> {
    /// The slice's persisted id.
    id: SliceId,
    /// The id again when the graph held both names before this report,
    /// `None` when the report introduced one of them: a slice the graph
    /// never held has no rows in the table.
    known: Option<SliceId>,
    target: &'a str,
    rustc: &'a str,
}

/// Claims and the run lifecycle.
impl Graph {
    /// Claim up to `bound` ready nodes within the configured capacity,
    /// reclaiming expired leases before counting free slots. Mint one
    /// generation per claim. `now` is unix ms;
    /// nodes whose `not_before` is in the future are skipped. Returns
    /// claims in rank order — the dispatch pass writes ONE `Claims`
    /// event for this set before posting, and ONE `Bindings` row after.
    ///
    /// A picked node whose dependency closure holds two feature sets of
    /// one `(crate, version, target, side)` is refused instead
    /// (stow#1481): the build's wrapper manifest declares a package
    /// version once per side, so its run could only fail. So is one
    /// whose closure holds a target-side node keyed at another triple
    /// (stow#1593), whose payload re-derives another task id. It settles
    /// `failed` here and takes the slot it would have claimed for this
    /// pass, so a pass examines and mints no more nodes than its free
    /// slots; the pass logs the refusals beside its claims.
    ///
    /// # Errors
    /// `QueueError::Invariant` when a target has no runner family.
    pub fn claim_nodes(
        &mut self,
        settings: &queue::SchedulerSettings,
        now: i64,
        bound: u32,
    ) -> Result<ClaimPass, QueueError> {
        self.claim_scanned(settings, now, bound, &mut 0)
    }

    /// The state slots whose digest rows [`Self::claimed`] mints from.
    pub fn claim_slots(&self, pass: &ClaimPass) -> Vec<u32> {
        pass.claims
            .iter()
            .map(|node| node.ix)
            .chain(pass.refusals.iter().copied())
            .map(|ix| self.node(ix).state)
            .collect()
    }

    /// The claims and refusals `pass` names, their task ids minted from
    /// `digests`. Call it right after the claim that produced `pass`: a
    /// node index is stable only until the next compaction.
    ///
    /// # Errors
    /// `QueueError::Invariant` when `digests` lacks a node's row or
    /// holds the row of another occupant of its state slot: a claim is
    /// logged and posted to CI, and a refusal is logged, so each id must
    /// be the node's own.
    pub fn claimed(
        &self,
        pass: &ClaimPass,
        digests: &mut impl DigestSource,
    ) -> Result<MintedPass, QueueError> {
        let claims = pass
            .claims
            .iter()
            .map(|node| {
                Ok(Claimed {
                    task_id: self.mint_owned(node.ix, digests)?,
                    rebuild_group: {
                        let n = self.node(node.ix);
                        (self.rebuild_active
                            && self.dispatch_attempts_of(node.ix) == 1
                            && node.attempt == 1
                            && !n.flags.preserve())
                        .then_some((n.target, n.rustc))
                    },
                    generation: node.generation,
                    attempt: node.attempt,
                })
            })
            .collect::<Result<_, QueueError>>()?;
        let refusals = pass
            .refusals
            .iter()
            .map(|&ix| {
                Ok(stow_types::api::ClosureRefusal {
                    task_id: self.mint_owned(ix, digests)?,
                    error: self
                        .error_of(ix)
                        .expect("a refused node holds its refusal")
                        .to_owned(),
                })
            })
            .collect::<Result<_, QueueError>>()?;
        Ok(MintedPass { claims, refusals })
    }

    /// What `ix`'s dependency closure holds twice, as the refusal names
    /// it — two feature sets of one package version on one side
    /// (stow#1470) or two versions of one cargo compatibility range
    /// (stow#1487) — `None` when the closure agrees. One walk of the
    /// closure the dispatch payload carries: the node and every node
    /// reachable over its edges, published ones included, each version
    /// parsed once per visit for its range. Interned crate, version and
    /// feature ids compare exactly: the interner holds one id per
    /// string, and a feature set's string is its canonical list.
    fn closure_disagreement(&self, ix: u32) -> Option<String> {
        use stow_types::feature_sets::{ClosureConflict, ClosureHeld, ClosureKey};
        let version_of = |id: PackedId| {
            semver::Version::parse(self.intern.at(id))
                .expect("a stored version was a parsed version at merge")
        };
        let conflict = stow_types::feature_sets::closure_disagreement(
            ix as usize,
            |at| {
                let node = &self.nodes[at];
                stow_types::feature_sets::closure_members(
                    &node.crate_name,
                    &version_of(node.version),
                    &node.version,
                    node.target,
                    node.flags.host(),
                    node.features,
                )
            },
            |at, stack| {
                let at = u32::try_from(at).expect("arena indexes fit u32");
                stack.extend(self.deps_of(at).map(|dep| dep as usize));
            },
        );
        let (key, held, other) = conflict?;
        let (crate_name, conflict_versions, package) = match (key, held, other) {
            (
                ClosureKey::Range { crate_name, .. },
                ClosureHeld::Version(held),
                ClosureHeld::Version(other),
            ) => (crate_name, [version_of(held), version_of(other)], None),
            (
                ClosureKey::Package {
                    crate_name,
                    version,
                    target,
                    host_side,
                },
                ..,
            ) => {
                let version = version_of(version);
                (
                    crate_name,
                    [version.clone(), version],
                    Some((target, host_side)),
                )
            }
            (ClosureKey::Range { .. }, ..) => {
                unreachable!("a range key holds versions: closure_members pairs them")
            }
        };
        let conflict = match package {
            None => ClosureConflict::Versions([&conflict_versions[0], &conflict_versions[1]]),
            Some((target, host_side)) => ClosureConflict::FeatureSets {
                version: &conflict_versions[0],
                target: &self.targets[usize::from(target)].name,
                host_side,
            },
        };
        Some(format!(
            "dependency closure holds {}",
            stow_types::feature_sets::disagreement_text(self.intern.at(crate_name), conflict)
        ))
    }

    /// Why `ix`'s dispatch payload could only fail, as its refusal names
    /// it: a non-stable rustc version, a disagreeing closure
    /// ([`Self::closure_disagreement`]), a target-side node keyed at
    /// another triple (stow#1593), or incoherent context edges
    /// (stow#1566).
    fn closure_refusal(&self, ix: u32) -> Option<String> {
        self.non_stable_rustc(ix)
            .or_else(|| self.closure_disagreement(ix))
            .or_else(|| self.foreign_dependency(ix))
            .or_else(|| self.context_incoherence(ix))
    }

    /// A pre-existing logged node whose rustc is not a stable release:
    /// `dtolnay/rust-toolchain` rejects prerelease names and
    /// `<rustc>-<task_id>` titles split on the first `-`, so dispatching
    /// it can only fail and lose its completion webhook. The submit path
    /// now refuses them; this settles any already merged.
    fn non_stable_rustc(&self, ix: u32) -> Option<String> {
        let rustc = &self.rustcs[usize::from(self.node(ix).rustc)];
        (!stow_types::identity::is_stable_rustc_version(rustc))
            .then(|| format!("rustc version `{rustc}` is not a stable release"))
    }

    /// The context edges in `ix`'s closure no build of that closure mints,
    /// as the refusal names them (stow#1566,
    /// [`stow_types::task_graph::context_incoherence_below`]). One walk of
    /// the closure the dispatch payload carries, plus one bottom-up pass
    /// over it. Superset serving produced such closures before it kept
    /// the rule; the submit path now refuses them, and this settles the
    /// ones already merged.
    fn context_incoherence(&self, ix: u32) -> Option<String> {
        let found = stow_types::task_graph::context_incoherence_below(
            ix as usize,
            |at| {
                let node = &self.nodes[at];
                (
                    node.crate_name,
                    node.version,
                    node.features,
                    node.target,
                    node.rustc,
                    self.profile(u32::try_from(at).expect("node indexes fit u32")),
                )
            },
            |at| self.nodes[at].flags.host(),
            |at| {
                let profile = self.profile(u32::try_from(at).expect("node indexes fit u32"));
                profile.host_can_share_target(&profile)
            },
            |at, stack| {
                let at = u32::try_from(at).expect("arena indexes fit u32");
                stack.extend(self.deps_of(at).map(|dep| dep as usize));
            },
        )?;
        Some(format!(
            "dependency closure holds {}",
            found.text(|at| {
                let node = &self.nodes[at];
                format!(
                    "{} {}{}",
                    self.intern.at(node.crate_name),
                    self.intern.at(node.version),
                    if node.flags.host() { " (host)" } else { "" }
                )
            })
        ))
    }

    /// Refuse retained subtrees from a different runner or target before
    /// dispatch. The payload omits triples for both kinds of dependency.
    fn foreign_dependency(&self, ix: u32) -> Option<String> {
        let target_name = |target: u8| &self.targets[usize::from(target)].name;
        let foreign = stow_types::task_graph::foreign_dependency_below(
            ix as usize,
            |at| target_name(self.nodes[at].target),
            |at| self.nodes[at].flags.host(),
            |at, stack| {
                let at = u32::try_from(at).expect("arena indexes fit u32");
                stack.extend(self.deps_of(at).map(|dep| dep as usize));
            },
        )?;
        let node = &self.nodes[foreign];
        if node.flags.host() {
            return Some(format!(
                "dependency closure holds {} on the host side for {}, incompatible with the runner for {}",
                self.intern.at(node.crate_name),
                target_name(node.target),
                target_name(self.node(ix).target)
            ));
        }
        Some(format!(
            "dependency closure holds {}",
            stow_types::task_graph::foreign_target_side_text(
                self.intern.at(node.crate_name),
                self.intern.at(node.version),
                target_name(node.target),
                target_name(self.node(ix).target),
            )
        ))
    }

    /// Settle `ix` refused for its disagreeing closure: it leaves the
    /// ready set and any lease, and fails as an exhausted build does.
    fn refuse_closure(&mut self, ix: u32, error: String, now: i64) {
        self.remove_ready(ix);
        self.state_mut(ix).touch(now);
        self.edit_extra(ix, |extra| {
            extra.claimed_at = 0;
            extra.lease_at = 0;
            extra.run_id = 0;
            extra.parked = None;
        });
        self.settle_failed(ix, Some(error), now);
    }

    /// The replay of a `ClosuresRefused` row. As a `Claims` replay, a
    /// refused node may be in flight behind a lease return the live
    /// pass did not log.
    fn apply_closure_refusals(&mut self, refusals: &[stow_types::api::ClosureRefusal], now: i64) {
        for refusal in refusals {
            if let Some(ix) = self.node_ix(&refusal.task_id)
                && matches!(
                    self.node(ix).status,
                    Status::Pending | Status::Dispatched | Status::Running
                )
            {
                self.refuse_closure(ix, refusal.error.clone(), now);
            }
        }
    }

    /// The terminal failure shared by an exhausted build and a refused
    /// closure: `failed` with its error, counted in the trailing-day
    /// tally, and every dependent waiting on it blocked.
    fn settle_failed(&mut self, ix: u32, error: Option<String>, now: i64) {
        self.set_status(ix, Status::Failed);
        self.edit_extra(ix, |extra| extra.error = error.map(Into::into));
        self.tally_outcome(now, self.node(ix).target, false);
        for owner in self.dependents_of(ix) {
            self.refresh_blocked(owner);
        }
    }

    /// Generations are unique across the graph and survive compaction.
    /// Compute the decision once, before journaling it. A replay never
    /// consults the current lease duration or re-evaluates the clock.
    pub fn expired_generations(
        &self,
        settings: &queue::SchedulerSettings,
        now: i64,
    ) -> BTreeSet<u64> {
        let stale_ms = i64::from(settings.stale_dispatch_minutes) * 60_000;
        self.inflight
            .iter()
            .copied()
            .filter(|&ix| self.lease_since_of(ix) + stale_ms <= now)
            .map(|ix| self.generation_of(ix))
            .collect()
    }

    /// Only the recorded claim can be released. Completion or a new
    /// generation wins over a repeated or delayed expiry.
    pub fn expire_leases(&mut self, generations: &BTreeSet<u64>, now: i64) -> usize {
        let stale: Vec<_> = self
            .inflight
            .iter()
            .copied()
            .filter(|&ix| generations.contains(&self.generation_of(ix)))
            .collect();
        let recovered = stale.len();
        for ix in stale {
            self.settling.remove(&self.generation_of(ix));
            self.set_status(ix, Status::Pending);
            self.state_mut(ix).touch(now);
            self.edit_extra(ix, |extra| {
                extra.claimed_at = 0;
                extra.lease_at = 0;
                extra.run_id = 0;
                extra.parked = None;
            });
            self.refresh_ready(ix);
        }
        recovered
    }

    /// to `scans` — the pass's cost, which tests bound.
    fn claim_scanned(
        &mut self,
        settings: &queue::SchedulerSettings,
        now: i64,
        bound: u32,
        scans: &mut u64,
    ) -> Result<ClaimPass, QueueError> {
        let mut pass = ClaimPass {
            generations: self.expired_generations(settings, now),
            ..Default::default()
        };
        if !pass.generations.is_empty() {
            self.expire_leases(&pass.generations, now);
        }
        self.promote_deferred(now);
        if self.freeze.is_some() || self.ci_not_before > now {
            return Ok(pass);
        }
        self.prune_enterprise_occupancy(now);
        let yielding_bulk = self.has_queued_enterprise_job();
        let (total_free, macos_free) = self.free_slots(settings);
        let total_free = total_free.min(bound);
        let macos_free = macos_free.min(bound);
        // The rate bound (stow#1568) counts the runs started, so it
        // limits the pass's claims, not its closure refusals.
        self.expire_claim_window(now);
        let rate_free = self.rate_free(now);
        // The rank is `operand × time waited` (stow#879): within one
        // operand class the oldest entry ranks highest, so the best
        // node of each class is its oldest eligible one and the claim
        // is a k-way merge over class heads — O(classes) per pick,
        // never a re-rank of the ready bulk.
        //
        // Each (family queue, operand) class keeps a cursor that only
        // moves forward: entries not yet due are examined once per
        // pass, and a family whose cap is spent is left out of the
        // pass whole, so the pass is linear in the entries it examines
        // (stow#1052).
        let mut cursors: BTreeMap<(bool, ReadyClass), Option<(i64, u32)>> = BTreeMap::new();
        let mut macos_taken = 0u32;
        while pass.claims.len() + pass.refusals.len() < total_free as usize
            && pass.claims.len() < rate_free as usize
        {
            let mut best: Option<(Candidate, bool)> = None;
            for (macos, ready) in [(false, &self.ready), (true, &self.ready_macos)] {
                if macos && macos_taken >= macos_free {
                    continue;
                }
                for (&(operand, profile), class) in ready {
                    if yielding_bulk && operand < queue::MISS_PRIORITY {
                        continue;
                    }
                    let cursor = cursors
                        .entry((macos, (operand, profile)))
                        .or_insert(Some((i64::MIN, 0)));
                    let Some(from) = *cursor else {
                        continue;
                    };
                    let mut found = None;
                    for &key in class.range(from..) {
                        *scans += 1;
                        if self.not_before_of(key.1) <= now {
                            found = Some(key);
                            break;
                        }
                    }
                    *cursor = found;
                    let Some((first, ix)) = found else {
                        continue;
                    };
                    // Higher rank first; ties fall to the older
                    // first_requested, then the earlier arrival
                    // (stow#879).
                    let key = (
                        self.rank_of_class(operand, profile, first, now),
                        std::cmp::Reverse(first),
                        std::cmp::Reverse(ix),
                    );
                    if best.is_none_or(|((top, _), _)| key > top) {
                        best = Some(((key, ix), macos));
                    }
                }
            }
            let Some(((_, ix), family_is_macos)) = best else {
                break;
            };
            let node = self.node(ix);
            let target = &self.targets[usize::from(node.target)];
            target.family.ok_or_else(|| {
                QueueError::Invariant(format!(
                    "pending task {} {} targets `{}`, no runner family",
                    self.intern.at(node.crate_name),
                    self.intern.at(node.version),
                    target.name
                ))
            })?;
            if family_is_macos {
                macos_taken += 1;
            }
            if let Some(error) = self.closure_refusal(ix) {
                self.refuse_closure(ix, error, now);
                pass.refusals.push(ix);
                continue;
            }
            let generation = self.next_generation + 1;
            self.mark_claimed(ix, generation, now);
            self.settling.insert(generation);
            pass.claims.push(ClaimedNode {
                ix,
                generation,
                attempt: u32::from(self.attempt_of(ix)),
            });
        }
        Ok(pass)
    }
    fn apply_claims(&mut self, claims: &[stow_types::api::DispatchClaim], now: i64) {
        for claim in claims {
            if let Some(ix) = self.node_ix(&claim.task_id)
                && matches!(
                    self.node(ix).status,
                    Status::Pending | Status::Dispatched | Status::Running
                )
            {
                let attempt = u8::try_from(claim.attempt).unwrap_or(u8::MAX);
                self.edit_extra(ix, |extra| extra.attempt = attempt);
                self.mark_claimed(ix, claim.generation, now);
            }
        }
    }

    /// The claim transition shared by [`Self::claim`] and the replay of
    /// a `Claims` event: the node leaves the ready set dispatched under
    /// `generation`, unbound, with its dispatch attempt counted.
    fn mark_claimed(&mut self, ix: u32, generation: u64, now: i64) {
        self.next_generation = self.next_generation.max(generation);
        self.expire_claim_window(now);
        self.recent_claims.push_back(now);
        self.set_status(ix, Status::Dispatched);
        self.state_mut(ix).touch(now);
        self.edit_extra(ix, |extra| {
            extra.dispatch_attempts = extra.dispatch_attempts.saturating_add(1);
            extra.generation = generation;
            extra.claimed_at = now;
            extra.lease_at = 0;
            extra.run_id = 0;
            extra.parked = None;
        });
        self.remove_ready(ix);
    }

    /// Bind a dispatch response's run id to a claim's generation, and
    /// consume a completion parked on the claim when one is waiting.
    /// Returns whether the binding applied (false = stale generation).
    pub fn bind(&mut self, task_id: &str, generation: u64, run_id: u64, now: i64) -> bool {
        let Some(ix) = self.node_ix(task_id) else {
            return false;
        };
        if !self.node(ix).status.in_flight() || self.generation_of(ix) != generation {
            return false;
        }
        self.settling.remove(&generation);
        self.state_mut(ix).touch(now);
        let parked = self.edit_extra(ix, |extra| {
            extra.run_id = run_id;
            extra.parked.take()
        });
        if let Some(parked) = parked
            && parked.run_id == run_id
        {
            self.finish_run_inner(ix, task_id, *parked, now);
        }
        true
    }

    // Bind runs first so a late failure cannot requeue a bound claim.
    fn apply_dispatch(
        &mut self,
        bindings: &[stow_types::api::DispatchBinding],
        failures: &[stow_types::api::DispatchFailure],
        now: i64,
    ) {
        // Refund one provisional start per additional member, once.
        let mut runs = HashSet::new();
        for binding in bindings {
            if let Ok(run_id) = binding.run_id.parse::<u64>() {
                let fresh = self
                    .node_ix(&binding.task_id)
                    .filter(|&ix| self.run_id_of(ix) == 0);
                if self.bind(&binding.task_id, binding.generation, run_id, now)
                    && !runs.insert(run_id)
                    && let Some(ix) = fresh
                {
                    self.refund_start(ix);
                }
            }
        }
        for failure in failures {
            self.mark_dispatch_failed(&failure.task_id, failure.generation, &failure.error, now);
        }
    }

    fn refund_start(&mut self, ix: u32) {
        let claimed_at = self.claimed_at_of(ix);
        if let Some(at) = self.recent_claims.iter().rposition(|&at| at == claimed_at) {
            self.recent_claims.remove(at);
        }
    }

    /// Return a claim proven not to have created a run, without spending
    /// its dispatch attempt. Generation and binding fences reject stale returns.
    fn return_refused_claim(&mut self, claim: &stow_types::api::DispatchClaim, now: i64) {
        let Some(ix) = self.node_ix(&claim.task_id) else {
            return;
        };
        if !self.node(ix).status.in_flight()
            || self.generation_of(ix) != claim.generation
            || self.run_id_of(ix) != 0
        {
            return;
        }
        self.settling.remove(&claim.generation);
        // A claim that created no run wrote nothing to the registry:
        // it gives its place in the rate window back.
        self.refund_start(ix);
        self.set_status(ix, Status::Pending);
        self.state_mut(ix).touch(now);
        // The claim's fields go; the attempt counters stay, the
        // dispatch attempt it spent given back.
        self.edit_extra(ix, |extra| {
            *extra = Extra {
                attempt: extra.attempt,
                dispatch_attempts: extra
                    .dispatch_attempts
                    .checked_sub(1)
                    .expect("claimed attempt"),
                ..Extra::default()
            };
        });
        self.refresh_ready(ix);
    }

    /// A `workflow_dispatch` failure re-queues the claim under the
    /// dispatch backoff its attempt count earns.
    fn mark_dispatch_failed(&mut self, task_id: &str, generation: u64, error: &str, now: i64) {
        let Some(ix) = self.node_ix(task_id) else {
            return;
        };
        if !self.node(ix).status.in_flight()
            || self.generation_of(ix) != generation
            || self.run_id_of(ix) != 0
        {
            return;
        }
        self.settling.remove(&generation);
        self.set_status(ix, Status::Pending);
        self.state_mut(ix).touch(now);
        let backoff = i64::from(queue::dispatch_backoff_minutes(u32::from(
            self.dispatch_attempts_of(ix),
        ))) * 60_000;
        self.edit_extra(ix, |extra| {
            extra.error = Some(error.into());
            extra.not_before = now + backoff;
            extra.parked = None;
        });
        self.refresh_ready(ix);
    }

    /// A `workflow_run` `in_progress` delivery — forwarded only for a
    /// run the scheduler did not dispatch (stow#940). A delivery naming
    /// a dispatched-but-unbound claim binds it — the run's own record
    /// is the authoritative binding (review Q6's delivery-side leg).
    pub fn run_started(
        &mut self,
        task_id: &str,
        run_id: u64,
        family: RunnerFamily,
        now: i64,
    ) -> StartOutcome {
        if let Some(ix) = self.node_ix(task_id)
            && self.node(ix).status.in_flight()
        {
            let bound = self.run_id_of(ix);
            if bound == run_id || bound == 0 {
                if bound == 0 {
                    self.edit_extra(ix, |extra| extra.run_id = run_id);
                }
                self.set_status(ix, Status::Running);
                self.state_mut(ix).touch(now);
                return StartOutcome::Applied;
            }
            return StartOutcome::Stale;
        }
        let bit = 1u8 << (family as u8);
        if self.external_runs.insert(run_id, bit).is_none() {
            StartOutcome::External
        } else {
            StartOutcome::Stale
        }
    }

    /// Reconcile the run set after a wake (#877, review Q6) and at
    /// most every `STATUS_RECONCILE_MS` while work lives: the `status`
    /// listing is the truth for occupancy — a run title
    /// (`<rustc>-<task_id>`) that names an unbound dispatched claim
    /// re-lands its binding, and a listed own run found `in_progress`
    /// moves to `Running` (stow#940; the listing takes over what the
    /// own-run `in_progress` delivery did). A listed own run also
    /// renews the claim's lease (stow#943): the listing only carries
    /// `queued` and `in_progress` runs, so a claim keeps its dispatch
    /// for as long as its run is known to live — a build may outlast
    /// `STOW_STALE_DISPATCH_MINUTES` without being re-dispatched. A
    /// listed run no live claim matches is external; a run whose
    /// title attributes to no family counts toward the total budget
    /// only, `Occupancy::add_unknown`'s convention.
    pub fn reconcile_runs(&mut self, runs: &[CiRunListing], now: i64) {
        self.reconcile_attempted_at = now;
        self.external_runs.clear();
        let mut pending_titles = HashSet::new();
        for run in runs {
            if run.status == CiRunStatus::Queued
                && run.title == stow_types::trusted_builder::WORKFLOW_NAME
                && run.workflow_run_id != 0
            {
                pending_titles.insert(run.workflow_run_id);
            }
            let mut matched = false;
            if let Some((rustc, task_id)) = stow_types::records::parse_run_title(&run.title) {
                if let Some(keys) = stow_types::rebuild::members(task_id) {
                    for key in keys {
                        if let Some(ix) = self.find_key(key)
                            && self.rustc_lookup(rustc) == Some(self.node(ix).rustc)
                            && self.node(ix).status.in_flight()
                            && self.dispatch_attempts_of(ix) == 1
                        {
                            if self.run_id_of(ix) == 0 {
                                // Rebuilds have no per-member webhook. Recover a
                                // lost POST response from the member keys.
                                if matched {
                                    self.refund_start(ix);
                                }
                                self.settling.remove(&self.generation_of(ix));
                                self.edit_extra(ix, |extra| extra.run_id = run.workflow_run_id);
                            }
                            matched |= self.observe_run(ix, run, now);
                        }
                    }
                } else if let Some(ix) = self.node_ix(task_id)
                    && self.rustc_lookup(rustc) == Some(self.node(ix).rustc)
                    && self.node(ix).status.in_flight()
                {
                    if self.run_id_of(ix) == 0 {
                        self.bind(task_id, self.generation_of(ix), run.workflow_run_id, now);
                        matched = true;
                    }
                    matched |= self.observe_run(ix, run, now);
                }
            }
            if matched {
                continue;
            }
            self.external_runs.insert(
                run.workflow_run_id,
                run.family.map_or(0, |family| 1u8 << (family as u8)),
            );
        }
        // A queued run may still show the workflow name. Only a persisted
        // binding can attribute it. A title can remain pending indefinitely,
        // so it cannot establish liveness or extend the dispatch lease.
        if !pending_titles.is_empty() {
            for &ix in &self.inflight {
                let id = self.run_id_of(ix);
                if pending_titles.contains(&id) {
                    self.external_runs.remove(&id);
                }
            }
        }
    }

    fn observe_run(&mut self, ix: u32, run: &CiRunListing, now: i64) -> bool {
        if !self.node(ix).status.in_flight() || self.run_id_of(ix) != run.workflow_run_id {
            return false;
        }
        self.edit_extra(ix, |extra| extra.lease_at = now);
        if run.status == CiRunStatus::InProgress {
            if self.node(ix).status != Status::Running {
                self.set_status(ix, Status::Running);
                self.state_mut(ix).touch(now);
            }
            self.last_run_update_ms = Some(now);
        }
        true
    }

    /// Bound in-flight claims whose persisted workflow run id is absent from
    /// the CI interface's active (`queued` + `in_progress`) listing (stow#1071).
    ///
    /// Returns node indices only — callers mint their `task_id`s from
    /// `node_digests` only when this set is non-empty, keeping the steady-state
    /// cost at zero SQLite reads and zero extra GitHub calls.
    #[must_use]
    pub fn bound_in_flight_missing_from(&mut self, runs: &[CiRunListing]) -> Vec<u32> {
        let after = self.settlement_after.take();
        let active: HashSet<u64> = runs.iter().map(|run| run.workflow_run_id).collect();
        let mut missing: Vec<u32> = self
            .inflight
            .iter()
            .copied()
            .filter(|&ix| {
                let run_id = self.run_id_of(ix);
                run_id != 0
                    && !self.settling.contains(&self.generation_of(ix))
                    && !active.contains(&run_id)
                    && after.is_none_or(|generation| self.generation_of(ix) > generation)
            })
            .collect();
        missing.sort_by_key(|&ix| self.generation_of(ix));
        missing
    }

    /// Mint [`MissingBoundClaim`] records for `indices` using `digests`.
    ///
    /// # Errors
    /// `QueueError::Invariant` if a node's digest or identity cannot be read.
    pub fn missing_bound_claims_with(
        &self,
        indices: &[u32],
        digests: &mut impl DigestSource,
    ) -> Result<Vec<MissingBoundClaim>, QueueError> {
        indices
            .iter()
            .copied()
            .map(|ix| {
                let node = self.node(ix);
                let identity = self.identity_of(node)?;
                Ok(MissingBoundClaim {
                    task_id: self.mint(ix, digests)?,
                    rustc_version: identity.rustc_version.as_str().to_owned(),
                    generation: self.generation_of(ix),
                    run_id: self.run_id_of(ix),
                })
            })
            .collect()
    }

    /// Renew a bound claim's in-memory lease when a direct run probe finds the
    /// run is still `queued` or `in_progress` despite being absent from the
    /// active listing (GitHub listing eventual consistency, stow#1071).
    pub fn renew_bound_claim_lease(
        &mut self,
        task_id: &str,
        generation: u64,
        run_id: u64,
        status: CiRunStatus,
        now: i64,
    ) {
        let Some(ix) = self.node_ix(task_id) else {
            return;
        };
        if !self.node(ix).status.in_flight()
            || self.generation_of(ix) != generation
            || self.run_id_of(ix) != run_id
        {
            return;
        }
        self.edit_extra(ix, |extra| extra.lease_at = now);
        if self.node(ix).status != Status::Running && status == CiRunStatus::InProgress {
            self.set_status(ix, Status::Running);
            self.state_mut(ix).touch(now);
            self.last_run_update_ms = Some(now);
        }
    }

    /// A `workflow_run` `completed` delivery or reconciled run completion.
    pub fn run_finished(
        &mut self,
        task_id: &str,
        completion: RunCompletion,
        now: i64,
    ) -> FinishOutcome {
        let RunCompletion {
            run_id,
            success,
            cancelled,
            source_failure,
            error,
            generation,
        } = completion;
        let was_external = self.external_runs.remove(&run_id).is_some();
        let stale = if was_external {
            FinishOutcome::External
        } else {
            FinishOutcome::Stale
        };
        let Some(ix) = self.node_ix(task_id) else {
            return stale;
        };
        if !self.node(ix).status.in_flight() {
            return stale;
        }
        // Generation fence (stow#526): a reconciled completion is bound to the
        // exact claimed dispatch generation so a prior completed run never
        // finishes a later retry of the same task — even if that later retry
        // has not yet bound its own run id.
        if let Some(expected_gen) = generation
            && self.generation_of(ix) != expected_gen
        {
            return FinishOutcome::Stale;
        }
        let bound = self.run_id_of(ix);
        if bound == 0 {
            if self.settling.contains(&self.generation_of(ix)) {
                // The claim's pass is between its `Claims` row and its
                // settle — the binding lands in this isolate, so the
                // completion waits on it.
                self.edit_extra(ix, |extra| {
                    extra.parked = Some(Box::new(RunCompletion {
                        run_id,
                        success,
                        cancelled,
                        source_failure,
                        error,
                        generation,
                    }));
                });
                return FinishOutcome::Parked;
            }
            // No pass is settling this claim — the `Bindings` row
            // never landed (an eviction replayed the claim
            // dispatched-unbound, or the dispatch answer was lost
            // after GitHub created the run). The completion binds the
            // run itself, exactly as `run_started`'s `bound == 0`
            // path does (stow#940).
            self.edit_extra(ix, |extra| extra.run_id = run_id);
        } else if bound != run_id {
            return FinishOutcome::Stale;
        }
        let completion = RunCompletion {
            run_id,
            success,
            cancelled,
            source_failure,
            error,
            generation,
        };
        self.finish_run_inner(ix, task_id, completion, now);
        FinishOutcome::Applied
    }

    /// Append retained history and update its derived breaker counts together.
    pub(super) fn record_attempt_outcome(&mut self, outcome: AttemptOutcome) {
        if outcome.source_failure.is_none() {
            let count = self
                .attempt_minutes
                .entry(outcome.finished_at_ms.div_euclid(60_000))
                .or_default()
                .entry(outcome.target.clone())
                .or_default();
            count.0 += 1;
            count.1 += u64::from(outcome.failure_class.is_some());
        }
        self.attempt_outcomes.push_back(outcome);
        while self.attempt_outcomes.len() > ATTEMPT_OUTCOME_CAP {
            let removed = self
                .attempt_outcomes
                .pop_front()
                .expect("over-cap history is nonempty");
            if removed.source_failure.is_some() {
                continue;
            }
            let minute = removed.finished_at_ms.div_euclid(60_000);
            let targets = self
                .attempt_minutes
                .get_mut(&minute)
                .expect("retained outcome minute");
            let count = targets
                .get_mut(&removed.target)
                .expect("retained outcome target");
            count.0 -= 1;
            count.1 -= u64::from(removed.failure_class.is_some());
            if count.0 == 0 {
                targets.remove(&removed.target);
            }
            if targets.is_empty() {
                self.attempt_minutes.remove(&minute);
            }
        }
    }

    /// Exact timestamp window, aggregating full minutes only once per target.
    pub(super) fn attempt_tallies_since(&self, cutoff: i64) -> BTreeMap<&str, (u64, u64)> {
        let minute = cutoff.div_euclid(60_000);
        let mut totals = BTreeMap::<&str, (u64, u64)>::new();
        let first_full = minute + i64::from(cutoff.rem_euclid(60_000) != 0);
        for targets in self
            .attempt_minutes
            .range(first_full..)
            .map(|(_, targets)| targets)
        {
            for (target, &(outcomes, failures)) in targets {
                let total = totals.entry(target.as_str()).or_default();
                total.0 += outcomes;
                total.1 += failures;
            }
        }
        // Only a partially covered minute needs individual timestamps. Most
        // records are rejected before any target lookup or aggregation.
        if first_full != minute && self.attempt_minutes.contains_key(&minute) {
            for outcome in &self.attempt_outcomes {
                if outcome.finished_at_ms >= cutoff
                    && outcome.finished_at_ms.div_euclid(60_000) == minute
                    && outcome.source_failure.is_none()
                {
                    let total = totals.entry(outcome.target.as_str()).or_default();
                    total.0 += 1;
                    total.1 += u64::from(outcome.failure_class.is_some());
                }
            }
        }
        totals
    }

    /// The completion's own transition — shared by the direct apply and
    /// the parked-consume path.
    fn finish_run_inner(&mut self, ix: u32, task_id: &str, completion: RunCompletion, now: i64) {
        let RunCompletion {
            run_id: _,
            success,
            cancelled,
            source_failure,
            error,
            generation: _,
        } = completion;
        self.state_mut(ix).touch(now);
        let target = self.node(ix).target;
        let source_failure_verified = source_failure.is_some();
        if !cancelled || success {
            let attempt = self.attempt_of(ix);
            self.dirty.outcomes = true;
            self.record_attempt_outcome(AttemptOutcome {
                task_id: task_id.to_owned(),
                generation_id: self.generation_of(ix).to_string(),
                attempt: u32::from(attempt.saturating_add(u8::from(!success))),
                target: self.targets[usize::from(target)].name.to_string(),
                failure_class: failure_class_of(success, error.as_deref()),
                source_failure,
                run_id: self.run_id_of(ix).to_string(),
                finished_at_ms: now,
            });
        }
        if cancelled && !success {
            // Superseded duplicate — re-queue without an attempt bump.
            self.set_status(ix, Status::Pending);
            self.edit_extra(ix, |extra| {
                extra.run_id = 0;
                extra.claimed_at = 0;
                extra.lease_at = 0;
            });
            self.refresh_ready(ix);
            return;
        }
        if success {
            self.set_status(ix, Status::Completed);
            self.tally_outcome(now, target, true);
            return;
        }
        let attempt = self.edit_extra(ix, |extra| {
            extra.attempt = extra.attempt.saturating_add(1);
            u32::from(extra.attempt)
        });
        if source_failure_verified || attempt > queue::MAX_BUILD_ATTEMPTS {
            self.settle_failed(ix, error, now);
        } else {
            self.set_status(ix, Status::Pending);
            let backoff = i64::from(queue::dispatch_backoff_minutes(attempt)) * 60_000;
            self.edit_extra(ix, |extra| {
                extra.error = error.map(Into::into);
                extra.not_before = now + backoff;
            });
            self.refresh_ready(ix);
        }
    }

    /// Count one finished build (or exhausted task) on its UTC hour —
    /// the admin status's trailing-day tally, kept two days.
    fn tally_outcome(&mut self, now: i64, target: u8, completed: bool) {
        let hour = now.div_euclid(3_600_000);
        let tally = self.outcome_hours.entry((hour, target)).or_default();
        if completed {
            tally.0 += 1;
        } else {
            tally.1 += 1;
        }
        let keep_from = hour - OUTCOME_HOURS_KEPT;
        while let Some(entry) = self.outcome_hours.first_entry() {
            if entry.key().0 >= keep_from {
                break;
            }
            entry.remove();
        }
    }
}

/// Trailing hours the outcome tally keeps — a day for the admin
/// window plus the hour being filled.
const OUTCOME_HOURS_KEPT: i64 = 25;

/// Demand, operator mutations, payloads and the counters the routes read.
impl Graph {
    /// The per-task contributions of one demand batch: every unbuilt
    /// node an identity names (either side) plus the unbuilt
    /// dependencies behind its unmet edges, deduped across diamonds and
    /// roots, each carrying the sum of the deltas that reached it.
    ///
    /// # Errors
    /// `QueueError::Overflow` on a delta sum, `QueueError::Invariant`
    /// when a delta would overflow a task's demand — checked for every
    /// task before anything folds, naming the offenders.
    pub fn demand_contributions_with(
        &self,
        deltas: &BTreeMap<[String; 5], i64>,
        digests: &mut impl DigestSource,
    ) -> Result<Vec<(String, i64)>, QueueError> {
        let mut contributions: BTreeMap<u32, i64> = BTreeMap::new();
        for (identity, delta) in deltas {
            let [crate_name, version, features, target, rustc] = identity;
            let (Some(crate_name), Some(version), Some(features), Some(target), Some(rustc)) = (
                self.intern.get(crate_name),
                self.intern.get(version),
                self.intern.get(features),
                self.target_lookup(target),
                self.rustc_lookup(rustc),
            ) else {
                continue;
            };
            let mut walk: Vec<u32> = self
                .idents
                .candidates(ident_hash(crate_name, version, features, target, rustc))
                .filter(|&ix| {
                    let node = self.node(ix);
                    node.status != Status::Free
                        && (
                            node.crate_name,
                            node.version,
                            node.features,
                            node.target,
                            node.rustc,
                        ) == (crate_name, version, features, target, rustc)
                })
                .collect();
            let mut seen: HashSet<u32> = HashSet::new();
            while let Some(ix) = walk.pop() {
                if !matches!(self.node(ix).status, Status::Pending | Status::Failed)
                    || !seen.insert(ix)
                {
                    continue;
                }
                let total = contributions.entry(ix).or_insert(0);
                *total = total.checked_add(*delta).ok_or(QueueError::Overflow {
                    field: "task demand contribution",
                    value: u64::MAX,
                })?;
                for edge in self.edge_range(ix) {
                    if !self.edges.met(edge) {
                        walk.push(self.edges.dep(edge));
                    }
                }
            }
        }
        let mut offending = Vec::new();
        let mut out = Vec::with_capacity(contributions.len());
        for (ix, delta) in contributions {
            let task_id = self.mint(ix, digests)?;
            if self.demand_of(ix).checked_add(delta).is_none() {
                offending.push(task_id);
            } else {
                out.push((task_id, delta));
            }
        }
        if !offending.is_empty() {
            return Err(QueueError::Invariant(format!(
                "demand would overflow {} task(s): {}",
                offending.len(),
                offending.join(", ")
            )));
        }
        out.sort();
        Ok(out)
    }

    /// An accepted demand batch folded into the affected nodes.
    pub fn fold_demand(&mut self, entries: &[(String, i64)]) {
        for (task_id, delta) in entries {
            if let Some(ix) = self.node_ix(task_id)
                && self.node(ix).status.has_state()
            {
                self.add_demand(ix, *delta);
            }
        }
    }

    fn add_demand(&mut self, ix: u32, delta: i64) {
        if delta != 0 {
            self.touch(ix);
            let slot = self.node(ix).state;
            self.demand
                .set(slot, self.demand.get(slot).saturating_add(delta));
        }
    }

    // The cursor is never used to identify work for a mutation. Compaction
    // can move a root behind it, so repeat scans until no candidates change.
    pub(super) fn script_page(
        &self,
        start: u32,
        version: &str,
        digests: &mut impl DigestSource,
    ) -> Result<stow_types::api::script_scan::Page, QueueError> {
        let end = u32::try_from(self.nodes.len()).expect("arena fits u32");
        let mut cursor = start;
        let mut ids = Vec::new();
        // Limit both empty slot probes and closure work per operator read.
        let mut visits = 0;
        while cursor < end && cursor - start < 2048 && ids.len() < 40 && visits < 16384 {
            let ix = cursor;
            cursor += 1;
            let n = self.node(ix);
            if n.refs != 0
                || !matches!(n.status, Status::Pending | Status::Failed)
                || n.flags.preserve()
                || self.rustcs[usize::from(n.rustc)].as_ref() != version
                || self.error_of(ix) == Some(OPERATOR_CANCELLATION)
            {
                continue;
            }
            let mut seen = BTreeSet::new();
            let mut targets = BTreeSet::new();
            let mut hosts = Vec::new();
            let mut stack: Vec<_> = self.deps_of(ix).collect();
            visits += 1;
            while let Some(i) = stack.pop() {
                if !seen.insert(i) {
                    continue;
                }
                visits += 1;
                let node = self.node(i);
                let key = (
                    node.crate_name,
                    node.version,
                    node.features,
                    node.target,
                    node.rustc,
                );
                if node.flags.host() {
                    hosts.push((i, key));
                } else {
                    // The same package can occur under multiple profiles.
                    targets.insert((key, i));
                }
                stack.extend(self.deps_of(i));
            }
            if hosts.iter().any(|&(h, key)| {
                targets.range((key, 0)..=(key, u32::MAX)).any(|&(_, t)| {
                    self.profile(h).host_can_share_target(&self.profile(t))
                        && !self.deps_of(h).any(|i| i == t)
                })
            }) {
                ids.push(self.mint(ix, digests)?);
            }
        }
        Ok(stow_types::api::script_scan::Page::Resident {
            ids,
            next: (cursor < end).then_some(cursor),
        })
    }

    fn script_candidate(&self, ix: u32) -> bool {
        let n = self.node(ix);
        matches!(n.status, Status::Pending | Status::Failed)
            && !n.flags.preserve()
            && self.error_of(ix) != Some(OPERATOR_CANCELLATION)
    }

    fn script_owner(&self, id: &str) -> Option<u32> {
        self.node_ix(id)
            .filter(|&ix| self.script_candidate(ix) && self.node(ix).refs == 0)
    }

    pub(super) fn script_projection(
        &self,
        request: &stow_types::api::ScriptMigration,
        digests: &mut impl DigestSource,
    ) -> Result<stow_types::api::ScriptMigrationReport, QueueError> {
        let id = request.task_id.as_str();
        let mut report = stow_types::api::ScriptMigrationReport::default();
        let Some(ix) = self.node_ix(id).filter(|&ix| self.script_candidate(ix)) else {
            return Ok(report);
        };
        if self.node(ix).refs == 0 {
            if self.closure_disagreement(ix).is_some() {
                return Ok(report);
            }
            let task = self.task_payload(ix, id)?;
            let closure = task
                .verified_dependency_graph()
                .map_err(|e| QueueError::Invariant(e.to_string()))?;
            for index in 1..closure.nodes().len() {
                let child = closure.task_id(index).expect("verified node");
                self.node_ix(child).ok_or_else(|| {
                    QueueError::Invariant(format!("missing retained dependency {child}"))
                })?;
            }
            report.root = Some(stow_types::api::QueuedScriptRoot {
                claim_generation: self.generation_of(ix),
                first_requested: self.state(ix).first_requested,
                position: ix,
                task,
            });
        } else {
            // A published node has no queue state to migrate. Its incoming
            // edges still retain this task. Stop each path at the first
            // queued owner, visiting a shared published subtree only once.
            let mut work = self.dependents_of(ix);
            let mut seen = BTreeSet::new();
            while let Some(owner) = work.pop() {
                if seen.insert(owner) && self.node(owner).status == Status::Published {
                    work.extend(self.dependents_of(owner));
                }
            }
            report.consumers = seen
                .into_iter()
                .filter(|&i| self.node(i).status.has_state())
                .map(|i| self.mint(i, digests))
                .collect::<Result<_, _>>()?;
        }
        Ok(report)
    }

    fn split_script(&mut self, original: &str) -> Result<(), QueueError> {
        let ix = self
            .script_owner(original)
            .ok_or_else(|| QueueError::Invariant(format!("invalid split owner {original}")))?;
        // Zero consumers means this frees the owner. release() only recurses
        // through published nodes. Stateful descendants keep their slots.
        self.publish(ix);
        self.maybe_compact();
        Ok(())
    }

    fn accepts_script_handoff(&self, old: u32, new: u32) -> bool {
        if old == new || !self.script_candidate(new) {
            return false;
        }
        if self.node(new).status == Status::Pending {
            return true;
        }
        let exhausted = |ix| {
            self.node(ix).status == Status::Failed
                && u32::from(self.attempt_of(ix)) > queue::MAX_BUILD_ATTEMPTS
                && self.run_id_of(ix) != 0
        };
        if !exhausted(new) || self.state(old).updated >= self.state(new).updated {
            return false;
        }
        if self.node(old).status == Status::Failed {
            return exhausted(old) && self.run_id_of(old) != self.run_id_of(new);
        }
        // An untouched miss would have shared every attempt had it arrived
        // under the corrected identity. A retry keeps dispatch history even
        // when its attempt counter goes back to one.
        let source = self.node(old);
        matches!(source.flags.lane(), Lane::Miss | Lane::Preheat)
            // The task id alone does not commit to explicit-target outputs.
            && source.flags.spelling() == self.node(new).flags.spelling()
            && !self.extras.contains_key(&source.state)
            && self.state(old).untouched_before(self.state(new))
            && self.generation_of(new) != 0
            && self.claimed_at_of(new) >= self.state(new).first_requested
            && u32::from(self.dispatch_attempts_of(new)) == queue::MAX_BUILD_ATTEMPTS
    }

    pub(super) fn script_priority(&self, original: &str, replacement: &str) -> Option<i64> {
        let old = self.script_owner(original)?;
        // A consumer can retain a published node after its outputs disappear.
        // Let merge_growth check its current coverage and price the queue slot.
        // The handoff itself still requires a stateful replacement.
        self.node_ix(replacement)
            .is_none_or(|new| {
                let node = self.node(new);
                (node.status == Status::Published && !node.flags.preserve())
                    || self.accepts_script_handoff(old, new)
            })
            .then(|| self.operand_of(old))
    }

    fn handoff_script(&mut self, original: &str, replacement: &str) -> Result<(), QueueError> {
        let (old, new) = self
            .script_owner(original)
            .zip(self.node_ix(replacement))
            .filter(|&(old, new)| self.accepts_script_handoff(old, new))
            .ok_or_else(|| {
                QueueError::Invariant(format!(
                    "invalid script handoff {original} to {replacement}"
                ))
            })?;
        let saved = *self.state(old);
        let destination = self.node(new);
        let lane = if destination.flags.lane() == Lane::Human
            || (destination.status == Status::Failed && self.node(old).status == Status::Pending)
        {
            destination.flags.lane()
        } else {
            self.node(old).flags.lane()
        };
        self.merge_request(
            new,
            saved.first_requested,
            self.operand_of(old),
            saved.downloads,
            lane,
        );
        self.add_demand(new, self.demand_of(old));
        // No incoming edge can mistake this removal for publication.
        self.publish(old);
        self.maybe_compact();
        Ok(())
    }

    fn matches_completion(&self, ix: u32, run_id: std::num::NonZeroU64) -> bool {
        self.node(ix).status == Status::Completed && self.run_id_of(ix) == run_id.get()
    }

    /// Operator mutations over explicit task ids. Returns the rows
    /// affected; each verb's own status/lane predicate bounds its
    /// domain, so a selector can only narrow it — ordinary `retry` revives only
    /// `failed` rows, `cancel` fails only live ones, `promote` moves
    /// only pending miss-lane rows, `purge` removes only terminal ones.
    pub fn mutate(
        &mut self,
        op: stow_types::api::MutationKind,
        task_ids: &[String],
        now: i64,
    ) -> u32 {
        use stow_types::api::MutationKind;
        let mut affected = 0;
        for task_id in task_ids {
            let Some(ix) = self.node_ix(task_id) else {
                continue;
            };
            let status = self.node(ix).status;
            if !status.has_state() {
                continue;
            }
            // `rose` — the node left `failed`; `fell` — it entered it.
            let (changed, rose, fell) = match op {
                MutationKind::RetryMissing { run_id }
                    if task_ids.len() == 1 && self.matches_completion(ix, run_id) =>
                {
                    // A covering index report moves the node out of Completed
                    // or frees it. Preserve its state slot, rank and edges.
                    self.reset_completion(ix, FIRST_ATTEMPT);
                    (true, false, false)
                }
                MutationKind::Retry if status == Status::Failed => {
                    self.set_status(ix, Status::Pending);
                    self.edit_extra(ix, |extra| {
                        extra.attempt = FIRST_ATTEMPT;
                        extra.error = None;
                        extra.not_before = 0;
                    });
                    (true, true, false)
                }
                MutationKind::Cancel
                    if matches!(
                        status,
                        Status::Pending | Status::Dispatched | Status::Running
                    ) =>
                {
                    self.set_status(ix, Status::Failed);
                    self.edit_extra(ix, |extra| {
                        extra.error = Some(OPERATOR_CANCELLATION.into());
                        extra.parked = None;
                    });
                    self.tally_outcome(now, self.node(ix).target, false);
                    (true, false, true)
                }
                MutationKind::Promote
                    if status == Status::Pending && self.node(ix).flags.lane() != Lane::Human =>
                {
                    self.remove_ready(ix);
                    self.edit_flags(ix, |flags| flags.set_lane(Lane::Human));
                    // The verb's raise is the website class's operand —
                    // what a request someone asked for by name carries.
                    let priority = self
                        .priorities
                        .intern(self.operand_of(ix).max(queue::REQUEST_PRIORITY));
                    self.state_mut(ix).priority = priority;
                    (true, false, false)
                }
                MutationKind::Purge if matches!(status, Status::Completed | Status::Failed) => {
                    (true, false, false)
                }
                _ => (false, false, false),
            };
            if !changed {
                continue;
            }
            self.state_mut(ix).touch(now);
            self.remove_ready(ix);
            // A dep entering or leaving `failed` flips its dependents'
            // blocked flag.
            if rose || fell {
                for owner in self.dependents_of(ix) {
                    self.refresh_blocked(owner);
                }
            }
            if op == MutationKind::Purge {
                // A purged failed node leaves `failed` by publishing;
                // its dependents recompute once it has.
                let owners = if status == Status::Failed {
                    self.dependents_of(ix)
                } else {
                    Vec::new()
                };
                self.publish(ix);
                for owner in owners {
                    self.refresh_blocked(owner);
                }
            } else {
                self.refresh_ready(ix);
            }
            affected += 1;
        }
        self.maybe_compact();
        affected
    }

    /// Recompute `owner`'s blocked flag from its unmet failed
    /// dependencies and re-evaluate its ready-set membership —
    /// O(`owner`'s edges). Every path that changes a dependency's
    /// failed state or an edge's met state ends here.
    fn refresh_blocked(&mut self, owner: u32) {
        if !self.node(owner).status.has_state() {
            return;
        }
        let blocked = self.has_failed_dep(owner);
        self.edit_flags(owner, |flags| flags.set_blocked(blocked));
        self.refresh_ready(owner);
    }

    /// Whether any unmet edge of `owner` points at a live failed node.
    fn has_failed_dep(&self, owner: u32) -> bool {
        self.edge_range(owner).any(|edge| {
            !self.edges.met(edge) && self.node(self.edges.dep(edge)).status == Status::Failed
        })
    }

    /// Rebuild a claim only when its outbound slot starts. The stable
    /// task id survives arena compaction; the attempt belongs to the
    /// claim even if a later event has changed the node's retry state.
    ///
    /// # Errors
    /// `QueueError::Invariant` if the retained claim or its dependency
    /// identities cannot be found or decoded.
    pub fn claimed_payload(&self, claim: &Claimed) -> Result<BuildTaskPayload, QueueError> {
        let ix = self.node_ix(&claim.task_id).ok_or_else(|| {
            QueueError::Invariant(format!("claimed task {} is missing", claim.task_id))
        })?;
        let mut payload = self.task_payload(ix, &claim.task_id)?;
        payload.attempt = claim.attempt;
        Ok(payload)
    }

    /// Rebuild a claimed node's `BuildTaskPayload` — identity fields
    /// plus the dependency subgraph walked over the retained nodes
    /// (stow#588's contract, from memory). `task_id` is the node's own
    /// id, which the caller holds; a dependency's digest is never part
    /// of the payload.
    ///
    /// # Errors
    /// `QueueError::Invariant` when a dep identity no longer decodes —
    /// memory corruption, since identities were typed at merge.
    pub fn task_payload(&self, ix: u32, task_id: &str) -> Result<BuildTaskPayload, QueueError> {
        let invalid =
            |error: String| QueueError::Invariant(format!("claimed task {task_id}: {error}"));
        // BFS over dep nodes; visit order is the wire order.
        let mut seen: HashMap<u32, u32> = HashMap::new();
        let mut order: Vec<u32> = Vec::new();
        let mut root_deps = Vec::new();
        for dep in self.deps_of(ix) {
            let rank = *seen.entry(dep).or_insert_with(|| {
                order.push(dep);
                u32::try_from(order.len() - 1).unwrap_or(u32::MAX)
            });
            root_deps.push(rank);
        }
        let mut head = 0;
        while head < order.len() {
            let dep = order[head];
            head += 1;
            for child in self.deps_of(dep) {
                if let std::collections::hash_map::Entry::Vacant(entry) = seen.entry(child) {
                    entry.insert(u32::try_from(order.len()).unwrap_or(u32::MAX));
                    order.push(child);
                }
            }
        }
        let mut nodes = Vec::with_capacity(order.len());
        for &dep in &order {
            let node = self.node(dep);
            let identity = self.identity_of(node).map_err(|e| invalid(e.to_string()))?;
            nodes.push(SubgraphNode {
                crate_name: identity.crate_name,
                version: identity.version,
                features_json: identity.features_json,
                host_side: node.flags.host(),
                profile: self.profile(dep),
                keys_apart: node.flags.explicit(),
                deps: self.deps_of(dep).map(|child| seen[&child]).collect(),
            });
        }
        let node = self.node(ix);
        let identity = self.identity_of(node).map_err(|e| invalid(e.to_string()))?;
        Ok(BuildTaskPayload {
            task_id: task_id.to_owned(),
            attempt: u32::from(self.attempt_of(ix)),
            crate_name: identity.crate_name,
            version: identity.version,
            features_json: identity.features_json,
            target: identity.target,
            rustc_version: identity.rustc_version,
            preserve_lockfile: node.flags.preserve(),
            host_side: node.flags.host(),
            profile: self.profile(ix),
            explicit_spelling: node.flags.spelling(),
            dependency_subgraph: TaskSubgraph { root_deps, nodes },
        })
    }

    /// The promote lane's id-only submit: a known id raises its
    /// downloads and priority in place, any other id is reported
    /// unknown — never re-minted. A node that published and was freed
    /// is unknown too: its build is in the index and there is nothing
    /// left to raise.
    pub fn submit_by_ids(&mut self, entries: &[SubmitTaskIdEntry]) -> (u32, Vec<String>) {
        let mut inserted = 0;
        let mut unknown = Vec::new();
        for entry in entries {
            let Some(ix) = self.node_ix(&entry.task_id) else {
                unknown.push(entry.task_id.clone());
                continue;
            };
            if self.node(ix).status.has_state() {
                self.remove_ready(ix);
                let priority = self
                    .priorities
                    .intern(self.operand_of(ix).max(queue::MISS_PRIORITY));
                let state = self.state_mut(ix);
                state.downloads = state.downloads.max(entry.downloads);
                // A re-requested id is miss-class demand (stow#879):
                // the lane's source priority, never a computed one.
                state.priority = priority;
                self.refresh_ready(ix);
            }
            inserted += 1;
        }
        (inserted, unknown)
    }

    /// The longest a `running` run may go without a `workflow_run`
    /// delivery before the health check calls deliveries stopped
    /// (stow#860): a started `build-crate.yml` run must have delivered
    /// `completed` within its jobs' enforced timeouts. An idle
    /// scheduler, or one whose runs are only dispatched/queued, is
    /// never unhealthy on this rule.
    const DELIVERY_STALE_MS: i64 = stow_types::api::BUILD_CRATE_RUN_TIMEOUT_MINUTES * 60_000;

    /// `GET /api/v1/scheduler/health`'s body (stow#860): reads only
    /// state the graph already holds. The scheduler is unhealthy when
    /// the dispatch freeze is engaged, or when a run is `running` (its
    /// `workflow_run` `in_progress` was accepted) and no delivery has
    /// been accepted within [`Self::DELIVERY_STALE_MS`] — including a
    /// running run with no delivery ever recorded, whose `running`
    /// state a post-wake reconcile restored.
    pub fn health(&self, now: i64) -> stow_types::api::SchedulerHealth {
        let age_seconds = self
            .last_run_update_ms
            .map(|at| u64::try_from((now - at).max(0) / 1_000).unwrap_or(u64::MAX));
        let deliveries_stale = self.counts[Status::Running.index()] > 0
            && self
                .last_run_update_ms
                .is_none_or(|at| now - at > Self::DELIVERY_STALE_MS);
        let scheduler = if self.freeze.is_some() || deliveries_stale {
            stow_types::api::HealthState::Unhealthy
        } else {
            stow_types::api::HealthState::Ok
        };
        stow_types::api::SchedulerHealth {
            worker: stow_types::api::HealthState::Ok,
            scheduler,
            dispatch_frozen: self.freeze.is_some(),
            freeze_trigger: self
                .freeze
                .as_ref()
                .map(|record| record.trigger.kind().to_owned()),
            last_run_update_age_seconds: age_seconds,
        }
    }

    /// `GET /status`'s body, read from the counters the status changes
    /// keep — constant work whatever the graph holds.
    pub fn status(&self) -> stow_types::api::SchedulerStatus {
        let count = |status: Status| self.counts[status.index()];
        stow_types::api::SchedulerStatus {
            pending: count(Status::Pending),
            human_pending: u32::try_from(self.human_pending.len())
                .expect("the human index holds arena indexes, fewer than 2^32"),
            dispatched: count(Status::Dispatched),
            running: count(Status::Running),
            completed: count(Status::Completed),
            failed: count(Status::Failed),
            blocked: self.pending_blocked,
            // The object stamps its own tag (`object.rs`'s `status`);
            // the graph holds no build identity.
            scheduler_release_tag: None,
        }
    }

    /// The operator's stored `dispatch-cap set` (stow#1039), `None`
    /// until the first one. Only the scheduler object reads it, to
    /// build the settings a request or the alarm runs under
    /// ([`queue::SchedulerSettings::with_dispatch_cap`]); the graph's
    /// own cap reads take those settings as given.
    pub const fn dispatch_cap(&self) -> Option<&stow_types::api::DispatchCapSetting> {
        self.dispatch_cap.as_ref()
    }

    /// The release multiplier in force, in percent of the dev
    /// profile's priority: the operator's stored `release-priority set`
    /// or the default.
    pub fn release_priority_percent(&self) -> u32 {
        self.release_priority
            .as_ref()
            .map_or(queue::DEFAULT_RELEASE_PRIORITY_PERCENT, |set| set.percent)
    }

    /// The operator's stored `release-priority set` (stow#1012), `None`
    /// until the first one.
    pub const fn release_priority(&self) -> Option<&stow_types::api::ReleasePrioritySetting> {
        self.release_priority.as_ref()
    }

    /// `GET /release-priority`'s body.
    pub fn release_priority_view(&self) -> stow_types::api::ReleasePriority {
        stow_types::api::ReleasePriority {
            setting: self.release_priority.clone(),
            percent: self.release_priority_percent(),
        }
    }

    /// The oldest CLI version whose reports are queued: the operator's
    /// stored `min-cli-version set`, else the deploy's `deployed`
    /// default.
    pub fn min_cli_version(&self, deployed: &semver::Version) -> semver::Version {
        self.min_cli_version
            .as_ref()
            .map_or_else(|| deployed.clone(), |set| set.version.clone())
    }

    /// The operator's stored `min-cli-version set` (stow#1605), `None`
    /// until the first one.
    pub const fn min_cli_version_setting(&self) -> Option<&stow_types::api::MinCliVersionSetting> {
        self.min_cli_version.as_ref()
    }

    /// `GET /min-cli-version`'s body.
    pub fn min_cli_version_view(
        &self,
        deployed: &semver::Version,
    ) -> stow_types::api::MinCliVersion {
        stow_types::api::MinCliVersion {
            setting: self.min_cli_version.clone(),
            version: self.min_cli_version(deployed),
        }
    }

    /// Drop the stored min-cli-version setting — the budget drives'
    /// restore of the unset state the fixture seed wrote. No route
    /// reaches it: an operator `set` has no clear.
    pub fn restore_unset_min_cli_version(&mut self) {
        self.min_cli_version = None;
    }

    /// Effective DO SQL cost-budget config: the operator's runtime
    /// `cost-budget set` overlaid onto the deploy bindings.
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        reason = "monthly row allowances fit f64 exactly to 2^53"
    )]
    pub fn effective_cost_budget(
        &self,
        defaults: super::meter::CostBudgetConfig,
    ) -> super::meter::CostBudgetConfig {
        let Some(setting) = &self.cost_budget else {
            return defaults;
        };
        super::meter::CostBudgetConfig {
            multiplier: setting.multiplier,
            do_rows_read_monthly: setting
                .do_rows_read_monthly
                .map_or(defaults.do_rows_read_monthly, |v| v as f64),
            do_rows_written_monthly: setting
                .do_rows_written_monthly
                .map_or(defaults.do_rows_written_monthly, |v| v as f64),
        }
    }

    /// The operator's stored `cost-budget set`, `None` until the first one.
    pub const fn cost_budget_setting(&self) -> Option<&stow_types::api::CostBudgetSetting> {
        self.cost_budget.as_ref()
    }

    /// `GET /cost-budget`'s body.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "positive monthly allowances are whole-row counts well inside u64"
    )]
    pub fn cost_budget_view(
        &self,
        defaults: super::meter::CostBudgetConfig,
        now_ms: i64,
    ) -> stow_types::api::CostBudget {
        let effective = self.effective_cost_budget(defaults);
        let today = utc_day(now_ms);
        let (meter_day, today_rows_read, today_rows_written) = if self.meter.day == today {
            (
                self.meter.day.clone(),
                self.meter.rows_read,
                self.meter.rows_written,
            )
        } else {
            (today, 0, 0)
        };
        stow_types::api::CostBudget {
            setting: self.cost_budget.clone(),
            multiplier: effective.multiplier,
            do_rows_read_monthly: effective.do_rows_read_monthly.round() as u64,
            do_rows_written_monthly: effective.do_rows_written_monthly.round() as u64,
            daily_rows_read_budget: super::meter::daily_budget(
                effective.do_rows_read_monthly,
                effective.multiplier,
            ),
            daily_rows_written_budget: super::meter::daily_budget(
                effective.do_rows_written_monthly,
                effective.multiplier,
            ),
            meter_day,
            today_rows_read,
            today_rows_written,
        }
    }

    /// Drop the stored cost-budget setting — the budget drives' restore
    /// of the unset state the fixture seed wrote. No route reaches it:
    /// an operator `set` has no clear.
    pub fn restore_unset_cost_budget(&mut self) {
        self.cost_budget = None;
    }

    /// Drop the stored release-priority setting — the budget drives'
    /// restore of the unset state the fixture seed wrote. No route
    /// reaches it: an operator `set` has no clear.
    pub fn restore_unset_release_priority(&mut self) {
        self.release_priority = None;
    }

    /// Drop the stored dispatch-cap setting — the budget drives'
    /// restore of the unset state the fixture seed wrote, made the
    /// store's state by the snapshot the caller writes next. No route
    /// reaches it: an operator `set` has no clear.
    pub fn restore_unset_dispatch_cap(&mut self) {
        self.dispatch_cap = None;
    }

    /// `GET /dispatch-cap`'s body: the caps `settings` carries — the
    /// ones a claim under them reads — and the stored operator setting
    /// behind them, if any (stow#1039).
    pub fn dispatch_cap_view(
        &self,
        settings: &queue::SchedulerSettings,
    ) -> stow_types::api::DispatchCaps {
        let max_concurrent_jobs = match settings.dispatch {
            queue::Dispatch::Limited(limit) => limit.get(),
            queue::Dispatch::Paused => 0,
        };
        stow_types::api::DispatchCaps {
            setting: self.dispatch_cap.clone(),
            max_concurrent_jobs,
            max_concurrent_macos_jobs: settings.max_concurrent_macos_jobs,
        }
    }

    /// The operator's stored `dispatch-rate set` (stow#1568), `None`
    /// until the first one.
    pub const fn dispatch_rate(&self) -> Option<&stow_types::api::DispatchRateSetting> {
        self.dispatch_rate.as_ref()
    }

    /// Drop the stored dispatch-rate setting — the budget drives'
    /// restore of the unset state the fixture seed wrote, made the
    /// store's state by the snapshot the caller writes next. No route
    /// reaches it: a `set` lifts the bound by naming none.
    pub fn restore_unset_dispatch_rate(&mut self) {
        self.dispatch_rate = None;
    }

    /// `GET /dispatch-rate`'s body at `now`.
    pub fn dispatch_rate_view(&self, now: i64) -> stow_types::api::DispatchRate {
        stow_types::api::DispatchRate {
            setting: self.dispatch_rate.clone(),
            max_runs_per_minute: self.rate_limit(),
            started_last_minute: u32::try_from(self.live_claims(now).len()).unwrap_or(u32::MAX),
        }
    }

    /// The rate bound in force: runs per rolling minute, `None` when
    /// unbounded.
    fn rate_limit(&self) -> Option<u32> {
        self.dispatch_rate
            .as_ref()
            .and_then(|set| set.max_runs_per_minute)
    }

    /// Drop the claims that left the rate window at `now`.
    fn expire_claim_window(&mut self, now: i64) {
        while self
            .recent_claims
            .front()
            .is_some_and(|&at| at <= now - DISPATCH_RATE_WINDOW_MS)
        {
            self.recent_claims.pop_front();
        }
    }

    /// The claim instants inside the rate window at `now`, oldest
    /// first — [`Self::expire_claim_window`] without the mutation.
    fn live_claims(&self, now: i64) -> impl ExactSizeIterator<Item = i64> {
        let live_from = self
            .recent_claims
            .partition_point(|&at| at <= now - DISPATCH_RATE_WINDOW_MS);
        self.recent_claims.iter().skip(live_from).copied()
    }

    /// The claims the rate bound still allows at `now`; unbounded is
    /// `u32::MAX`.
    fn rate_free(&self, now: i64) -> u32 {
        self.rate_limit().map_or(u32::MAX, |limit| {
            limit.saturating_sub(u32::try_from(self.live_claims(now).len()).unwrap_or(u32::MAX))
        })
    }

    /// Coalescing horizon for interactive (`Lane::Human`) work when the
    /// dispatch-rate window is saturated: claims expiring within this span of
    /// the earliest expiring claim wake together in one alarm pass instead of
    /// waking once per token. Non-human bulk work coalesces across
    /// `settle_interval_ms(settings)` instead.
    const HUMAN_RATE_COALESCE_WINDOW_MS: i64 = 2_000;

    /// The instant the rate bound next allows a claim, when it stops
    /// one at `now` and a window expiry will free one: the instant the
    /// claim that leaves the window to open a place does, coalesced
    /// with any further claims expiring within `coalesce_window_ms`
    /// up to `batch_cap` tokens.
    /// `None` when the bound allows a claim now, or is `0` — nothing
    /// expires into a place.
    fn rate_release(&self, now: i64, batch_cap: u32, coalesce_window_ms: i64) -> Option<i64> {
        let limit = self.rate_limit().filter(|&limit| limit > 0)?;
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut live = self.live_claims(now);
        let over = live.len().checked_sub(limit)?;
        let first_at = live.nth(over)?;
        let horizon = first_at.saturating_add(coalesce_window_ms);
        let extra = usize::try_from(batch_cap.saturating_sub(1)).unwrap_or(usize::MAX);
        let mut wake_at = first_at;
        for at in live.take(extra) {
            if at <= horizon {
                wake_at = at;
            } else {
                break;
            }
        }
        Some(wake_at + DISPATCH_RATE_WINDOW_MS)
    }

    /// Dispatch slots free under `settings`: the cap minus in-flight,
    /// external `stow` occupancy, and live enterprise dev-CI occupancy, in
    /// total and for the macOS family. A cap below occupancy saturates at
    /// zero — nothing in flight is moved.
    pub fn free_slots(&self, settings: &queue::SchedulerSettings) -> (u32, u32) {
        let (enterprise_total, enterprise_macos) = self.enterprise_occupancy();
        self.free_slots_with_enterprise(settings, enterprise_total, enterprise_macos)
    }

    fn free_slots_with_enterprise(
        &self,
        settings: &queue::SchedulerSettings,
        enterprise_total: u32,
        enterprise_macos: u32,
    ) -> (u32, u32) {
        let (inflight, macos_inflight) = self.inflight();
        let total = match settings.dispatch {
            queue::Dispatch::Limited(limit) => limit.get(),
            queue::Dispatch::Paused => 0,
        }
        .saturating_sub(inflight)
        .saturating_sub(self.external_total())
        .saturating_sub(enterprise_total);
        let macos = settings
            .max_concurrent_macos_jobs
            .saturating_sub(macos_inflight)
            .saturating_sub(self.external_family(RunnerFamily::MacOs))
            .saturating_sub(enterprise_macos);
        (total, macos)
    }

    /// Apply a polled snapshot of active external enterprise GitHub-hosted jobs
    /// (stow#1819). Returns `true` when the update freed capacity or cleared a
    /// queued yield so the caller can re-arm the scheduler alarm.
    pub fn apply_enterprise_occupancy(
        &mut self,
        snapshot: &stow_types::api::EnterpriseOccupancySnapshot,
        now: i64,
    ) -> bool {
        let (prev_total, prev_macos) = self.enterprise_occupancy_at(now);
        let prev_queued = self.has_queued_enterprise_job_at(now);
        let active = snapshot.total > 0 || snapshot.macos > 0 || snapshot.has_queued;
        self.enterprise_occupancy = active.then_some(EnterpriseOccupancyState {
            total: snapshot.total,
            macos: snapshot.macos,
            has_queued: snapshot.has_queued,
            observed_at: now,
        });
        let freed_slots = snapshot.total < prev_total || snapshot.macos < prev_macos;
        let cleared_yield = prev_queued && !snapshot.has_queued;
        freed_slots || cleared_yield
    }

    /// Whether a polled enterprise occupancy snapshot is still within its TTL at `now`.
    const fn enterprise_occupancy_live(state: &EnterpriseOccupancyState, now: i64) -> bool {
        now.saturating_sub(state.observed_at) < stow_types::api::ENTERPRISE_OCCUPANCY_TTL_MS
    }

    /// Drop an expired enterprise occupancy snapshot.
    pub fn prune_enterprise_occupancy(&mut self, now: i64) {
        if self
            .enterprise_occupancy
            .as_ref()
            .is_some_and(|state| !Self::enterprise_occupancy_live(state, now))
        {
            self.enterprise_occupancy = None;
        }
    }

    /// Live external enterprise job occupancy: `(total, macos)`.
    #[must_use]
    pub const fn enterprise_occupancy(&self) -> (u32, u32) {
        match self.enterprise_occupancy {
            Some(state) => (state.total, state.macos),
            None => (0, 0),
        }
    }

    /// Live external enterprise job occupancy at `now`: `(total, macos)`.
    ///
    /// Mirrors [`Self::enterprise_occupancy`] after
    /// [`Self::prune_enterprise_occupancy`] without mutating `&self`, so
    /// [`Self::wake_plan`] agrees with [`Self::claim_scanned`] at any clock
    /// instant.
    fn enterprise_occupancy_at(&self, now: i64) -> (u32, u32) {
        self.enterprise_occupancy
            .filter(|state| Self::enterprise_occupancy_live(state, now))
            .map_or((0, 0), |state| (state.total, state.macos))
    }

    /// Whether the live external enterprise occupancy snapshot reports a queued job.
    #[must_use]
    pub const fn has_queued_enterprise_job(&self) -> bool {
        match self.enterprise_occupancy {
            Some(state) => state.has_queued,
            None => false,
        }
    }

    /// Whether the enterprise occupancy snapshot still live at `now` reports a queued job.
    fn has_queued_enterprise_job_at(&self, now: i64) -> bool {
        self.enterprise_occupancy
            .filter(|state| Self::enterprise_occupancy_live(state, now))
            .is_some_and(|state| state.has_queued)
    }

    /// TTL expiry of the live enterprise occupancy snapshot when it satisfies
    /// `predicate`, guaranteed strictly after `now` so a halted poller recovers
    /// automatically without spinning.
    fn enterprise_expiry(
        &self,
        now: i64,
        predicate: impl Fn(&EnterpriseOccupancyState) -> bool,
    ) -> Option<i64> {
        self.enterprise_occupancy
            .filter(|state| Self::enterprise_occupancy_live(state, now) && predicate(state))
            .map(|state| {
                state
                    .observed_at
                    .saturating_add(stow_types::api::ENTERPRISE_OCCUPANCY_TTL_MS)
                    .max(now.saturating_add(1))
            })
    }

    /// Return a completed, unpublished node to the queue as never
    /// claimed - the budget fixture's re-arm of a run its lanes resolved.
    /// Reports whether the node was completed.
    pub fn reopen_completed(&mut self, task_id: &str) -> bool {
        let Some(ix) = self.node_ix(task_id) else {
            return false;
        };
        if self.node(ix).status != Status::Completed {
            return false;
        }
        self.reset_completion(ix, 0);
        self.refresh_ready(ix);
        true
    }

    fn reset_completion(&mut self, ix: u32, attempt: u8) {
        self.set_status(ix, Status::Pending);
        self.edit_extra(ix, |extra| {
            *extra = Extra {
                dispatch_attempts: extra.dispatch_attempts,
                attempt,
                ..Extra::default()
            };
        });
    }

    /// The earliest expiry among currently in-flight leases, clamped to
    /// `now` so an already-expired lease wakes immediately.
    fn earliest_inflight_expiry(&self, now: i64, stale: i64) -> Option<i64> {
        self.inflight
            .iter()
            .map(|&ix| (self.lease_since_of(ix) + stale).max(now))
            .min()
    }

    /// The earliest instant `ix` may dispatch given its age gate, `not_before`,
    /// and any active dispatch-rate release window (fast 2 s coalescing for
    /// `Lane::Human`, batch-settlement coalescing for non-human bulk lanes).
    fn node_eligible_at(
        &self,
        ix: u32,
        not_before: i64,
        min_age: i64,
        human_rate_wake: Option<i64>,
        bulk_rate_wake: Option<i64>,
    ) -> i64 {
        let (age_gate, rate_wake) = if self.node(ix).flags.lane() == Lane::Human {
            (0, human_rate_wake)
        } else {
            (min_age, bulk_rate_wake)
        };
        (self.state(ix).first_requested + age_gate)
            .max(not_before)
            .max(rate_wake.unwrap_or(i64::MIN))
    }

    /// Fold `ready` / `ready_macos` and `deferred` / `deferred_macos` into the
    /// wake plan. Returns `true` if any dispatchable node is already eligible
    /// at `now` (short-circuiting to `AlarmPlan::At(now)`).
    #[allow(clippy::too_many_arguments)]
    fn fold_dispatchable_wake(
        &self,
        now: i64,
        min_age: i64,
        human_rate_wake: Option<i64>,
        bulk_rate_wake: Option<i64>,
        macos_free: u32,
        yielding_bulk: bool,
        wake: &mut Option<i64>,
        bulk_wake: &mut Option<i64>,
    ) -> bool {
        let macos_queue = (macos_free > 0).then_some(&self.ready_macos);
        for (&(operand, _profile), class) in self
            .ready
            .iter()
            .chain(macos_queue.into_iter().flat_map(BTreeMap::iter))
        {
            let yielded = yielding_bulk && operand < queue::MISS_PRIORITY;
            for &(_, ix) in class {
                let eligible_at = self.node_eligible_at(
                    ix,
                    self.not_before_of(ix),
                    min_age,
                    human_rate_wake,
                    bulk_rate_wake,
                );
                if yielded {
                    if bulk_wake.is_none_or(|w| eligible_at < w) {
                        *bulk_wake = Some(eligible_at);
                    }
                    continue;
                }
                if !yielding_bulk && wake.is_some_and(|w| self.state(ix).first_requested >= w) {
                    break;
                }
                if eligible_at <= now {
                    return true;
                }
                if wake.is_none_or(|w| eligible_at < w) {
                    *wake = Some(eligible_at);
                }
            }
        }
        let macos_deferred = (macos_free > 0).then_some(&self.deferred_macos);
        for deferred in std::iter::once(&self.deferred).chain(macos_deferred) {
            for &(not_before, ix) in deferred {
                if !yielding_bulk && wake.is_some_and(|w| not_before >= w) {
                    break;
                }
                let (operand, _profile) = self.ready_class_of(ix);
                let eligible_at =
                    self.node_eligible_at(ix, not_before, min_age, human_rate_wake, bulk_rate_wake);
                if yielding_bulk && operand < queue::MISS_PRIORITY {
                    if bulk_wake.is_none_or(|w| eligible_at < w) {
                        *bulk_wake = Some(eligible_at);
                    }
                    continue;
                }
                if eligible_at <= now {
                    return true;
                }
                if wake.is_none_or(|w| eligible_at < w) {
                    *wake = Some(eligible_at);
                }
            }
        }
        false
    }

    /// Whether any human request is waiting for its `resolve-request.yml` run
    /// (`accepted` or `resolving`).
    #[must_use]
    pub fn has_active_requests(&self) -> bool {
        self.requests
            .values()
            .any(|req| req.state == "accepted" || req.state == "resolving")
    }

    /// Snapshot of active human requests `(request_id, attempt, state, dispatched_at)`
    /// for alarm reconciliation of `resolve-request.yml` runs (stow#1819).
    #[must_use]
    pub fn active_requests(&self) -> Vec<(String, u32, String, i64)> {
        self.requests
            .iter()
            .filter(|(_, req)| req.state == "accepted" || req.state == "resolving")
            .map(|(id, req)| {
                (
                    id.clone(),
                    req.attempt,
                    req.state.clone(),
                    req.dispatched_at,
                )
            })
            .collect()
    }

    /// The batch-settlement interval in milliseconds while in-flight builds or
    /// active human requests exist (at least 1 s).
    const fn settle_interval_ms(settings: &queue::SchedulerSettings) -> i64 {
        let secs = if settings.batch_settle_interval_secs == 0 {
            1
        } else {
            settings.batch_settle_interval_secs
        };
        (secs as i64) * 1_000
    }

    /// Earliest dispatch/start instant across currently in-flight builds and
    /// active human requests, combined with `reconcile_attempted_at`.
    ///
    /// Anchoring the first batch-settlement poll against
    /// `reconcile_attempted_at.max(earliest_active_started_at)` prevents a
    /// scheduler waking from idle (with an old `reconcile_attempted_at`) from
    /// firing an immediate extra poll 0 ms after claiming a fresh build or
    /// admitting a fresh human request.
    fn settle_anchor(&self) -> Option<i64> {
        let inflight_min = self
            .inflight
            .iter()
            .map(|&ix| self.lease_since_of(ix))
            .min();
        let request_min = self
            .requests
            .values()
            .filter(|req| req.state == "accepted" || req.state == "resolving")
            .map(|req| req.dispatched_at.saturating_mul(1_000))
            .min();
        let earliest = match (inflight_min, request_min) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }?;
        Some(self.reconcile_attempted_at.max(earliest))
    }

    /// Next scheduled batch-settlement instant while in-flight builds or active
    /// human requests exist, guaranteed strictly after `now` once
    /// `!reconcile_due`.
    fn next_settle_wake(&self, now: i64, settings: &queue::SchedulerSettings) -> Option<i64> {
        let anchor = self.settle_anchor()?;
        let interval = Self::settle_interval_ms(settings);
        Some(anchor.saturating_add(interval).max(now.saturating_add(1)))
    }

    /// Compute `(human_rate_wake, bulk_rate_wake)` for a saturated
    /// dispatch-rate window: `Lane::Human` keeps a fast 2 s coalescing
    /// horizon, while non-human bulk lanes coalesce across
    /// `STOW_BATCH_SETTLE_INTERVAL_SECS` and align with `next_settle_wake`
    /// while builds are in flight.
    fn rate_wakes(
        &self,
        now: i64,
        settings: &queue::SchedulerSettings,
        free: u32,
        settle_at: Option<i64>,
    ) -> (Option<i64>, Option<i64>) {
        let settle_ms = Self::settle_interval_ms(settings);
        let batch_cap = free.min(self.ready_count()).max(1);
        let human_batch_cap = free
            .min(u32::try_from(self.human_pending.len()).unwrap_or(u32::MAX))
            .max(1);
        let human_rate_wake =
            self.rate_release(now, human_batch_cap, Self::HUMAN_RATE_COALESCE_WINDOW_MS);
        let bulk_rate_wake = self.rate_release(now, batch_cap, settle_ms).map(|at| {
            if !self.inflight.is_empty()
                && let Some(settle) = settle_at
                && settle <= now.saturating_add(settle_ms)
            {
                at.max(settle)
            } else {
                at
            }
        });
        (human_rate_wake, bulk_rate_wake)
    }

    /// The head to examine on the next pass. A restored graph has the
    /// tally but no cached judgement, so its first pass checks the head.
    pub(super) fn admission_lane(
        &self,
        settings: &queue::SchedulerSettings,
    ) -> Option<super::backlog::Lane> {
        let lane = self.backlog.first_lane()?;
        if let Some(blocked) = self.backlog_blocked
            && blocked.lane == lane
            && Room::of(self).take(settings, blocked.growth).is_err()
        {
            return None;
        }
        Some(lane)
    }

    /// The wake the graph plans: the earliest instant an alarm can make
    /// progress, or a delete when nothing can. Pending work counts only
    /// while a slot is free for it and it clears the floor, its
    /// dependencies and its age gate; in-flight builds and active human
    /// requests wake on the batch-settlement interval (including while frozen,
    /// so already-dispatched runs settle cleanly and residency releases once
    /// drained).
    pub fn wake_plan(&self, now: i64, settings: &queue::SchedulerSettings) -> queue::AlarmPlan {
        // Admission precedes dispatch even during CI backoff or a freeze.
        // A byte-bounded pass may leave another head and no ready jobs.
        if !self.backlog_admission_failed && self.admission_lane(settings).is_some() {
            return queue::AlarmPlan::At(now);
        }
        self.dispatch_wake_plan(now, settings)
    }

    fn dispatch_wake_plan(
        &self,
        now: i64,
        settings: &queue::SchedulerSettings,
    ) -> queue::AlarmPlan {
        let stale = i64::from(settings.stale_dispatch_minutes) * 60_000;
        let has_live = !self.inflight.is_empty() || self.has_active_requests();
        if self.ci_not_before > now {
            if !self.ready.is_empty() || !self.ready_macos.is_empty() || has_live {
                return queue::AlarmPlan::At(self.ci_not_before);
            }
            return self
                .earliest_deferred_ms()
                .map_or(queue::AlarmPlan::Delete, |at| {
                    queue::AlarmPlan::At(self.ci_not_before.max(at))
                });
        }
        if self.freeze.is_some() {
            if !has_live {
                return queue::AlarmPlan::Delete;
            }
            if self.reconcile_due(now, settings) {
                return queue::AlarmPlan::At(now);
            }
            let mut wake = self.next_settle_wake(now, settings);
            if let Some(expiry) = self.earliest_inflight_expiry(now, stale)
                && wake.is_none_or(|w| expiry < w)
            {
                wake = Some(expiry);
            }
            return wake.map_or(queue::AlarmPlan::Delete, queue::AlarmPlan::At);
        }
        // A due run-listing / batch-settlement pass is timer work of its own.
        if self.reconcile_due(now, settings) {
            return queue::AlarmPlan::At(now);
        }
        let min_age = i64::from(settings.dispatch_min_age_minutes) * 60_000;
        let (enterprise_total, enterprise_macos) = self.enterprise_occupancy_at(now);
        let (free, macos_free) =
            self.free_slots_with_enterprise(settings, enterprise_total, enterprise_macos);
        let yielding_bulk = self.has_queued_enterprise_job_at(now);
        let settle_at = self.next_settle_wake(now, settings);
        let rate_free = self.rate_free(now);
        let (human_rate_wake, bulk_rate_wake) = self.rate_wakes(now, settings, free, settle_at);
        let enterprise_rate_wake = if self.human_pending.is_empty() {
            bulk_rate_wake
        } else {
            human_rate_wake
        };
        let mut wake: Option<i64> = None;
        let record_wake = |wake: &mut Option<i64>, at: i64| {
            if wake.is_none_or(|w| at < w) {
                *wake = Some(at);
            }
        };
        if rate_free > 0 || human_rate_wake.is_some() || bulk_rate_wake.is_some() {
            let mut bulk_wake: Option<i64> = None;
            if free > 0
                && self.fold_dispatchable_wake(
                    now,
                    min_age,
                    human_rate_wake,
                    bulk_rate_wake,
                    macos_free,
                    yielding_bulk,
                    &mut wake,
                    &mut bulk_wake,
                )
            {
                return queue::AlarmPlan::At(now);
            }
            if let Some(bulk_eligible_at) = bulk_wake
                && let Some(expiry) = self.enterprise_expiry(now, |state| state.has_queued)
            {
                record_wake(&mut wake, expiry.max(bulk_eligible_at));
            }
            if !matches!(settings.dispatch, queue::Dispatch::Paused) {
                if free == 0
                    && enterprise_total > 0
                    && self.has_ready()
                    && let Some(expiry) = self.enterprise_expiry(now, |_| true)
                {
                    record_wake(
                        &mut wake,
                        expiry.max(enterprise_rate_wake.unwrap_or(i64::MIN)),
                    );
                } else if free > 0
                    && macos_free == 0
                    && enterprise_macos > 0
                    && (!self.ready_macos.is_empty() || !self.deferred_macos.is_empty())
                    && let Some(expiry) = self.enterprise_expiry(now, |state| state.macos > 0)
                {
                    record_wake(
                        &mut wake,
                        expiry.max(enterprise_rate_wake.unwrap_or(i64::MIN)),
                    );
                }
            }
        }
        if let Some(settle_at) = settle_at {
            record_wake(&mut wake, settle_at);
        }
        if let Some(expiry) = self.earliest_inflight_expiry(now, stale) {
            record_wake(&mut wake, expiry);
        }
        wake.map_or(queue::AlarmPlan::Delete, queue::AlarmPlan::At)
    }

    /// The recent freeze transitions, newest first.
    pub fn freeze_transitions(&self) -> Vec<stow_types::api::DispatchFreezeTransition> {
        self.freeze_history.iter().rev().cloned().collect()
    }

    /// The freeze record while engaged.
    pub const fn freeze(&self) -> Option<&stow_types::api::DispatchFreezeRecord> {
        self.freeze.as_ref()
    }

    /// Epoch milliseconds of the most recent `Cleared` freeze transition,
    /// if any — outcomes finishing before an operator clear were already
    /// acknowledged and do not re-trip the freshly lifted breaker.
    pub(super) fn last_freeze_cleared_ms(&self) -> Option<i64> {
        let cleared = self
            .freeze_history
            .iter()
            .rev()
            .find(|t| t.event == stow_types::api::FreezeTransitionEvent::Cleared)?;
        let parsed = time::OffsetDateTime::parse(
            &cleared.at,
            &time::format_description::well_known::Rfc3339,
        )
        .ok()?;
        i64::try_from(parsed.unix_timestamp_nanos().div_euclid(1_000_000)).ok()
    }

    /// Stamp the admission floor (`min_dispatch_value`, a deploy
    /// binding — never persisted) and re-evaluate eligibility when it
    /// moved.
    pub fn set_floor(&mut self, floor: i64) {
        if self.floor == floor {
            return;
        }
        self.floor = floor;
        for ix in 0..u32::try_from(self.nodes.len()).expect("node indexes fit u32") {
            self.refresh_ready(ix);
        }
    }

    /// Whether a task id names a node the graph holds.
    pub fn has_task(&self, task_id: &str) -> bool {
        self.node_ix(task_id).is_some()
    }

    /// The graph's held sizes: `(nodes, edges, published)` — live
    /// nodes, their dependency edges, and published task ids.
    pub fn sizes(&self) -> (u64, u64, u64) {
        let live = self.nodes.len() - self.counts[Status::Free.index()] as usize;
        (live as u64, self.edges.len() as u64, self.published_ids)
    }

    /// The miss lane's pending depth, which `STOW_MAX_QUEUE_PENDING`
    /// gates: work other lanes queued is not the miss lane's to bound.
    pub const fn miss_pending_depth(&self) -> u32 {
        self.pending_miss
    }

    /// External occupancy by runner family (stow#877).
    pub fn external_family(&self, family: RunnerFamily) -> u32 {
        u32::try_from(
            self.external_runs
                .values()
                .filter(|&&bit| bit & (1u8 << (family as u8)) != 0)
                .count(),
        )
        .unwrap_or(u32::MAX)
    }

    /// Unbound claims reserve a whole slot each until GitHub confirms
    /// which tasks actually share a runner.
    pub fn inflight(&self) -> (u32, u32) {
        let mut seen = HashSet::new();
        let mut total = 0;
        let mut macos = 0;
        for &ix in &self.inflight {
            let run = self.run_id_of(ix);
            if run != 0 && !seen.insert(run) {
                continue;
            }
            total += 1;
            if self.targets[usize::from(self.node(ix).target)].family == Some(RunnerFamily::MacOs) {
                macos += 1;
            }
        }
        (total, macos)
    }

    /// `status` reconciles the delivery-tracked external set at most
    /// once per [`stow_types::api::STATUS_RECONCILE_MS`] — ≤2 listing
    /// calls each, ≤12 calls/hour while the queue has work (stow#877).
    pub(super) const STATUS_RECONCILE_MS: i64 = stow_types::api::STATUS_RECONCILE_MS;

    /// Whether the run listing / batch settlement is due:
    /// - While builds are in flight or human requests are active, every
    ///   `batch_settle_interval_secs` (default 30 s; stow#1819), including
    ///   while frozen so already-dispatched runs settle cleanly.
    /// - Otherwise, once per [`Self::STATUS_RECONCILE_MS`] while ready work
    ///   can be claimed (not frozen and not paused).
    ///
    /// An idle or drained-and-frozen/paused scheduler never asks.
    pub fn reconcile_due(&self, now: i64, settings: &queue::SchedulerSettings) -> bool {
        if self.ci_not_before > now {
            return false;
        }
        if let Some(anchor) = self.settle_anchor() {
            return self.settlement_after.is_some()
                || now - anchor >= Self::settle_interval_ms(settings);
        }
        self.freeze.is_none()
            && !matches!(settings.dispatch, queue::Dispatch::Paused)
            && self.has_ready()
            && now - self.reconcile_attempted_at >= Self::STATUS_RECONCILE_MS
    }

    /// Whether the object should stay resident (stow#1574): while work
    /// has an unexpired in-flight lease or active human request, the
    /// batch-settlement alarm keeps calling it; while ready work can be
    /// claimed, the alarm claims it. An idle or drained-and-frozen/paused
    /// scheduler hibernates.
    pub fn needs_residency(&self, settings: &queue::SchedulerSettings, now: i64) -> bool {
        let stale = i64::from(settings.stale_dispatch_minutes) * 60_000;
        let live_inflight = self
            .inflight
            .iter()
            .any(|&ix| self.lease_since_of(ix) + stale > now);
        live_inflight
            || self.has_active_requests()
            || (self.has_ready()
                && self.freeze.is_none()
                && !matches!(settings.dispatch, queue::Dispatch::Paused))
    }

    /// Continue a paged reconciliation in the next alarm invocation.
    pub const fn continue_settlement(&mut self, generation: u64) {
        self.settlement_after = Some(generation);
    }

    /// Whether CI requests must wait for a rate-limit recovery.
    pub const fn ci_waiting(&self, now: i64) -> bool {
        self.ci_not_before > now
    }

    /// A listing attempt that failed: the next one waits the interval
    /// like a successful one, and the delivery-tracked state stands.
    pub const fn reconcile_failed(&mut self, now: i64) {
        self.settlement_after = None;
        self.reconcile_attempted_at = now;
    }

    /// Stamp when a batch-settlement or dispatch pass finished so
    /// `STOW_BATCH_SETTLE_INTERVAL_SECS` enforces real sleep after GHCR
    /// verification and `workflow_dispatch` fan-out complete rather than
    /// re-firing with 0 ms sleep when a pass spans the interval.
    pub const fn mark_reconcile_finished(&mut self, now: i64) {
        if now > self.reconcile_attempted_at {
            self.reconcile_attempted_at = now;
        }
    }

    /// External occupancy (runs the scheduler did not dispatch).
    pub fn external_total(&self) -> u32 {
        u32::try_from(self.external_runs.len()).unwrap_or(u32::MAX)
    }

    /// Heap bytes the arenas, tables and edge arrays hold — the
    /// layout's measured size, apart from the side states.
    #[cfg(test)]
    pub(crate) fn heap_bytes(&self) -> usize {
        self.intern.heap_bytes()
            + self.profiles.bytes()
            + self.priorities.heap_bytes()
            + self.ids.heap_bytes()
            + self.idents.heap_bytes()
            + self.nodes.capacity() * size_of::<Node>()
            + self.states.capacity() * size_of::<State>()
            + self.free_states.heap_bytes()
            + self.demand.heap_bytes()
            + self.edges.heap_bytes()
            + self.published.heap_bytes()
            + (self.ready.len() + self.ready_macos.len())
                * (size_of::<i64>() + size_of::<BTreeSet<(i64, u32)>>())
            + (self.ready_sets().map(BTreeSet::len).sum::<usize>()
                + self.deferred.len()
                + self.deferred_macos.len())
                * (size_of::<(i64, u32)>() + 32)
    }
}

impl Graph {
    /// A `Freeze` event: set or clear the record and log the transition.
    fn apply_freeze(
        &mut self,
        record: Option<&stow_types::api::DispatchFreezeRecord>,
        at: &str,
        trigger: &stow_types::api::DispatchFreezeTrigger,
    ) {
        self.freeze = record.cloned();
        self.freeze_history
            .push_back(stow_types::api::DispatchFreezeTransition {
                at: at.to_owned(),
                event: if record.is_some() {
                    stow_types::api::FreezeTransitionEvent::Engaged
                } else {
                    stow_types::api::FreezeTransitionEvent::Cleared
                },
                trigger: Some(trigger.clone()),
            });
        while self.freeze_history.len() > FREEZE_HISTORY {
            self.freeze_history.pop_front();
        }
    }

    /// Count `bytes` appended to (or replayed from) the log since the
    /// last snapshot, and lift the meter's covered `seq`: the append's
    /// cost is already in the operation's unsettled counts, so a
    /// checkpoint folding those in covers this row too.
    pub const fn log_appended(&mut self, bytes: u64, seq: i64) {
        self.log_bytes_since_snapshot += bytes;
        if seq > self.meter.seq {
            self.meter.seq = seq;
        }
    }

    /// Whether the log tail a wake would replay has crossed a snapshot
    /// threshold, events or bytes - whichever comes first.
    #[must_use]
    pub const fn snapshot_due(&self) -> bool {
        self.log_since_snapshot > super::store::SNAPSHOT_EVENT_THRESHOLD
            || self.log_bytes_since_snapshot > super::store::SNAPSHOT_BYTE_THRESHOLD
    }

    /// Apply one decoded log event — the replay half of wake. The
    /// submit reassembly buffer lives in `store.rs`; this handles the
    /// one-row-per-event kinds.
    fn apply_finished_event(&mut self, event: &SchedulerEvent, now: i64) {
        if let SchedulerEvent::RunFinished {
            run_id,
            task_id,
            success,
            source_failure,
            cancelled,
            error,
            generation,
        } = event
        {
            self.last_run_update_ms = Some(now);
            if let Ok(run_id) = run_id.parse::<u64>() {
                self.run_finished(
                    task_id,
                    RunCompletion {
                        run_id,
                        success: *success,
                        cancelled: *cancelled,
                        source_failure: source_failure.clone(),
                        error: error.clone(),
                        generation: *generation,
                    },
                    now,
                );
            }
        }
    }

    /// The published rows applying `event` reads, added to `needs`: a
    /// slice report's, by [`Self::slice_report_needs`]; no other event
    /// reads one. The live path and the replay both ask this, then read
    /// the rows, then apply.
    pub fn event_needs(&self, event: &SchedulerEvent, needs: &mut PublishedNeeds) {
        if let report @ SchedulerEvent::SliceReport { .. } = event {
            self.slice_report_needs(&SliceReportPart::of(report), needs);
        }
    }

    /// Apply a `SliceReport` event; `base` holds the rows
    /// [`Self::event_needs`] named. Returns the edge flips.
    ///
    /// # Errors
    /// `QueueError::Invariant` when `base` lacks a row the report reads.
    ///
    /// # Panics
    /// On any other event kind.
    pub fn apply_slice_report_event(
        &mut self,
        event: &SchedulerEvent,
        base: &mut impl PublishedSource,
    ) -> Result<u32, QueueError> {
        self.log_since_snapshot += 1;
        self.apply_slice_report_part_with(&SliceReportPart::of(event), base)
    }

    /// Apply any logged event except a `Submit` (the replay reassembles
    /// and merges it): the one apply the live path and the replay share.
    /// `base` holds the rows [`Self::event_needs`] named for it.
    ///
    /// # Errors
    /// `QueueError::Invariant` when `base` lacks a row the event reads.
    pub fn apply_logged(
        &mut self,
        event: &SchedulerEvent,
        now: i64,
        base: &mut impl PublishedSource,
    ) -> Result<(), QueueError> {
        if matches!(event, SchedulerEvent::SliceReport { .. }) {
            self.apply_slice_report_event(event, base)?;
        } else if let SchedulerEvent::ScriptSplit { original, .. }
        | SchedulerEvent::ScriptInputsRetired { original, .. }
        | SchedulerEvent::ScriptPublished { original, .. } = event
        {
            self.log_since_snapshot += 1;
            self.split_script(original)?;
        } else if let SchedulerEvent::ScriptHandoff {
            original,
            replacement,
        } = event
        {
            self.log_since_snapshot += 1;
            self.handoff_script(original, replacement)?;
        } else {
            self.apply(event, now);
        }
        Ok(())
    }

    /// The floor reads the weighted value, so a moved release
    /// multiplier re-evaluates every node's admission.
    fn refresh_floor_admission(&mut self) {
        if self.floor > 0 {
            for ix in 0..u32::try_from(self.nodes.len()).expect("node indexes fit u32") {
                self.refresh_ready(ix);
            }
        }
    }

    /// Apply any event that reads no published row, which is every kind
    /// but `Submit` (the replay reassembles and merges it) and
    /// `SliceReport` ([`Self::apply_slice_report_event`]).
    ///
    /// # Panics
    /// On a `SliceReport`.
    pub fn apply(&mut self, event: &SchedulerEvent, now: i64) {
        self.log_since_snapshot += 1;
        match event {
            SchedulerEvent::SliceReport { .. } => {
                unreachable!("a slice report applies through apply_slice_report_event")
            }
            SchedulerEvent::LeasesExpired {
                generations,
                refusals,
                claims,
            } => {
                self.expire_leases(generations, now);
                self.apply_closure_refusals(refusals, now);
                self.apply_claims(claims, now);
            }
            SchedulerEvent::Claims { claims } => self.apply_claims(claims, now),
            SchedulerEvent::ClosuresRefused { refusals } => {
                self.apply_closure_refusals(refusals, now);
            }
            SchedulerEvent::ClaimsRefused { claims } => {
                for claim in claims {
                    self.return_refused_claim(claim, now);
                }
            }
            SchedulerEvent::Bindings { bindings } => self.apply_dispatch(bindings, &[], now),
            SchedulerEvent::DispatchFailed { bindings, failures } => {
                self.apply_dispatch(bindings, failures, now);
            }
            SchedulerEvent::RunUpdate => {
                self.last_run_update_ms = Some(now);
            }
            SchedulerEvent::ExternalRunStarted { run_id, family } => {
                self.last_run_update_ms = Some(now);
                if let Ok(run_id) = run_id.parse::<u64>() {
                    self.external_runs.insert(run_id, 1u8 << (*family as u8));
                }
            }
            SchedulerEvent::RunFinished { .. } => self.apply_finished_event(event, now),
            // `Submit` parts are reassembled by the replay loop in
            // `store.rs` before this is reached.
            SchedulerEvent::StoreReset | SchedulerEvent::Submit { .. } => {}
            SchedulerEvent::ScriptHandoff { .. }
            | SchedulerEvent::ScriptSplit { .. }
            | SchedulerEvent::ScriptInputsRetired { .. }
            | SchedulerEvent::ScriptPublished { .. } => {
                unreachable!("script handoff requires checked replay")
            }
            SchedulerEvent::Mutate { op, task_ids } => {
                self.mutate(*op, task_ids, now);
            }
            SchedulerEvent::SubmitIds { entries } => {
                self.submit_by_ids(entries);
            }
            SchedulerEvent::Demand {
                batch_id,
                input_hash,
                entries,
            } => {
                self.fold_demand(
                    &entries
                        .iter()
                        .map(|entry| (entry.task_id.clone(), entry.delta))
                        .collect::<Vec<_>>(),
                );
                self.touch_batch(batch_id);
                self.demand_batches.insert(
                    batch_id.clone(),
                    (
                        input_hash.clone(),
                        i64::try_from(entries.len()).unwrap_or(i64::MAX),
                    ),
                );
            }
            SchedulerEvent::CiRateLimited { until } => {
                self.ci_not_before = self.ci_not_before.max(*until);
            }
            SchedulerEvent::DispatchCap { setting } => {
                self.dispatch_cap = Some((**setting).clone());
            }
            SchedulerEvent::DispatchRate { setting } => {
                self.dispatch_rate = Some((**setting).clone());
            }
            SchedulerEvent::MinCliVersion { setting } => {
                self.min_cli_version = Some((**setting).clone());
            }
            SchedulerEvent::CostBudget { setting } => {
                self.cost_budget = Some((**setting).clone());
            }
            SchedulerEvent::ReleasePriority { setting } => {
                self.release_priority = Some((**setting).clone());
                self.refresh_floor_admission();
            }
            SchedulerEvent::Freeze {
                record,
                at,
                trigger,
            } => self.apply_freeze(record.as_deref(), at, trigger),

            // `Request` lifecycle events land with the request-lane
            // cutover (stage 7).
            SchedulerEvent::Request { request_id, kind } => {
                self.apply_request_event(request_id, kind, now);
            }
            SchedulerEvent::Feed { hour, kind } => self.apply_feed_event(hour, kind),
        }
    }
}

impl Graph {
    /// One request-lane lifecycle step (stow#878 stage 7). Attempt
    /// fencing replays cleanly: a superseded attempt's `RunUpdated` or
    /// `Outcome` lands on the live record's attempt check and drops.
    fn apply_request_event(
        &mut self,
        request_id: &str,
        kind: &stow_types::api::RequestEvent,
        now: i64,
    ) {
        use stow_types::api::{RequestEvent, RequestRunAction};
        // A `RunUpdated` request event is the `workflow_run` webhook's
        // resolve-run delivery — it stamps the health check's
        // last-delivery instant like a build run's own events do.
        if matches!(kind, RequestEvent::RunUpdated { .. }) {
            self.last_run_update_ms = Some(now);
        }
        self.touch_request(request_id);
        match kind {
            RequestEvent::Admitted {
                admission,
                attempt,
                dispatched_at,
            } => {
                self.requests.insert(
                    request_id.to_owned(),
                    RequestRecord {
                        admission: admission.clone(),
                        attempt: *attempt,
                        dispatched_at: *dispatched_at,
                        state: "accepted".to_owned(),
                        run_id: None,
                        run_url: None,
                        outcome_json: None,
                        error: None,
                    },
                );
            }
            RequestEvent::RunUpdated { update } => {
                if let Some(record) = self.requests.get_mut(request_id)
                    && update.attempt == record.attempt
                {
                    match update.action {
                        RequestRunAction::InProgress if record.state == "accepted" => {
                            "resolving".clone_into(&mut record.state);
                            record.run_id.clone_from(&update.run_id);
                            record.run_url.clone_from(&update.run_url);
                        }
                        RequestRunAction::Completed
                            if matches!(record.state.as_str(), "accepted" | "resolving") =>
                        {
                            "failed".clone_into(&mut record.state);
                            record.error = Some(match update.conclusion.as_deref() {
                                Some("success") => {
                                    "resolve run completed without an outcome report".to_owned()
                                }
                                conclusion => format!(
                                    "resolve run finished `{conclusion:?}`{}",
                                    update
                                        .run_url
                                        .as_deref()
                                        .map_or_default(|url| format!(" ({url})"))
                                ),
                            });
                        }
                        _ => {}
                    }
                }
            }
            RequestEvent::Outcome {
                attempt,
                state,
                outcome_json,
                error,
            } => {
                if let Some(record) = self.requests.get_mut(request_id)
                    && *attempt == record.attempt
                {
                    record.state.clone_from(state);
                    record.outcome_json.clone_from(outcome_json);
                    record.error.clone_from(error);
                }
            }
        }
    }

    /// The feed hour's lifecycle — the `demand_feed_hours` /
    /// `demand_feed_pages` rows' machine (stow#878 stage 7).
    fn apply_feed_event(&mut self, hour: &str, kind: &stow_types::api::FeedEvent) {
        use stow_types::api::FeedEvent as K;
        match kind {
            K::Begin { generation } => {
                self.touch_feed(hour);
                let session = self
                    .feed_sessions
                    .entry(hour.to_owned())
                    .or_insert_with(|| FeedSession {
                        generation: 0,
                        state: "staging".to_owned(),
                        staged_pages: 0,
                        staged_entries: 0,
                        applied_pages: 0,
                        page_count: 0,
                        entry_count: 0,
                        staged: Vec::new(),
                        page_hashes: Vec::new(),
                        chain_hashes: Vec::new(),
                    });
                session.generation = *generation;
                "staging".clone_into(&mut session.state);
                session.staged_pages = 0;
                session.staged_entries = 0;
                session.applied_pages = 0;
                session.page_count = 0;
                session.entry_count = 0;
                session.staged.clear();
                session.page_hashes.clear();
                session.chain_hashes.clear();
            }
            K::Page {
                page_no, entries, ..
            } => {
                if let Some(session) = self.feed_sessions.get_mut(hour)
                    && session.state == "staging"
                    && *page_no == session.staged_pages
                {
                    self.dirty.feed.insert(snapshot::feed_bucket(hour));
                    let payload =
                        stow_types::api::demand_feed_page_payload(entries).unwrap_or_default();
                    let page_hash = blake3::hash(payload.as_bytes());
                    let chain_hash = if *page_no == 0 {
                        page_hash
                    } else {
                        let previous = session
                            .chain_hashes
                            .last()
                            .and_then(|hex| blake3::Hash::from_hex(hex).ok())
                            .expect("chain hash under page_no>0 fence");
                        stow_types::api::demand_feed_chain(&previous, &page_hash)
                    };
                    session.page_hashes.push(page_hash.to_hex().to_string());
                    session.chain_hashes.push(chain_hash.to_hex().to_string());
                    session.staged_pages += 1;
                    session.staged_entries +=
                        u32::try_from(entries.len()).expect("a page holds at most 256 entries");
                    session.staged.push(entries.clone());
                }
            }
            K::Complete { .. } => {
                if let Some(session) = self.feed_sessions.get_mut(hour)
                    && session.state == "staging"
                {
                    "complete".clone_into(&mut session.state);
                    session.page_count = session.staged_pages;
                    session.entry_count = i64::from(session.staged_entries);
                }
            }
            K::ApplyPage { page_no } => {
                if let Some(session) = self.feed_sessions.get_mut(hour)
                    && session.state == "complete"
                    && *page_no == session.applied_pages
                {
                    session.applied_pages += 1;
                }
            }
            K::Deliver { .. } => {
                if let Some(session) = self.feed_sessions.get_mut(hour)
                    && session.state == "complete"
                    && session.applied_pages == session.page_count
                {
                    self.dirty.feed.insert(snapshot::feed_bucket(hour));
                    "delivered".clone_into(&mut session.state);
                    session.staged.clear();
                    session.page_hashes.clear();
                    session.chain_hashes.clear();
                    self.feed_watermark = Some(hour.to_owned());
                }
            }
            K::Expire => {
                if self.feed_sessions.remove(hour).is_some() {
                    self.touch_feed(hour);
                }
            }
        }
    }
}

/// `YYYY-MM-DD HH:MM:SS` UTC for a unix-ms instant — the text form the
/// listing's timestamps carry.
fn format_utc(ms: i64) -> String {
    let at = time::OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000))
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// The operator listing's row bound — an unbounded scan of a hot
/// graph would stall the object's single thread.
const ADMIN_LIST_LIMIT: u32 = 500;

/// The graph's answer for a request's root ids; see
/// [`Graph::probe_roots`].
#[derive(Debug, Default, Clone)]
pub struct RootProbe {
    /// Queue status of the roots the graph holds.
    pub statuses: BTreeMap<String, stow_types::api::RequestStatus>,
    /// The roots whose unit shapes are published.
    pub published: BTreeSet<String>,
}

/// A node's typed identity. The fields were typed at merge, so a parse
/// failure here is memory corruption, never data.
struct NodeIdentity {
    crate_name: stow_types::identity::CrateName,
    version: stow_types::identity::CrateVersion,
    features_json: stow_types::identity::FeaturesJson,
    target: stow_types::identity::TargetTriple,
    rustc_version: stow_types::identity::WireRustcVersion,
}

/// Read-side views for the request lane, the operator listing and the
/// admin status — all pure functions of the arena.
impl Graph {
    fn identity_of(&self, node: &Node) -> Result<NodeIdentity, QueueError> {
        let invalid = |field: &str, error: String| {
            QueueError::Invariant(format!(
                "node {} stored {field}: {error}",
                self.intern.at(node.crate_name)
            ))
        };
        Ok(NodeIdentity {
            crate_name: stow_types::identity::CrateName::parse(self.intern.at(node.crate_name))
                .map_err(|e| invalid("crate_name", e.to_string()))?,
            version: stow_types::identity::CrateVersion::new(
                semver::Version::parse(self.intern.at(node.version))
                    .map_err(|e| invalid("version", e.to_string()))?,
            ),
            features_json: stow_types::identity::FeaturesJson::from_sorted(
                serde_json::from_str(self.intern.at(node.features))
                    .map_err(|e| invalid("features_json", e.to_string()))?,
            )
            .map_err(|e| invalid("features_json", e.to_string()))?,
            target: stow_types::identity::TargetTriple::parse(
                &*self.targets[usize::from(node.target)].name,
            )
            .map_err(|e| invalid("target", e.to_string()))?,
            rustc_version: stow_types::identity::WireRustcVersion::parse(
                &*self.rustcs[usize::from(node.rustc)],
            )
            .map_err(|e| invalid("rustc_version", e.to_string()))?,
        })
    }

    /// The wire status of a node: `blocked` is a pending node parked
    /// behind a failed dependency.
    fn wire_status(node: &Node) -> stow_types::api::QueueTaskStatus {
        use stow_types::api::QueueTaskStatus as S;
        match node.status {
            Status::Pending if node.flags.blocked() => S::Blocked,
            Status::Pending => S::Pending,
            Status::Dispatched => S::Dispatched,
            Status::Running => S::Running,
            Status::Completed | Status::Published => S::Completed,
            Status::Failed => S::Failed,
            Status::Free => unreachable!("a freed node is never viewed"),
        }
    }

    const fn wire_lane(node: &Node) -> stow_types::api::TaskLane {
        match node.flags.lane() {
            Lane::Human | Lane::Operations => stow_types::api::TaskLane::Human,
            Lane::Miss | Lane::Preheat => stow_types::api::TaskLane::Miss,
        }
    }

    /// What holds a blocked node: the first failed dependency's task
    /// id, or `unknown dependency identity` when no live failed node
    /// explains the flag.
    fn blocked_by(
        &self,
        ix: u32,
        digests: &mut impl DigestSource,
    ) -> Result<Option<String>, QueueError> {
        let node = self.node(ix);
        if node.status != Status::Pending || !node.flags.blocked() {
            return Ok(None);
        }
        let failed = self
            .edge_range(ix)
            .filter(|&edge| !self.edges.met(edge))
            .map(|edge| self.edges.dep(edge))
            .filter(|&dep| self.node(dep).status == Status::Failed)
            .map(|dep| self.mint(dep, digests))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(failed
            .into_iter()
            .min()
            .or_else(|| Some("unknown dependency identity".to_owned())))
    }

    /// 1-based position of a pending human node in dispatch order: the
    /// pending human nodes that rank ahead of it, plus one. The order is
    /// the claim order — rank, then request instant, then arrival.
    fn human_position(&self, ix: u32, now: i64) -> u32 {
        let order = |ix: u32| {
            (
                std::cmp::Reverse(self.rank_at(ix, now)),
                self.state(ix).first_requested,
                ix,
            )
        };
        let mine = order(ix);
        let ahead = self
            .human_pending
            .iter()
            .filter(|&&other| order(other) < mine)
            .count();
        u32::try_from(ahead).unwrap_or(u32::MAX).saturating_add(1)
    }

    /// A node's queue status for the request lane — the operator-facing
    /// fields `RequestStatus` carries.
    pub fn request_status_with(
        &self,
        task_id: &str,
        now: i64,
        digests: &mut impl DigestSource,
    ) -> Result<Option<stow_types::api::RequestStatus>, QueueError> {
        let Some(ix) = self.node_ix(task_id) else {
            return Ok(None);
        };
        let node = self.node(ix);
        let identity = self
            .identity_of(node)
            .expect("graph identities were typed at merge");
        let status = Self::wire_status(node);
        let lane = Self::wire_lane(node);
        let human_pending = lane == stow_types::api::TaskLane::Human
            && status == stow_types::api::QueueTaskStatus::Pending;
        Ok(Some(stow_types::api::RequestStatus {
            task_id: task_id.to_owned(),
            crate_name: identity.crate_name,
            version: identity.version,
            features_json: identity.features_json,
            target: identity.target,
            rustc_version: identity.rustc_version,
            lane,
            status,
            human_lane_position: human_pending.then(|| self.human_position(ix, now)),
            blocked_by: self.blocked_by(ix, digests)?,
            preserve_lockfile: node.flags.preserve(),
        }))
    }

    /// What the graph says about a request's root ids: the queue
    /// status of the ones it holds and which ones are published (a
    /// published node with no dependents is freed and holds no status).
    ///
    /// # Errors
    /// `QueueError::Invariant` when `source` lacks the digest row of a
    /// failed dependency a blocked root names or the published row of a
    /// root the graph holds no node for.
    pub fn probe_roots_with(
        &self,
        ids: &[String],
        now: i64,
        source: &mut impl ReadSource,
    ) -> Result<RootProbe, QueueError> {
        let mut statuses = BTreeMap::new();
        for id in ids {
            if let Some(status) = self.request_status_with(id, now, source)? {
                statuses.insert(id.clone(), status);
            }
        }
        Ok(RootProbe {
            statuses,
            published: self.published_of_with(ids, source)?,
        })
    }

    /// The nodes a selector names. Explicit ids select those nodes;
    /// otherwise the filter predicates conjoin. Published nodes carry
    /// no queue state and are never selected.
    ///
    /// # Errors
    /// `QueueError::EmptySelector` when no id and no predicate is set.
    fn select<'a>(
        &'a self,
        selector: &'a stow_types::api::QueueSelector,
        now: i64,
    ) -> Result<impl Iterator<Item = u32> + 'a, QueueError> {
        if selector.task_ids.is_empty()
            && selector.status.is_none()
            && selector.target.is_none()
            && selector.rustc_version.is_none()
            && selector.crate_name.is_none()
            && selector.older_than_secs.is_none()
        {
            return Err(QueueError::EmptySelector);
        }
        Ok(self.matching(selector, now))
    }

    /// Lazily yields the nodes holding queue state that a selector
    /// matches, allocating nothing proportional to the matches. A
    /// selector with no id and no predicate matches every such node.
    fn matching<'a>(
        &'a self,
        selector: &'a stow_types::api::QueueSelector,
        now: i64,
    ) -> impl Iterator<Item = u32> + 'a {
        let by_ids = !selector.task_ids.is_empty();
        let ids: &[String] = if by_ids { &selector.task_ids } else { &[] };
        let target = selector
            .target
            .as_ref()
            .map(|target| self.target_lookup(target.as_str()));
        let rustc = selector
            .rustc_version
            .as_ref()
            .map(|rustc| self.rustc_lookup(rustc.as_str()));
        let crate_name = selector
            .crate_name
            .as_ref()
            .map(|name| self.intern.get(name.as_str()));
        let cutoff = selector
            .older_than_secs
            .map(|secs| now.saturating_sub(i64::try_from(secs).unwrap_or(i64::MAX) * 1000));
        let status = selector.status.filter(|_| !by_ids).map(|status| {
            use stow_types::api::QueueTaskStatus as S;
            match status {
                S::Pending | S::Blocked => Status::Pending,
                S::Dispatched => Status::Dispatched,
                S::Running => Status::Running,
                S::Completed => Status::Completed,
                S::Failed => Status::Failed,
            }
        });
        let named = ids.iter().filter_map(|id| self.node_ix(id));
        let by_status = status
            .into_iter()
            .flat_map(|status| self.by_status[status.index()].ones())
            .map(|ix| u32::try_from(ix).expect("node indexes fit u32"));
        let all = 0..if status.is_none() && !by_ids {
            u32::try_from(self.nodes.len()).expect("node indexes fit u32")
        } else {
            0
        };
        named.chain(by_status).chain(all).filter(move |&ix| {
            let node = self.node(ix);
            node.status.has_state()
                && (by_ids
                    || selector
                        .status
                        .is_none_or(|status| Self::wire_status(node) == status)
                        && target.is_none_or(|t| t == Some(node.target))
                        && rustc.is_none_or(|r| r == Some(node.rustc))
                        && crate_name.is_none_or(|c| c == Some(node.crate_name))
                        && cutoff.is_none_or(|cutoff| self.state(ix).updated_ms() <= cutoff))
        })
    }

    /// The task ids a mutation selector resolves to — `purge` demands
    /// an age floor so it can never sweep live work.
    ///
    /// # Errors
    /// `QueueError::EmptySelector`, or `QueueError::PurgeRequiresAge`
    /// for an id-less purge without `older_than`.
    pub fn select_ids_with(
        &self,
        op: stow_types::api::MutationKind,
        selector: &stow_types::api::QueueSelector,
        now: i64,
        digests: &mut impl DigestSource,
    ) -> Result<Vec<String>, QueueError> {
        if op == stow_types::api::MutationKind::Purge
            && selector.task_ids.is_empty()
            && selector.older_than_secs.is_none()
        {
            return Err(QueueError::PurgeRequiresAge);
        }
        if !selector.task_ids.is_empty() {
            // The caller named the ids: the ones that resolve to a node
            // holding queue state pass through, no digest read.
            return Ok(selector
                .task_ids
                .iter()
                .filter(|id| {
                    self.node_ix(id).is_some_and(|ix| match op {
                        stow_types::api::MutationKind::RetryMissing { run_id } => {
                            self.matches_completion(ix, run_id)
                        }
                        _ => self.node(ix).status.has_state(),
                    })
                })
                .cloned()
                .collect());
        }
        self.select(selector, now)?
            .map(|ix| self.mint(ix, digests))
            .collect()
    }

    /// Queue rows matching a selector, newest first — by last
    /// transition for terminal statuses, by request instant otherwise.
    /// A fully empty selector lists everything.
    ///
    /// # Errors
    /// `QueueError::Invariant` when a node's identity cannot decode.
    pub fn list_with(
        &self,
        selector: &stow_types::api::QueueSelector,
        now: i64,
        digests: &mut impl DigestSource,
    ) -> Result<Vec<stow_types::api::QueueTask>, QueueError> {
        // The ids a selector names need no digest read to be reported.
        let named: HashMap<u32, &str> = selector
            .task_ids
            .iter()
            .filter_map(|id| self.node_ix(id).map(|ix| (ix, id.as_str())))
            .collect();
        let terminal = matches!(
            selector.status,
            Some(
                stow_types::api::QueueTaskStatus::Completed
                    | stow_types::api::QueueTaskStatus::Failed
            )
        );
        let order = |&ix: &u32| {
            let state = self.state(ix);
            std::cmp::Reverse((
                if terminal {
                    state.updated_ms()
                } else {
                    state.first_requested
                },
                ix,
            ))
        };
        let limit = selector
            .limit
            .map_or(ADMIN_LIST_LIMIT, |limit| limit.clamp(1, ADMIN_LIST_LIMIT));
        // Keep only the `limit` best keys while scanning: the heap never
        // holds more than `limit` entries, whatever the match count, and
        // a match that would not be returned costs one comparison.
        let mut best = std::collections::BinaryHeap::with_capacity(limit as usize);
        for ix in self.matching(selector, now) {
            let key = order(&ix);
            if best.len() < limit as usize {
                best.push(key);
            } else if let Some(mut worst) = best.peek_mut()
                && key < *worst
            {
                *worst = key;
            }
        }
        best.into_sorted_vec()
            .into_iter()
            .map(|std::cmp::Reverse((_, ix))| ix)
            .map(|ix| {
                let node = self.node(ix);
                let state = self.state(ix);
                let identity = self.identity_of(node)?;
                let run_id = self.run_id_of(ix);
                Ok(stow_types::api::QueueTask {
                    task_id: match named.get(&ix) {
                        Some(id) => (*id).to_owned(),
                        None => self.mint(ix, digests)?,
                    },
                    crate_name: identity.crate_name,
                    version: identity.version,
                    features_json: identity.features_json,
                    target: identity.target,
                    rustc_version: identity.rustc_version,
                    lane: Self::wire_lane(node),
                    status: Self::wire_status(node),
                    attempt: u32::from(self.attempt_of(ix)),
                    error: self.error_of(ix).unwrap_or_default().to_owned(),
                    downloads: state.downloads,
                    dispatch_attempts: u32::from(self.dispatch_attempts_of(ix)),
                    preserve_lockfile: node.flags.preserve(),
                    github_run_id: (run_id != 0).then(|| run_id.to_string()),
                    first_requested_at: format_utc(state.first_requested),
                    created_at: format_utc(state.first_requested),
                    updated_at: format_utc(state.updated_ms()),
                    blocked_by: self.blocked_by(ix, digests)?,
                    host_side: node.flags.host(),
                    explicit_spelling: node.flags.spelling(),
                    value: self.operand_of(ix).to_string(),
                    demand: self.demand_of(ix),
                })
            })
            .collect()
    }

    /// The operator view behind `GET /admin/status`.
    ///
    /// # Errors
    /// `QueueError::Invariant` when an in-flight node's identity cannot
    /// decode.
    pub fn admin_status_with(
        &self,
        now: i64,
        settings: &queue::SchedulerSettings,
        digests: &mut impl DigestSource,
    ) -> Result<stow_types::api::AdminStatus, QueueError> {
        let status = self.status();
        let oldest_pending = self
            .pending_ages
            .first_key_value()
            .map(|(&first, _)| u64::try_from((now - first).max(0) / 1000).unwrap_or(0));
        let mut in_flight: Vec<u32> = self.inflight.iter().copied().collect();
        in_flight.sort_by_key(|&ix| (self.claimed_at_of(ix), ix));
        let in_flight = in_flight
            .into_iter()
            .map(|ix| {
                let node = self.node(ix);
                let identity = self.identity_of(node)?;
                let run_id = self.run_id_of(ix);
                Ok(stow_types::api::AdminInFlight {
                    task_id: self.mint(ix, digests)?,
                    crate_name: identity.crate_name,
                    version: identity.version,
                    target: identity.target,
                    rustc_version: identity.rustc_version,
                    status: Self::wire_status(node),
                    attempt: u32::from(self.attempt_of(ix)),
                    dispatch_attempts: u32::from(self.dispatch_attempts_of(ix)),
                    claimed_at: format_utc(self.claimed_at_of(ix)),
                    github_run_id: (run_id != 0).then(|| run_id.to_string()),
                    generation: self.generation_of(ix),
                })
            })
            .collect::<Result<Vec<_>, QueueError>>()?;
        // The trailing day, to the hour: a published node keeps no
        // state to count, so completions are tallied as they land.
        let since = (now - 24 * 3_600_000).div_euclid(3_600_000);
        let mut by_target: BTreeMap<u8, (u32, u32)> = BTreeMap::new();
        for (&(hour, target), &(completed, failed)) in &self.outcome_hours {
            if hour >= since {
                let tally = by_target.entry(target).or_default();
                tally.0 += completed;
                tally.1 += failed;
            }
        }
        let targets = self
            .targets
            .iter()
            .enumerate()
            .map(|(ix, target)| {
                let ix = u8::try_from(ix).expect("target indexes fit u8");
                let (completed_24h, failed_24h) = by_target.get(&ix).copied().unwrap_or_default();
                Ok(stow_types::api::AdminTargetStats {
                    target: stow_types::identity::TargetTriple::parse(&*target.name)?,
                    pending: target.counts[Status::Pending.index()],
                    dispatched: target.counts[Status::Dispatched.index()],
                    running: target.counts[Status::Running.index()],
                    failed: target.counts[Status::Failed.index()],
                    blocked: target.pending_blocked,
                    completed_24h,
                    failed_24h,
                })
            })
            .collect::<Result<Vec<_>, QueueError>>()?;
        Ok(stow_types::api::AdminStatus {
            pending_miss: status.pending.saturating_sub(status.human_pending),
            pending_human: status.human_pending,
            ready: self.ready_count(),
            blocked: status.blocked,
            oldest_pending_seconds: oldest_pending,
            in_flight,
            targets,
            dispatch_frozen: self.freeze.is_some(),
            memory: stow_types::api::AdminMemory {
                resident_bytes: self.resident_bytes(),
                normal_line_bytes: settings.memory_line_bytes,
                small_line_bytes: settings.small_memory_line_bytes,
                wasm_linear_bytes: super::memory::linear_bytes(),
                backlog_entries: self.backlog.entries(),
                backlog_bytes: self.backlog.bytes(),
            },
            index_slices: self
                .slice_generations()
                .into_iter()
                .map(|held| {
                    Ok(stow_types::api::AdminIndexSlice {
                        target: stow_types::identity::TargetTriple::parse(&held.target)?,
                        rustc_version: stow_types::identity::WireRustcVersion::parse(
                            &held.rustc_version,
                        )?,
                        generation: held.generation,
                        staged_generation: held.staged_generation,
                    })
                })
                .collect::<Result<Vec<_>, QueueError>>()?,
        })
    }
}

impl Graph {
    /// Rebuild every index and counter the snapshot does not carry,
    /// over the arenas a load just filled.
    ///
    /// # Errors
    /// `QueueError::Invariant` when the snapshot's strings or edges disagree
    /// with its nodes.
    fn rebuild_after_load(&mut self) -> Result<PublishedNeeds, QueueError> {
        let mut needs = PublishedNeeds::default();
        let mut missing_spellings = BTreeSet::new();
        let mut end = 0u32;
        for node in &mut self.nodes {
            for id in [node.crate_name, node.version, node.features] {
                if id.get() as usize >= self.intern.len() {
                    return Err(QueueError::Invariant(format!(
                        "snapshot node references missing string {}",
                        id.get()
                    )));
                }
            }
            node.edges_start = end;
            end = end
                .checked_add(u32::from(node.edges_len))
                .ok_or_else(|| QueueError::Invariant("snapshot edge spans overflow u32".into()))?;
        }
        if end as usize != self.edges.len() {
            return Err(QueueError::Invariant(format!(
                "snapshot node spans cover {end} edges but it carries {}",
                self.edges.len()
            )));
        }
        // The slots no node holds are the vacant ones.
        let mut held = fixedbitset::FixedBitSet::with_capacity(self.states.len());
        for node in &self.nodes {
            if node.state != NO_STATE && held.put(node.state as usize) {
                return Err(QueueError::Invariant(format!(
                    "snapshot gives state slot {} to two nodes",
                    node.state
                )));
            }
        }
        self.free_states = VacantSlots::from_held(held);
        self.free_edges = 0;
        for ix in 0..self.nodes.len() {
            let ix = u32::try_from(ix).expect("node indexes fit u32");
            let status = self.node(ix).status;
            let target = usize::from(self.node(ix).target);
            if status == Status::Free {
                let edges_len = usize::from(self.node(ix).edges_len);
                self.free_edges += edges_len;
                for edge in self.edge_range(ix) {
                    let dep = self.edges.dep(edge) as usize;
                    if dep >= self.nodes.len() {
                        return Err(QueueError::Invariant(format!(
                            "snapshot edge names node {dep} past the arena"
                        )));
                    }
                }
                self.counts[status.index()] += 1;
                self.targets[target].counts[status.index()] += 1;
                continue;
            }
            let range = self.edge_range(ix);
            for edge in range {
                let dep = self.edges.dep(edge) as usize;
                let held = self.nodes.get_mut(dep).ok_or_else(|| {
                    QueueError::Invariant(format!("snapshot edge names node {dep} past the arena"))
                })?;
                if held.status == Status::Free {
                    return Err(QueueError::Invariant(format!(
                        "snapshot live node {ix} depends on freed node {dep}"
                    )));
                }
                held.refs += 1;
                let child = self.node(self.edges.dep(edge)).flags;
                let parent = self.node(ix).flags;
                if !child.host() && child.explicit() && !parent.host() && !parent.explicit() {
                    missing_spellings.insert(ix);
                }
                self.restore_requirement(ix, edge, &mut needs);
            }
            self.counts[status.index()] += 1;
            self.targets[target].counts[status.index()] += 1;
            if status.in_flight() {
                self.inflight.insert(ix);
            }
            self.index_pending(ix, true);
        }
        self.rebuild_indexes_over_nodes();
        for owner in self.require_explicit_closure(missing_spellings) {
            for edge in self.edge_range(owner) {
                self.restore_requirement(owner, edge, &mut needs);
            }
        }
        Ok(needs)
    }

    // A snapshot's met bit proves only the requirement saved with it.
    fn restore_requirement(&mut self, owner: u32, edge: usize, needs: &mut PublishedNeeds) {
        let dep = self.edges.dep(edge);
        let required = self.edge_requirement(owner, dep);
        if self.edges.required(edge) != required {
            let child = self.node(dep);
            needs.want_key(child.key, Some((child.target, child.rustc)));
            self.edges.set_requirement(edge, required);
            self.touch_edge(u32::try_from(edge).expect("edge indexes fit u32"));
        }
    }

    pub(super) fn restore_coverage(
        &mut self,
        needs: &PublishedNeeds,
        base: &mut impl PublishedSource,
    ) -> Result<(), QueueError> {
        // Only the proofs change on restore. Leave task status and
        // the publication table exactly as the snapshot recorded them.
        for (key, slice) in needs.keys() {
            let mask = base.mask(&key, || slice)?;
            let dep = self.find_key(key).expect("live snapshot dependency");
            for owner in self.dependents_of(dep) {
                if self.update_coverage(owner, dep, servable(mask)) != 0
                    && self.node(dep).status == Status::Failed
                {
                    self.refresh_blocked(owner);
                }
            }
        }
        for ix in 0..u32::try_from(self.nodes.len()).expect("node indexes fit u32") {
            if self.node(ix).status != Status::Free {
                self.refresh_closure(ix);
                self.refresh_ready(ix);
            }
        }
        Ok(())
    }
}
/// The scheduler's in-memory graph — one cell per Durable Object
/// instance, owned by [`Scheduler`] and layered into its router so
/// handlers extract it as `State<GraphCell>`. `State` requires
/// `Send + Sync` unconditionally — `Arc<Mutex>` supplies them on every
/// target with no unsafe impls: on wasm32 the single-threaded isolate
/// makes the lock a no-op wrapper, and on host the mutex is simply
/// correct. The lock is held only inside `with` — never across an
/// `.await`, so the DO input gate's serialization holds either way.
#[derive(Clone, Default)]
pub struct GraphCell {
    /// Mock handler intervals, independent of graph snapshot/load/reset.
    activity: std::sync::Arc<std::sync::Mutex<super::activity::Activity>>,
    graph: std::sync::Arc<std::sync::Mutex<Graph>>,
    /// Whether `graph` holds the woken state rather than the empty
    /// placeholder a reset leaves behind.
    loaded: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Set by the wake, cleared by the one request that runs the
    /// post-wake CI status reconcile.
    reconcile_due: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Whether this isolate already alerted that its graph exceeds the
    /// memory line.
    #[cfg(target_arch = "wasm32")]
    exceeded_alerted: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The last wake that found the graph over the memory line: the
    /// bytes it needed (zero while none failed) and the line. Only a
    /// reset changes a store no route can wake, so a later wake under
    /// the same line fails with it before reading a row — a scheduler
    /// over its line costs each request nothing, not a snapshot load.
    oversize: std::sync::Arc<[std::sync::atomic::AtomicU64; 2]>,
    /// The operator's memory lines as the store holds them, once this
    /// isolate read the `memory_line` row. Kept beside the graph, never
    /// in it: the wake reads the line it loads under from here.
    memory_line: std::sync::Arc<std::sync::Mutex<super::memory_line::Cached>>,
    /// The isolate's cached GitHub App installation token.
    tokens: crate::github_app::TokenCache,
    /// The isolate's cached GHCR bearer tokens for records verification
    /// during lost-delivery reconciliation (stow#1071).
    #[cfg(target_arch = "wasm32")]
    registry_tokens: crate::registry_auth::RegistryTokens,
    /// The isolate's billed-but-unsettled row counts — see [`Unsettled`].
    unsettled: std::sync::Arc<Unsettled>,
    /// The residency hold while the graph has work (stow#1574) —
    /// see [`GraphCell::settle_residency`].
    resident: std::sync::Arc<std::sync::Mutex<Option<skyzen::durable::KeepResident>>>,
    /// The last alarm plan committed to the Durable Object platform
    /// (`None` on cold start, after reset, when `alarm()` fires, or
    /// after a failed platform call), so repeated requests with an
    /// identical plan skip redundant `set_alarm` / `delete_alarm` calls.
    #[cfg(target_arch = "wasm32")]
    last_alarm: std::sync::Arc<std::sync::Mutex<Option<super::queue::AlarmPlan>>>,
}

impl std::fmt::Debug for GraphCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("GraphCell").finish_non_exhaustive()
    }
}

/// The isolate's billed-but-unsettled row counts (stow#931): the
/// metering backend adds every statement's counters to it and
/// `Meter::settle` subtracts what it folds into the day meter, so a
/// meter checkpoint covering `graph.meter + unsettled` accounts for
/// every operation in flight, not only the one that writes it. It
/// lives on the cell — outside `Graph` — because the backend books
/// without the graph lock, and neither the wake's `install` nor the
/// reset's `clear` may drop counts a billed statement already paid.
#[derive(Debug, Default)]
pub struct Unsettled {
    rows_read: std::sync::atomic::AtomicU64,
    rows_written: std::sync::atomic::AtomicU64,
}

impl Unsettled {
    /// Book a statement's billed rows.
    pub(crate) fn add(&self, rows_read: u64, rows_written: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        self.rows_read.fetch_add(rows_read, Relaxed);
        self.rows_written.fetch_add(rows_written, Relaxed);
    }

    /// Subtract what a settle folded into the day meter.
    pub(crate) fn sub(&self, rows_read: u64, rows_written: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        self.rows_read.fetch_sub(rows_read, Relaxed);
        self.rows_written.fetch_sub(rows_written, Relaxed);
    }

    /// The running totals a checkpoint folds into the stored row.
    pub(crate) fn counts(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.rows_read.load(Relaxed),
            self.rows_written.load(Relaxed),
        )
    }
}

/// Proof that the graph is loaded this isolate: the only way to read or
/// mutate it. A [`GraphCell`] hands one out from [`GraphCell::loaded`]
/// once the wake has installed the graph, so touching the graph before
/// loading it does not compile.
#[derive(Clone, Copy)]
pub struct LoadedGraph<'a> {
    cell: &'a GraphCell,
}

impl<'a> LoadedGraph<'a> {
    /// Mutate the in-memory graph — never across an `.await` and never
    /// re-entrant (a nested `with` would deadlock on the mutex).
    pub(crate) fn with<R>(self, f: impl FnOnce(&mut Graph) -> R) -> R {
        f(&mut self.cell.graph.lock().expect("graph cell poisoned"))
    }
    /// The isolate's installation-token cache.
    pub(crate) const fn tokens(self) -> &'a crate::github_app::TokenCache {
        &self.cell.tokens
    }
    /// The isolate's GHCR bearer-token cache.
    #[cfg(target_arch = "wasm32")]
    pub(crate) const fn registry_tokens(self) -> &'a crate::registry_auth::RegistryTokens {
        &self.cell.registry_tokens
    }
    /// The cell this handle proves loaded.
    pub(crate) const fn cell(self) -> &'a GraphCell {
        self.cell
    }
}

impl GraphCell {
    pub(crate) fn probe_active_ms(&self, now: i64) -> u64 {
        self.activity
            .lock()
            .expect("activity counter poisoned")
            .read(now)
    }

    #[cfg(target_arch = "wasm32")]
    pub(super) fn probe_invocation(&self) -> super::activity::Invocation<'_, fn() -> i64> {
        super::activity::Invocation::start(&self.activity, super::object::now_ms)
    }

    /// The loaded-graph handle, or `None` while the graph is not yet
    /// loaded this isolate (before the wake, or after a reset).
    pub(crate) fn loaded(&self) -> Option<LoadedGraph<'_>> {
        self.loaded
            .load(std::sync::atomic::Ordering::Acquire)
            .then_some(LoadedGraph { cell: self })
    }
    /// Install the freshly loaded graph — the wake. When another
    /// request installed one while this wake awaited the store, the
    /// loser is dropped: its replay saw a log the winner has since
    /// appended to. The winner's install makes the post-wake reconcile
    /// fall due. Returns the proof that the graph is now loaded.
    pub(crate) fn install(&self, graph: Graph) -> LoadedGraph<'_> {
        let mut slot = self.graph.lock().expect("graph cell poisoned");
        if !self.loaded.load(std::sync::atomic::Ordering::Acquire) {
            *slot = graph;
            self.loaded
                .store(true, std::sync::atomic::Ordering::Release);
            self.reconcile_due
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        drop(slot);
        LoadedGraph { cell: self }
    }
    /// Take the post-wake reconcile duty — `true` for exactly one
    /// caller per wake.
    pub(crate) fn take_reconcile(&self) -> bool {
        self.reconcile_due
            .swap(false, std::sync::atomic::Ordering::Relaxed)
    }
    /// Take the duty to alert that the graph exceeds its memory line —
    /// `true` for the first failed wake of this isolate only, so a
    /// scheduler that keeps failing sends one alert, not one per route.
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn take_exceeded_alert(&self) -> bool {
        !self
            .exceeded_alerted
            .swap(true, std::sync::atomic::Ordering::Relaxed)
    }
    /// The error a wake under `budget` fails with without reading the
    /// store: the last failed wake's, while `budget` is no larger than
    /// the line it failed against.
    pub(crate) fn oversized(&self, budget: u64) -> Option<QueueError> {
        let needed = self.oversize[0].load(std::sync::atomic::Ordering::Relaxed);
        let line = self.oversize[1].load(std::sync::atomic::Ordering::Relaxed);
        (needed != 0 && budget <= line).then_some(QueueError::GraphExceedsBudget { needed, budget })
    }
    /// Remember a wake that found the graph needs `needed` bytes against
    /// the line `budget`.
    pub(crate) fn record_oversize(&self, needed: u64, budget: u64) {
        self.oversize[1].store(budget, std::sync::atomic::Ordering::Relaxed);
        self.oversize[0].store(needed, std::sync::atomic::Ordering::Relaxed);
    }
    /// What this isolate knows of the stored memory-line setting.
    pub(crate) fn memory_line(&self) -> super::memory_line::Cached {
        self.memory_line
            .lock()
            .expect("memory line poisoned")
            .clone()
    }
    /// Keep `setting` as the store's memory-line row.
    pub(crate) fn set_memory_line(&self, setting: Option<stow_types::api::MemoryLineSetting>) {
        *self.memory_line.lock().expect("memory line poisoned") =
            super::memory_line::Cached::Read(setting);
    }
    /// Drop the in-memory graph — the operator reset: the next
    /// request wakes from the (reset) store.
    pub(crate) fn clear(&self) {
        self.oversize[0].store(0, std::sync::atomic::Ordering::Relaxed);
        *self.memory_line.lock().expect("memory line poisoned") =
            super::memory_line::Cached::Unread;
        #[cfg(target_arch = "wasm32")]
        self.exceeded_alerted
            .store(false, std::sync::atomic::Ordering::Relaxed);
        #[cfg(target_arch = "wasm32")]
        self.clear_alarm_cache();
        *self.graph.lock().expect("graph cell poisoned") = Graph::default();
        self.loaded
            .store(false, std::sync::atomic::Ordering::Release);
    }
    /// The last alarm plan committed to the platform by this isolate,
    /// or `None` when unknown.
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn cached_alarm(&self) -> Option<super::queue::AlarmPlan> {
        *self.last_alarm.lock().expect("last alarm poisoned")
    }
    /// Record `plan` as the alarm plan currently committed on the
    /// platform.
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn set_cached_alarm(&self, plan: super::queue::AlarmPlan) {
        *self.last_alarm.lock().expect("last alarm poisoned") = Some(plan);
    }
    /// Forget the cached alarm plan (on reset, when the alarm fires,
    /// or before a platform alarm write).
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn clear_alarm_cache(&self) {
        *self.last_alarm.lock().expect("last alarm poisoned") = None;
    }
    /// Hold residency while `needed` and release it otherwise, so an
    /// idle scheduler still hibernates and costs nothing. Taken once
    /// and kept, so the decision costs a lock and no storage.
    pub(crate) fn settle_residency(&self, needed: bool, residency: &skyzen::durable::Residency) {
        let mut held = self.resident.lock().expect("residency hold poisoned");
        if needed {
            held.get_or_insert_with(|| residency.keep_resident());
        } else {
            *held = None;
        }
    }
    /// The isolate's installation-token cache.
    pub(crate) const fn tokens(&self) -> &crate::github_app::TokenCache {
        &self.tokens
    }
    /// The isolate's unsettled billed counts — the metering backend's
    /// `Arc` clone books into it, `Meter::settle` subtracts, and a
    /// meter checkpoint folds the running totals in (stow#931).
    pub(crate) const fn unsettled(&self) -> &std::sync::Arc<Unsettled> {
        &self.unsettled
    }
}

/// `freeze::FreezeStore` over the in-memory graph — the transition
/// machinery runs on the same state `claim` gates on. Each `set` and
/// `delete` applies a `Freeze` event to the graph and stages it for
/// the caller to append to the log ([`Self::take_events`]): the
/// store's futures are `Send`, the `DurableDb` handle is not, so the
/// log write cannot happen inside them. `at`/`now_ms` stamp clear
/// transitions the store itself cannot timestamp (engages take the
/// record's own `frozen_at`).
pub struct GraphFreezeStore<'a> {
    cell: LoadedGraph<'a>,
    at: String,
    now_ms: i64,
    staged: std::sync::Mutex<Vec<SchedulerEvent>>,
}

impl<'a> GraphFreezeStore<'a> {
    /// The graph this store stages transitions for.
    pub const fn cell(&self) -> LoadedGraph<'a> {
        self.cell
    }

    /// The transition's wall-clock `at` and monotonic `now_ms`.
    pub const fn new(cell: LoadedGraph<'a>, at: String, now_ms: i64) -> Self {
        Self {
            cell,
            at,
            now_ms,
            staged: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// The `Freeze` events applied so far, for the caller to append.
    pub fn take_events(&self) -> Vec<SchedulerEvent> {
        std::mem::take(&mut *self.staged.lock().expect("staged freeze events"))
    }

    fn commit(&self, event: SchedulerEvent) {
        self.cell.with(|graph| graph.apply(&event, self.now_ms));
        self.staged
            .lock()
            .expect("staged freeze events")
            .push(event);
    }
}

impl crate::freeze::FreezeStore for GraphFreezeStore<'_> {
    fn record(
        &self,
    ) -> impl std::future::Future<
        Output = Result<Option<stow_types::api::DispatchFreezeRecord>, QueueError>,
    > + Send {
        let record = self.cell.with(|graph| graph.freeze().cloned());
        async move { Ok(record) }
    }
    fn set(
        &self,
        record: &stow_types::api::DispatchFreezeRecord,
    ) -> impl std::future::Future<Output = Result<(), QueueError>> + Send {
        self.commit(SchedulerEvent::Freeze {
            at: record.frozen_at.clone(),
            trigger: record.trigger.clone(),
            record: Some(Box::new(record.clone())),
        });
        async { Ok(()) }
    }
    fn delete(
        &self,
        cleared: &stow_types::api::DispatchFreezeRecord,
    ) -> impl std::future::Future<Output = Result<(), QueueError>> + Send {
        self.commit(SchedulerEvent::Freeze {
            record: None,
            at: self.at.clone(),
            trigger: cleared.trigger.clone(),
        });
        async { Ok(()) }
    }
}

/// The digests unit tests recorded as they merged, and their published
/// table.
#[cfg(test)]
struct Shadow<'a> {
    digests: &'a HashMap<u32, Digest>,
    table: &'a HashMap<IdKey, (SliceId, u8)>,
}

#[cfg(test)]
impl DigestSource for Shadow<'_> {
    fn digest(&mut self, slot: u32) -> Result<Digest, QueueError> {
        self.digests.get(&slot).copied().ok_or_else(|| {
            QueueError::Invariant(format!("the test merged no digest for state slot {slot}"))
        })
    }
}

#[cfg(test)]
impl PublishedSource for Shadow<'_> {
    fn mask(
        &mut self,
        key: &IdKey,
        slice: impl FnOnce() -> Option<SliceId>,
    ) -> Result<u8, QueueError> {
        TestTable(self.table).mask(key, slice)
    }

    fn members(&mut self, slice: SliceId) -> Result<Vec<(IdKey, u8)>, QueueError> {
        TestTable(self.table).members(slice)
    }
}

/// The `published` table of a unit test that drives a graph with no
/// store.
#[cfg(test)]
struct TestTable<'a>(&'a HashMap<IdKey, (SliceId, u8)>);

#[cfg(test)]
impl PublishedSource for TestTable<'_> {
    fn mask(&mut self, key: &IdKey, _: impl FnOnce() -> Option<SliceId>) -> Result<u8, QueueError> {
        Ok(self.0.get(key).map_or(0, |&(_, mask)| mask))
    }

    fn members(&mut self, slice: SliceId) -> Result<Vec<(IdKey, u8)>, QueueError> {
        Ok(self
            .0
            .iter()
            .filter(|(_, (held, _))| *held == slice)
            .map(|(&key, &(_, mask))| (key, mask))
            .collect())
    }
}

/// Test-only views that mint from the digests the merges recorded in
/// the graph itself, for tests that drive a graph with no store.
#[cfg(test)]
impl Graph {
    pub(crate) fn test_digest_source(&self) -> impl ReadSource + '_ {
        Shadow {
            digests: &self.test_digests,
            table: &self.test_published,
        }
    }

    /// Carry another graph's recorded digests and published table over
    /// — a graph restored from a snapshot holds the same state slots,
    /// and the table the snapshot left: the other's table plus the
    /// changes a snapshot of it would have written.
    pub(crate) fn adopt_test_store(&mut self, other: &Self) {
        self.test_digests.clone_from(&other.test_digests);
        self.test_published = other.test_table_after_snapshot();
    }

    /// The `published` table as a snapshot of this graph would leave it.
    pub(crate) fn test_table_after_snapshot(&self) -> HashMap<IdKey, (SliceId, u8)> {
        let mut table = self.test_published.clone();
        for (slice, key, mask) in self.published.rows() {
            if mask == 0 {
                table.remove(&key);
            } else {
                table.insert(key, (slice, mask));
            }
        }
        table
    }

    /// The published rows the graph holds in memory: the changes since
    /// the last snapshot.
    pub(crate) fn published_overlay_len(&self) -> usize {
        self.published.len()
    }

    /// The published mask of `key` as the graph itself answers it: the
    /// changes since the last snapshot, then the test table.
    pub(crate) fn test_mask(&self, key: &IdKey) -> u8 {
        self.published
            .get(key)
            .unwrap_or_else(|| self.test_published.get(key).map_or(0, |&(_, mask)| mask))
    }

    /// Merge a tree against the test table.
    pub(crate) fn merge(
        &mut self,
        tree: &SubmissionTree,
        now: i64,
    ) -> Result<MergeReport, QueueError> {
        let mut validated = ValidatedSubmission::new(tree)?;
        self.inherit_spellings(std::slice::from_mut(&mut validated))?;
        let table = std::mem::take(&mut self.test_published);
        let report = self.merge_validated(&validated, now, &mut TestTable(&table));
        self.test_published = table;
        report
    }

    /// Apply a slice report part against the test table.
    pub(crate) fn apply_slice_report_part(&mut self, report: SliceReportPart<'_>) -> u32 {
        let table = std::mem::take(&mut self.test_published);
        let flips = self.apply_slice_report_part_with(&report, &mut TestTable(&table));
        self.test_published = table;
        flips.expect("the test table holds every row")
    }

    /// Apply a one-part slice report against the test table.
    pub(crate) fn apply_slice_report(
        &mut self,
        target: &str,
        rustc_version: &str,
        base_generation: Option<i64>,
        generation: i64,
        added: &[PublishedSliceRow],
        retired: &[PublishedSliceRow],
    ) -> u32 {
        self.apply_slice_report_part(SliceReportPart {
            target,
            rustc_version,
            base_generation,
            generation,
            part: 0,
            parts: 1,
            added,
            retired,
        })
    }

    /// Whether the index reports shapes for a task id the graph no
    /// longer holds a node for.
    pub(crate) fn is_published(&self, task_id: &str) -> bool {
        !self.published_of(&[task_id.to_owned()]).is_empty()
    }

    /// The ids among `ids` that [`Self::is_published`] answers for.
    pub(crate) fn published_of(&self, ids: &[String]) -> BTreeSet<String> {
        self.published_of_with(ids, &mut TestTable(&self.test_published))
            .expect("the test table holds every row")
    }

    /// Every live node by its key: its status and the keys it depends
    /// on, once per edge, sorted — the graph's shape without its
    /// allocation order. A running node reads as dispatched: the
    /// `in_progress` delivery is not logged, so a woken graph holds it
    /// dispatched until the reconcile.
    pub(crate) fn shape_by_key(&self) -> std::collections::BTreeMap<IdKey, (String, Vec<IdKey>)> {
        (0u32..)
            .zip(&self.nodes)
            .filter(|(_, node)| node.status != Status::Free)
            .map(|(ix, node)| {
                let mut deps: Vec<IdKey> = self.deps_of(ix).map(|dep| self.node(dep).key).collect();
                deps.sort_unstable();
                let status = match node.status {
                    Status::Running => Status::Dispatched,
                    other => other,
                };
                (node.key, (format!("{status:?}"), deps))
            })
            .collect()
    }

    /// The state slot of every node that holds one, by the node's key.
    pub(crate) fn slots_by_key(&self) -> std::collections::BTreeMap<IdKey, u32> {
        self.nodes
            .iter()
            .filter(|node| node.state != NO_STATE)
            .map(|node| (node.key, node.state))
            .collect()
    }

    /// Mint the task id of every node holding a state slot from
    /// `digests` and check it hashes to the node's own key — the
    /// proof a stored row describes the slot's current occupant.
    /// Returns how many nodes it checked.
    pub(crate) fn verify_digest_rows(
        &self,
        digests: &mut impl DigestSource,
    ) -> Result<usize, QueueError> {
        let mut checked = 0;
        for (ix, node) in (0u32..).zip(&self.nodes) {
            if node.state == NO_STATE {
                continue;
            }
            self.mint_owned(ix, digests)?;
            checked += 1;
        }
        Ok(checked)
    }

    pub(crate) fn task_id_of(&self, ix: u32) -> String {
        self.mint(ix, &mut self.test_digest_source())
            .expect("a test node's digest was merged")
    }

    fn recover_stale_leases(&mut self, settings: &queue::SchedulerSettings, now: i64) -> usize {
        let expired = self.expired_generations(settings, now);
        self.expire_leases(&expired, now)
    }

    pub(crate) fn claim(
        &mut self,
        settings: &queue::SchedulerSettings,
        now: i64,
        bound: u32,
    ) -> Result<Vec<Claimed>, QueueError> {
        let pass = self.claim_nodes(settings, now, bound)?;
        self.claimed(&pass, &mut self.test_digest_source())
            .map(|minted| minted.claims)
    }

    pub(crate) fn list(
        &self,
        selector: &stow_types::api::QueueSelector,
        now: i64,
    ) -> Result<Vec<stow_types::api::QueueTask>, QueueError> {
        self.list_with(selector, now, &mut self.test_digest_source())
    }

    pub(crate) fn admin_status(
        &self,
        now: i64,
    ) -> Result<stow_types::api::AdminStatus, QueueError> {
        self.admin_status_with(
            now,
            &queue::SchedulerSettings::default(),
            &mut self.test_digest_source(),
        )
    }

    pub(crate) fn select_ids(
        &self,
        op: stow_types::api::MutationKind,
        selector: &stow_types::api::QueueSelector,
        now: i64,
    ) -> Result<Vec<String>, QueueError> {
        self.select_ids_with(op, selector, now, &mut self.test_digest_source())
    }

    pub(crate) fn probe_roots(&self, ids: &[String], now: i64) -> RootProbe {
        self.probe_roots_with(ids, now, &mut self.test_digest_source())
            .expect("a test node's digest was merged")
    }

    pub(crate) fn demand_contributions(
        &self,
        deltas: &BTreeMap<[String; 5], i64>,
    ) -> Result<Vec<(String, i64)>, QueueError> {
        self.demand_contributions_with(deltas, &mut self.test_digest_source())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::scheduler::fixture::claim_settings;
    use stow_types::api::{MutationKind, SubmissionSource};
    use stow_types::identity::{
        CrateName, CrateVersion, DependencyIdentity, FeaturesJson, TargetTriple, WireRustcVersion,
    };
    use stow_types::public_cache::{UnitInvocation, UnitKind, UnitSide};

    fn completion(
        run_id: u64,
        success: bool,
        cancelled: bool,
        error: Option<String>,
    ) -> RunCompletion {
        RunCompletion {
            run_id,
            success,
            cancelled,
            source_failure: None,
            error,
            generation: None,
        }
    }

    const TARGET: &str = "x86_64-unknown-linux-gnu";
    const RUSTC: &str = "1.85.0";

    fn request_graph(state: &str) -> Graph {
        let mut graph = Graph::default();
        graph.requests.insert(
            "request".to_owned(),
            RequestRecord {
                admission: Box::new(stow_types::api::RequestAdmission {
                    request_id: "request".to_owned(),
                    crate_name: "serde".parse().expect("crate"),
                    version: "1.0.219".parse().expect("version"),
                    features_json: FeaturesJson::default(),
                    rustc_version: RUSTC.parse().expect("rustc"),
                    max_closure: 500,
                }),
                attempt: 1,
                dispatched_at: 100,
                state: state.to_owned(),
                run_id: Some("123".to_owned()),
                run_url: Some("https://github.com/water-rs/stow/actions/runs/123".to_owned()),
                outcome_json: Some("[]".to_owned()),
                error: (state == "failed").then(|| "specific resolver failure".to_owned()),
            },
        );
        graph
    }

    fn request_completion(attempt: u32, conclusion: &str) -> SchedulerEvent {
        SchedulerEvent::Request {
            request_id: "request".to_owned(),
            kind: stow_types::api::RequestEvent::RunUpdated {
                update: Box::new(stow_types::api::RequestRunUpdate {
                    attempt,
                    action: stow_types::api::RequestRunAction::Completed,
                    conclusion: Some(conclusion.to_owned()),
                    run_id: Some("123".to_owned()),
                    run_url: None,
                }),
            },
        }
    }

    #[test]
    fn completed_request_deliveries_preserve_both_settled_outcomes_on_replay() {
        for state in ["enqueued", "failed"] {
            for conclusion in ["success", "failure", "cancelled"] {
                let mut graph = request_graph(state);
                let before = graph.requests["request"].clone();
                let event = request_completion(1, conclusion);
                graph.apply(&event, 200);
                graph.apply(&event, 300);
                let after = &graph.requests["request"];
                assert_eq!(after.state, before.state);
                assert_eq!(after.error, before.error);
                assert_eq!(after.outcome_json, before.outcome_json);
                assert_eq!(after.run_id, before.run_id);
                assert_eq!(after.run_url, before.run_url);
            }
        }
    }

    #[test]
    fn completed_request_without_an_outcome_still_fails_each_live_state() {
        for state in ["accepted", "resolving"] {
            for conclusion in ["success", "failure"] {
                let mut graph = request_graph(state);
                graph.apply(&request_completion(1, conclusion), 200);
                let record = &graph.requests["request"];
                assert_eq!(record.state, "failed");
                let error = record.error.as_deref().expect("completion error");
                assert!(if conclusion == "success" {
                    error.contains("without an outcome")
                } else {
                    error.contains("failure")
                });
            }
        }
    }

    #[test]
    fn superseded_request_completion_cannot_fail_a_live_attempt() {
        for state in ["accepted", "resolving"] {
            let mut graph = request_graph(state);
            graph.apply(&request_completion(0, "failure"), 200);
            let record = &graph.requests["request"];
            assert_eq!(record.state, state);
            assert!(record.error.is_none());
        }
    }

    fn sub(name: &str) -> SubmissionNode {
        let mut node = SubmissionNode {
            task_id: String::new(),
            crate_name: CrateName::parse(name).expect("crate name"),
            version: CrateVersion::new(semver::Version::new(1, 0, 0)),
            features_json: FeaturesJson::from_sorted(Vec::new()).expect("features"),
            target: TargetTriple::parse(TARGET).expect("target"),
            rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
            host_side: false,
            explicit_spelling: ExplicitSpelling::KeysAsNative,
            preserve_lockfile: false,
            dependency_identity: DependencyIdentity::from_task_ids([name]).expect("dep identity"),
            deps: Vec::new(),
            downloads: 10,
            profile: stow_types::node_profile::NodeProfile::Dev,
        };
        node.task_id = minted_id(&node);
        node
    }

    /// The canonical task id of the test node `name`.
    fn id(name: &str) -> String {
        sub(name).task_id
    }

    #[test]
    fn limited_queue_listing_matches_full_order_with_timestamp_ties() {
        use stow_types::api::{QueueSelector, QueueTaskStatus};

        for (status, wire) in [
            (Status::Pending, QueueTaskStatus::Pending),
            (Status::Failed, QueueTaskStatus::Failed),
        ] {
            let mut graph = Graph::default();
            for number in 0..257 {
                let name = format!("node-{number}");
                let requested = (number * 37 % 19) * 1000;
                graph
                    .merge(&single(&name, SubmissionSource::CacheMiss), requested)
                    .expect("merge");
                let ix = graph.node_ix(&id(&name)).expect("node");
                graph.set_status(ix, status);
                graph.state_mut(ix).touch((number * 23 % 17) * 1000);
            }
            let mut expected: Vec<_> = (0..257).collect();
            expected.sort_by_key(|&ix| {
                let state = graph.state(ix);
                std::cmp::Reverse((
                    if status == Status::Failed {
                        state.updated_ms()
                    } else {
                        state.first_requested
                    },
                    ix,
                ))
            });
            for limit in [0, 1, 2, 50, 256, 257, 258, u32::MAX] {
                let selector = QueueSelector {
                    status: Some(wire),
                    limit: Some(limit),
                    ..QueueSelector::default()
                };
                let actual = graph.list(&selector, 100_000).expect("listing");
                let expected: Vec<_> = expected
                    .iter()
                    .take(limit.clamp(1, ADMIN_LIST_LIMIT) as usize)
                    .map(|&ix| graph.task_id_of(ix))
                    .collect();
                assert_eq!(
                    actual
                        .into_iter()
                        .map(|task| task.task_id)
                        .collect::<Vec<_>>(),
                    expected,
                );
            }
        }
    }

    #[test]
    fn bounded_listing_matches_a_full_sort_of_every_match() {
        use stow_types::api::{QueueSelector, QueueTaskStatus};

        let mut graph = Graph::default();
        for number in 0..90 {
            let name = format!("mixed-{number}");
            graph
                .merge(
                    &single(&name, SubmissionSource::CacheMiss),
                    (number * 37 % 11) * 1000,
                )
                .expect("merge");
            let ix = graph.node_ix(&id(&name)).expect("node");
            let status = match number % 3 {
                0 => Status::Pending,
                1 => Status::Completed,
                _ => Status::Failed,
            };
            graph.set_status(ix, status);
            graph.state_mut(ix).touch((number * 23 % 7) * 1000);
        }
        for (status, terminal) in [
            (None, false),
            (Some(QueueTaskStatus::Completed), true),
            (Some(QueueTaskStatus::Failed), true),
        ] {
            let mut matches: Vec<u32> = (0..90)
                .filter(|&ix| {
                    graph.node(ix).status.has_state()
                        && status.is_none_or(|status| Graph::wire_status(graph.node(ix)) == status)
                })
                .collect();
            matches.sort_by_key(|&ix| {
                let state = graph.state(ix);
                std::cmp::Reverse((
                    if terminal {
                        state.updated_ms()
                    } else {
                        state.first_requested
                    },
                    ix,
                ))
            });
            for limit in [1, 7, 29, 30, 31, 89, 90, 91] {
                let selector = QueueSelector {
                    status,
                    limit: Some(limit),
                    ..QueueSelector::default()
                };
                let actual: Vec<_> = graph
                    .list(&selector, 100_000)
                    .expect("listing")
                    .into_iter()
                    .map(|task| task.task_id)
                    .collect();
                let expected: Vec<_> = matches
                    .iter()
                    .take(limit as usize)
                    .map(|&ix| graph.task_id_of(ix))
                    .collect();
                assert_eq!(actual, expected, "status {status:?} limit {limit}");
            }
        }
    }

    /// A verified failure is terminal, including after event replay and reload.
    #[test]
    fn source_verification_survives_event_replay_and_snapshot() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        let claim = graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim");
        let task_id = claim[0].task_id.clone();
        graph.bind(&task_id, claim[0].generation, 77, 1000);
        let proof = stow_types::api::SourceFailureVerification {
            run_id: 77,
            run_attempt: 2,
            job_id: 88,
        };
        graph.apply(
            &SchedulerEvent::RunFinished {
                run_id: "77".to_owned(),
                task_id,
                success: false,
                source_failure: Some(proof.clone()),
                cancelled: false,
                error: Some("workflow failed".to_owned()),
                generation: None,
            },
            2000,
        );
        let mut restored = round_trip(&graph);
        let failure = restored.attempt_outcomes.back().expect("failure retained");
        assert_eq!(failure.source_failure.as_ref(), Some(&proof));
        assert!(failure.failure_class.is_some());
        for state in [&graph, &restored] {
            assert_eq!(status_of(state, "c"), Some(Status::Failed));
            let dependent = state.node_ix(&id("b")).expect("dependent");
            assert!(state.node(dependent).flags.blocked());
            assert_eq!(ready_count(state), 0);
        }
        assert!(
            restored
                .claim(&claim_settings(45, 16), 86_400_000, u32::MAX)
                .expect("no retry after backoff")
                .is_empty()
        );
        let settings = crate::freeze::FreezeSettings {
            min_outcomes: 1,
            ..Default::default()
        };
        assert!(
            queue::evaluate_freeze_trip(&restored, &settings, 2000)
                .expect("evaluate")
                .is_none()
        );
    }

    #[test]
    fn configured_profiles_keep_their_ids_weights_and_shapes_across_compaction_and_reload() {
        use stow_types::node_profile::{
            CompilerFlag, DeploymentTargets, NodeProfile, UnitSettings,
        };
        use stow_types::platform::{PanicStrategy, Profile, StripLevel};
        use stow_types::public_cache::UnitInvocation;

        let mut graph = Graph::default();
        let mut insert = |name: &str, invocation: UnitInvocation, release: bool, units: u32| {
            let mut tree = single(name, SubmissionSource::CacheMiss);
            let node = &mut tree.nodes[0];
            let options = UnitSettings {
                profile: Profile {
                    opt_level: if release { "3".into() } else { "0".into() },
                    debuginfo: 1,
                    debug_assertions: !release,
                    overflow_checks: !release,
                    panic: PanicStrategy::Unwind,
                    strip: StripLevel::None,
                },
                codegen_units: std::num::NonZeroU32::new(units),
                split_debuginfo: None,
                rustflags: vec![CompilerFlag::Cfg(
                    "custom_build".to_owned().try_into().unwrap(),
                )],
                deployment: stow_types::node_profile::DeploymentTargets::EMPTY,
            };
            let plain = NodeProfile::from_units(
                release,
                false,
                invocation,
                options.clone(),
                Some(options.clone()),
            )
            .unwrap();
            let mut options = options;
            let key = DeploymentTargets::NAMES[0];
            let version = "12.0";
            options.deployment =
                DeploymentTargets::read(|name| (name == key).then(|| Some(version.to_owned())))
                    .unwrap();
            node.profile =
                NodeProfile::from_units(release, false, invocation, options.clone(), Some(options))
                    .unwrap();
            let env =
                super::occupancy::map_bytes::<Box<str>, Box<str>>(1) + key.len() + version.len();
            assert_eq!(
                super::profiles::settings_bytes(node.profile.effective().unwrap()),
                super::profiles::settings_bytes(plain.effective().unwrap()) + 2 * env
            );
            node.task_id = minted_id(node);
            graph.merge(&tree, 0).unwrap();
            tree.nodes.pop().unwrap()
        };
        let retired = insert("retired", UnitInvocation::Native, false, 4);
        let native = insert("kept", UnitInvocation::Native, false, 16);
        let another = insert("other", UnitInvocation::Native, false, 16);
        let explicit = insert("kept", UnitInvocation::Target, false, 16);
        let release = insert("kept", UnitInvocation::Native, true, 16);
        assert_ne!(native.task_id, explicit.task_id);
        assert_ne!(native.task_id, release.task_id);
        let at = graph.node_ix(&native.task_id).unwrap();
        assert_eq!(
            graph.profiles.id(at),
            graph.profiles.id(graph.node_ix(&another.task_id).unwrap())
        );
        let memory = graph.profiles.bytes();
        let distinct = [&retired, &native, &explicit, &release];
        let expected = super::profiles::table_bytes(distinct.len() + 1, distinct.len())
            + distinct
                .into_iter()
                .map(|node| super::profiles::settings_bytes(node.profile.effective().unwrap()))
                .sum::<usize>();
        assert_eq!(memory, expected);
        graph = round_trip(&graph);
        assert_eq!(graph.profiles.bytes(), memory);
        graph.publish(graph.node_ix(&retired.task_id).unwrap());
        graph.compact();
        graph = round_trip(&graph);
        assert!(graph.profiles.bytes() < memory);
        for node in [&native, &another, &explicit, &release] {
            let ix = graph.node_ix(&node.task_id).unwrap();
            assert_eq!(
                graph.task_payload(ix, &node.task_id).unwrap().profile,
                node.profile
            );
            assert_eq!(graph.ready_class_of(ix).1, node.profile.is_release());
            let shapes = node.profile.required_shapes(
                false,
                UnitInvocation::Native,
                stow_types::public_cache::ExplicitSpelling::KeysApart,
            );
            let mask = shapes
                .into_iter()
                .fold(0, |mask, shape| mask | super::shape_bit(shape));
            assert_eq!(graph.own_mask(ix), mask);
            assert_eq!(graph.own_mask(ix).count_ones(), 2);
        }
    }

    #[test]
    fn a_node_keeps_its_profile_in_its_id_and_payload() {
        let mut graph = Graph::default();
        let dev = sub("a");
        let mut release = sub("a");
        release.profile = stow_types::node_profile::NodeProfile::Release;
        release.task_id = minted_id(&release);
        assert_ne!(dev.task_id, release.task_id);
        assert!(release.task_id.ends_with("-release"), "{}", release.task_id);
        let tree = |node: SubmissionNode| SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![0],
            nodes: vec![node],
        };
        graph.merge(&tree(dev.clone()), 0).expect("merge dev");
        graph
            .merge(&tree(release.clone()), 0)
            .expect("merge release");
        for node in [&dev, &release] {
            let ix = graph.node_ix(&node.task_id).expect("node by id");
            let payload = graph.task_payload(ix, &node.task_id).expect("payload");
            assert_eq!(payload.profile, node.profile);
            assert_eq!(payload.task_id, node.task_id);
        }
    }

    /// A submission whose closure holds one package version on one side
    /// with two feature sets is refused at the route, naming the package
    /// (stow#1470) — never discovered on a runner.
    #[test]
    fn a_closure_with_two_feature_sets_of_one_package_is_refused() {
        let libc = |features: &[&str]| {
            let mut node = sub("libc");
            node.version = CrateVersion::new(semver::Version::new(0, 2, 191));
            node.features_json =
                FeaturesJson::from_sorted(features.iter().map(|f| (*f).to_owned()).collect())
                    .expect("features");
            node.task_id = minted_id(&node);
            node
        };
        let mut polyval = sub("polyval");
        polyval.deps = vec![0, 1];
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![2],
            nodes: vec![
                libc(&["default", "extra_traits", "std"]),
                libc(&["default", "std"]),
                polyval,
            ],
        };
        let error = Graph::default().merge(&tree, 0).expect_err("refused");
        assert!(error.to_string().contains("libc 0.2.191"), "{error}");
    }

    /// stow#1487: a submission whose closure holds smallvec 1.16.4 and
    /// 1.16.5 is refused at the route, naming both versions.
    #[test]
    fn a_closure_with_two_compatible_versions_is_refused_at_submit() {
        let mut gix = sub("gix-attributes");
        gix.deps = vec![0, 1];
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![2],
            nodes: vec![
                package("smallvec", semver::Version::new(1, 16, 4), &[]),
                package("smallvec", semver::Version::new(1, 16, 5), &[]),
                gix,
            ],
        };
        let error = Graph::default().merge(&tree, 0).expect_err("refused");
        assert!(
            error.to_string().contains("smallvec 1.16.4 and 1.16.5"),
            "{error}"
        );
    }

    /// The test node `name` at `version` with `features`.
    fn package(name: &str, version: semver::Version, features: &[&str]) -> SubmissionNode {
        let mut node = sub(name);
        node.version = CrateVersion::new(version);
        node.features_json =
            FeaturesJson::from_sorted(features.iter().map(|f| (*f).to_owned()).collect())
                .expect("features");
        node.task_id = minted_id(&node);
        node
    }

    #[test]
    fn prior_failures_do_not_refuse_claims_without_evidence() {
        let openssl = |rustc| {
            let mut node = package("openssl-sys", semver::Version::new(0, 9, 118), &[]);
            node.target = TargetTriple::parse("aarch64-apple-ios-sim").unwrap();
            node.rustc_version = WireRustcVersion::parse(rustc).unwrap();
            node.task_id = minted_id(&node);
            node
        };
        let mut graph = Graph::default();
        let mut native = package("blake3", semver::Version::new(1, 8, 7), &[]);
        native.target = TargetTriple::parse("x86_64-pc-windows-msvc").unwrap();
        native.task_id = minted_id(&native);
        let mut generated = package("libffi-sys", semver::Version::new(4, 2, 2), &["std"]);
        generated.target = TargetTriple::parse("aarch64-apple-darwin").unwrap();
        generated.task_id = minted_id(&generated);
        let nodes = vec![openssl("1.100.1"), openssl("1.100.0"), native, generated];
        let expected: std::collections::BTreeSet<_> =
            nodes.iter().map(|n| n.task_id.clone()).collect();
        graph
            .merge(
                &SubmissionTree {
                    source: SubmissionSource::CacheMiss,
                    roots: vec![0, 1, 2, 3],
                    nodes,
                },
                0,
            )
            .unwrap();
        let pass = graph
            .claim_nodes(&claim_settings(45, 16), 10_000, u32::MAX)
            .unwrap();
        let minted = graph
            .claimed(&pass, &mut graph.test_digest_source())
            .unwrap();
        assert_eq!(minted.refusals, [] as [stow_types::api::ClosureRefusal; 0]);
        assert_eq!(
            minted
                .claims
                .into_iter()
                .map(|claim| claim.task_id)
                .collect::<std::collections::BTreeSet<_>>(),
            expected
        );
    }

    #[test]
    fn verified_local_build_blocks_consumers_but_not_an_unrelated_root() {
        let mut tree = chain();
        let leaf = &mut tree.nodes[0];
        leaf.dependency_identity = DependencyIdentity::leaf().unwrap();
        leaf.task_id = minted_id(leaf);
        let evidence = generated_leaf_conflict(leaf);
        let unrelated = solo();
        let mut graph = Graph::default();
        graph.merge(&tree, 1).unwrap();
        graph.merge(&unrelated, 1).unwrap();
        graph.apply_slice_report(TARGET, RUSTC, None, 1, &[evidence], &[]);
        let mut graph = round_trip(&graph);
        for node in &tree.nodes {
            assert!(
                graph
                    .node(graph.node_ix(&node.task_id).unwrap())
                    .coverage
                    .incomplete()
            );
        }
        let pass = graph
            .claim_nodes(&claim_settings(45, 16), 10_000, u32::MAX)
            .unwrap();
        let minted = graph
            .claimed(&pass, &mut graph.test_digest_source())
            .unwrap();
        assert_eq!(minted.refusals, [] as [stow_types::api::ClosureRefusal; 0]);
        assert_eq!(minted.claims.len(), 1);
        assert_eq!(minted.claims[0].task_id, unrelated.nodes[0].task_id);
    }

    /// The libc 0.2.191 pair of stow#1470: one package version at two
    /// feature sets.
    fn two_libc_sets() -> (SubmissionNode, SubmissionNode) {
        let libc = |features: &[&str]| package("libc", semver::Version::new(0, 2, 191), features);
        (
            libc(&["default", "extra_traits", "std"]),
            libc(&["default", "std"]),
        )
    }

    /// A graph where `aes` is ready and its closure holds both `extra`
    /// and `plain`, though each submitted tree agreed: polyval
    /// (published) carries its edge onto `extra` from the first tree,
    /// which `keeper` retains, and the second tree names polyval bare
    /// beside `plain`, with `aes-gcm` waiting on `aes`.
    fn graph_with_a_disagreeing_aes(extra: SubmissionNode, plain: SubmissionNode) -> Graph {
        let rows = |node: &SubmissionNode| {
            [UnitKind::Linked, UnitKind::Unlinked].map(|kind| PublishedSliceRow {
                local_build: None,
                crate_name: node.crate_name.clone(),
                version: node.version.clone(),
                features_json: node.features_json.clone(),
                unit_shape: UnitShape {
                    side: UnitSide::Target,
                    invocation: UnitInvocation::Native,
                    kind,
                },
                dependency_identity: node.dependency_identity.clone(),
                node_profile: node.profile.clone(),
            })
        };
        let mut polyval = sub("polyval");
        let published: Vec<_> = [&extra, &plain, &polyval]
            .into_iter()
            .flat_map(rows)
            .collect();
        let mut graph = Graph::default();
        graph.apply_slice_report(TARGET, RUSTC, None, 1, &published, &[]);
        // The first tree commits polyval's edge onto the `extra_traits`
        // set; `keeper` retains the published polyval.
        polyval.deps = vec![0];
        let mut keeper = sub("keeper");
        keeper.deps = vec![1];
        graph
            .merge(
                &SubmissionTree {
                    source: SubmissionSource::CacheMiss,
                    roots: vec![2],
                    nodes: vec![extra, polyval.clone(), keeper],
                },
                0,
            )
            .expect("an agreeing tree");
        // The second names polyval bare beside the other set.
        polyval.deps.clear();
        let mut aes = sub("aes");
        aes.deps = vec![0, 1];
        let mut gcm = sub("aes-gcm");
        gcm.deps = vec![2];
        graph
            .merge(
                &SubmissionTree {
                    source: SubmissionSource::CacheMiss,
                    roots: vec![3],
                    nodes: vec![polyval, plain, aes, gcm],
                },
                0,
            )
            .expect("the tree agrees on its own edges");
        assert!(is_ready(&graph, "aes") && is_ready(&graph, "keeper"));
        graph
    }

    /// stow#1481: a tree that names a node the graph holds as a bare
    /// copy agrees on its own, while the graph's closure — through the
    /// held node's committed edges — holds libc 0.2.191 twice. The claim
    /// refuses the task without a run, its dependent blocks as a failed
    /// build's does, no attempt outcome reaches the breaker, and an
    /// operator retry is refused again rather than dispatched.
    #[test]
    fn a_closure_that_disagrees_in_the_graph_is_refused_at_claim() {
        let (extra, plain) = two_libc_sets();
        let mut graph = graph_with_a_disagreeing_aes(extra, plain);
        let request = stow_types::api::ScriptMigration {
            published: None,
            task_id: id("aes-gcm"),
            replacement: None,
        };
        let report = graph
            .script_projection(&request, &mut graph.test_digest_source())
            .unwrap();
        assert!(report.root.is_none());
        let pass = graph
            .claim_nodes(&claim_settings(45, 16), 10_000, u32::MAX)
            .expect("claim");
        let minted = graph
            .claimed(&pass, &mut graph.test_digest_source())
            .expect("mint");
        assert_eq!(
            minted
                .claims
                .iter()
                .map(|claim| claim.task_id.as_str())
                .collect::<Vec<_>>(),
            [id("keeper")],
            "the agreeing closure dispatches"
        );
        let [refusal] = minted.refusals.as_slice() else {
            panic!("one refusal: {:?}", minted.refusals);
        };
        assert_eq!(refusal.task_id, id("aes"));
        assert_eq!(
            refusal.error,
            format!(
                "dependency closure holds libc 0.2.191 with two feature sets on the target side for {TARGET}"
            )
        );
        assert_eq!(status_of(&graph, "aes"), Some(Status::Failed));
        assert_eq!(
            graph.error_of(graph.node_ix(&id("aes")).expect("aes")),
            Some(refusal.error.as_str())
        );
        let gcm = graph.node_ix(&id("aes-gcm")).expect("dependent");
        assert!(graph.node(gcm).flags.blocked(), "the dependent blocks");
        assert!(graph.attempt_outcomes.is_empty(), "no run, no outcome");
        assert_eq!(ready_count(&graph), 0);

        // A retry returns it to pending; the next pass refuses it again.
        assert_eq!(
            graph.mutate(stow_types::api::MutationKind::Retry, &[id("aes")], 20_000),
            1
        );
        let again = graph
            .claim_nodes(&claim_settings(45, 16), 30_000, u32::MAX)
            .expect("claim");
        assert!(again.claims.is_empty());
        assert_eq!(again.refusals.len(), 1);
        assert_eq!(status_of(&graph, "aes"), Some(Status::Failed));
        assert!(graph.attempt_outcomes.is_empty());
    }

    /// stow#1487: the same shape with smallvec 1.16.4 under polyval and
    /// 1.16.5 beside it — two versions cargo unifies. The claim refuses
    /// aes naming both versions, and its dependent blocks.
    #[test]
    fn a_closure_with_two_compatible_versions_is_refused_at_claim() {
        let mut graph = graph_with_a_disagreeing_aes(
            package("smallvec", semver::Version::new(1, 16, 4), &[]),
            package("smallvec", semver::Version::new(1, 16, 5), &[]),
        );
        let pass = graph
            .claim_nodes(&claim_settings(45, 16), 10_000, u32::MAX)
            .expect("claim");
        let minted = graph
            .claimed(&pass, &mut graph.test_digest_source())
            .expect("mint");
        assert_eq!(
            minted
                .claims
                .iter()
                .map(|claim| claim.task_id.as_str())
                .collect::<Vec<_>>(),
            [id("keeper")],
            "the agreeing closure dispatches"
        );
        let [refusal] = minted.refusals.as_slice() else {
            panic!("one refusal: {:?}", minted.refusals);
        };
        assert_eq!(refusal.task_id, id("aes"));
        assert_eq!(
            refusal.error,
            "dependency closure holds smallvec 1.16.4 and 1.16.5, two semver-compatible versions cargo unifies"
        );
        let gcm = graph.node_ix(&id("aes-gcm")).expect("dependent");
        assert!(graph.node(gcm).flags.blocked(), "the dependent blocks");
        assert!(graph.attempt_outcomes.is_empty(), "no run, no outcome");
    }

    /// The wasm target the stow#1593 tests key their consumer at.
    const WASM: &str = "wasm32-unknown-unknown";

    #[test]
    fn a_past_runner_host_is_refused_on_admission_and_after_replay() {
        let host = segmentation_host();
        let mut owner = sub("tracing");
        owner.target = TargetTriple::parse("aarch64-unknown-linux-gnu").unwrap();
        owner.deps = vec![0];
        owner.dependency_identity =
            stow_types::identity::DependencyIdentity::from_task_ids([host.task_id.as_str()])
                .unwrap();
        owner.task_id = minted_id(&owner);
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![1],
            nodes: vec![host, owner],
        };
        let mut graph = Graph::default();
        let error = graph.merge(&tree, 0).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("requires host aarch64-unknown-linux-gnu")
        );
        let logged = super::ValidatedSubmission::logged(&tree).unwrap();
        graph
            .merge_validated(
                &logged,
                0,
                &mut super::TestTable(&std::collections::HashMap::new()),
            )
            .unwrap();
        let ix = graph.node_ix(&tree.nodes[1].task_id).unwrap();
        assert!(
            graph
                .closure_refusal(ix)
                .unwrap()
                .contains("host side for x86_64-unknown-linux-gnu")
        );
    }

    /// The stow#1593 pieces: `unicode-segmentation` on the target side
    /// at the native triple, and a native consumer's host-side
    /// `derive_more-impl` carrying its dedup-shadow edge onto it.
    fn native_shadow_pair() -> (SubmissionNode, SubmissionNode) {
        let segmentation = sub("unicode-segmentation");
        let mut derive_impl = sub("derive_more-impl");
        derive_impl.host_side = true;
        derive_impl.task_id = minted_id(&derive_impl);
        (segmentation, derive_impl)
    }

    /// The host-side `unicode-segmentation` whose target-side twin the
    /// native consumer's shadow edges pin (stow#506).
    fn segmentation_host() -> SubmissionNode {
        let mut node = sub("unicode-segmentation");
        node.host_side = true;
        node.task_id = minted_id(&node);
        node
    }

    /// `name` keyed at the wasm target, depending on `deps`.
    fn wasm_sub(name: &str, deps: Vec<u32>) -> SubmissionNode {
        let mut node = sub(name);
        node.target = TargetTriple::parse(WASM).expect("target");
        node.deps = deps;
        node.task_id = minted_id(&node);
        node
    }

    /// stow#1593: a wasm tree whose host-side node carries a native
    /// consumer's shadow edge onto a target-side node at the native
    /// triple is refused at the route — its payload would re-derive
    /// another task id on the runner.
    #[test]
    fn a_target_side_node_at_another_triple_is_refused_at_submit() {
        let (segmentation, mut derive_impl) = native_shadow_pair();
        derive_impl.deps = vec![0];
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![2],
            nodes: vec![segmentation, derive_impl, wasm_sub("derive_more", vec![1])],
        };
        let error = Graph::default().merge(&tree, 0).expect_err("refused");
        assert!(
            error.to_string().contains(&format!(
                "unicode-segmentation 1.0.0 on the target side for {TARGET}, which a node for {WASM} cannot carry"
            )),
            "{error}"
        );
    }

    /// stow#1593: two trees that each keep the rule — a native one that
    /// commits `derive_more-impl`'s shadow edge, and a wasm one naming
    /// the published `derive_more-impl` bare — leave the wasm
    /// `derive_more` with a native target-side node in its graph
    /// closure. The claim refuses it without a run, naming that node,
    /// while the native consumer dispatches.
    #[test]
    fn a_target_side_node_at_another_triple_in_the_graph_is_refused_at_claim() {
        let (segmentation, mut derive_impl) = native_shadow_pair();
        let segmentation_host = segmentation_host();
        let rows = |node: &SubmissionNode, shapes: [(UnitSide, UnitInvocation, UnitKind); 2]| {
            shapes.map(|(side, invocation, kind)| PublishedSliceRow {
                local_build: None,
                crate_name: node.crate_name.clone(),
                version: node.version.clone(),
                features_json: node.features_json.clone(),
                unit_shape: UnitShape {
                    side,
                    invocation,
                    kind,
                },
                dependency_identity: node.dependency_identity.clone(),
                node_profile: node.profile.clone(),
            })
        };
        // A target-side node publishes its invocation's check and build
        // shapes; a host-side one its linked shape on both invocations.
        let published: Vec<_> = rows(
            &segmentation,
            [UnitKind::Unlinked, UnitKind::Linked]
                .map(|kind| (UnitSide::Target, UnitInvocation::Native, kind)),
        )
        .into_iter()
        .chain(
            [&derive_impl, &segmentation_host]
                .into_iter()
                .flat_map(|node| {
                    rows(
                        node,
                        [UnitInvocation::Native, UnitInvocation::Target]
                            .map(|invocation| (UnitSide::Host, invocation, UnitKind::Linked)),
                    )
                }),
        )
        .collect();
        let mut graph = Graph::default();
        graph.apply_slice_report(TARGET, RUSTC, None, 1, &published, &[]);
        // The native resolve: `derive_more-impl` reaches the host-side
        // `unicode-segmentation` and pins its twin, and so does the
        // `derive_more` above it (stow#506).
        derive_impl.deps = vec![0, 3];
        let mut native = sub("derive_more");
        native.deps = vec![1, 0];
        graph
            .merge(
                &SubmissionTree {
                    source: SubmissionSource::CacheMiss,
                    roots: vec![2],
                    nodes: vec![segmentation, derive_impl.clone(), native, segmentation_host],
                },
                0,
            )
            .expect("the native tree keeps the rule");
        derive_impl.deps.clear();
        let wasm = wasm_sub("derive_more", vec![0]);
        graph
            .merge(
                &SubmissionTree {
                    source: SubmissionSource::CacheMiss,
                    roots: vec![1],
                    nodes: vec![derive_impl, wasm.clone()],
                },
                0,
            )
            .expect("the wasm tree keeps the rule on its own edges");
        let pass = graph
            .claim_nodes(&claim_settings(45, 16), 10_000, u32::MAX)
            .expect("claim");
        let minted = graph
            .claimed(&pass, &mut graph.test_digest_source())
            .expect("mint");
        assert_eq!(
            minted
                .claims
                .iter()
                .map(|claim| claim.task_id.as_str())
                .collect::<Vec<_>>(),
            [id("derive_more")],
            "the native consumer dispatches"
        );
        let [refusal] = minted.refusals.as_slice() else {
            panic!("one refusal: {:?}", minted.refusals);
        };
        assert_eq!(refusal.task_id, wasm.task_id);
        assert_eq!(
            refusal.error,
            format!(
                "dependency closure holds unicode-segmentation 1.0.0 on the target side for {TARGET}, which a node for {WASM} cannot carry"
            )
        );
        let ix = graph.node_ix(&wasm.task_id).expect("wasm derive_more");
        assert_eq!(graph.node(ix).status, Status::Failed);
        assert!(graph.attempt_outcomes.is_empty(), "no run, no outcome");
    }

    /// The stow#1566 clap pieces, in tree order: host-side `proc-macro2`,
    /// host-side `clap_derive` over it, target-side `proc-macro2`, and
    /// target-side `quote` over that.
    fn clap_pieces() -> [SubmissionNode; 4] {
        let mut proc_macro2_host = sub("proc-macro2");
        proc_macro2_host.host_side = true;
        proc_macro2_host.task_id = minted_id(&proc_macro2_host);
        let mut clap_derive = sub("clap_derive");
        clap_derive.host_side = true;
        clap_derive.deps = vec![0];
        clap_derive.task_id = minted_id(&clap_derive);
        let mut quote = sub("quote");
        quote.deps = vec![2];
        [proc_macro2_host, clap_derive, sub("proc-macro2"), quote]
    }

    /// The refusal text for the first node of `clap`'s closure missing
    /// its edge to `proc-macro2`'s target-side twin: `clap_derive`, below
    /// `clap`.
    const CLAP_REFUSAL: &str = "clap_derive 1.0.0 (host) without its edge to proc-macro2 1.0.0, which a build of the closure links";

    /// stow#1566: `clap` reaches the host-side `proc-macro2` through
    /// `clap_derive` while its closure holds the target-side twin through
    /// `quote`, and carries no edge to it — the context superset serving
    /// spliced for run 44199090441. No build of that closure mints it, so
    /// the route refuses the tree.
    #[test]
    fn a_closure_whose_context_no_build_mints_is_refused_at_submit() {
        let mut clap = sub("clap");
        clap.deps = vec![1, 3];
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![4],
            nodes: clap_pieces().into_iter().chain([clap]).collect(),
        };
        let error = Graph::default().merge(&tree, 0).expect_err("refused");
        assert!(
            error
                .to_string()
                .contains("without its edge to proc-macro2-1.0.0-"),
            "{error}"
        );
    }

    /// stow#1566: a tree naming `clap_derive` bare keeps the rule on its
    /// own edges, while `clap`'s graph closure — through `clap_derive`'s
    /// committed edge — reaches host-side `proc-macro2` beside the twin
    /// `clap` has no edge to. The claim refuses `clap` without a run.
    #[test]
    fn a_closure_whose_context_no_build_mints_in_the_graph_is_refused_at_claim() {
        let [proc_macro2_host, clap_derive, proc_macro2, quote] = clap_pieces();
        let rows = |node: &SubmissionNode| {
            let shapes = if node.host_side {
                [UnitInvocation::Native, UnitInvocation::Target]
                    .map(|invocation| (UnitSide::Host, invocation, UnitKind::Linked))
            } else {
                [UnitKind::Unlinked, UnitKind::Linked]
                    .map(|kind| (UnitSide::Target, UnitInvocation::Native, kind))
            };
            shapes.map(|(side, invocation, kind)| PublishedSliceRow {
                local_build: None,
                crate_name: node.crate_name.clone(),
                version: node.version.clone(),
                features_json: node.features_json.clone(),
                unit_shape: UnitShape {
                    side,
                    invocation,
                    kind,
                },
                dependency_identity: node.dependency_identity.clone(),
                node_profile: node.profile.clone(),
            })
        };
        let published: Vec<_> = [&proc_macro2_host, &clap_derive, &proc_macro2, &quote]
            .into_iter()
            .flat_map(rows)
            .collect();
        let mut graph = Graph::default();
        graph.apply_slice_report(TARGET, RUSTC, None, 1, &published, &[]);
        // A consumer of `clap_derive` with no target-side `proc-macro2`
        // commits `clap_derive`'s edge; its own closure keeps the rule.
        let mut app = sub("app");
        app.deps = vec![1];
        graph
            .merge(
                &SubmissionTree {
                    source: SubmissionSource::CacheMiss,
                    roots: vec![2],
                    nodes: vec![proc_macro2_host, clap_derive.clone(), app],
                },
                0,
            )
            .expect("the derive tree keeps the rule");
        let mut bare_derive = clap_derive;
        bare_derive.deps.clear();
        let mut quote = quote;
        quote.deps = vec![1];
        let mut clap = sub("clap");
        clap.deps = vec![0, 2];
        graph
            .merge(
                &SubmissionTree {
                    source: SubmissionSource::CacheMiss,
                    roots: vec![3],
                    nodes: vec![bare_derive, proc_macro2, quote, clap.clone()],
                },
                0,
            )
            .expect("the clap tree keeps the rule on its own edges");
        let pass = graph
            .claim_nodes(&claim_settings(45, 16), 10_000, u32::MAX)
            .expect("claim");
        let minted = graph
            .claimed(&pass, &mut graph.test_digest_source())
            .expect("mint");
        assert_eq!(
            minted
                .claims
                .iter()
                .map(|claim| claim.task_id.as_str())
                .collect::<Vec<_>>(),
            [id("app")],
            "the consumer whose closure keeps the rule dispatches"
        );
        let [refusal] = minted.refusals.as_slice() else {
            panic!("one refusal: {:?}", minted.refusals);
        };
        assert_eq!(refusal.task_id, clap.task_id);
        assert_eq!(
            refusal.error,
            format!("dependency closure holds {CLAP_REFUSAL}")
        );
        let ix = graph.node_ix(&clap.task_id).expect("clap");
        assert_eq!(graph.node(ix).status, Status::Failed);
        assert!(graph.attempt_outcomes.is_empty(), "no run, no outcome");
    }

    /// Two versions on two compatibility ranges are claimed as usual.
    #[test]
    fn a_closure_with_two_compatibility_ranges_is_claimed() {
        let mut graph = graph_with_a_disagreeing_aes(
            package("smallvec", semver::Version::new(1, 16, 4), &[]),
            package("smallvec", semver::Version::new(2, 0, 0), &[]),
        );
        let pass = graph
            .claim_nodes(&claim_settings(45, 16), 10_000, u32::MAX)
            .expect("claim");
        assert_eq!(pass.claims.len(), 2, "keeper and aes both dispatch");
        assert_eq!(pass.refusals, [] as [u32; 0]);
    }

    /// A → B → C chain (a depends on b, b on c), nodes in leaf order.
    fn chain() -> SubmissionTree {
        let c = sub("c");
        let mut b = sub("b");
        b.deps = vec![0];
        let mut a = sub("a");
        a.deps = vec![1];
        SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![2],
            nodes: vec![c, b, a],
        }
    }

    #[test]
    fn script_preview_crosses_published_paths_to_the_nearest_queued_owners() {
        let mut tree = chain();
        let mut other = sub("other");
        other.deps = vec![0];
        tree.nodes.push(other);
        tree.nodes[2].deps.push(3);
        let mut direct = sub("direct");
        direct.deps = vec![0];
        tree.nodes.push(direct);
        let mut outer = sub("outer");
        outer.deps = vec![2];
        tree.nodes.push(outer);
        tree.roots = vec![4, 5];
        let mut graph = Graph::default();
        graph.merge(&tree, 0).unwrap();
        for name in ["b", "other"] {
            let ix = graph.node_ix(&id(name)).unwrap();
            graph.publish(ix);
        }
        let request = stow_types::api::ScriptMigration {
            published: None,
            task_id: id("c"),
            replacement: None,
        };
        let preview = |graph: &Graph| {
            let report = graph
                .script_projection(&request, &mut graph.test_digest_source())
                .unwrap();
            assert!(report.root.is_none());
            let mut consumers = report.consumers;
            consumers.sort_unstable();
            consumers
        };
        assert_eq!(preview(&graph), [id("a"), id("direct")]);
        graph.publish(graph.node_ix(&id("direct")).unwrap());
        assert_eq!(preview(&graph), [id("a")]);
        graph.publish(graph.node_ix(&id("a")).unwrap());
        assert_eq!(preview(&graph), [id("outer")]);
    }

    fn solo() -> SubmissionTree {
        SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![0],
            nodes: vec![sub("solo")],
        }
    }

    fn published_row(name: &str, kind: UnitKind) -> PublishedSliceRow {
        PublishedSliceRow {
            local_build: None,
            crate_name: CrateName::parse(name).expect("crate"),
            version: CrateVersion::new(semver::Version::new(1, 0, 0)),
            features_json: FeaturesJson::from_sorted(Vec::new()).expect("features"),
            unit_shape: UnitShape {
                side: UnitSide::Target,
                invocation: UnitInvocation::Native,
                kind,
            },
            dependency_identity: DependencyIdentity::from_task_ids([name]).expect("dep identity"),
            node_profile: stow_types::node_profile::NodeProfile::Dev,
        }
    }

    pub(in crate::scheduler) fn generated_leaf_conflict(
        node: &SubmissionNode,
    ) -> PublishedSliceRow {
        assert!(!node.host_side && node.deps.is_empty());
        let task = stow_types::api::BuildTaskPayload {
            task_id: node.task_id.clone(),
            attempt: 1,
            crate_name: node.crate_name.clone(),
            version: node.version.clone(),
            features_json: node.features_json.clone(),
            target: node.target.clone(),
            rustc_version: node.rustc_version.clone(),
            preserve_lockfile: false,
            host_side: false,
            profile: node.profile.clone(),
            explicit_spelling: node.explicit_spelling,
            dependency_subgraph: stow_types::api::TaskSubgraph::default(),
        };
        let mut row = published_row(node.crate_name.as_str(), UnitKind::Linked);
        row.version = node.version.clone();
        row.features_json = node.features_json.clone();
        row.node_profile = node.profile.clone();
        row.dependency_identity = node.dependency_identity.clone();
        row.local_build = Some(Box::new(stow_types::eligibility::LocalEvidence::Conflict(
            stow_types::eligibility::GeneratedConflict::observed(
                &task,
                &format!("rustc {} (04b871bb4 2026-01-01)", node.rustc_version),
                UnitInvocation::Native,
                std::collections::BTreeSet::new(),
                "a".repeat(64),
                ["b".repeat(64), "c".repeat(64)],
                ["d".repeat(64), "e".repeat(64)],
            )
            .unwrap(),
        )));
        row.verify_evidence(&task.target, &task.rustc_version, true)
            .unwrap();
        row
    }

    #[test]
    fn generated_evidence_survives_snapshot_without_covering_or_dropping_work() {
        let mut tree = solo();
        let node = &mut tree.nodes[0];
        node.dependency_identity = DependencyIdentity::leaf().unwrap();
        node.task_id = minted_id(node);
        let id = node.task_id.clone();
        let row = generated_leaf_conflict(node);
        let mut other = row.clone();
        other.crate_name = CrateName::parse("other").unwrap();
        assert!(
            other
                .verify_evidence(&node.target, &node.rustc_version, true)
                .is_err()
        );
        for already_held in [false, true] {
            let mut graph = Graph::default();
            if already_held {
                graph.merge(&tree, 1).unwrap();
                assert_eq!(ready_count(&graph), 1);
            }
            graph.apply_slice_report(TARGET, RUSTC, None, 1, std::slice::from_ref(&row), &[]);
            assert_eq!(graph.published_ids, 0);
            graph.merge(&tree, 2).unwrap();
            assert_eq!(ready_count(&graph), 0);
            let mut graph = round_trip(&graph);
            let ix = graph.node_ix(&id).unwrap();
            assert_eq!(graph.node(ix).status, Status::Pending);
            assert_eq!(
                graph.state(ix).first_requested,
                if already_held { 1 } else { 2 }
            );
            assert!(
                graph
                    .claim(&claim_settings(45, 16), 3, u32::MAX)
                    .unwrap()
                    .is_empty()
            );
            graph.apply_slice_report(TARGET, RUSTC, Some(1), 2, &[], std::slice::from_ref(&row));
            assert_eq!(ready_count(&graph), 1);
            assert!(!graph.node(ix).coverage.local());
        }
    }

    #[test]
    fn expired_evidence_reopens_only_uncovered_completions() {
        let mut tree = solo();
        let leaf = &mut tree.nodes[0];
        leaf.dependency_identity = DependencyIdentity::leaf().unwrap();
        leaf.task_id = minted_id(leaf);
        let id = leaf.task_id.clone();
        let proof = generated_leaf_conflict(leaf);
        let mut linked = proof.clone();
        linked.local_build = None;
        let mut unlinked = linked.clone();
        unlinked.unit_shape.kind = UnitKind::Unlinked;
        let outputs = [linked, unlinked];
        let mut graph = Graph::default();
        graph.merge(&tree, 1).unwrap();
        let claim = graph
            .claim(&claim_settings(45, 16), 1_000, u32::MAX)
            .unwrap();
        assert!(graph.bind(&id, claim[0].generation, 41, 1_001));
        graph.run_finished(&id, completion(41, true, false, None), 1_002);
        let evidence = std::slice::from_ref(&proof);
        graph.apply_slice_report(TARGET, RUSTC, None, 1, evidence, &[]);
        let ix = graph.node_ix(&id).unwrap();
        assert_eq!(graph.node(ix).status, Status::Completed);
        for base in [None, Some(1)] {
            for count in 0..=outputs.len() {
                let mut graph = round_trip(&graph);
                let retired = if base.is_some() { evidence } else { &[] };
                graph.apply_slice_report(TARGET, RUSTC, base, 2, &outputs[..count], retired);
                if count == outputs.len() {
                    assert!(graph.is_published(&id));
                    assert_eq!(ready_count(&graph), 0);
                    continue;
                }
                let ix = graph.node_ix(&id).unwrap();
                assert_eq!(graph.node(ix).status, Status::Pending);
                assert_eq!(graph.run_id_of(ix), 0);
                assert_eq!(graph.attempt_of(ix), FIRST_ATTEMPT);
                let next = graph
                    .claim(&claim_settings(45, 16), 100_000, u32::MAX)
                    .unwrap();
                assert_eq!(next.len(), 1);
                assert!(next[0].generation > claim[0].generation);
                assert!(graph.bind(&id, next[0].generation, 42, 100_001));
                graph.run_finished(&id, completion(42, true, false, None), 100_002);
                graph.apply_slice_report(TARGET, RUSTC, None, 3, &outputs[..count], &[]);
                assert_eq!(graph.node(ix).status, Status::Completed);
                assert_eq!(graph.run_id_of(ix), 42);
            }
        }
    }

    fn build_dependency(owner: SubmissionNode) -> (Graph, PublishedSliceRow, PublishedSliceRow) {
        let mut owner = owner;
        owner.deps = vec![0];
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![1],
            nodes: vec![segmentation_host(), owner],
        };
        let mut graph = Graph::default();
        graph.merge(&tree, 0).unwrap();
        let mut native = published_row("unicode-segmentation", UnitKind::Linked);
        native.unit_shape.side = UnitSide::Host;
        let mut explicit = native.clone();
        explicit.unit_shape.invocation = UnitInvocation::Target;
        (graph, native, explicit)
    }

    #[test]
    fn native_library_waits_for_both_build_script_invocations() {
        let (mut graph, native, explicit) = build_dependency(sub("owner"));
        graph.apply_slice_report(TARGET, RUSTC, None, 1, &[native], &[]);
        assert!(!is_ready(&graph, "owner"));
        let rows = std::slice::from_ref(&explicit);
        graph.apply_slice_report(TARGET, RUSTC, Some(1), 2, rows, &[]);
        assert!(is_ready(&graph, "owner"));
        graph.apply_slice_report(TARGET, RUSTC, Some(2), 3, &[], rows);
        assert!(!is_ready(&graph, "owner"));
        graph.apply_slice_report(TARGET, RUSTC, Some(3), 4, rows, &[]);
        assert!(is_ready(&graph, "owner"));
    }

    #[test]
    fn restored_native_host_proof_is_checked_against_the_published_table() {
        for complete in [false, true] {
            let (mut graph, native, explicit) = build_dependency(sub("owner"));
            let native_mask = super::shape_bit(native.unit_shape);
            let rows = if complete {
                vec![native, explicit]
            } else {
                vec![native]
            };
            graph.apply_slice_report(TARGET, RUSTC, None, 1, &rows, &[]);
            let owner = graph.node_ix(&id("owner")).unwrap();
            let edge = graph.edge_range(owner).next().unwrap();
            graph.edges.set_requirement(edge, native_mask);
            graph.edges.set_met(edge, true);
            let restored = round_trip(&graph);
            assert_eq!(is_ready(&restored, "owner"), complete);
            assert_eq!(
                restored.edges.required(edge),
                restored.own_mask(restored.edges.dep(edge))
            );
            assert_eq!(restored.published_overlay_len(), 0);
        }
    }

    #[test]
    fn cross_build_only_needs_the_explicit_host_invocation() {
        let owner = wasm_sub("owner", vec![0]);
        let task_id = owner.task_id.clone();
        let (mut graph, _, explicit) = build_dependency(owner);
        graph.apply_slice_report(TARGET, RUSTC, None, 1, &[explicit], &[]);
        let ix = graph.node_ix(&task_id).unwrap();
        assert!(graph.dispatchable(ix));
        assert!(round_trip(&graph).dispatchable(ix));
    }

    fn publish(graph: &mut Graph, name: &str) -> u32 {
        let live = graph.slice_generation(TARGET, RUSTC);
        graph.apply_slice_report(
            TARGET,
            RUSTC,
            live,
            live.map_or(1, |live| live + 1),
            &[
                published_row(name, UnitKind::Linked),
                published_row(name, UnitKind::Unlinked),
            ],
            &[],
        )
    }

    fn report(
        graph: &mut Graph,
        base: Option<i64>,
        generation: i64,
        added: &[&str],
        retired: &[&str],
    ) -> Result<(), QueueError> {
        graph.check_slice_report(TARGET, RUSTC, base, generation, 0, 1)?;
        let rows = |names: &[&str]| -> Vec<PublishedSliceRow> {
            names
                .iter()
                .flat_map(|name| {
                    [
                        published_row(name, UnitKind::Linked),
                        published_row(name, UnitKind::Unlinked),
                    ]
                })
                .collect()
        };
        graph.apply_slice_report(
            TARGET,
            RUSTC,
            base,
            generation,
            &rows(added),
            &rows(retired),
        );
        Ok(())
    }

    fn is_ready(graph: &Graph, name: &str) -> bool {
        let ix = graph.node_ix(&id(name)).expect("node");
        graph
            .ready_sets()
            .any(|set| set.iter().any(|&(_, at)| at == ix))
    }

    /// A delta that does not extend the slice's live generation is
    /// refused — the gap a lost report leaves — and a full report
    /// restarts the sequence (stow#1049).
    #[test]
    fn a_slice_report_that_leaves_a_gap_is_refused() {
        let mut graph = Graph::default();
        let conflict = |result: Result<(), QueueError>| {
            assert!(
                matches!(result, Err(QueueError::SliceReportConflict(_))),
                "{result:?}"
            );
        };
        // A delta on a slice the scheduler never saw.
        conflict(report(&mut graph, Some(1), 2, &["a"], &[]));
        report(&mut graph, None, 1, &["a"], &[]).expect("a full report");
        assert_eq!(graph.slice_generation(TARGET, RUSTC), Some(1));
        report(&mut graph, Some(1), 2, &["b"], &[]).expect("the next delta");
        // A lost generation 3: the delta based on it names a base the
        // scheduler never received.
        conflict(report(&mut graph, Some(3), 4, &["c"], &[]));
        // A replayed delta is stale.
        conflict(report(&mut graph, Some(1), 2, &["b"], &[]));
        // A base that skips ahead of its own generation.
        conflict(report(&mut graph, Some(2), 4, &["c"], &[]));
        assert_eq!(graph.slice_generation(TARGET, RUSTC), Some(2));
        assert!(graph.is_published(&id("a")) && graph.is_published(&id("b")));
        assert!(!graph.is_published(&id("c")));
        // The resync a conflict asks for: a full report whose
        // generation restarts below the live one.
        report(&mut graph, None, 1, &["a", "b", "c"], &[]).expect("resync");
        assert_eq!(graph.slice_generation(TARGET, RUSTC), Some(1));
        assert!(graph.is_published(&id("c")));
    }

    /// A full report replaces the slice's set: what the slice held and
    /// the report no longer lists is retired, and the nodes waiting on
    /// it wait again.
    #[test]
    fn a_full_report_replaces_the_slice_set() {
        let mut graph = Graph::default();
        report(&mut graph, None, 1, &["a", "b"], &[]).expect("first report");
        assert!(graph.is_published(&id("a")) && graph.is_published(&id("b")));
        report(&mut graph, None, 1, &["b", "c"], &[]).expect("replacing report");
        assert!(!graph.is_published(&id("a")), "a left the slice");
        assert!(graph.is_published(&id("b")) && graph.is_published(&id("c")));
        // A live dependent flips back to waiting when its dependency
        // leaves the slice.
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        report(&mut graph, None, 1, &["c"], &[]).expect("c published");
        assert!(is_ready(&graph, "b"), "b is released by c");
        report(&mut graph, None, 1, &[], &[]).expect("empty replacement");
        assert!(!is_ready(&graph, "b"), "b waits on c again");
        assert!(!graph.is_published(&id("c")));
    }

    /// One part of a full report naming `added`, validated as the
    /// route validates it.
    fn part_report(
        graph: &mut Graph,
        generation: i64,
        part: u32,
        parts: u32,
        added: &[&str],
    ) -> Result<(), QueueError> {
        graph.check_slice_report(TARGET, RUSTC, None, generation, part, parts)?;
        let rows: Vec<PublishedSliceRow> = added
            .iter()
            .flat_map(|name| {
                [
                    published_row(name, UnitKind::Linked),
                    published_row(name, UnitKind::Unlinked),
                ]
            })
            .collect();
        graph.apply_slice_report_part(SliceReportPart {
            target: TARGET,
            rustc_version: RUSTC,
            base_generation: None,
            generation,
            part,
            parts,
            added: &rows,
            retired: &[],
        });
        Ok(())
    }

    /// A multi-part full report acts on nothing until its last part
    /// arrives and applies as one replacement then; a delta part 0 on
    /// the live generation supersedes an incomplete staged full report
    /// (stow#1614).
    #[test]
    fn a_multi_part_full_report_applies_with_its_last_part() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        report(&mut graph, None, 1, &["x"], &[]).expect("live set");
        part_report(&mut graph, 5, 0, 3, &["c"]).expect("part 0");
        part_report(&mut graph, 5, 1, 3, &["b"]).expect("part 1");
        assert_eq!(graph.staged_part_count(), 2);
        assert_eq!(graph.slice_generation(TARGET, RUSTC), Some(1));
        let held = graph.slice_generations();
        assert_eq!(
            held.iter()
                .map(|slice| (slice.generation, slice.staged_generation))
                .collect::<Vec<_>>(),
            [(1, Some(5))],
            "the status names the staged report a replay must supersede"
        );
        assert!(graph.is_published(&id("x")), "the live set stands");
        assert!(!graph.is_published(&id("c")) && !graph.is_published(&id("b")));
        assert!(!is_ready(&graph, "b"), "nothing acts on a staged report");
        part_report(&mut graph, 5, 2, 3, &["a"]).expect("last part");
        assert_eq!(graph.staged_part_count(), 0);
        assert_eq!(graph.slice_generation(TARGET, RUSTC), Some(5));
        assert!(
            !graph.is_published(&id("x")),
            "the full report replaced the set"
        );
        for name in ["a", "b", "c"] {
            assert!(graph.is_published(&id(name)), "{name}");
        }
        assert!(
            graph.node_ix(&id("a")).is_none(),
            "the nodes the report serves leave the graph with the last part"
        );
        // An interrupted full report behind the live generation is
        // superseded cleanly by a delta on that live generation.
        part_report(&mut graph, 6, 0, 2, &["w"]).expect("interrupted full part 0");
        assert_eq!(graph.staged_part_count(), 1);
        report(&mut graph, Some(5), 6, &["z"], &[]).expect("delta supersedes staged full");
        assert_eq!(graph.staged_part_count(), 0);
        assert_eq!(graph.slice_generation(TARGET, RUSTC), Some(6));
        assert!(graph.is_published(&id("z")) && !graph.is_published(&id("w")));
    }

    /// stow#1614: a multi-part delta applies each part's rows without
    /// retaining `PublishedSliceRow` vectors in `staged_slices`,
    /// survives a mid-report snapshot, and advances `slice_generations`
    /// with its last part.
    #[test]
    fn a_multi_part_delta_streams_rows_and_survives_the_snapshot() {
        let mut graph = Graph::default();
        report(&mut graph, None, 292, &["a", "b"], &[]).expect("live 292");
        let delta_part = |graph: &mut Graph,
                          part: u32,
                          parts: u32,
                          added: &[&str],
                          retired: &[&str]|
         -> Result<(), QueueError> {
            graph.check_slice_report(TARGET, RUSTC, Some(292), 293, part, parts)?;
            let rows = |names: &[&str]| -> Vec<PublishedSliceRow> {
                names
                    .iter()
                    .flat_map(|name| {
                        [
                            published_row(name, UnitKind::Linked),
                            published_row(name, UnitKind::Unlinked),
                        ]
                    })
                    .collect()
            };
            graph.apply_slice_report_part(SliceReportPart {
                target: TARGET,
                rustc_version: RUSTC,
                base_generation: Some(292),
                generation: 293,
                part,
                parts,
                added: &rows(added),
                retired: &rows(retired),
            });
            Ok(())
        };
        delta_part(&mut graph, 0, 3, &["c"], &["a"]).expect("delta part 0");
        assert_eq!(graph.slice_generation(TARGET, RUSTC), Some(292));
        assert_eq!(graph.staged_part_count(), 1);
        assert!(
            graph.staged_slices.values().all(|s| s.masks.is_empty()),
            "staged delta parts retain no staged mask entries"
        );
        let mut restored = round_trip(&graph);
        assert_eq!(restored.staged_slices, graph.staged_slices);
        // Restarting from part 0 after an interruption is idempotent.
        delta_part(&mut restored, 0, 3, &["c"], &["a"]).expect("replayed part 0");
        delta_part(&mut restored, 1, 3, &["d"], &[]).expect("delta part 1");
        let mut restored = round_trip(&restored);
        assert_eq!(restored.slice_generation(TARGET, RUSTC), Some(292));
        delta_part(&mut restored, 2, 3, &["e"], &[]).expect("delta last part");
        assert_eq!(restored.staged_part_count(), 0);
        assert_eq!(restored.slice_generation(TARGET, RUSTC), Some(293));
        assert!(!restored.is_published(&id("a")));
        for name in ["b", "c", "d", "e"] {
            assert!(restored.is_published(&id(name)), "{name}");
        }
    }

    /// A staged report is part of the snapshot: the parts that arrived
    /// before it survive, and the rest complete the report.
    #[test]
    fn staged_parts_survive_the_snapshot() {
        let mut graph = Graph::default();
        part_report(&mut graph, 5, 0, 3, &["a"]).expect("part 0");
        part_report(&mut graph, 5, 1, 3, &["b"]).expect("part 1");
        let mut restored = round_trip(&graph);
        assert_eq!(restored.staged_slices, graph.staged_slices);
        assert_eq!(restored.slice_generation(TARGET, RUSTC), None);
        part_report(&mut restored, 5, 2, 3, &["c"]).expect("last part");
        assert_eq!(restored.slice_generation(TARGET, RUSTC), Some(5));
        for name in ["a", "b", "c"] {
            assert!(restored.is_published(&id(name)), "{name}");
        }
        assert_eq!(restored.staged_part_count(), 0);
    }

    /// A large multi-part full report folds shapes into `(IdKey -> mask)` on
    /// arrival, streams across multiple 112 KiB raw `ChunkKind::Staged` rows
    /// without losing or repeating keys, and counts toward `resident_bytes`.
    #[test]
    fn staged_full_report_folds_masks_streams_multi_row_snapshot_and_counts_in_budget() {
        let mut graph = Graph::default();
        let names: Vec<String> = (0..22_000).map(|i| format!("crate-{i:05}")).collect();
        let part0_rows: Vec<PublishedSliceRow> = names
            .iter()
            .map(|name| published_row(name, UnitKind::Linked))
            .collect();
        let part1_rows: Vec<PublishedSliceRow> = names[..11_000]
            .iter()
            .map(|name| published_row(name, UnitKind::Unlinked))
            .collect();
        let part2_rows: Vec<PublishedSliceRow> = names[11_000..]
            .iter()
            .map(|name| published_row(name, UnitKind::Unlinked))
            .collect();

        let base_bytes = graph.resident_bytes();
        graph
            .check_slice_report(TARGET, RUSTC, None, 10, 0, 3)
            .expect("check part 0");
        graph.apply_slice_report_part(SliceReportPart {
            target: TARGET,
            rustc_version: RUSTC,
            base_generation: None,
            generation: 10,
            part: 0,
            parts: 3,
            added: &part0_rows,
            retired: &[],
        });
        graph
            .check_slice_report(TARGET, RUSTC, None, 10, 1, 3)
            .expect("check part 1");
        graph.apply_slice_report_part(SliceReportPart {
            target: TARGET,
            rustc_version: RUSTC,
            base_generation: None,
            generation: 10,
            part: 1,
            parts: 3,
            added: &part1_rows,
            retired: &[],
        });

        assert_eq!(graph.resident_counts().staged_masks, names.len());
        let with_staged_bytes = graph.resident_bytes();
        assert!(
            with_staged_bytes > base_bytes,
            "staged masks must count toward resident_bytes"
        );
        assert!(
            matches!(
                graph.ensure_within(with_staged_bytes - 1),
                Err(QueueError::GraphExceedsBudget { .. })
            ),
            "ensure_within must enforce staged_masks budget"
        );
        // 22,000 folded 17-byte entries stay far under raw PublishedSliceRow storage.
        let staged_mem = graph.occupancy().staged_slices;
        assert!(
            staged_mem < 2 * 1024 * 1024,
            "22,000 staged keys should stay compact, got {staged_mem} B"
        );

        // Verify the raw staged chunk spans >1 112 KiB row and round-trips cleanly.
        let plan = graph.snapshot_plan();
        let staged_rows: usize = plan
            .spans
            .iter()
            .filter(|span| format!("{span:?}").contains("Staged"))
            .map(|&span| {
                let mut encoder = graph.snapshot_encoder(span);
                let mut rows = 0;
                while encoder.next_row(&graph).expect("row").is_some() {
                    rows += 1;
                }
                rows
            })
            .sum();
        assert!(
            staged_rows >= 2,
            "22,000 × 19 B records must span at least 2 raw rows, got {staged_rows}"
        );

        let mut restored = round_trip(&graph);
        assert_eq!(restored.staged_slices, graph.staged_slices);
        assert_eq!(restored.resident_counts().staged_masks, names.len());

        restored
            .check_slice_report(TARGET, RUSTC, None, 10, 2, 3)
            .expect("check part 2");
        restored.apply_slice_report_part(SliceReportPart {
            target: TARGET,
            rustc_version: RUSTC,
            base_generation: None,
            generation: 10,
            part: 2,
            parts: 3,
            added: &part2_rows,
            retired: &[],
        });
        assert_eq!(restored.staged_part_count(), 0);
        assert_eq!(restored.resident_counts().staged_masks, 0);
        assert_eq!(restored.slice_generation(TARGET, RUSTC), Some(10));
        assert!(restored.is_published(&id(&names[0])));
        assert!(restored.is_published(&id(&names[1_599])));
        assert!(restored.is_published(&id(&names[1_600])));
        assert!(restored.is_published(&id(&names[3_199])));
    }

    /// A newer full report supersedes an incomplete one: its part 0
    /// restarts the staging, and the older report's later parts are
    /// refused.
    #[test]
    fn a_newer_report_supersedes_the_staged_one() {
        let mut graph = Graph::default();
        part_report(&mut graph, 5, 0, 2, &["a"]).expect("part 0");
        part_report(&mut graph, 6, 0, 2, &["b"]).expect("newer part 0");
        assert_eq!(graph.staged_part_count(), 1);
        let stale = part_report(&mut graph, 5, 1, 2, &["c"]);
        assert!(
            matches!(stale, Err(QueueError::SliceReportConflict(_))),
            "{stale:?}"
        );
        part_report(&mut graph, 6, 1, 2, &["d"]).expect("newer last part");
        assert_eq!(graph.slice_generation(TARGET, RUSTC), Some(6));
        assert!(graph.is_published(&id("b")) && graph.is_published(&id("d")));
        assert!(
            !graph.is_published(&id("a")),
            "the superseded part never applied"
        );
        // A whole full report supersedes a staged one as well.
        part_report(&mut graph, 7, 0, 2, &["e"]).expect("part 0");
        part_report(&mut graph, 8, 0, 1, &["f"]).expect("whole report");
        assert_eq!(graph.staged_part_count(), 0);
        assert_eq!(graph.slice_generation(TARGET, RUSTC), Some(8));
        assert!(graph.is_published(&id("f")) && !graph.is_published(&id("e")));
    }

    /// Part metadata that contradicts itself or its staged report is
    /// refused, and an out-of-order part is a conflict.
    #[test]
    fn inconsistent_part_metadata_is_refused() {
        let mut graph = Graph::default();
        let invariant = |result: Result<(), QueueError>| {
            assert!(
                matches!(result, Err(QueueError::Invariant(_))),
                "{result:?}"
            );
        };
        let conflict = |result: Result<(), QueueError>| {
            assert!(
                matches!(result, Err(QueueError::SliceReportConflict(_))),
                "{result:?}"
            );
        };
        invariant(part_report(&mut graph, 5, 2, 2, &["a"]));
        invariant(part_report(&mut graph, 5, 0, 0, &["a"]));
        conflict(part_report(&mut graph, 5, 1, 2, &["a"]));
        part_report(&mut graph, 5, 0, 3, &["a"]).expect("part 0");
        // The part count changes inside one report.
        invariant(part_report(&mut graph, 5, 1, 4, &["b"]));
        // Skipping a part.
        conflict(part_report(&mut graph, 5, 2, 3, &["b"]));
        part_report(&mut graph, 5, 1, 3, &["b"]).expect("part 1");
        // Repeating one.
        conflict(part_report(&mut graph, 5, 1, 3, &["b"]));
        // Continuing a staged full report with a delta part > 0 is a conflict.
        conflict(graph.check_slice_report(TARGET, RUSTC, Some(5), 6, 2, 3));
        assert_eq!(graph.staged_part_count(), 2, "refusals stage nothing");
    }

    /// Generations and slice membership survive the snapshot.
    #[test]
    fn slice_generations_and_members_round_trip_the_snapshot() {
        let mut graph = Graph::default();
        report(&mut graph, None, 1, &["a", "b"], &[]).expect("full");
        report(&mut graph, Some(1), 2, &["c"], &["a"]).expect("delta");
        let mut restored = round_trip(&graph);
        assert_eq!(restored.slice_generation(TARGET, RUSTC), Some(2));
        assert!(restored.is_published(&id("c")) && !restored.is_published(&id("a")));
        // The restored members index drives a replacement.
        report(&mut restored, None, 1, &["c"], &[]).expect("replace");
        assert!(!restored.is_published(&id("b")));
    }

    fn status_of(graph: &Graph, name: &str) -> Option<Status> {
        graph.node_ix(&id(name)).map(|ix| graph.node(ix).status)
    }

    /// Nodes in the ready and deferred sets — total dispatchable entries.
    fn ready_count(graph: &Graph) -> usize {
        graph.ready_count() as usize
    }

    /// The pending index recomputed by walking the arena — what
    /// `index_pending` keeps through every transition must equal it.
    fn assert_pending_index(graph: &Graph) {
        use stow_types::api::{QueueSelector, QueueTaskStatus as S};

        for status in 0..Status::COUNT {
            let expected: Vec<_> = graph
                .nodes
                .iter()
                .enumerate()
                .filter(|(_, node)| node.status.has_state() && node.status.index() == status)
                .map(|(ix, _)| ix)
                .collect();
            assert_eq!(
                graph.by_status[status].ones().collect::<Vec<_>>(),
                expected,
                "status index {status}"
            );
        }
        for status in [
            S::Pending,
            S::Blocked,
            S::Dispatched,
            S::Running,
            S::Completed,
            S::Failed,
        ] {
            for older_than_secs in [None, Some(1)] {
                let selector = QueueSelector {
                    status: Some(status),
                    older_than_secs,
                    ..QueueSelector::default()
                };
                let expected: Vec<_> = (0u32..)
                    .zip(&graph.nodes)
                    .filter(|&(ix, node)| {
                        node.status.has_state()
                            && Graph::wire_status(node) == status
                            && older_than_secs.is_none_or(|secs| {
                                graph.state(ix).updated_ms()
                                    <= 1_000_000
                                        - i64::try_from(secs).expect("test age fits") * 1000
                            })
                    })
                    .map(|(ix, _)| ix)
                    .collect();
                let found: Vec<_> = graph.select(&selector, 1_000_000).expect("sel").collect();
                assert_eq!(found, expected);
            }
        }
        let mut target_counts = vec![[0u32; Status::COUNT]; graph.targets.len()];
        let mut target_blocked = vec![0u32; graph.targets.len()];
        let mut inflight = (0u32, 0u32);
        let mut blocked = 0u32;
        let mut miss = 0u32;
        let mut human = BTreeSet::new();
        let mut ages: BTreeMap<i64, u32> = BTreeMap::new();
        for (ix, node) in (0u32..).zip(&graph.nodes) {
            target_counts[usize::from(node.target)][node.status.index()] += 1;
            if matches!(node.status, Status::Dispatched | Status::Running) {
                inflight.0 += 1;
                inflight.1 += u32::from(
                    graph.targets[usize::from(node.target)].family == Some(RunnerFamily::MacOs),
                );
            }
            if node.status != Status::Pending {
                continue;
            }
            blocked += u32::from(node.flags.blocked());
            target_blocked[usize::from(node.target)] += u32::from(node.flags.blocked());
            miss += u32::from(node.flags.lane() == Lane::Miss);
            if node.flags.lane() == Lane::Human {
                human.insert(ix);
            }
            *ages.entry(graph.state(ix).first_requested).or_default() += 1;
        }
        assert_eq!(graph.pending_blocked, blocked, "blocked pending nodes");
        assert_eq!(graph.inflight(), inflight, "runner occupancy");
        assert_eq!(graph.pending_miss, miss, "pending miss nodes");
        assert_eq!(graph.human_pending, human, "pending human nodes");
        assert_eq!(graph.pending_ages, ages, "pending request instants");
        let status = graph.admin_status(0).expect("admin status");
        assert_eq!(status.targets.len(), graph.targets.len());
        for (ix, target) in graph.targets.iter().enumerate() {
            assert_eq!(target.counts, target_counts[ix], "{} counts", target.name);
            assert_eq!(
                target.pending_blocked, target_blocked[ix],
                "{} blocked",
                target.name
            );
            let reported = &status.targets[ix];
            assert_eq!(reported.target.as_str(), &*target.name);
            assert_eq!(reported.pending, target_counts[ix][Status::Pending.index()]);
            assert_eq!(
                reported.dispatched,
                target_counts[ix][Status::Dispatched.index()]
            );
            assert_eq!(reported.running, target_counts[ix][Status::Running.index()]);
            assert_eq!(reported.failed, target_counts[ix][Status::Failed.index()]);
            assert_eq!(reported.blocked, target_blocked[ix]);
        }
    }

    /// What a wake decodes when the store holds exactly this graph's
    /// plan — every row of every dirty span, in key order.
    fn round_trip(graph: &Graph) -> Graph {
        let plan = graph.snapshot_plan();
        let mut loader = SnapshotLoader::new(u64::MAX);
        for span in plan.spans {
            let mut encoder = graph.snapshot_encoder(span);
            let mut sub = 0i64;
            while let Some(payload) = encoder.next_row(graph).expect("row") {
                loader.apply(span.lo_key() + sub, &payload).expect("apply");
                sub += 1;
            }
        }
        let (mut restored, needs) = loader.finish().expect("load");
        restored
            .restore_coverage(
                &needs,
                &mut super::TestTable(&graph.test_table_after_snapshot()),
            )
            .unwrap();
        restored.adopt_test_store(graph);
        restored
    }

    #[test]
    fn breaker_rollup_matches_exact_history_after_eviction_and_reload() {
        let mut graph = Graph::default();
        for index in 0..(ATTEMPT_OUTCOME_CAP + 300) {
            let at = i64::try_from(index).expect("index") * 137;
            graph.record_attempt_outcome(AttemptOutcome {
                task_id: format!("task-{index}"),
                generation_id: "1".to_owned(),
                attempt: 1,
                target: if index % 2 == 0 {
                    "wasm32-unknown-unknown"
                } else {
                    "aarch64-apple-darwin"
                }
                .to_owned(),
                failure_class: (index % 3 == 0).then(|| "compile failed".to_owned()),
                source_failure: (index % 7 == 0).then_some(
                    stow_types::api::SourceFailureVerification {
                        run_id: 1,
                        run_attempt: 1,
                        job_id: 1,
                    },
                ),
                run_id: index.to_string(),
                // Completion timestamps need not arrive in sorted order.
                finished_at_ms: if index % 5 == 0 { at - 90_000 } else { at },
            });
        }
        assert_eq!(graph.attempt_outcomes.len(), ATTEMPT_OUTCOME_CAP);
        graph.dirty.outcomes = true;
        let restored = round_trip(&graph);
        for source in [&graph, &restored] {
            for cutoff in [
                -90_001, -60_000, -1, 0, 1, 59_999, 60_000, 60_001, 120_000, 590_017, 999_999,
            ] {
                let mut expected = BTreeMap::<&str, (u64, u64)>::new();
                for outcome in &source.attempt_outcomes {
                    if outcome.finished_at_ms >= cutoff && outcome.source_failure.is_none() {
                        let count = expected.entry(outcome.target.as_str()).or_default();
                        count.0 += 1;
                        count.1 += u64::from(outcome.failure_class.is_some());
                    }
                }
                assert_eq!(
                    source.attempt_tallies_since(cutoff),
                    expected,
                    "cutoff {cutoff}"
                );
                assert_eq!(
                    source.attempt_tallies_since(cutoff),
                    graph.attempt_tallies_since(cutoff),
                    "reloaded cutoff {cutoff}"
                );
            }
        }
    }

    #[test]
    fn every_node_string_must_exist_when_the_graph_wakes() {
        for field in 0..3 {
            let mut graph = Graph::default();
            graph.merge(&chain(), 1000).unwrap();
            let invalid = PackedId::new(u32::try_from(graph.intern.len()).unwrap()).unwrap();
            let node = &mut graph.nodes[0];
            *[&mut node.crate_name, &mut node.version, &mut node.features][field] = invalid;
            assert!(
                matches!(graph.rebuild_after_load(),Err(QueueError::Invariant(message)) if message.contains("missing string"))
            );
        }
    }

    #[test]
    fn eligibility_and_closure_bits_change_independently() {
        for local in [true, false] {
            for missing in [true, false] {
                let mut flags = Coverage::new(local);
                assert!(!flags.incomplete());
                flags.set_incomplete(missing);
                assert_eq!(flags.local(), local);
                flags.set_local(!local);
                assert_eq!(flags.incomplete(), missing);
                flags.set_incomplete(!missing);
                assert_eq!((flags.local(), flags.incomplete()), (!local, !missing));
            }
        }
    }

    #[test]
    fn records_keep_their_sizes() {
        assert_eq!(size_of::<Node>(), 44);
        assert_eq!(size_of::<State>(), 24);
    }

    #[test]
    fn merge_inserts_and_dedups_by_task_id() {
        let mut graph = Graph::default();
        let report = graph.merge(&chain(), 1000).expect("merge");
        assert_eq!((report.inserted, report.merged), (3, 0));
        let report = graph.merge(&chain(), 2000).expect("remerge");
        assert_eq!((report.inserted, report.merged), (0, 3));
        assert_eq!(graph.status().pending, 3);
    }

    #[test]
    fn merge_refuses_non_stable_rustc_and_claim_refuses_preexisting_logged_node() {
        let mut tree = solo();
        tree.nodes[0].rustc_version =
            WireRustcVersion::parse("1.101.0-nightly").expect("wire rustc");
        tree.nodes[0].task_id = minted_id(&tree.nodes[0]);
        let nightly_id = tree.nodes[0].task_id.clone();

        // Live submissions refuse non-stable rustc versions.
        assert!(matches!(
            super::ValidatedSubmission::new(&tree),
            Err(QueueError::Invariant(_))
        ));
        // Already-logged rows still replay through `logged` so existing
        // event logs wake cleanly, and `claim_nodes` refuses them into
        // `Failed` without ever dispatching them.
        let validated = super::ValidatedSubmission::logged(&tree).expect("logged replays");
        let mut graph = Graph::default();
        let empty = HashMap::new();
        graph
            .merge_validated(&validated, 0, &mut super::TestTable(&empty))
            .expect("replay merge");
        assert_eq!(graph.status().pending, 1);

        let pass = graph
            .claim_nodes(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim pass");
        assert!(pass.claims.is_empty(), "nightly node must never dispatch");
        assert_eq!(pass.refusals.len(), 1);
        let ix = graph.node_ix(&nightly_id).expect("node");
        assert_eq!(graph.node(ix).status, Status::Failed);
        assert!(
            graph
                .error_of(ix)
                .is_some_and(|error| error.contains("1.101.0-nightly") && error.contains("stable")),
            "refusal error names the non-stable rustc"
        );
    }

    #[test]
    fn reconcile_runs_ignores_non_stable_title_prefix() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let ix = graph.node_ix(&id("solo")).expect("node");
        graph.mark_claimed(ix, 1, 0);
        graph.reconcile_runs(
            &[listing(
                77,
                &format!("nightly-{}", id("solo")),
                CiRunStatus::InProgress,
            )],
            5_000,
        );
        assert_eq!(graph.run_id_of(ix), 0, "non-stable prefix must not bind");
        assert_eq!(graph.external_total(), 1);
    }

    #[test]
    fn merge_refuses_an_id_its_columns_do_not_derive() {
        let mut tree = solo();
        tree.nodes[0].task_id = "not-the-canonical-id".to_owned();
        let mut graph = Graph::default();
        assert!(matches!(
            graph.merge(&tree, 0),
            Err(QueueError::Invariant(_))
        ));
        assert!(matches!(
            super::ValidatedSubmission::new(&tree),
            Err(QueueError::Invariant(_))
        ));
    }

    #[test]
    fn ids_re_mint_from_the_node() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        for name in ["a", "b", "c"] {
            let ix = graph.node_ix(&id(name)).expect("node");
            assert_eq!(graph.task_id_of(ix), id(name));
        }
        assert!(graph.node_ix("c-id").is_none());
    }

    #[test]
    fn gate_blocks_until_dep_publishes() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        // Only the leaf is ready; a and b sit behind unmet edges.
        assert_eq!(ready_count(&graph), 1);
        let claimed = graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim");
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].task_id, id("c"));
    }

    #[test]
    fn resubmitting_a_retired_dependency_restores_one_claimable_slot() {
        for base in [None, Some(1)] {
            let mut graph = Graph::default();
            let tree = chain();
            graph.merge(&tree, 0).expect("merge");
            publish(&mut graph, "c");
            assert!(is_ready(&graph, "b"));
            let retired = if base.is_some() { &["c"][..] } else { &[] };
            report(&mut graph, base, 2, &[], retired).expect("withdraw");
            assert!(!graph.is_published(&id("c")));
            assert!(!is_ready(&graph, "b"));
            let edges = graph.edges.len();
            let revived = graph.merge(&tree, 50_000).expect("submit again");
            assert_eq!(revived.inserted, 1);
            assert_eq!(revived.digests.len(), 1);
            assert_eq!(graph.merge(&tree, 50_001).expect("duplicate").inserted, 0);
            assert_eq!(graph.edges.len(), edges);
            let claimed = graph
                .claim(&claim_settings(45, 16), 60_000, u32::MAX)
                .expect("claim");
            assert_eq!(claimed.len(), 1);
            assert_eq!(claimed[0].task_id, id("c"));
            let payload = graph.claimed_payload(&claimed[0]).expect("restored digest");
            assert_eq!(payload.task_id, tree.nodes[0].task_id);
            publish(&mut graph, "c");
            assert!(is_ready(&graph, "b"));
        }
    }

    #[test]
    fn a_withdrawal_gates_the_entire_published_chain_across_reload() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).unwrap();
        report(&mut graph, None, 1, &["c", "b"], &[]).unwrap();
        assert!(is_ready(&graph, "a"));
        let row = published_row("c", UnitKind::Linked);
        graph.apply_slice_report(TARGET, RUSTC, Some(1), 2, &[], std::slice::from_ref(&row));
        assert_eq!(ready_count(&graph), 0);
        assert_eq!(status_of(&graph, "b"), Some(Status::Published));
        let mut graph = round_trip(&graph);
        assert!(
            graph
                .claim(&claim_settings(45, 16), 1, u32::MAX)
                .unwrap()
                .is_empty()
        );
        assert_eq!(graph.merge(&chain(), 2).unwrap().inserted, 1);
        assert!(is_ready(&graph, "c"));
        assert!(!is_ready(&graph, "a"));
        graph.apply_slice_report(TARGET, RUSTC, Some(2), 3, &[row], &[]);
        assert!(is_ready(&graph, "a"));
    }

    #[test]
    fn incomplete_published_branches_gate_a_fresh_consumer_in_either_order() {
        for reverse in [false, true] {
            let mut graph = Graph::default();
            report(&mut graph, None, 1, &["b", "d"], &[]).unwrap();
            let mut tree = chain();
            let mut d = sub("d");
            d.deps = vec![0, 4];
            tree.nodes.extend([d, sub("e")]);
            tree.nodes[2].deps.push(3);
            if reverse {
                tree.nodes.reverse();
                for node in &mut tree.nodes {
                    for dep in &mut node.deps {
                        *dep = 4 - *dep;
                    }
                }
            }
            graph.merge(&tree, 0).unwrap();
            assert_eq!(ready_count(&graph), 2);
            assert!(!is_ready(&graph, "a"));
            publish(&mut graph, "c");
            assert!(!is_ready(&graph, "a"));
            publish(&mut graph, "e");
            assert!(is_ready(&graph, "a"));
            report(&mut graph, Some(3), 4, &[], &["c"]).unwrap();
            assert!(!is_ready(&graph, "a"));
            publish(&mut graph, "c");
            assert!(is_ready(&graph, "a"));
        }
    }

    #[test]
    fn publish_flips_edges_and_releases_dependents() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim c");
        graph.run_finished(&id("c"), completion(100, true, false, None), 50_000);
        let flips = publish(&mut graph, "c");
        assert_eq!(flips, 1, "b's edge to c flips");
        // b still depends on c, so c is retained without queue state.
        assert_eq!(status_of(&graph, "c"), Some(Status::Published));
        let claimed = graph
            .claim(&claim_settings(45, 16), 60_000, u32::MAX)
            .expect("claim b");
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].task_id, id("b"));
        // The payload's subgraph rebuilds c from the retained node.
        assert_eq!(
            graph
                .claimed_payload(&claimed[0])
                .expect("payload")
                .dependency_subgraph
                .nodes
                .len(),
            1
        );
        assert_eq!(
            graph
                .claimed_payload(&claimed[0])
                .expect("payload")
                .dependency_subgraph
                .nodes[0]
                .crate_name
                .as_str(),
            "c"
        );
    }

    #[test]
    fn a_published_node_is_freed_with_its_last_dependent() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        publish(&mut graph, "c");
        // b and a still hang on c through b.
        assert_eq!(status_of(&graph, "c"), Some(Status::Published));
        publish(&mut graph, "b");
        assert_eq!(status_of(&graph, "b"), Some(Status::Published));
        assert_eq!(status_of(&graph, "c"), Some(Status::Published));
        publish(&mut graph, "a");
        // a had no dependent: it goes, and b and c with it.
        for name in ["a", "b", "c"] {
            assert_eq!(status_of(&graph, name), None, "{name} freed");
            assert!(graph.is_published(&id(name)), "{name} stays published");
        }
        assert_eq!(graph.states.len() - graph.free_states.len(), 0);
        graph.compact();
        assert_eq!(graph.sizes().0, 0);
        assert_eq!(graph.edges.len(), 0);
    }

    #[test]
    fn a_new_owner_inherits_the_strongest_shared_dependency_spelling() {
        let mut graph = Graph::default();
        let mut leaf = chain();
        leaf.nodes.truncate(1);
        leaf.roots = vec![0];
        leaf.nodes[0].explicit_spelling = ExplicitSpelling::KeysApart;
        let weak = chain();
        let mut batch = [&weak, &leaf].map(|tree| super::ValidatedSubmission::new(tree).unwrap());
        graph.inherit_spellings(&mut batch).unwrap();
        assert!(
            batch[0]
                .tree
                .nodes
                .iter()
                .all(|node| node.explicit_spelling == ExplicitSpelling::KeysApart)
        );
        graph.merge(&leaf, 0).unwrap();
        graph.merge(&weak, 1).unwrap();
        for name in ["c", "b", "a"] {
            assert!(
                graph
                    .node(graph.node_ix(&id(name)).unwrap())
                    .flags
                    .explicit()
            );
        }
    }

    fn publish_explicit(graph: &mut Graph, name: &str) {
        let live = graph.slice_generation(TARGET, RUSTC).unwrap();
        let rows = [UnitKind::Linked, UnitKind::Unlinked].map(|kind| {
            let mut row = published_row(name, kind);
            row.unit_shape.invocation = UnitInvocation::Target;
            row
        });
        graph.apply_slice_report(TARGET, RUSTC, Some(live), live + 1, &rows, &[]);
    }

    #[test]
    fn restored_stronger_proof_counts_a_failed_dependency_as_blocking() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).unwrap();
        let leaf = graph.node_ix(&id("c")).unwrap();
        graph.edit_flags(leaf, super::Flags::require_explicit);
        // The old edge accepts native rows even though the task still
        // owes explicit outputs. Its failure therefore left b unblocked.
        publish(&mut graph, "c");
        fail(&mut graph, "c");
        let parent = graph.node_ix(&id("b")).unwrap();
        assert!(!graph.node(parent).flags.blocked());
        let mut graph = round_trip(&graph);
        assert!(graph.node(parent).flags.blocked());
        assert_pending_index(&graph);
        publish_explicit(&mut graph, "c");
        assert!(graph.dispatchable(parent));
        assert_pending_index(&graph);
    }

    #[test]
    fn a_stronger_leaf_closes_existing_parent_gates_across_replay_and_restore() {
        let mut original = Graph::default();
        original.merge(&chain(), 0).unwrap();
        publish(&mut original, "c");
        publish(&mut original, "b");
        assert!(is_ready(&original, "a"));
        let mut leaf = chain();
        leaf.nodes.truncate(1);
        leaf.roots = vec![0];
        leaf.nodes[0].explicit_spelling = ExplicitSpelling::KeysApart;
        for from_snapshot in [false, true] {
            let mut graph = round_trip(&original);
            if from_snapshot {
                // An older snapshot can hold the stronger leaf alone.
                let ix = graph.node_ix(&id("c")).unwrap();
                graph.edit_flags(ix, super::Flags::require_explicit);
                graph.dirty.all = true;
                graph = round_trip(&graph);
                assert_eq!(graph.status().pending, 1);
            } else {
                let mut logged = super::ValidatedSubmission::logged(&leaf).unwrap();
                let mut needs = super::PublishedNeeds::default();
                graph.merge_needs(&mut logged, &mut needs);
                assert_eq!(needs.keys().count(), 2, "read c and b once each");
                let table = graph.test_table_after_snapshot();
                let report = graph
                    .merge_validated(&logged, 1, &mut super::TestTable(&table))
                    .unwrap();
                assert_eq!(report.inserted, 1);
                assert_eq!(report.digests.len(), 1);
                assert!(is_ready(&graph, "c"));
            }
            assert!(!is_ready(&graph, "a"));
            publish_explicit(&mut graph, "c");
            assert!(!is_ready(&graph, "a"), "b still has only native rows");
            let report = graph.merge(&chain(), 2).unwrap();
            assert_eq!(report.inserted, 1);
            assert_eq!(report.unpublished, [id("b"), id("a")]);
            assert!(is_ready(&graph, "b"));
            publish_explicit(&mut graph, "b");
            graph.dirty.all = true;
            let graph = round_trip(&graph);
            assert!(is_ready(&graph, "a"));
            let payload = graph
                .task_payload(graph.node_ix(&id("a")).unwrap(), &id("a"))
                .unwrap();
            assert_eq!(payload.explicit_spelling, ExplicitSpelling::KeysApart);
            assert!(
                payload
                    .dependency_subgraph
                    .nodes
                    .iter()
                    .all(|dep| dep.keys_apart)
            );
        }
    }

    #[test]
    fn a_host_waits_for_a_stronger_target_without_inheriting_its_spelling() {
        let mut graph = Graph::default();
        let (target, mut derive) = native_shadow_pair();
        derive.deps = vec![0, 1];
        let mut tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![2],
            nodes: vec![target, segmentation_host(), derive],
        };
        graph.merge(&tree, 0).unwrap();
        let name = "unicode-segmentation";
        publish(&mut graph, name);
        let rows = [UnitInvocation::Native, UnitInvocation::Target].map(|invocation| {
            let mut row = published_row(name, UnitKind::Linked);
            row.unit_shape.side = UnitSide::Host;
            row.unit_shape.invocation = invocation;
            row
        });
        graph.apply_slice_report(TARGET, RUSTC, Some(1), 2, &rows, &[]);
        let owner = graph.node_ix(&tree.nodes[2].task_id).unwrap();
        assert!(graph.dispatchable(owner));
        tree.nodes.truncate(1);
        tree.roots = vec![0];
        tree.nodes[0].explicit_spelling = ExplicitSpelling::KeysApart;
        graph.merge(&tree, 1).unwrap();
        assert!(!graph.node(owner).flags.explicit());
        assert!(!graph.dispatchable(owner));
        publish_explicit(&mut graph, name);
        assert!(graph.dispatchable(owner));
    }

    #[test]
    fn corrected_spelling_requeues_missing_shapes_and_gates_existing_owners() {
        let mut graph = Graph::default();
        let mut tree = chain();
        graph.merge(&tree, 0).unwrap();
        publish(&mut graph, "c");
        publish(&mut graph, "b");
        assert!(is_ready(&graph, "a"));

        tree.nodes[0].explicit_spelling = ExplicitSpelling::KeysApart;
        let report = graph.merge(&tree, 1).unwrap();
        assert_eq!(report.inserted, 2);
        assert_eq!(report.digests.len(), 2);
        assert!(is_ready(&graph, "c"));
        assert!(!is_ready(&graph, "b"));
        assert!(!is_ready(&graph, "a"));
        graph.merge(&chain(), 2).unwrap();
        for name in ["c", "b", "a"] {
            let ix = graph.node_ix(&id(name)).unwrap();
            assert!(graph.node(ix).flags.explicit());
            assert!(is_ready(&graph, name));
            publish_explicit(&mut graph, name);
        }
        // A still lacks the native shapes.
        assert_eq!(status_of(&graph, "a"), Some(Status::Pending));
        publish(&mut graph, "a");
        assert_eq!(graph.status().pending, 0);
    }

    #[test]
    fn a_resubmitted_published_node_is_not_rebuilt() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        publish(&mut graph, "c");
        publish(&mut graph, "b");
        publish(&mut graph, "a");
        graph.compact();
        assert_eq!(graph.intern.len(), 0);
        assert_eq!(graph.intern.text_len(), 0);
        let report = graph.merge(&chain(), 1_000).expect("remerge");
        assert_eq!(
            (report.inserted, report.merged),
            (0, 3),
            "everything the index serves is born published"
        );
        assert_eq!(ready_count(&graph), 0);
        assert_eq!(graph.status().pending, 0);
        // Born published and unreferenced: nothing stays.
        graph.compact();
        assert_eq!(graph.sizes().0, 0);
        assert_eq!(graph.intern.len(), 0);
    }

    #[test]
    fn a_new_dependent_retains_a_published_node() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        publish(&mut graph, "c");
        publish(&mut graph, "b");
        publish(&mut graph, "a");
        graph.compact();
        let mut graph = round_trip(&graph);
        assert_eq!(graph.intern.get("c"), None);
        // d depends on c, which published and was freed: it is rebuilt
        // from the tree as a published node and kept for d.
        let c = sub("c");
        let mut d = sub("d");
        d.deps = vec![0];
        graph
            .merge(
                &SubmissionTree {
                    source: SubmissionSource::CacheMiss,
                    roots: vec![1],
                    nodes: vec![c, d],
                },
                2_000,
            )
            .expect("merge d");
        assert_eq!(status_of(&graph, "c"), Some(Status::Published));
        assert_eq!(ready_count(&graph), 1, "d's only edge is met");
        let claimed = graph
            .claim(&claim_settings(45, 16), 10_000_000, u32::MAX)
            .expect("claim d");
        assert_eq!(claimed[0].task_id, id("d"));
        assert_eq!(
            graph
                .claimed_payload(&claimed[0])
                .expect("payload")
                .dependency_subgraph
                .nodes
                .len(),
            1
        );
    }

    #[test]
    fn deferred_claim_payload_survives_compaction_and_keeps_its_attempt() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge disposable node");
        graph.merge(&chain(), 0).expect("merge chain");
        publish(&mut graph, "solo");
        publish(&mut graph, "c");
        let claims = graph
            .claim(&claim_settings(45, 16), 60_000, u32::MAX)
            .expect("claim b");
        let [claim] = claims.as_slice() else {
            panic!("expected b only");
        };
        assert_eq!(claim.task_id, id("b"));
        let before = graph.claimed_payload(claim).expect("before compaction");
        let old_ix = graph.node_ix(&claim.task_id).expect("original index");
        graph.compact();
        let new_ix = graph.node_ix(&claim.task_id).expect("compacted index");
        assert_ne!(old_ix, new_ix, "the task moved in the arena");
        graph.edit_extra(new_ix, |extra| extra.attempt += 1);
        let after = graph.claimed_payload(claim).expect("after compaction");
        assert_eq!(after.attempt, claim.attempt);
        assert_eq!(
            before.encode_dispatch_task().expect("encode before"),
            after.encode_dispatch_task().expect("encode after")
        );
    }

    /// stow#1501: the records published nodes free count as room once
    /// a compaction would drop them. A merge that fits only that way
    /// compacts first. The estimate still reserves all existing strings
    /// because the incoming tree may use any of them again.
    #[test]
    fn the_room_counts_what_a_compaction_would_reclaim() {
        let mut graph = Graph::default();
        let mut nodes: Vec<_> = (0..9_000).map(|n| sub(&format!("l{n}"))).collect();
        for n in 0..1_000u32 {
            let mut dependent = sub(&format!("d{n}"));
            dependent.deps = vec![n];
            nodes.push(dependent);
        }
        graph
            .merge(
                &SubmissionTree {
                    source: SubmissionSource::CacheMiss,
                    roots: vec![],
                    nodes,
                },
                0,
            )
            .expect("merge");
        // 600 dependents and their leaves publish: 1,200 freed records
        // and 600 edges, under the eighth the graph compacts at itself.
        let rows: Vec<_> = (0..600)
            .flat_map(|n| [format!("l{n}"), format!("d{n}")])
            .flat_map(|name| {
                [
                    published_row(&name, UnitKind::Linked),
                    published_row(&name, UnitKind::Unlinked),
                ]
            })
            .collect();
        let live = graph.slice_generation(TARGET, RUSTC);
        graph.apply_slice_report(
            TARGET,
            RUSTC,
            live,
            live.map_or(1, |live| live + 1),
            &rows,
            &[],
        );
        assert_eq!(graph.counts[Status::Free.index()], 1_200);
        assert_eq!(graph.free_edges, 600);

        let reusable = Room::of(&graph).reusable_counts().bytes();
        let resident = graph.resident_bytes();
        assert!(reusable < resident, "{reusable} < {resident}");
        let growth = occupancy::Growth {
            nodes: 1,
            stateful: 1,
            ..occupancy::Growth::default()
        };
        let lines = |line: u64| queue::SchedulerSettings {
            memory_line_bytes: line,
            small_memory_line_bytes: line,
            ..queue::SchedulerSettings::default()
        };
        // No room even after a compaction: nothing is planned.
        let mut room = Room::of(&graph);
        assert!(room.take(&lines(reusable), growth).is_err());
        assert!(!room.compact());
        // Room only after one: the merge fits and plans it.
        let settings = lines(reusable + 4_096);
        assert!(!settings.admits(resident, 1), "no room without it");
        let mut room = Room::of(&graph);
        assert_eq!(room.take(&settings, growth), Ok(()));
        assert!(room.compact());
        graph.compact();
        assert!(graph.resident_bytes() < reusable);
        let mut expected = Room::of(&graph).reusable_counts();
        // All 1,200 names are unique. Only the shared version and
        // feature list remain alongside the 8,800 surviving names.
        assert_eq!(expected.strings, 8_802);
        expected.strings += 1_200;
        expected.text += (0..600).map(|n| 2 * format!("l{n}").len()).sum::<usize>();
        assert_eq!(expected.bytes(), reusable);
        assert_eq!(graph.free_edges, 0);
    }

    #[test]
    fn compaction_keeps_ids_edges_and_the_ready_set() {
        let mut graph = Graph::default();
        // Leaves l0..l1999, each with a dependent d0..d1999.
        let mut nodes = Vec::new();
        for n in 0..2_000 {
            nodes.push(sub(&format!("l{n}")));
        }
        for n in 0..2_000u32 {
            let mut dependent = sub(&format!("d{n}"));
            dependent.deps = vec![n];
            nodes.push(dependent);
        }
        graph
            .merge(
                &SubmissionTree {
                    source: SubmissionSource::CacheMiss,
                    roots: vec![],
                    nodes,
                },
                0,
            )
            .expect("merge");
        // Publish every leaf of the first half, then their dependents:
        // the freed leaves and dependents leave holes in the arena.
        for n in 0..1_000 {
            publish(&mut graph, &format!("l{n}"));
        }
        for n in 0..1_000 {
            publish(&mut graph, &format!("d{n}"));
        }
        assert_eq!(graph.sizes().0, 2_000);
        graph.compact();
        assert_eq!(graph.nodes.len(), 2_000);
        for n in 1_000..2_000 {
            let leaf = graph.node_ix(&id(&format!("l{n}"))).expect("leaf");
            let dependent = graph.node_ix(&id(&format!("d{n}"))).expect("dependent");
            assert_eq!(
                graph.deps_of(dependent).collect::<Vec<_>>(),
                vec![leaf],
                "edge survives the renumbering"
            );
            assert_eq!(graph.edges.owners_of(leaf), vec![dependent]);
        }
        assert_eq!(ready_count(&graph), 1_000, "the unpublished leaves");
        assert_pending_index(&graph);
        // The renumbered graph still flips edges.
        assert_eq!(publish(&mut graph, "l1500"), 1);
        assert_eq!(ready_count(&graph), 1_000, "l1500 left, d1500 joined");
        assert_pending_index(&graph);
    }

    #[test]
    fn compaction_reclaims_only_the_retired_identity_fields() {
        let mut graph = Graph::default();
        let mut old = single("shared", SubmissionSource::CacheMiss);
        let mut current = old.clone();
        current.nodes[0].version = CrateVersion::new(semver::Version::new(2, 0, 0));
        current.nodes[0].task_id = minted_id(&current.nodes[0]);
        old.nodes[0].features_json = FeaturesJson::from_sorted(vec!["extra".into()]).unwrap();
        old.nodes[0].task_id = minted_id(&old.nodes[0]);
        graph.merge(&old, 100).unwrap();
        graph.merge(&current, 200).unwrap();
        for instant in [300, 400] {
            let ix = graph.node_ix(&old.nodes[0].task_id).unwrap();
            graph.publish(ix);
            graph.compact();
            graph = round_trip(&graph);
            assert_eq!(graph.intern.get("1.0.0"), None);
            assert_eq!(graph.intern.get(&old.nodes[0].features_json.raw()), None);
            let ix = graph.node_ix(&current.nodes[0].task_id).unwrap();
            let node = graph.node(ix);
            assert_eq!(graph.intern.at(node.crate_name), "shared");
            assert_eq!(graph.intern.at(node.version), "2.0.0");
            assert_eq!(graph.intern.at(node.features), "[]");
            assert_eq!(graph.merge(&old, instant).unwrap().inserted, 1);
            assert_eq!(graph.intern.len(), 5);
            assert_pending_index(&graph);
        }
    }

    #[test]
    fn sparse_state_survives_compaction_reload_and_slot_reuse() {
        let mut graph = Graph::default();
        for name in ["retired", "retained"] {
            graph
                .merge(&single(name, SubmissionSource::CacheMiss), 0)
                .unwrap();
        }
        let ix = graph.node_ix(&id("retained")).unwrap();
        graph.fold_demand(&[(id("retained"), i64::MAX)]);
        graph.edit_extra(ix, |extra| {
            extra.generation = 17;
            extra.run_id = 23;
            extra.error = Some("retained failure".into());
        });
        publish(&mut graph, "retired");
        let allocation = graph.extras.capacity();
        graph.compact();
        assert_eq!(graph.extras.capacity(), allocation);
        let mut restored = round_trip(&graph);
        assert_eq!(restored.intern.get("retired"), None);
        assert_eq!(restored.intern.len(), 3);
        let ix = restored.node_ix(&id("retained")).unwrap();
        let node = restored.node(ix);
        assert_eq!(restored.intern.get("retained"), Some(node.crate_name));
        assert_eq!(restored.intern.get("1.0.0"), Some(node.version));
        assert_eq!(restored.intern.get("[]"), Some(node.features));
        assert_eq!(restored.demand_of(ix), i64::MAX);
        assert_eq!(restored.generation_of(ix), 17);
        assert_eq!(restored.run_id_of(ix), 23);
        assert_eq!(restored.error_of(ix), Some("retained failure"));
        restored.set_status(ix, Status::Completed);
        assert!(restored.reopen_completed(&id("retained")));
        assert_eq!(restored.demand_of(ix), i64::MAX);
        assert_eq!(restored.run_id_of(ix), 0);
        let slot = restored.node(ix).state;
        publish(&mut restored, "retained");
        assert_eq!(restored.demand.get(slot), 0);
        restored
            .merge(&single("replacement", SubmissionSource::CacheMiss), 1)
            .unwrap();
        let next = restored.node_ix(&id("replacement")).unwrap();
        // The lowest vacant slot is reused first: "retired" left slot 0
        // before the snapshot, "retained" slot 1 just now.
        assert_eq!(restored.node(next).state, 0);
        assert!(restored.states.len() > slot as usize);
        assert_eq!(restored.demand_of(next), 0);
        assert_eq!(restored.generation_of(next), 0);
        assert_eq!(restored.error_of(next), None);
    }

    #[test]
    fn many_edges_flip_across_a_reverse_rebuild() {
        let mut graph = Graph::default();
        // One shared leaf with enough dependents to push the overlay
        // past a rebuild.
        let mut nodes = vec![sub("shared")];
        let dependents = REBUILD_PROBE;
        for n in 0..dependents {
            let mut dependent = sub(&format!("x{n}"));
            dependent.deps = vec![0];
            nodes.push(dependent);
        }
        graph
            .merge(
                &SubmissionTree {
                    source: SubmissionSource::CacheMiss,
                    roots: vec![],
                    nodes,
                },
                0,
            )
            .expect("merge");
        let flips = publish(&mut graph, "shared");
        assert_eq!(flips as usize, dependents);
        assert_eq!(ready_count(&graph), dependents);
    }

    /// Edges onto one leaf: more than the reverse index's rebuild floor.
    const REBUILD_PROBE: usize = 9_000;

    #[test]
    fn retry_missing_cannot_revive_a_published_or_newer_run() {
        use stow_types::api::MutationKind;
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).unwrap();
        let ids = [id("solo")];
        let retry = MutationKind::RetryMissing {
            run_id: std::num::NonZeroU64::new(41).unwrap(),
        };
        for (run, now) in [(41, 1_000), (42, 100_000)] {
            let claim = graph.claim(&claim_settings(45, 16), now, u32::MAX).unwrap();
            assert_eq!(claim.len(), 1);
            assert!(graph.bind(&ids[0], claim[0].generation, run, now + 1));
            assert_eq!(graph.mutate(retry, &ids, now + 2), 0);
            graph.run_finished(&ids[0], completion(run, true, false, None), now + 3);
            assert_eq!(status_of(&graph, "solo"), Some(Status::Completed));
            if run == 41 {
                let mut published = round_trip(&graph);
                publish(&mut published, "solo");
                assert_eq!(published.mutate(retry, &ids, now + 4), 0);
                assert_eq!(graph.mutate(retry, &ids, now + 4), 1);
            }
        }
        assert_eq!(graph.mutate(retry, &ids, 200_000), 0);
        assert_eq!(status_of(&graph, "solo"), Some(Status::Completed));
    }

    #[test]
    fn completion_without_binding_parks_and_applies_on_bind() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let claimed = graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim");
        let generation = claimed[0].generation;
        let outcome = graph.run_finished(&id("solo"), completion(4242, true, false, None), 10_000);
        assert_eq!(outcome, FinishOutcome::Parked);
        assert!(graph.bind(&id("solo"), generation, 4242, 11_000));
        assert_eq!(status_of(&graph, "solo"), Some(Status::Completed));
    }

    /// One `status`-listing row for `title`.
    fn listing(run_id: u64, title: &str, status: CiRunStatus) -> CiRunListing {
        CiRunListing {
            workflow_run_id: run_id,
            title: title.to_owned(),
            family: Some(RunnerFamily::Linux),
            status,
        }
    }

    pub fn rebuild_tree(count: usize) -> SubmissionTree {
        let nodes = (0..count)
            .map(|i| {
                let mut node = sub(&format!("leaf{i}"));
                node.dependency_identity = DependencyIdentity::leaf().unwrap();
                node.task_id = minted_id(&node);
                node
            })
            .collect();
        forest(SubmissionSource::CacheMiss, nodes)
    }

    pub fn rebuild_fixture(count: usize) -> Graph {
        let mut graph = Graph::default();
        graph.merge(&rebuild_tree(count), 0).unwrap();
        graph
    }

    #[test]
    fn signed_rebuild_settlement_moves_past_unverified_claims_then_retries() {
        let (mut graph, settings, now) = rate_fixture(3);
        let claims = graph.claim(&settings, now, 3).unwrap();
        for task in &claims {
            assert!(graph.bind(&task.task_id, task.generation, 42, now));
        }
        let all = graph.bound_in_flight_missing_from(&[]);
        assert_eq!(all.len(), 3);
        graph.continue_settlement(claims[1].generation);
        graph.mark_reconcile_finished(now);
        assert!(graph.reconcile_due(now, &settings));
        graph.reconcile_runs(&[], now);
        assert_eq!(graph.bound_in_flight_missing_from(&[]), all[2..]);
        assert!(!graph.reconcile_due(now, &settings));
        assert_eq!(graph.bound_in_flight_missing_from(&[]), all);
    }

    #[test]
    fn signed_rebuild_replay_counts_one_run_and_recovers_missing_bindings() {
        let mut graph = rebuild_fixture(3);
        graph.rebuild_active = true;
        let settings = claim_settings(45, 16);
        let now = 3_600_000;
        graph.apply(&rate_event(Some(2)), now);
        let claims = graph.claim(&settings, now, u32::MAX).unwrap();
        assert_eq!(claims.len(), 2);
        assert!(claims.iter().all(|c| c.rebuild_group.is_some()));
        let tasks = claims
            .iter()
            .map(|c| graph.claimed_payload(c).unwrap())
            .collect::<Vec<_>>();
        let wire = stow_types::rebuild::encode(&tasks).unwrap().unwrap();
        let event: serde_json::Value = serde_json::from_str(&wire).unwrap();
        let title = stow_types::records::run_title(
            tasks[0].rustc_version.as_str(),
            event["task_id"].as_str().unwrap(),
        );
        let mut recovered = round_trip(&graph);
        recovered.reconcile_runs(&[listing(42, &title, CiRunStatus::InProgress)], now + 1);
        assert_eq!(recovered.inflight().0, 1);
        assert_eq!(recovered.dispatch_rate_view(now + 1).started_last_minute, 1);
        recovered.reconcile_runs(&[listing(42, &title, CiRunStatus::InProgress)], now + 2);
        assert_eq!(recovered.dispatch_rate_view(now + 2).started_last_minute, 1);
        for c in &claims {
            let ix = recovered.node_ix(&c.task_id).unwrap();
            assert_eq!(recovered.run_id_of(ix), 42);
            assert_eq!(recovered.node(ix).status, Status::Running);
        }
        let bindings = SchedulerEvent::Bindings {
            bindings: claims
                .iter()
                .map(|c| stow_types::api::DispatchBinding {
                    task_id: c.task_id.clone(),
                    generation: c.generation,
                    run_id: "42".into(),
                })
                .collect(),
        };
        graph.apply(&bindings, now + 1);
        let mut restored = round_trip(&graph);
        restored.apply(&bindings, now + 2);
        assert_eq!(restored.inflight().0, 1);
        assert_eq!(restored.dispatch_rate_view(now + 2).started_last_minute, 1);
        assert_eq!(
            restored.claim(&settings, now + 2, u32::MAX).unwrap().len(),
            1
        );
    }

    #[test]
    fn reconcile_queued_workflow_name_counts_once_without_renewing() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).unwrap();
        let task = id("solo");
        let ix = graph.node_ix(&task).unwrap();
        graph.mark_claimed(ix, 7, 0);
        let pending = [11, 12].map(|id| {
            listing(
                id,
                stow_types::trusted_builder::WORKFLOW_NAME,
                CiRunStatus::Queued,
            )
        });
        graph.reconcile_runs(&pending, 1000);
        assert_eq!(graph.run_id_of(ix), 0);
        assert_eq!(graph.external_total(), 2);
        assert!(graph.bind(&task, 7, 11, 2000));
        graph.reconcile_runs(&pending, 3000);
        assert_eq!(graph.external_total(), 1);
        assert!(graph.external_runs.contains_key(&12));
        assert_eq!(graph.lease_since_of(ix), 0);
        assert_eq!(graph.node(ix).status, Status::Dispatched);
        let settings = claim_settings(45, 16);
        let expired = i64::from(settings.stale_dispatch_minutes) * 60_000;
        assert_eq!(graph.recover_stale_leases(&settings, expired), 1);
        assert_eq!(graph.node(ix).status, Status::Pending);
    }

    /// stow#940: a claim replayed `dispatched`-unbound binds by title
    /// on the post-wake reconcile; a `queued` listing keeps it
    /// `dispatched`, and the `in_progress` listing moves it to
    /// `running` — the job the own-run `in_progress` delivery did.
    #[test]
    fn a_reconcile_restores_running_from_the_listing() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let ix = graph.node_ix(&id("solo")).expect("node");
        graph.mark_claimed(ix, 7, 0);
        assert_eq!(status_of(&graph, "solo"), Some(Status::Dispatched));
        let title = format!("{RUSTC}-{}", id("solo"));
        graph.reconcile_runs(&[listing(11, &title, CiRunStatus::Queued)], 1_000);
        assert_eq!(status_of(&graph, "solo"), Some(Status::Dispatched));
        assert_eq!(graph.run_id_of(ix), 11);
        graph.reconcile_runs(&[listing(11, &title, CiRunStatus::InProgress)], 2_000);
        assert_eq!(status_of(&graph, "solo"), Some(Status::Running));
        assert_eq!(graph.last_run_update_ms, Some(2_000));
    }

    /// stow#943: an own run listed `in_progress` at t0+50min renews the
    /// lease — the claim pass at t0+70min, past the 60-minute lease
    /// `claimed_at` alone would give, keeps it `running` with its run
    /// id instead of re-dispatching.
    #[test]
    fn an_in_progress_listing_renews_the_lease() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let claimed = graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim");
        graph.bind(&id("solo"), claimed[0].generation, 11, 1_000);
        let ix = graph.node_ix(&id("solo")).expect("node");
        graph.reconcile_runs(
            &[listing(
                11,
                &format!("{RUSTC}-{}", id("solo")),
                CiRunStatus::InProgress,
            )],
            50 * 60_000,
        );
        let reclaimed = graph
            .claim(&claim_settings(45, 16), 70 * 60_000, u32::MAX)
            .expect("claim pass");
        assert!(reclaimed.is_empty(), "the living run is not re-dispatched");
        assert_eq!(status_of(&graph, "solo"), Some(Status::Running));
        assert_eq!(graph.run_id_of(ix), 11);
    }

    /// stow#943: an own run still listed `queued` renews the lease the
    /// same way — a run waiting on a runner outlives the lease as a
    /// running one does.
    #[test]
    fn a_queued_listing_renews_the_lease() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim");
        let ix = graph.node_ix(&id("solo")).expect("node");
        // The claim is unbound; the listing binds it by title and
        // renews the lease in the same pass.
        graph.reconcile_runs(
            &[listing(
                11,
                &format!("{RUSTC}-{}", id("solo")),
                CiRunStatus::Queued,
            )],
            50 * 60_000,
        );
        assert_eq!(graph.run_id_of(ix), 11);
        let reclaimed = graph
            .claim(&claim_settings(45, 16), 70 * 60_000, u32::MAX)
            .expect("claim pass");
        assert!(reclaimed.is_empty(), "the queued run is not re-dispatched");
        assert_eq!(status_of(&graph, "solo"), Some(Status::Dispatched));
        assert_eq!(graph.run_id_of(ix), 11);
    }

    /// stow#943: a run absent from the listing renews nothing — the
    /// claim's lease lapses at `claimed_at + stale` and the pass
    /// re-dispatches it, exactly as before the renewal.
    #[test]
    fn an_unlisted_own_run_lets_the_lease_lapse() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let claimed = graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim");
        graph.bind(&id("solo"), claimed[0].generation, 11, 1_000);
        graph.reconcile_runs(&[], 50 * 60_000);
        let reclaimed = graph
            .claim(&claim_settings(45, 16), 70 * 60_000, u32::MAX)
            .expect("claim pass");
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(reclaimed[0].task_id, id("solo"));
        assert!(reclaimed[0].generation > claimed[0].generation);
    }

    /// stow#943: the wake plan's in-flight expiry moves with the
    /// renewal — a claim renewed at t0+50min wakes at t0+110min, not
    /// the t0+60min its claim stamp alone gives.
    #[test]
    fn the_wake_plan_tracks_a_renewed_lease() {
        let settings = queue::SchedulerSettings::default();
        let stale = i64::from(settings.stale_dispatch_minutes) * 60_000;
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let ix = graph.node_ix(&id("solo")).expect("node");
        graph.mark_claimed(ix, 7, 0);
        let renewed = 50 * 60_000;
        graph.reconcile_runs(
            &[listing(
                11,
                &format!("{RUSTC}-{}", id("solo")),
                CiRunStatus::InProgress,
            )],
            renewed,
        );
        // Inside the batch-settlement interval: the plan waits for the next
        // settle pass, and the renewed lease keeps the claim alive well past
        // the original `stale` deadline until `renewed + stale`.
        let now = renewed + 5_000;
        assert!(!graph.reconcile_due(now, &settings));
        assert_eq!(
            graph.wake_plan(now, &settings),
            queue::AlarmPlan::At(renewed + Graph::settle_interval_ms(&settings))
        );
        assert_eq!(
            graph.earliest_inflight_expiry(now, stale),
            Some(renewed + stale)
        );
        assert_eq!(graph.recover_stale_leases(&settings, stale + 1), 0);
    }

    /// While frozen, in-flight claims still arm the alarm for their lease
    /// expiry so stale recovery reaps dead runs, deletes the alarm, and
    /// releases residency instead of keeping the DO pinned forever. Once
    /// the freeze clears, the returned-to-pending task wakes and claims.
    #[test]
    fn a_lease_expired_under_a_freeze_reaps_while_frozen_and_claims_once_it_clears() {
        use stow_types::api::{ChannelOutcome, DispatchFreezeRecord, DispatchFreezeTrigger};
        let settings = claim_settings(1, 1);
        let stale = i64::from(settings.stale_dispatch_minutes) * 60_000;
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        assert_eq!(graph.claim(&settings, 0, u32::MAX).expect("claim").len(), 1);
        let trigger = DispatchFreezeTrigger::Manual {
            actor: "test".to_owned(),
        };
        graph.apply(
            &SchedulerEvent::Freeze {
                at: "2026-11-15T03:00:00Z".to_owned(),
                trigger: trigger.clone(),
                record: Some(Box::new(DispatchFreezeRecord {
                    frozen_at: "2026-11-15T03:00:00Z".to_owned(),
                    trigger: trigger.clone(),
                    notify: ChannelOutcome::Disabled {
                        reason: "test".to_owned(),
                    },
                })),
            },
            0,
        );
        // Before expiry: frozen wake plan settles in-flight completions on the
        // batch-settlement cadence (capped by the lease deadline) and holds
        // residency while completions can still arrive.
        let before = stale - 10_000;
        graph.reconcile_failed(before);
        assert_eq!(
            graph.wake_plan(before, &settings),
            queue::AlarmPlan::At(stale)
        );
        assert!(graph.needs_residency(&settings, before));

        // At/past expiry while still frozen: the alarm wakes now to reap
        // the expired lease, and residency is already dropped so a cold
        // wake cannot pin the DO even before the alarm runs.
        let now = stale + 30 * 60_000;
        assert_eq!(graph.wake_plan(now, &settings), queue::AlarmPlan::At(now));
        assert!(!graph.needs_residency(&settings, now));

        // The frozen alarm runs `recover_stale_leases` without claiming:
        // `inflight` empties, the alarm deletes, and idle frozen cost is 0.
        assert_eq!(graph.recover_stale_leases(&settings, now), 1);
        assert_eq!(graph.inflight(), (0, 0));
        assert_eq!(status_of(&graph, "solo"), Some(Status::Pending));
        assert_eq!(graph.wake_plan(now, &settings), queue::AlarmPlan::Delete);
        assert!(!graph.needs_residency(&settings, now));

        // Clearing the freeze wakes immediately and dispatches the task.
        graph.apply(
            &SchedulerEvent::Freeze {
                at: "2026-11-15T04:30:00Z".to_owned(),
                trigger,
                record: None,
            },
            now,
        );
        graph.reconcile_failed(now);
        assert!(!graph.reconcile_due(now, &settings));
        assert_eq!(graph.wake_plan(now, &settings), queue::AlarmPlan::At(now));
        let reclaimed = graph.claim(&settings, now, u32::MAX).expect("reclaim");
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(reclaimed[0].task_id, id("solo"));
    }

    /// stow#940: a failed listing counts as an attempt — the plan goes
    /// back to the lease clock instead of re-arming at once, so a
    /// failing listing cannot spin the alarm.
    #[test]
    fn a_failed_reconcile_waits_out_the_interval() {
        let settings = queue::SchedulerSettings::default();
        let stale = i64::from(settings.stale_dispatch_minutes) * 60_000;
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let ix = graph.node_ix(&id("solo")).expect("node");
        graph.mark_claimed(ix, 7, 0);
        let now = Graph::STATUS_RECONCILE_MS;
        assert!(now < stale);
        assert_eq!(graph.wake_plan(now, &settings), queue::AlarmPlan::At(now));
        graph.reconcile_failed(now);
        assert!(!graph.reconcile_due(now, &settings));
        assert_eq!(
            graph.wake_plan(now, &settings),
            queue::AlarmPlan::At(now + Graph::settle_interval_ms(&settings))
        );
    }

    /// stow#940: a paused scheduler holding only queued work has
    /// nothing a listing could release, so it asks for none and plans
    /// no wake.
    #[test]
    fn a_paused_queue_plans_no_reconcile_wake() {
        let settings = queue::SchedulerSettings {
            dispatch: queue::Dispatch::Paused,
            ..queue::SchedulerSettings::default()
        };
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let now = Graph::STATUS_RECONCILE_MS;
        assert!(!graph.reconcile_due(now, &settings));
        assert_eq!(graph.wake_plan(now, &settings), queue::AlarmPlan::Delete);
    }

    /// Counts residency holds the way the platform does.
    #[derive(Clone, Default)]
    struct CountedResidency(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl skyzen::durable::ResidencyInner for CountedResidency {
        fn acquire(&self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn release(&self) {
            let before = self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            assert!(before > 0, "released a hold that was never taken");
        }
        fn clone_box(&self) -> Box<dyn skyzen::durable::ResidencyInner> {
            Box::new(self.clone())
        }
    }

    /// stow#1574: the scheduler holds residency from the merge that
    /// queues claimable work through the claim and the run, and lets go
    /// once the completion leaves nothing — so an idle scheduler still
    /// hibernates. Each settle along the way re-decides, holding at
    /// most one guard.
    #[test]
    fn residency_is_held_while_the_graph_has_work() {
        let settings = claim_settings(45, 16);
        let holds = CountedResidency::default();
        let residency = skyzen::durable::Residency::new(Box::new(holds.clone()));
        let count = || holds.0.load(std::sync::atomic::Ordering::SeqCst);
        let cell = GraphCell::default();
        let loaded = cell.install(Graph::default());
        let settle = |now: i64| {
            let needed = loaded.with(|graph| graph.needs_residency(&settings, now));
            loaded.cell().settle_residency(needed, &residency);
        };

        settle(0);
        assert_eq!(count(), 0, "an empty graph holds nothing");

        loaded.with(|graph| graph.merge(&solo(), 0).expect("merge"));
        settle(0);
        assert_eq!(count(), 1, "claimable work holds");

        let claimed = loaded.with(|graph| graph.claim(&settings, 0, u32::MAX).expect("claim"));
        assert_eq!(claimed.len(), 1);
        settle(1_000);
        settle(1_000);
        assert_eq!(count(), 1, "in-flight work keeps the one hold");

        loaded.with(|graph| {
            assert!(graph.bind(&id("solo"), claimed[0].generation, 4242, 1_000));
            graph.run_finished(&id("solo"), completion(4242, true, false, None), 2_000);
            assert_eq!(status_of(graph, "solo"), Some(Status::Completed));
        });
        settle(2_000);
        assert_eq!(count(), 0, "a drained graph releases");
    }

    /// Ready work nothing will claim — dispatch paused or frozen —
    /// waits for an operator and holds nothing; work already in flight
    /// holds through a freeze only while its lease is live, because once
    /// the lease expires stale recovery reaps it and releases residency.
    #[test]
    fn residency_ignores_work_an_operator_holds_back() {
        use stow_types::api::{ChannelOutcome, DispatchFreezeRecord, DispatchFreezeTrigger};
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        let paused = queue::SchedulerSettings {
            dispatch: queue::Dispatch::Paused,
            ..queue::SchedulerSettings::default()
        };
        assert!(!graph.needs_residency(&paused, 0));
        let settings = claim_settings(45, 16);
        let stale = i64::from(settings.stale_dispatch_minutes) * 60_000;
        assert!(graph.needs_residency(&settings, 0));

        assert_eq!(graph.claim(&settings, 0, u32::MAX).expect("claim").len(), 1);
        let trigger = DispatchFreezeTrigger::Manual {
            actor: "test".to_owned(),
        };
        graph.apply(
            &SchedulerEvent::Freeze {
                at: "2026-11-17T03:00:00Z".to_owned(),
                trigger: trigger.clone(),
                record: Some(Box::new(DispatchFreezeRecord {
                    frozen_at: "2026-11-17T03:00:00Z".to_owned(),
                    trigger,
                    notify: ChannelOutcome::Disabled {
                        reason: "test".to_owned(),
                    },
                })),
            },
            0,
        );
        assert!(
            graph.needs_residency(&settings, 0),
            "live in-flight lease holds under a freeze"
        );
        assert!(
            graph.needs_residency(&paused, 0),
            "live in-flight lease holds while paused"
        );
        assert!(
            !graph.needs_residency(&settings, stale),
            "expired in-flight lease releases under a freeze"
        );
        assert!(
            !graph.needs_residency(&paused, stale),
            "expired in-flight lease releases while paused"
        );
    }

    /// stow#1039: the operator's `set` replaces the binding caps in the
    /// settings the scheduler object builds — a `--macos`-less set
    /// leaves that cap on its binding, a lowered cap frees nothing in
    /// flight, and `0` pauses dispatch like the binding's `"0"`. The
    /// graph reads only the settings it is passed: a caller's explicit
    /// settings stay authoritative over the stored setting.
    #[test]
    fn the_operator_cap_replaces_the_bindings_in_built_settings() {
        let bindings = queue::SchedulerSettings::default();
        let macos = bindings.max_concurrent_macos_jobs;
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let built = |graph: &Graph| bindings.with_dispatch_cap(graph.dispatch_cap());
        // No setting yet: the bindings rule.
        assert_eq!(graph.free_slots(&built(&graph)), (45, macos));

        let set = |jobs: u32, macos: Option<u32>| SchedulerEvent::DispatchCap {
            setting: Box::new(stow_types::api::DispatchCapSetting {
                max_concurrent_jobs: jobs,
                max_concurrent_macos_jobs: macos,
                set_at: "2026-01-01T00:00:00Z".to_owned(),
                actor: "ops".to_owned(),
            }),
        };
        graph.apply(&set(3, None), 0);
        assert_eq!(graph.free_slots(&built(&graph)), (3, macos));
        // Explicit settings are never second-guessed by the stored one.
        assert_eq!(graph.free_slots(&bindings), (45, macos));

        // A lowered cap moves nothing in flight — the claimed row
        // holds its slot and the count saturates at zero, not a free
        // slot it must yield.
        let ix = graph.node_ix(&id("solo")).expect("node");
        graph.mark_claimed(ix, 1, 0);
        assert_eq!(graph.free_slots(&built(&graph)), (2, macos));
        graph.apply(&set(1, Some(1)), 0);
        assert_eq!(graph.free_slots(&built(&graph)), (0, 1));
        graph.apply(&set(0, None), 0);
        let paused = built(&graph);
        assert_eq!(paused.dispatch, queue::Dispatch::Paused);
        assert_eq!(graph.free_slots(&paused), (0, macos));

        let view = graph.dispatch_cap_view(&paused);
        assert_eq!(view.max_concurrent_jobs, 0);
        assert_eq!(view.max_concurrent_macos_jobs, macos);
        assert_eq!(view.setting.map(|set| set.max_concurrent_jobs), Some(0));
    }

    /// A graph of `count` ready miss-lane nodes, and the settings and
    /// instant a pass over them runs at — far past the age gate.
    fn rate_fixture(count: usize) -> (Graph, queue::SchedulerSettings, i64) {
        let mut graph = Graph::default();
        let nodes = (0..count).map(|n| sub(&format!("r{n}"))).collect();
        graph
            .merge(&forest(SubmissionSource::CacheMiss, nodes), 0)
            .expect("merge");
        // The run-listing reconcile is timer work of its own
        // ([`Graph::reconcile_due`]); the rate wake is what these
        // tests read, so the reconcile has just run.
        graph.reconcile_attempted_at = i64::MAX / 2;
        (graph, claim_settings(45, 16), 3_600_000)
    }

    pub fn rate_event(max: Option<u32>) -> SchedulerEvent {
        SchedulerEvent::DispatchRate {
            setting: Box::new(stow_types::api::DispatchRateSetting {
                max_runs_per_minute: max,
                set_at: "2026-01-01T00:00:00Z".to_owned(),
                actor: "ops".to_owned(),
            }),
        }
    }

    /// stow#1568: a pass never starts more runs in a rolling minute
    /// than the setting allows, whatever the concurrency caps leave
    /// free; the next claim comes once the oldest one leaves the
    /// window; and the wake plan names that instant, so the queue never
    /// stalls on a bound that frees with the clock alone.
    #[test]
    fn the_rate_bound_caps_claims_per_rolling_minute() {
        let (mut graph, settings, t0) = rate_fixture(10);
        let claim = |graph: &mut Graph, now: i64| {
            graph
                .claim_nodes(&settings, now, u32::MAX)
                .expect("claim")
                .claims
                .len()
        };
        // Unset: only the concurrency cap (45) bounds the pass.
        assert_eq!(graph.wake_plan(t0, &settings), queue::AlarmPlan::At(t0));
        graph.apply(&rate_event(Some(3)), t0);
        assert_eq!(graph.dispatch_rate_view(t0).max_runs_per_minute, Some(3));

        // The first pass stops at the bound with ready work left.
        assert_eq!(claim(&mut graph, t0), 3);
        assert_eq!(graph.dispatch_rate_view(t0).started_last_minute, 3);
        assert_eq!(claim(&mut graph, t0), 0);
        // The bound, not a slot, holds the work: the wake is the
        // instant the oldest counted claim leaves the window.
        let freed = t0 + DISPATCH_RATE_WINDOW_MS;
        assert_eq!(
            graph.wake_plan(t0 + 1, &settings),
            queue::AlarmPlan::At(freed)
        );
        // One millisecond short of it nothing is claimable.
        assert_eq!(claim(&mut graph, freed - 1), 0);
        // At it the window frees all three places and the pass fills
        // them again, no more.
        assert_eq!(claim(&mut graph, freed), 3);
        assert_eq!(
            graph.wake_plan(freed, &settings),
            queue::AlarmPlan::At(freed + DISPATCH_RATE_WINDOW_MS)
        );
    }

    /// stow#1568: claims staggered across the window free their places
    /// one at a time, a lowered bound waits out the excess, and a set
    /// lifting the bound claims at once.
    #[test]
    fn the_rate_window_frees_places_as_claims_age_out() {
        let (mut graph, mut settings, t0) = rate_fixture(10);
        // Keep the bulk coalesce horizon shorter than the 20 s spacing between
        // staggered claims so this test verifies one-by-one window aging.
        settings.batch_settle_interval_secs = 10;
        graph.apply(&rate_event(Some(2)), t0);
        let at = |graph: &mut Graph, now: i64| {
            graph
                .claim_nodes(&settings, now, 1)
                .expect("claim")
                .claims
                .len()
        };
        assert_eq!(at(&mut graph, t0), 1);
        assert_eq!(at(&mut graph, t0 + 20_000), 1);
        assert_eq!(at(&mut graph, t0 + 30_000), 0);
        assert_eq!(
            graph.wake_plan(t0 + 30_000, &settings),
            queue::AlarmPlan::At(t0 + DISPATCH_RATE_WINDOW_MS)
        );
        // The first claim leaves; one place opens, not two.
        assert_eq!(at(&mut graph, t0 + DISPATCH_RATE_WINDOW_MS), 1);
        assert_eq!(at(&mut graph, t0 + DISPATCH_RATE_WINDOW_MS), 0);
        assert_eq!(
            graph.wake_plan(t0 + DISPATCH_RATE_WINDOW_MS, &settings),
            queue::AlarmPlan::At(t0 + 20_000 + DISPATCH_RATE_WINDOW_MS)
        );

        // Lowered below what the window holds: places open only once
        // enough claims leave to bring the count under the bound.
        let now = t0 + DISPATCH_RATE_WINDOW_MS;
        graph.apply(&rate_event(Some(1)), now);
        assert_eq!(
            graph.wake_plan(now, &settings),
            queue::AlarmPlan::At(now + DISPATCH_RATE_WINDOW_MS)
        );
        // Lifted, the window no longer binds.
        graph.apply(&rate_event(None), now);
        assert_eq!(graph.wake_plan(now, &settings), queue::AlarmPlan::At(now));
        assert_eq!(
            graph
                .claim_nodes(&settings, now, u32::MAX)
                .expect("claim")
                .claims
                .len(),
            7
        );
    }

    /// stow#1568: a bound of zero starts nothing and plans no wake for
    /// the ready work it holds — no claim expiry will ever open a place.
    #[test]
    fn a_zero_rate_starts_nothing_and_plans_no_wake() {
        let (mut graph, settings, t0) = rate_fixture(2);
        graph.apply(&rate_event(Some(0)), t0);
        let pass = graph.claim_nodes(&settings, t0, u32::MAX).expect("claim");
        assert!(pass.claims.is_empty());
        assert_eq!(graph.wake_plan(t0, &settings), queue::AlarmPlan::Delete);
    }

    /// stow#1568: a claim proven to have created no run gives its place
    /// back, and a snapshot round trip carries the setting and the
    /// window, so a restart never opens a fresh minute.
    #[test]
    fn a_refused_claim_frees_its_place_and_the_window_survives_a_snapshot() {
        let (mut graph, settings, t0) = rate_fixture(4);
        graph.apply(&rate_event(Some(2)), t0);
        let claimed = graph.claim(&settings, t0, u32::MAX).expect("claim");
        assert_eq!(claimed.len(), 2);

        let restored = round_trip(&graph);
        assert_eq!(
            restored.dispatch_rate_view(t0 + 1),
            graph.dispatch_rate_view(t0 + 1)
        );
        assert_eq!(restored.dispatch_rate_view(t0 + 1).started_last_minute, 2);
        let mut restored = restored;
        assert!(
            restored
                .claim_nodes(&settings, t0 + 1, u32::MAX)
                .expect("claim")
                .claims
                .is_empty()
        );

        let first = &claimed[0];
        graph.apply(
            &SchedulerEvent::ClaimsRefused {
                claims: vec![stow_types::api::DispatchClaim {
                    task_id: first.task_id.clone(),
                    generation: first.generation,
                    attempt: first.attempt,
                }],
            },
            t0 + 1,
        );
        assert_eq!(graph.dispatch_rate_view(t0 + 1).started_last_minute, 1);
        assert_eq!(
            graph
                .claim_nodes(&settings, t0 + 1, u32::MAX)
                .expect("claim")
                .claims
                .len(),
            1
        );
    }

    /// stow#940: a `running` state the reconcile restored stamps its
    /// sighting — the staleness rule trips once the bound runs out
    /// with no delivery, exactly as it did for a delivered
    /// `in_progress`.
    #[test]
    fn health_reconciled_running_goes_unhealthy_after_the_bound() {
        use stow_types::api::HealthState;
        let t0 = 1_000_000i64;
        let mut graph = Graph::default();
        graph.merge(&solo(), t0).expect("merge");
        let ix = graph.node_ix(&id("solo")).expect("node");
        graph.mark_claimed(ix, 1, t0);
        graph.reconcile_runs(
            &[listing(
                42,
                &format!("{RUSTC}-{}", id("solo")),
                CiRunStatus::InProgress,
            )],
            t0,
        );
        assert_eq!(status_of(&graph, "solo"), Some(Status::Running));
        assert_eq!(
            graph.health(t0 + Graph::DELIVERY_STALE_MS).scheduler,
            HealthState::Ok
        );
        assert_eq!(
            graph.health(t0 + Graph::DELIVERY_STALE_MS + 1).scheduler,
            HealthState::Unhealthy
        );
    }

    /// stow#940: a completion for an unbound claim no pass is settling
    /// — the dispatched-unbound state a wake's replay leaves — binds
    /// the run and finishes the claim, where it used to park forever.
    #[test]
    fn a_completion_binds_a_replayed_unbound_claim() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let ix = graph.node_ix(&id("solo")).expect("node");
        graph.mark_claimed(ix, 7, 0);
        let outcome = graph.run_finished(&id("solo"), completion(4242, true, false, None), 10_000);
        assert_eq!(outcome, FinishOutcome::Applied);
        assert_eq!(graph.run_id_of(ix), 4242);
        assert_eq!(status_of(&graph, "solo"), Some(Status::Completed));
    }

    #[test]
    fn replayed_post_failures_keep_the_rate_charge_and_retry_deadline() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let settings = claim_settings(45, 16);
        let mut now = 400_000;
        for attempt in 1..=2 {
            let claims = graph.claim(&settings, now, 1).expect("claim");
            let claim = &claims[0];
            let charged = graph.recent_claims.clone();
            assert!(!charged.is_empty());
            let failure = stow_types::api::DispatchFailure {
                task_id: claim.task_id.clone(),
                generation: claim.generation,
                error: "network error".to_owned(),
            };
            let settled = now + 1_000;
            graph.apply(
                &SchedulerEvent::DispatchFailed {
                    bindings: Vec::new(),
                    failures: vec![failure],
                },
                settled,
            );
            assert_eq!(graph.recent_claims, charged);
            now = settled + i64::from(queue::dispatch_backoff_minutes(attempt)) * 60_000;
            assert_eq!(
                graph.wake_plan(settled, &settings),
                queue::AlarmPlan::At(now)
            );
            assert!(
                graph
                    .claim(&settings, now - 1, 1)
                    .expect("early")
                    .is_empty()
            );
        }
        assert_eq!(graph.claim(&settings, now, 1).expect("due").len(), 1);
    }

    /// stow#940: a dispatch POST that failed after GitHub created the
    /// run re-queues the claim; the re-claim's binding never lands,
    /// and the orphaned run's completion binds and finishes the claim.
    #[test]
    fn a_completion_binds_after_a_failed_dispatch() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let claimed = graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim");
        graph.mark_dispatch_failed(&id("solo"), claimed[0].generation, "POST failed", 1_000);
        let ix = graph.node_ix(&id("solo")).expect("node");
        assert_eq!(graph.node(ix).status, Status::Pending);
        graph.edit_extra(ix, |extra| extra.not_before = 0);
        graph.refresh_ready(ix);
        let reclaimed = graph
            .claim(&claim_settings(45, 16), 2_000, u32::MAX)
            .expect("reclaim");
        assert_eq!(reclaimed.len(), 1);
        // The reclaim pass's settle never lands (an eviction, a lost
        // answer): a woken graph carries no settling set.
        graph.settling.clear();
        let outcome = graph.run_finished(&id("solo"), completion(4242, true, false, None), 10_000);
        assert_eq!(outcome, FinishOutcome::Applied);
        assert_eq!(graph.run_id_of(ix), 4242);
        assert_eq!(status_of(&graph, "solo"), Some(Status::Completed));
    }

    /// One named node under `source`, the tree shape `merge` takes.
    fn single(name: &str, source: SubmissionSource) -> SubmissionTree {
        SubmissionTree {
            source,
            roots: vec![0],
            nodes: vec![sub(name)],
        }
    }

    /// The occupancy line counts every structure the graph holds, and a
    /// resident-bytes formula over the snapshot head's counts tracks it
    /// at the density production wakes at (stow#1501): 5.9 edges per
    /// node, 92% of nodes with queue state and the rest retained as
    /// published.
    #[test]
    fn accounted_occupancy_matches_the_resident_formula_at_production_density() {
        const NODES: u32 = 24_000;
        let names: Vec<String> = (0..NODES).map(|n| format!("crate-{n}")).collect();
        let mut graph = Graph::default();
        let nodes: Vec<SubmissionNode> = (0..NODES)
            .map(|n| {
                let mut node = sub(&names[n as usize]);
                // A fiftieth of the nodes are leaves and the rest depend
                // on their six predecessors: 5.88 edges per node.
                if n % 50 != 0 {
                    node.deps = (n.saturating_sub(6)..n).collect();
                }
                node
            })
            .collect();
        graph
            .merge(
                &SubmissionTree {
                    source: SubmissionSource::CacheMiss,
                    roots: vec![],
                    nodes,
                },
                0,
            )
            .expect("merge");
        let rows: Vec<_> = (0..NODES)
            .filter(|n| n % 12 == 6)
            .flat_map(|n| {
                [
                    published_row(&names[n as usize], UnitKind::Linked),
                    published_row(&names[n as usize], UnitKind::Unlinked),
                ]
            })
            .collect();
        graph.apply_slice_report(TARGET, RUSTC, None, 1, &rows, &[]);
        graph.compact();
        // What a wake holds: the graph decoded from its snapshot rows.
        let graph = round_trip(&graph);

        let held = graph.occupancy();
        let (live, edges, _) = graph.sizes();
        let live = usize::try_from(live).expect("live nodes fit usize");
        let edges = usize::try_from(edges).expect("edges fit usize");
        let states = graph.states.len();
        let active = states - graph.free_states.len();
        let text: usize = names.iter().map(String::len).sum::<usize>()
            + "1.0.0".len()
            + FeaturesJson::default().raw().len();
        let ready = graph.ready_sets().map(BTreeSet::len).sum::<usize>();
        let counts = ResidentCounts {
            nodes: live,
            states,
            edges,
            strings: graph.intern.len(),
            text,
            ready,
            staged_masks: 0,
        };
        assert_eq!(
            counts,
            ResidentCounts {
                text: graph.intern.text_len(),
                ..graph.resident_counts()
            },
            "the graph's own counts are the head's"
        );
        let expected = occupancy::resident_bytes(&counts);
        let accounted = held.accounted();
        eprintln!(
            "occupancy: {live} nodes {edges} edges {states} states: accounted {accounted} B \
             ({} B/node), formula {expected} B; {held:?}",
            accounted / live
        );
        // The head's counts sized both indexes exactly, once.
        let exact = (live * 8).div_ceil(7) * size_of::<PackedId>();
        assert_eq!((held.task_id_index, held.identity_index), (exact, exact));
        assert!(
            (580..600).contains(&(edges * 100 / live)),
            "{edges} edges over {live} nodes"
        );
        assert!(
            (90..94).contains(&(active * 100 / live)),
            "{active} states over {live} nodes"
        );
        for (name, bytes) in [
            ("ready queues", held.ready),
            ("status bitsets", held.by_status),
            ("pending index", held.pending_index),
            ("edge arrays", held.edge_array),
        ] {
            assert!(bytes > 0, "{name} are counted");
        }
        assert!(
            accounted.abs_diff(expected) * 100 < expected,
            "formula {expected} B against accounted {accounted} B"
        );
    }

    /// stow#879: the rank is `priority × time waited`. A 30× request
    /// waiting 2 minutes ties a 1× miss waiting an hour — the tie
    /// falls to the older `first_requested` (the miss), and a second
    /// later the request leads.
    #[test]
    fn claim_rank_is_priority_times_waited() {
        let mut graph = Graph::default();
        graph
            .merge(&single("missed", SubmissionSource::CacheMiss), 0)
            .expect("miss merge");
        graph
            .merge(
                &single("asked", SubmissionSource::HumanRequest),
                58 * 60_000,
            )
            .expect("request merge");
        // At +60 min: miss 100 × 60min == request 3000 × 2min; the
        // miss's earlier first_requested wins the tie.
        let claimed = graph
            .claim(&claim_settings(2, 16), 60 * 60_000, u32::MAX)
            .expect("claim");
        let ids: Vec<_> = claimed.iter().map(|claim| claim.task_id.clone()).collect();
        assert_eq!(
            ids,
            vec![id("missed"), id("asked")],
            "tied rank, older first"
        );
    }

    /// A release-profile leaf `name`, minted under its own id.
    fn release_single(name: &str, source: SubmissionSource) -> SubmissionTree {
        let mut node = sub(name);
        node.profile = stow_types::node_profile::NodeProfile::Release;
        node.task_id = minted_id(&node);
        SubmissionTree {
            source,
            roots: vec![0],
            nodes: vec![node],
        }
    }

    fn release_id(name: &str) -> String {
        release_single(name, SubmissionSource::CacheMiss).nodes[0]
            .task_id
            .clone()
    }

    fn first_claim(graph: &mut Graph, now: i64) -> String {
        graph
            .claim(&claim_settings(45, 16), now, 1)
            .expect("claim")
            .remove(0)
            .task_id
    }

    /// stow#1012: a release node ranks at the multiplier's share of its
    /// entry point's priority inside the same aging rank. At the default
    /// 10% a release miss first requested at 0 leads a dev miss first
    /// requested at 3 minutes until 3m20s (`10 × t == 100 × (t − 3)`),
    /// and trails it after — a waiting release node overtakes fresher dev
    /// work, equally old dev work stays ahead of it.
    #[test]
    fn a_release_node_ranks_at_the_multiplier_inside_the_aging_rank() {
        let build = || {
            let mut graph = Graph::default();
            graph
                .merge(&release_single("lib", SubmissionSource::CacheMiss), 0)
                .expect("release merge");
            graph
                .merge(&single("dev", SubmissionSource::CacheMiss), 3 * 60_000)
                .expect("dev merge");
            graph
        };
        assert_eq!(first_claim(&mut build(), 190_000), release_id("lib"));
        assert_eq!(first_claim(&mut build(), 300_000), id("dev"));

        // Equal age: the dev node leads whatever the wait.
        let mut graph = Graph::default();
        graph
            .merge(&release_single("lib", SubmissionSource::CacheMiss), 0)
            .expect("release merge");
        graph
            .merge(&single("dev", SubmissionSource::CacheMiss), 0)
            .expect("dev merge");
        assert_eq!(first_claim(&mut graph, 3_600_000), id("dev"));
    }

    /// stow#1012: the operator's `release-priority set` is read at claim
    /// time — it re-ranks nodes already queued, with no re-keying, and a
    /// release multiplier of 100% ties the dev rank (the older node
    /// leads).
    #[test]
    fn the_operator_multiplier_reranks_queued_release_nodes() {
        let mut graph = Graph::default();
        graph
            .merge(&single("dev", SubmissionSource::CacheMiss), 0)
            .expect("dev merge");
        graph
            .merge(&release_single("lib", SubmissionSource::CacheMiss), 60_000)
            .expect("release merge");
        assert_eq!(
            graph.release_priority_percent(),
            queue::DEFAULT_RELEASE_PRIORITY_PERCENT
        );
        assert!(graph.release_priority().is_none());
        graph.apply(
            &SchedulerEvent::ReleasePriority {
                setting: Box::new(stow_types::api::ReleasePrioritySetting {
                    percent: 1_000,
                    set_at: "2026-01-01T00:00:00Z".to_owned(),
                    actor: "ops".to_owned(),
                }),
            },
            0,
        );
        assert_eq!(graph.release_priority_percent(), 1_000);
        let view = graph.release_priority_view();
        assert_eq!(view.percent, 1_000);
        assert_eq!(view.setting.expect("setting").actor, "ops");
        // 1000% makes the one-minute-younger release node outrank the
        // dev node after two minutes.
        assert_eq!(first_claim(&mut graph, 180_000), release_id("lib"));
    }

    /// stow#1605: the minimum CLI version is the default until an
    /// operator `set`, and the `set` changes the producer verdict with
    /// no deploy.
    #[test]
    fn the_operator_minimum_changes_the_producer_verdict() {
        use crate::scheduler::producer;
        let mut graph = Graph::default();
        let agent = Some("stow-cli/0.21.7 (linux)");
        let deployed = queue::DEFAULT_MIN_CLI_VERSION;
        assert_eq!(graph.min_cli_version(&deployed), deployed);
        assert!(graph.min_cli_version_setting().is_none());
        assert_eq!(
            producer::check(agent, &graph.min_cli_version(&deployed)),
            Ok(())
        );
        graph.apply(
            &SchedulerEvent::MinCliVersion {
                setting: Box::new(stow_types::api::MinCliVersionSetting {
                    version: semver::Version::new(0, 22, 0),
                    set_at: "2026-01-01T00:00:00Z".to_owned(),
                    actor: "ops".to_owned(),
                }),
            },
            0,
        );
        let view = graph.min_cli_version_view(&deployed);
        assert_eq!(view.version, semver::Version::new(0, 22, 0));
        assert_eq!(view.setting.expect("setting").actor, "ops");
        assert!(producer::check(agent, &graph.min_cli_version(&deployed)).is_err());
        graph.apply(
            &SchedulerEvent::MinCliVersion {
                setting: Box::new(stow_types::api::MinCliVersionSetting {
                    version: semver::Version::new(0, 21, 0),
                    set_at: "2026-01-02T00:00:00Z".to_owned(),
                    actor: "ops".to_owned(),
                }),
            },
            0,
        );
        assert_eq!(
            producer::check(agent, &graph.min_cli_version(&deployed)),
            Ok(())
        );
    }

    /// stow#1605: a deploy's default stands until the operator's `set`
    /// replaces it.
    #[test]
    fn the_deployed_minimum_is_the_default_until_an_operator_set() {
        let mut graph = Graph::default();
        let deployed = semver::Version::new(0, 0, 0);
        assert_eq!(graph.min_cli_version(&deployed), deployed);
        graph.apply(
            &SchedulerEvent::MinCliVersion {
                setting: Box::new(stow_types::api::MinCliVersionSetting {
                    version: semver::Version::new(1, 2, 3),
                    set_at: "2026-01-01T00:00:00Z".to_owned(),
                    actor: "ops".to_owned(),
                }),
            },
            0,
        );
        assert_eq!(
            graph.min_cli_version(&deployed),
            semver::Version::new(1, 2, 3)
        );
    }

    /// stow#1012: the admission floor compares the weighted value. At
    /// the default 10% a release miss (value 10) is held by a floor of
    /// 50 while a dev miss (value 100) passes, and a raised multiplier
    /// admits the held node.
    #[test]
    fn the_floor_holds_a_release_node_below_it_and_admits_the_dev_node() {
        let mut graph = Graph::default();
        graph
            .merge(&release_single("lib", SubmissionSource::CacheMiss), 0)
            .expect("release merge");
        graph
            .merge(&single("dev", SubmissionSource::CacheMiss), 0)
            .expect("dev merge");
        graph.set_floor(50);
        assert_eq!(
            graph
                .claim(&claim_settings(2, 16), 3_600_000, u32::MAX)
                .expect("claim")
                .len(),
            1
        );
        assert!(graph.has_task(&release_id("lib")));
        let ix = graph.node_ix(&release_id("lib")).expect("node");
        assert_eq!(graph.node(ix).status, Status::Pending, "held by the floor");
        graph.apply(
            &SchedulerEvent::ReleasePriority {
                setting: Box::new(stow_types::api::ReleasePrioritySetting {
                    percent: 50,
                    set_at: "2026-01-01T00:00:00Z".to_owned(),
                    actor: "ops".to_owned(),
                }),
            },
            0,
        );
        assert_eq!(
            first_claim(&mut graph, 3_600_000),
            release_id("lib"),
            "a raised multiplier admits it"
        );
    }

    /// A leaf node `name` on `target`, minted under that target's id.
    fn sub_on(name: &str, target: &str) -> SubmissionNode {
        let mut node = sub(name);
        node.target = TargetTriple::parse(target).expect("target");
        node.task_id = minted_id(&node);
        node
    }

    /// `nodes` as independent roots of one `source` tree.
    fn forest(source: SubmissionSource, nodes: Vec<SubmissionNode>) -> SubmissionTree {
        SubmissionTree {
            source,
            roots: (0..u32::try_from(nodes.len()).expect("fits")).collect(),
            nodes,
        }
    }

    const MACOS_TARGET: &str = "aarch64-apple-darwin";

    #[test]
    fn target_backlogs_survive_claims_and_snapshot_reload() {
        let mut graph = Graph::default();
        graph
            .merge(
                &forest(
                    SubmissionSource::Preheat,
                    vec![
                        sub_on("linux", "x86_64-unknown-linux-gnu"),
                        sub_on("macone", MACOS_TARGET),
                        sub_on("mactwo", MACOS_TARGET),
                        sub_on("windows", "x86_64-pc-windows-msvc"),
                    ],
                ),
                1_000,
            )
            .expect("merge");
        assert_pending_index(&graph);
        let status = graph.admin_status(1_000).expect("status");
        assert_eq!(
            status
                .targets
                .iter()
                .find(|row| row.target.as_str() == MACOS_TARGET)
                .expect("macOS")
                .pending,
            2
        );
        assert!(status.targets.iter().all(|row| row.completed_24h == 0));
        assert_eq!(
            graph
                .claim(&claim_settings(4, 1), 1_000, u32::MAX)
                .expect("claim")
                .len(),
            3
        );
        assert_pending_index(&graph);
        let restored = round_trip(&graph);
        assert_pending_index(&restored);
        assert_eq!(
            graph.admin_status(1_000).expect("status"),
            restored.admin_status(1_000).expect("restored status")
        );
    }

    /// stow#1052: with the macOS cap spent, thousands of ready macOS
    /// nodes cost the pass nothing; the non-macOS work is claimed in
    /// scans linear in its own queue.
    #[test]
    fn a_full_macos_family_costs_the_pass_nothing() {
        const MACOS: usize = 4_000;
        const LINUX: usize = 50;
        let mut graph = Graph::default();
        let macos: Vec<_> = (0..MACOS)
            .map(|n| sub_on(&format!("m{n}"), MACOS_TARGET))
            .collect();
        let macos_ids: HashSet<String> = macos.iter().map(|n| n.task_id.clone()).collect();
        graph
            .merge(&forest(SubmissionSource::HumanRequest, macos), 0)
            .expect("macos merge");
        let linux = (0..LINUX).map(|n| sub(&format!("l{n}"))).collect();
        graph
            .merge(&forest(SubmissionSource::CacheMiss, linux), 1)
            .expect("linux merge");
        let mut scans = 0;
        let claimed = graph
            .claim_scanned(&claim_settings(45, 0), 10_000, u32::MAX, &mut scans)
            .expect("claim");
        let claimed = graph
            .claimed(&claimed, &mut graph.test_digest_source())
            .expect("mint")
            .claims;
        assert_eq!(claimed.len(), 45);
        assert!(
            claimed
                .iter()
                .all(|claim| !macos_ids.contains(&claim.task_id)),
            "the full family claims nothing"
        );
        // One head examined per class and pick: linear in the claims,
        // independent of the 4,000 macOS entries.
        assert!(scans <= 45, "scans {scans}");
    }

    /// stow#1052: a cap that fills mid-pass leaves the family out from
    /// there; ranks across families still interleave exactly as one
    /// queue's would, and the scan count stays linear.
    #[test]
    fn a_macos_cap_filling_mid_pass_keeps_the_rank_order() {
        let mut graph = Graph::default();
        // Human macOS nodes outrank the miss-lane Linux ones; the
        // macOS cap of 2 admits only the two oldest of them.
        let macos: Vec<_> = (0..1_000)
            .map(|n| sub_on(&format!("m{n}"), MACOS_TARGET))
            .collect();
        let macos_ids: HashSet<String> = macos.iter().map(|n| n.task_id.clone()).collect();
        graph
            .merge(&forest(SubmissionSource::HumanRequest, macos), 0)
            .expect("macos merge");
        graph
            .merge(
                &forest(
                    SubmissionSource::CacheMiss,
                    vec![sub("l0"), sub("l1"), sub("l2")],
                ),
                0,
            )
            .expect("linux merge");
        let mut scans = 0;
        let claimed = graph
            .claim_scanned(&claim_settings(5, 2), 60_000, u32::MAX, &mut scans)
            .expect("claim");
        let claimed = graph
            .claimed(&claimed, &mut graph.test_digest_source())
            .expect("mint")
            .claims;
        let darwin = |claim: &Claimed| macos_ids.contains(&claim.task_id);
        assert_eq!(claimed.iter().filter(|claim| darwin(claim)).count(), 2);
        assert_eq!(claimed.len(), 5, "the Linux nodes fill the rest");
        assert!(darwin(&claimed[0]) && darwin(&claimed[1]), "human leads");
        assert!(scans <= 2 * 5 + 2, "scans {scans}");
        assert_eq!(ready_count(&graph), 998, "unclaimed macOS stay ready");
    }

    /// A claim is logged and posted to CI, so a digest row describing
    /// another occupant of the claimed slot fails before it leaves the
    /// scheduler.
    #[test]
    fn a_claim_refuses_a_digest_row_of_another_occupant() {
        let mut graph = Graph::default();
        graph
            .merge(&forest(SubmissionSource::CacheMiss, vec![sub("a0")]), 0)
            .expect("merge");
        let nodes = graph
            .claim_nodes(&claim_settings(45, 0), 10_000, u32::MAX)
            .expect("claim");
        let [claim] = nodes.claims.as_slice() else {
            panic!("one node claims");
        };
        let slot = graph.node(claim.ix).state;
        let own = graph
            .test_digest_source()
            .digest(slot)
            .expect("the merge recorded the slot's digest");
        let stranger = [!own[0]; 32];
        assert_ne!(stranger, own);
        let mut digests = Digests::default();
        digests.insert(slot, stranger);
        let error = graph
            .claimed(&nodes, &mut digests)
            .expect_err("a stranger's digest mints another node's id");
        assert!(
            matches!(&error, QueueError::Invariant(message)
                if message.contains(&format!("state slot {slot}")) && message.contains("a0")),
            "{error:?}"
        );
        let mut digests = Digests::default();
        digests.insert(slot, own);
        assert_eq!(
            graph
                .claimed(&nodes, &mut digests)
                .expect("own row")
                .claims
                .len(),
            1
        );
    }

    /// stow#597 / stow#1052: time-deferred entries stay out of `ready` so
    /// a claim pass does zero scans over deferred nodes.
    #[test]
    fn deferred_entries_are_scanned_once_per_pass() {
        let mut graph = Graph::default();
        let nodes: Vec<_> = (0..500).map(|n| sub(&format!("d{n}"))).collect();
        let later: Vec<String> = nodes.iter().map(|node| node.task_id.clone()).collect();
        graph
            .merge(&forest(SubmissionSource::CacheMiss, nodes), 0)
            .expect("merge deferred");
        for task_id in &later {
            let ix = graph.node_ix(task_id).expect("node");
            graph.edit_extra(ix, |extra| extra.not_before = 1_000_000);
        }
        assert!(
            graph.ready.is_empty() && graph.ready_macos.is_empty(),
            "deferred nodes must not sit in ready"
        );
        assert_eq!(graph.deferred.len(), 500);
        graph
            .merge(
                &forest(
                    SubmissionSource::CacheMiss,
                    (0..30).map(|n| sub(&format!("due{n}"))).collect(),
                ),
                5,
            )
            .expect("merge due");
        let mut scans = 0;
        let claimed = graph
            .claim_scanned(&claim_settings(30, 16), 10_000, u32::MAX, &mut scans)
            .expect("claim");
        assert_eq!(claimed.claims.len(), 30);
        assert_eq!(scans, 30, "zero skipped scans on deferred nodes");
        // Another pass while still before `not_before` scans nothing at all.
        let mut empty_scans = 0;
        let none = graph
            .claim_scanned(&claim_settings(60, 16), 500_000, u32::MAX, &mut empty_scans)
            .expect("claim before not_before");
        assert!(none.claims.is_empty());
        assert_eq!(empty_scans, 0, "empty ready set scans zero entries");
    }

    /// stow#597: backoff nodes live in `deferred`, drive `wake_plan` via
    /// `earliest_deferred_ms()`, promote at `now >= not_before`, and leave
    /// `deferred` cleanly on cancel or snapshot round-trip.
    #[test]
    fn deferred_backoff_nodes_promote_at_not_before_and_drive_wake_plan() {
        let mut graph = Graph::default();
        graph
            .merge(
                &forest(
                    SubmissionSource::CacheMiss,
                    vec![sub("first"), sub("second")],
                ),
                0,
            )
            .expect("merge");
        let settings = claim_settings(45, 16);
        // Past the 5-minute dispatch_min_age_minutes gate so `not_before`
        // alone governs `wake_plan`.
        let claimed = graph.claim(&settings, 400_000, u32::MAX).expect("claim");
        assert_eq!(claimed.len(), 2);
        // Fail dispatch at two different times so their backoffs stagger.
        graph.mark_dispatch_failed(&claimed[0].task_id, claimed[0].generation, "err", 402_000);
        graph.mark_dispatch_failed(&claimed[1].task_id, claimed[1].generation, "err", 405_000);

        let ix0 = graph.node_ix(&claimed[0].task_id).expect("ix0");
        let ix1 = graph.node_ix(&claimed[1].task_id).expect("ix1");
        let nb0 = graph.not_before_of(ix0);
        let nb1 = graph.not_before_of(ix1);
        assert!(
            nb0 > 402_000 && nb1 > nb0,
            "staggered backoffs: {nb0} < {nb1}"
        );
        assert!(graph.ready.is_empty(), "backed-off nodes stay out of ready");
        assert_eq!(graph.deferred.len(), 2);
        assert_eq!(graph.earliest_deferred_ms(), Some(nb0));
        assert_eq!(
            graph.wake_plan(405_000, &settings),
            queue::AlarmPlan::At(nb0)
        );

        // Round-trip through a snapshot while deferred: wake_plan still
        // aims at `nb0`, and nothing scans before `nb0`.
        let mut restored = round_trip(&graph);
        assert!(restored.ready.is_empty());
        assert_eq!(restored.deferred.len(), 2);
        assert_eq!(restored.earliest_deferred_ms(), Some(nb0));
        assert_eq!(
            restored.wake_plan(405_000, &settings),
            queue::AlarmPlan::At(nb0)
        );
        let mut scans = 0;
        let early = restored
            .claim_scanned(&settings, nb0 - 1, u32::MAX, &mut scans)
            .expect("claim before nb0");
        assert!(early.claims.is_empty());
        assert_eq!(scans, 0);

        // At `nb0`, only the first node promotes and claims; `nb1` stays
        // deferred and drives the next alarm.
        let mut at_nb0_scans = 0;
        let due = restored
            .claim_scanned(&settings, nb0, u32::MAX, &mut at_nb0_scans)
            .expect("claim at nb0");
        assert_eq!(due.claims.len(), 1);
        assert_eq!(at_nb0_scans, 1);
        assert_eq!(restored.deferred.len(), 1);
        assert_eq!(restored.earliest_deferred_ms(), Some(nb1));
        assert_eq!(
            restored.wake_plan(nb0, &settings),
            queue::AlarmPlan::At(nb1)
        );

        // Cancelling the remaining deferred node removes it from `deferred`
        // so `wake_plan` does not keep a stale wakeup for it.
        restored.mutate(MutationKind::Cancel, &[claimed[1].task_id.clone()], nb0);
        assert!(restored.deferred.is_empty());
        assert_eq!(restored.earliest_deferred_ms(), None);
    }

    /// stow#879: waited time is uncapped — a preheat node (operand 10)
    /// eventually outranks misses (operand 100) submitted after it.
    #[test]
    fn a_waited_preheat_outranks_fresh_misses() {
        let mut graph = Graph::default();
        graph
            .merge(&single("low", SubmissionSource::Preheat), 0)
            .expect("preheat merge");
        graph
            .merge(&single("fresh", SubmissionSource::CacheMiss), 10_000_000)
            .expect("miss merge");
        // At +11M ms: preheat 10 × 11M = 110M outranks the miss's
        // 100 × 1M = 100M — the waited node wins eventually (stow#879).
        let claimed = graph
            .claim(&claim_settings(2, 16), 11_000_000, u32::MAX)
            .expect("claim");
        let ids: Vec<_> = claimed.iter().map(|claim| claim.task_id.clone()).collect();
        assert_eq!(ids, vec![id("low"), id("fresh")]);
    }

    /// stow#879: a node reached from a higher-priority entry point
    /// merges to the max priority and keeps its first-requested time.
    #[test]
    fn a_remerge_takes_the_highest_priority() {
        let mut graph = Graph::default();
        graph
            .merge(&single("shared", SubmissionSource::Preheat), 0)
            .expect("preheat merge");
        graph
            .merge(&single("shared", SubmissionSource::HumanRequest), 1_000)
            .expect("request remerge");
        graph
            .merge(&single("rival", SubmissionSource::HumanRequest), 1_000)
            .expect("rival merge");
        let ix = graph.node_ix(&id("shared")).expect("node");
        assert_eq!(graph.operand_of(ix), queue::REQUEST_PRIORITY);
        assert_eq!(graph.state(ix).first_requested, 0);
        // Same class as the rival, but twice the wait — it leads.
        let claimed = graph
            .claim(&claim_settings(2, 16), 2_000, u32::MAX)
            .expect("claim");
        let ids: Vec<_> = claimed.iter().map(|claim| claim.task_id.clone()).collect();
        assert_eq!(ids, vec![id("shared"), id("rival")]);
    }

    #[test]
    fn shared_priorities_preserve_values_and_order_through_wake_and_updates() {
        let mut graph = Graph::default();
        let values = [i64::MIN, 1, queue::REQUEST_PRIORITY, i64::MAX];
        for (at, &priority) in values.iter().enumerate() {
            let name = format!("priority-{at}");
            graph
                .merge(&single(&name, SubmissionSource::Operations { priority }), 0)
                .expect("merge");
        }
        let mut restored = round_trip(&graph);
        for (at, &priority) in values.iter().enumerate() {
            let ix = restored
                .node_ix(&id(&format!("priority-{at}")))
                .expect("restored node");
            assert_eq!(restored.operand_of(ix), priority);
        }
        restored
            .merge(
                &single(
                    "priority-1",
                    SubmissionSource::Operations { priority: i64::MAX },
                ),
                1,
            )
            .expect("raise after wake");
        restored
            .merge(
                &single(
                    "priority-tail",
                    SubmissionSource::Operations { priority: i64::MAX },
                ),
                0,
            )
            .expect("append after wake");
        let raised = restored.node_ix(&id("priority-1")).expect("raised");
        let tail = restored.node_ix(&id("priority-tail")).expect("tail");
        assert_eq!(
            restored.state(raised).priority,
            restored.state(tail).priority,
            "equal values share their index"
        );
        restored
            .merge(
                &single(
                    "priority-drop",
                    SubmissionSource::Operations { priority: 17 },
                ),
                0,
            )
            .expect("temporary priority");
        report(&mut restored, None, 1, &["priority-drop"], &[]).expect("publish temporary node");
        restored.compact();
        assert_eq!(
            restored.priorities.len(),
            3,
            "compaction drops superseded and freed priorities"
        );
        let mut reloaded = round_trip(&restored);
        let expected: Vec<_> = restored
            .claim(&claim_settings(500, 50), 1000, u32::MAX)
            .expect("claim")
            .into_iter()
            .map(|claim| claim.task_id)
            .collect();
        let actual: Vec<_> = reloaded
            .claim(&claim_settings(500, 50), 1000, u32::MAX)
            .expect("claim after wake")
            .into_iter()
            .map(|claim| claim.task_id)
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(actual[0], id("priority-1"));
    }

    /// stow#879: operations submissions carry the caller's operand.
    #[test]
    fn operations_carry_the_callers_priority() {
        let mut graph = Graph::default();
        graph
            .merge(
                &single("ops", SubmissionSource::Operations { priority: 500 }),
                0,
            )
            .expect("ops merge");
        graph
            .merge(&single("miss", SubmissionSource::CacheMiss), 0)
            .expect("miss merge");
        // 500 vs 100 at equal waits — the operations node leads.
        let claimed = graph
            .claim(&claim_settings(1, 16), 1_000, u32::MAX)
            .expect("claim");
        assert_eq!(claimed[0].task_id, id("ops"));
    }

    #[test]
    fn a_demand_only_change_reaches_the_next_snapshot() {
        let mut graph = Graph::default();
        graph
            .merge(&single("held", SubmissionSource::CacheMiss), 1000)
            .unwrap();
        let ix = graph.node_ix(&id("held")).unwrap();
        let plan = graph.snapshot_plan();
        let written: Vec<_> = plan.spans.iter().map(|&span| (span, 1)).collect();
        graph.snapshot_written(&written, plan.all);
        graph.add_demand(ix, 0);
        assert!(graph.dirty.nodes.is_empty());
        graph.add_demand(ix, 3);
        assert_eq!(graph.demand_of(ix), 3);
        assert!(!graph.dirty.nodes.is_empty());
    }

    #[test]
    fn a_failed_replacement_cannot_absorb_a_retry_or_a_later_request() {
        let (mut tree, request) = crate::scheduler::drives::script_pair().unwrap();
        tree.source = SubmissionSource::Preheat;
        let original = request.task_id;
        let next = request.replacement.unwrap();
        let replacement = next.task_id().unwrap();
        let other = SubmissionTree::from_enqueue_requests(tree.source, &[next]).unwrap();
        let mut graph = Graph::default();
        graph.merge(&tree, 123).unwrap();
        graph.merge(&other, 1_000).unwrap();
        let old = graph.node_ix(&original).unwrap();
        let new = graph.node_ix(&replacement).unwrap();
        let accepts = |g: &Graph| g.script_priority(&original, &replacement).is_some();
        let attempts = u16::try_from(queue::MAX_BUILD_ATTEMPTS).unwrap();
        graph.set_status(new, Status::Failed);
        graph.state_mut(new).touch(3_000);
        graph.edit_extra(new, |extra| {
            extra.attempt = u8::try_from(queue::MAX_BUILD_ATTEMPTS + 1).unwrap();
            extra.run_id = 11;
            extra.dispatch_attempts = attempts;
            extra.claimed_at = 2_000;
        });
        assert!(!accepts(&graph));
        graph.edit_extra(new, |extra| extra.generation = 8);
        assert!(accepts(&graph));
        let flags = graph.node(new).flags;
        graph.node_mut(new).flags = Flags::new(
            flags.host(),
            !flags.explicit(),
            flags.preserve(),
            flags.lane(),
            &graph.profile(new),
        );
        assert!(!accepts(&graph));
        graph.node_mut(new).flags = flags;
        for count in [attempts - 1, attempts + 1] {
            graph.edit_extra(new, |extra| extra.dispatch_attempts = count);
            assert!(!accepts(&graph));
        }
        graph.edit_extra(new, |extra| extra.dispatch_attempts = attempts);
        for first in [100, 123, 999, 2_001] {
            graph.state_mut(new).first_requested = first;
            assert!(!accepts(&graph));
        }
        graph.state_mut(new).first_requested = 1_000;
        graph.state_mut(old).touch(1_000);
        assert!(!accepts(&graph));
        graph.state_mut(old).touch(123);
        for lane in [Lane::Human, Lane::Operations] {
            graph.edit_flags(old, |flags| flags.set_lane(lane));
            assert!(!accepts(&graph));
        }
        graph.edit_flags(old, |flags| flags.set_lane(Lane::Miss));
        assert!(accepts(&graph));
        // Even a retry in the original second has a dispatch history.
        graph.mark_claimed(old, 9, 124);
        graph.settle_failed(old, None, 125);
        assert_eq!(
            graph.mutate(MutationKind::Retry, std::slice::from_ref(&original), 126),
            1
        );
        assert_eq!(graph.attempt_of(old), FIRST_ATTEMPT);
        assert!(!accepts(&graph));
        assert!(graph.handoff_script(&original, &replacement).is_err());
    }

    #[test]
    fn script_handoff_requires_two_distinct_ordered_exhausted_runs() {
        let (tree, request) = crate::scheduler::drives::script_pair().unwrap();
        let original = request.task_id;
        let next = request.replacement.unwrap();
        let replacement = next.task_id().unwrap();
        let other = SubmissionTree::from_enqueue_requests(tree.source, &[next]).unwrap();
        let mut graph = Graph::default();
        graph.merge(&tree, 0).unwrap();
        graph.merge(&other, 1000).unwrap();
        let old = graph.node_ix(&original).unwrap();
        let new = graph.node_ix(&replacement).unwrap();
        let exhausted = u8::try_from(queue::MAX_BUILD_ATTEMPTS + 1).unwrap();
        let reject = |g: &mut Graph| {
            assert!(g.script_priority(&original, &replacement).is_none());
            assert!(g.handoff_script(&original, &replacement).is_err());
        };
        let record = |g: &mut Graph, ix, run| {
            g.set_status(ix, Status::Failed);
            g.edit_extra(ix, |extra| {
                extra.attempt = exhausted;
                extra.run_id = run;
            });
        };
        record(&mut graph, new, 11);
        reject(&mut graph);
        record(&mut graph, old, 11);
        reject(&mut graph);
        record(&mut graph, old, 22);
        for (ix, run) in [(old, 22), (new, 11)] {
            graph.set_status(ix, Status::Running);
            reject(&mut graph);
            graph.set_status(ix, Status::Failed);
            let flags = graph.node(ix).flags;
            graph.node_mut(ix).flags = Flags::new(
                flags.host(),
                flags.explicit(),
                true,
                flags.lane(),
                &graph.profile(ix),
            );
            reject(&mut graph);
            graph.node_mut(ix).flags = flags;
            graph.edit_extra(ix, |extra| extra.run_id = 0);
            reject(&mut graph);
            record(&mut graph, ix, run);
            graph.edit_extra(ix, |extra| extra.attempt -= 1);
            reject(&mut graph);
            record(&mut graph, ix, run);
            graph.edit_extra(ix, |extra| extra.error = Some(OPERATOR_CANCELLATION.into()));
            reject(&mut graph);
            graph.edit_extra(ix, |extra| extra.error = None);
        }
        graph.state_mut(old).touch(1000);
        reject(&mut graph);
        graph.state_mut(old).touch(2000);
        reject(&mut graph);
        graph.state_mut(old).touch(0);
        assert!(graph.script_priority(&original, &replacement).is_some());
        graph.handoff_script(&original, &replacement).unwrap();
        assert_eq!(graph.run_id_of(new), 11);
        assert_eq!(graph.node(new).status, Status::Failed);
    }

    #[test]
    fn failure_retries_then_fails_and_blocks_dependents() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        let claimed = graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim c");
        graph.bind(&id("c"), claimed[0].generation, 77, 1_000);
        for _ in 1..queue::MAX_BUILD_ATTEMPTS {
            graph.run_finished(
                &id("c"),
                completion(77, false, false, Some("boom".into())),
                2_000,
            );
            let ix = graph.node_ix(&id("c")).expect("node");
            assert_eq!(graph.node(ix).status, Status::Pending);
            graph.edit_extra(ix, |extra| extra.not_before = 0);
            graph.refresh_ready(ix);
            let claimed = graph
                .claim(&claim_settings(45, 16), 3_000, u32::MAX)
                .expect("reclaim");
            graph.bind(&id("c"), claimed[0].generation, 77, 4_000);
        }
        graph.run_finished(
            &id("c"),
            completion(77, false, false, Some("boom".into())),
            5_000,
        );
        assert_eq!(status_of(&graph, "c"), Some(Status::Failed));
        let b = graph.node_ix(&id("b")).expect("b");
        assert!(graph.node(b).flags.blocked());
        assert_eq!(ready_count(&graph), 0);
        let affected = graph.mutate(MutationKind::Retry, &[id("c")], 6_000);
        assert_eq!(affected, 1);
        assert!(!graph.node(b).flags.blocked());
    }

    /// `top` depends on the leaves `x` and `y`.
    fn fork() -> SubmissionTree {
        let x = sub("x");
        let y = sub("y");
        let mut top = sub("top");
        top.deps = vec![0, 1];
        SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![2],
            nodes: vec![x, y, top],
        }
    }

    /// Put `name` in `failed` the way the failure path leaves it.
    fn fail(graph: &mut Graph, name: &str) {
        let ix = graph.node_ix(&id(name)).expect("node");
        graph.set_status(ix, Status::Failed);
        graph.remove_ready(ix);
        for owner in graph.dependents_of(ix) {
            graph.refresh_blocked(owner);
        }
    }

    fn top_state(graph: &Graph) -> (bool, bool) {
        let top = graph.node_ix(&id("top")).expect("top");
        (graph.node(top).flags.blocked(), graph.dispatchable(top))
    }

    /// stow#1050: the only failed dependency publishes.
    #[test]
    fn a_consumer_unblocks_when_its_only_failed_dep_publishes() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        fail(&mut graph, "c");
        let b = graph.node_ix(&id("b")).expect("b");
        assert!(graph.node(b).flags.blocked());
        publish(&mut graph, "c");
        assert!(!graph.node(b).coverage.incomplete());
        assert!(!graph.node(b).flags.blocked());
        assert!(graph.dispatchable(b));
        assert_eq!(ready_count(&graph), 1);
        assert_pending_index(&graph);
    }

    /// stow#1050: one of two failed dependencies publishes.
    #[test]
    fn a_consumer_stays_blocked_on_its_other_failed_dep() {
        let mut graph = Graph::default();
        graph.merge(&fork(), 0).expect("merge");
        fail(&mut graph, "x");
        fail(&mut graph, "y");
        assert_eq!(top_state(&graph), (true, false));
        publish(&mut graph, "x");
        assert_eq!(top_state(&graph), (true, false), "y is still failed");
        assert_pending_index(&graph);
        publish(&mut graph, "y");
        assert_eq!(top_state(&graph), (false, true));
        assert_pending_index(&graph);
    }

    /// A slice retirement re-opens an edge onto a failed dep: the
    /// consumer is blocked again.
    #[test]
    fn a_retired_dep_row_blocks_the_consumer_on_a_failed_dep() {
        let mut graph = Graph::default();
        graph.merge(&fork(), 0).expect("merge");
        publish(&mut graph, "x");
        fail(&mut graph, "y");
        assert_eq!(top_state(&graph), (true, false));
        let live = graph.slice_generation(TARGET, RUSTC);
        graph.apply_slice_report(
            TARGET,
            RUSTC,
            live,
            live.map_or(1, |live| live + 1),
            &[],
            &[
                published_row("x", UnitKind::Linked),
                published_row("x", UnitKind::Unlinked),
            ],
        );
        assert_eq!(top_state(&graph), (true, false));
        publish(&mut graph, "y");
        assert!(!top_state(&graph).0, "y published; x still unmet");
        assert!(!top_state(&graph).1, "x's edge is unmet");
        assert_pending_index(&graph);
    }

    /// Purging a failed dep publishes it; its consumers are unblocked.
    #[test]
    fn purging_a_failed_dep_unblocks_its_consumers() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        fail(&mut graph, "c");
        let b = graph.node_ix(&id("b")).expect("b");
        assert!(graph.node(b).flags.blocked());
        assert_eq!(graph.mutate(MutationKind::Purge, &[id("c")], 1_000), 1);
        assert!(!graph.node(b).flags.blocked());
        assert_pending_index(&graph);
    }

    /// A retry clears the flag only when no other dep is failed.
    #[test]
    fn retry_unblocks_only_when_no_other_dep_is_failed() {
        let mut graph = Graph::default();
        graph.merge(&fork(), 0).expect("merge");
        fail(&mut graph, "x");
        fail(&mut graph, "y");
        assert_eq!(graph.mutate(MutationKind::Retry, &[id("x")], 1_000), 1);
        assert_eq!(top_state(&graph), (true, false), "y is still failed");
        assert_eq!(graph.mutate(MutationKind::Retry, &[id("y")], 1_000), 1);
        assert!(!top_state(&graph).0);
        assert_pending_index(&graph);
    }

    /// The status reads come from the pending index, so it must match
    /// the arena after every kind of transition: a merge, a failure
    /// that blocks dependents, each operator verb, a publish, a
    /// compaction and a wake.
    #[test]
    fn the_pending_index_tracks_every_transition() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 1_000).expect("merge");
        assert_pending_index(&graph);
        let claimed = graph
            .claim(&claim_settings(45, 16), 1_000, u32::MAX)
            .expect("claim c");
        graph.bind(&id("c"), claimed[0].generation, 77, 1_000);
        assert_pending_index(&graph);
        for _ in 1..queue::MAX_BUILD_ATTEMPTS {
            graph.run_finished(
                &id("c"),
                completion(77, false, false, Some("boom".into())),
                2_000,
            );
            assert_pending_index(&graph);
            let ix = graph.node_ix(&id("c")).expect("node");
            graph.edit_extra(ix, |extra| extra.not_before = 0);
            graph.refresh_ready(ix);
            let claimed = graph
                .claim(&claim_settings(45, 16), 3_000, u32::MAX)
                .expect("reclaim");
            graph.bind(&id("c"), claimed[0].generation, 77, 4_000);
        }
        graph.run_finished(
            &id("c"),
            completion(77, false, false, Some("boom".into())),
            5_000,
        );
        assert_pending_index(&graph);
        assert_eq!(graph.status().blocked, 1, "b waits on the failed c");

        for (name, at) in [("h1", 6_000), ("h2", 7_000)] {
            let tree = SubmissionTree {
                source: SubmissionSource::HumanRequest,
                roots: vec![0],
                nodes: vec![sub(name)],
            };
            graph.merge(&tree, at).expect("merge human");
        }
        assert_pending_index(&graph);
        assert_eq!(graph.status().human_pending, 2);
        assert_eq!(graph.mutate(MutationKind::Promote, &[id("b")], 8_000), 1);
        assert_pending_index(&graph);
        assert_eq!(graph.status().human_pending, 3);
        assert_eq!(graph.mutate(MutationKind::Retry, &[id("c")], 9_000), 1);
        assert_pending_index(&graph);
        assert_eq!(graph.status().blocked, 0, "c left failed");
        assert_eq!(graph.mutate(MutationKind::Cancel, &[id("h1")], 10_000), 1);
        assert_pending_index(&graph);
        assert_eq!(graph.mutate(MutationKind::Purge, &[id("h1")], 11_000), 1);
        assert_pending_index(&graph);

        let status = graph.admin_status(1_000 + 61_000).expect("admin status");
        assert_eq!(
            status.oldest_pending_seconds,
            Some(61),
            "a and b from t=1000"
        );
        assert_eq!((status.pending_human, status.pending_miss), (2, 2));
        assert_eq!(status.ready as usize, ready_count(&graph));
        assert!(status.ready > 0, "the pending rows are dispatchable");

        let claimed = graph
            .claim(&claim_settings(45, 16), 12_000, u32::MAX)
            .expect("claim");
        for (run, task) in (100u64..).zip(&claimed) {
            graph.bind(&task.task_id, task.generation, run, 12_000);
            graph.run_finished(&task.task_id, completion(run, true, false, None), 13_000);
        }
        assert_pending_index(&graph);
        // A human node behind the purged h1's slot: the compaction
        // renumbers it.
        let tree = SubmissionTree {
            source: SubmissionSource::HumanRequest,
            roots: vec![0],
            nodes: vec![sub("h3")],
        };
        graph.merge(&tree, 14_000).expect("merge h3");
        publish(&mut graph, "c");
        assert_pending_index(&graph);
        let h3 = graph.node_ix(&id("h3")).expect("h3");
        graph.compact();
        assert_ne!(
            graph.node_ix(&id("h3")),
            Some(h3),
            "the compaction moved h3"
        );
        assert_pending_index(&graph);

        let restored = round_trip(&graph);
        assert_pending_index(&restored);
        assert_eq!(restored.status(), graph.status());
    }

    #[test]
    fn ci_recovery_survives_replay_and_snapshot_and_resumes_at_the_deadline() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let settings = claim_settings(500, 50);
        let deadline = 1_000_000;
        graph.apply(&SchedulerEvent::CiRateLimited { until: deadline }, 100);
        graph.apply(
            &SchedulerEvent::CiRateLimited {
                until: deadline - 1,
            },
            101,
        );
        let mut restored = round_trip(&graph);
        for held in [&mut graph, &mut restored] {
            assert!(held.ci_waiting(deadline - 1));
            assert!(!held.reconcile_due(deadline - 1, &settings));
            assert_eq!(
                held.wake_plan(deadline - 1, &settings),
                queue::AlarmPlan::At(deadline)
            );
            assert!(
                held.claim(&settings, deadline - 1, u32::MAX)
                    .expect("claim")
                    .is_empty()
            );
            assert!(!held.ci_waiting(deadline));
            assert_eq!(
                held.wake_plan(deadline, &settings),
                queue::AlarmPlan::At(deadline)
            );
            assert_eq!(
                held.claim(&settings, deadline, u32::MAX)
                    .expect("resume")
                    .len(),
                1
            );
        }
    }

    #[test]
    fn refused_claims_preserve_attempts_and_reject_stale_or_bound_returns() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let settings = claim_settings(500, 50);
        let first = graph
            .claim(&settings, 0, 1)
            .expect("claim")
            .pop()
            .expect("one");
        let refused = SchedulerEvent::ClaimsRefused {
            claims: vec![stow_types::api::DispatchClaim {
                task_id: first.task_id.clone(),
                generation: first.generation,
                attempt: first.attempt,
            }],
        };
        graph.apply(&refused, 1);
        let mut graph = round_trip(&graph);
        let ix = graph.node_ix(&first.task_id).expect("node");
        assert_eq!(graph.dispatch_attempts_of(ix), 0);
        assert_eq!(status_of(&graph, "solo"), Some(Status::Pending));
        let second = graph
            .claim(&settings, 2, 1)
            .expect("claim")
            .pop()
            .expect("one");
        assert_ne!(first.generation, second.generation);
        graph.apply(&refused, 3);
        assert_eq!(status_of(&graph, "solo"), Some(Status::Dispatched));
        assert_eq!(graph.dispatch_attempts_of(ix), 1);
        graph.bind(&second.task_id, second.generation, 42, 4);
        graph.apply(
            &SchedulerEvent::ClaimsRefused {
                claims: vec![stow_types::api::DispatchClaim {
                    task_id: second.task_id,
                    generation: second.generation,
                    attempt: second.attempt,
                }],
            },
            5,
        );
        assert_eq!(graph.run_id_of(ix), 42);
        assert_eq!(graph.dispatch_attempts_of(ix), 1);
    }

    #[test]
    fn expiry_replays_only_the_matching_live_claim_without_a_refund() {
        let settings = claim_settings(45, 16);
        for bound in [false, true] {
            let mut graph = Graph::default();
            graph.merge(&solo(), 0).unwrap();
            let claim = graph.claim(&settings, 1, 1).unwrap().pop().unwrap();
            if bound {
                assert!(graph.bind(&claim.task_id, claim.generation, 42, 2));
            }
            let now = 1 + i64::from(settings.stale_dispatch_minutes) * 60_000;
            assert!(graph.expired_generations(&settings, now - 1).is_empty());
            let expiry = SchedulerEvent::LeasesExpired {
                generations: graph.expired_generations(&settings, now),
                refusals: Vec::new(),
                claims: Vec::new(),
            };
            let mut replay = round_trip(&graph);
            let ix = replay.node_ix(&claim.task_id).unwrap();
            let starts = replay.recent_claims.clone();
            let attempt = replay.attempt_of(ix);
            replay.apply(&expiry, now);
            assert_eq!(status_of(&replay, "solo"), Some(Status::Pending));
            assert_eq!(replay.run_id_of(ix), 0);
            assert_eq!(replay.dispatch_attempts_of(ix), 1);
            assert_eq!(replay.attempt_of(ix), attempt);
            assert_eq!(replay.recent_claims, starts);
            assert!(!replay.bind(&claim.task_id, claim.generation, 43, now));
            let next = replay.claim(&settings, now, 1).unwrap().pop().unwrap();
            assert_ne!(next.generation, claim.generation);
            replay.apply(&expiry, now + 1);
            assert!(replay.bind(&next.task_id, next.generation, 44, now + 2));
            assert_eq!(replay.dispatch_attempts_of(ix), 2);
            graph.set_status(ix, Status::Completed);
            graph.apply(&expiry, now);
            assert_eq!(status_of(&graph, "solo"), Some(Status::Completed));
        }
    }

    #[test]
    fn stale_lease_reclaims_dispatch() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim");
        let claimed = graph
            .claim(&claim_settings(45, 16), 4_000_000, u32::MAX)
            .expect("stale");
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].task_id, id("solo"));
    }

    #[test]
    fn submit_ids_promotes_known_and_reports_unknown() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        let (inserted, unknown) = graph.submit_by_ids(&[
            SubmitTaskIdEntry {
                task_id: id("a"),
                downloads: 5,
            },
            SubmitTaskIdEntry {
                task_id: "ghost".into(),
                downloads: 5,
            },
        ]);
        assert_eq!(inserted, 1);
        assert_eq!(unknown, vec!["ghost"]);
    }

    #[test]
    fn arena_append_after_snapshot_keeps_fragment_bounded_slack() {
        let mut graph = Graph::default();
        let fragment_capacity = graph.nodes.fragments()[0].capacity();
        let count = fragment_capacity * 2 + 1;
        for start in (0..count).step_by(137) {
            let end = (start + 137).min(count);
            let nodes = (start..end).map(|at| sub(&format!("arena-{at}"))).collect();
            graph
                .merge(&forest(SubmissionSource::Preheat, nodes), 0)
                .expect("merge batch");
        }
        let mut restored = round_trip(&graph);
        for held in [&graph, &restored] {
            assert_eq!(held.nodes.len(), count);
            assert_eq!(held.states.len(), count);
            assert!(held.nodes.capacity() - count < fragment_capacity);
            assert!(held.states.capacity() - count < fragment_capacity);
            for at in 0..count {
                let ix = u32::try_from(at).expect("test index fits");
                assert_eq!(held.task_id_of(ix), id(&format!("arena-{at}")));
            }
        }
        restored
            .merge(
                &forest(SubmissionSource::Preheat, vec![sub("arena-tail")]),
                1,
            )
            .expect("append after snapshot");
        assert_eq!(restored.nodes.len(), count + 1);
        assert!(restored.nodes.capacity() - restored.nodes.len() < fragment_capacity);
        assert!(restored.states.capacity() - restored.states.len() < fragment_capacity);
        assert_eq!(
            restored.task_id_of(u32::try_from(count).expect("test index fits")),
            id("arena-tail")
        );
        let mut reloaded = round_trip(&restored);
        let settings = claim_settings(500, 50);
        let claimed = restored
            .claim(&settings, 2, u32::MAX)
            .expect("claim after append");
        let reloaded_claims = reloaded
            .claim(&settings, 2, u32::MAX)
            .expect("claim after reload");
        assert_eq!(claimed.len(), 500);
        assert_eq!(
            claimed.iter().map(|node| &node.task_id).collect::<Vec<_>>(),
            reloaded_claims
                .iter()
                .map(|node| &node.task_id)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn snapshot_round_trip_preserves_state() {
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim");
        graph.run_finished(&id("c"), completion(100, true, false, None), 10_000);
        publish(&mut graph, "c");
        graph.meter.roll_to("2026-10-23");
        graph.meter.record("test", 7, 11);
        graph.seeded_rows = Some(10_000);
        let mut restored = round_trip(&graph);
        assert_eq!(restored.status(), graph.status());
        // stow#931: the head carries only the probe ledger — the day
        // totals live in the `meter` table row alone.
        assert_eq!(restored.meter.rows_read, 0);
        assert_eq!(restored.meter.rows_written, 0);
        assert_eq!(restored.meter.ops.get("test"), Some(&(1, 7, 11)));
        assert_eq!(restored.seeded_rows, Some(10_000));
        let claimed = restored
            .claim(&claim_settings(45, 16), 20_000, u32::MAX)
            .expect("claim b");
        assert_eq!(claimed[0].task_id, id("b"));
        assert_eq!(
            restored
                .claimed_payload(&claimed[0])
                .expect("payload")
                .dependency_subgraph
                .nodes
                .len(),
            1
        );
    }

    #[test]
    fn snapshot_preserves_freed_nodes_incrementally_across_round_trip() {
        let mut graph = Graph::default();
        // `b` depends on `a`; `solo` is independent. Publishing `solo`
        // frees it in place without crossing `COMPACT_FLOOR`.
        graph.merge(&chain(), 0).expect("merge chain");
        graph.merge(&solo(), 0).expect("merge solo");
        let initial_plan = graph.snapshot_plan();
        let initial_written: Vec<_> = initial_plan.spans.iter().map(|&span| (span, 1)).collect();
        graph.snapshot_written(&initial_written, initial_plan.all);

        publish(&mut graph, "solo");
        assert_eq!(graph.counts[Status::Free.index()], 1);
        let plan = graph.snapshot_plan();
        assert!(
            !plan.all,
            "freed nodes under threshold keep incremental plan"
        );

        // Full round-trip over all spans preserves `Status::Free`, `free_edges`,
        // live `refs`, `ids`, `idents`, and `status()`.
        graph.dirty.all = true;
        let mut restored = round_trip(&graph);
        assert_eq!(restored.counts, graph.counts);
        assert_eq!(restored.free_edges, graph.free_edges);
        assert_eq!(restored.status(), graph.status());
        assert_eq!(restored.sizes(), graph.sizes());
        assert!(restored.node_ix(&id("solo")).is_none());
        assert!(restored.node_ix(&id("a")).is_some());
        assert!(restored.node_ix(&id("b")).is_some());
        // Publishing `c` then `b` keeps them alive because `a -> b -> c`;
        // publishing `a` then cascades free across all three, proving
        // `refs` was preserved and not inflated by the freed `solo` node.
        publish(&mut restored, "c");
        assert_eq!(restored.counts[Status::Free.index()], 1);
        publish(&mut restored, "b");
        assert_eq!(restored.counts[Status::Free.index()], 1);
        publish(&mut restored, "a");
        assert_eq!(restored.counts[Status::Free.index()], 4);
        restored.compact();
        assert_eq!(restored.counts[Status::Free.index()], 0);
        assert_eq!(restored.free_edges, 0);
        assert_eq!(restored.nodes.len(), 0);
    }

    #[test]
    fn admitting_an_older_request_rekeys_ready_and_blocked_nodes_without_resetting_a_claim() {
        let mut graph = Graph::default();
        let mut older = chain();
        older.source = SubmissionSource::Preheat;
        let mut newer = older.clone();
        newer.source = SubmissionSource::HumanRequest;
        graph.merge(&newer, 60_000).unwrap();
        fail(&mut graph, "c");
        let blocked = graph.node_ix(&id("b")).unwrap();
        let claimed = single("claimed", SubmissionSource::CacheMiss);
        graph.merge(&claimed, 60_000).unwrap();
        assert_eq!(first_claim(&mut graph, 90_000), id("claimed"));
        let active = graph.node_ix(&id("claimed")).unwrap();
        let generation = graph.generation_of(active);
        graph.merge(&older, 1000).unwrap();
        graph.merge(&claimed, 1000).unwrap();
        assert_pending_index(&graph);
        assert_eq!(graph.state(blocked).first_requested, 1000);
        assert_eq!(graph.operand_of(blocked), queue::REQUEST_PRIORITY);
        assert!(graph.node(blocked).flags.blocked());
        assert_eq!(graph.state(active).first_requested, 1000);
        assert_eq!(graph.node(active).status, Status::Dispatched);
        assert_eq!(graph.generation_of(active), generation);
        assert_eq!(graph.dispatch_attempts_of(active), 1);
        assert_eq!(ready_count(&graph), 0);
        let fresh = single("fresh", SubmissionSource::CacheMiss);
        let late = single("late", SubmissionSource::CacheMiss);
        graph.merge(&fresh, 30_000).unwrap();
        graph.merge(&late, 60_000).unwrap();
        graph.merge(&late, 1000).unwrap();
        assert_eq!(first_claim(&mut graph, 120_000), id("late"));
        assert_pending_index(&graph);
        assert_eq!(first_claim(&mut graph, 120_000), id("fresh"));
        assert_eq!(ready_count(&graph), 0);
    }

    #[test]
    fn remerging_existing_node_without_increase_does_not_dirty_nodes_or_ready_set() {
        let mut graph = Graph::default();
        let mut base = sub("hot");
        base.downloads = 500;
        let tree_miss = forest(SubmissionSource::CacheMiss, vec![base.clone()]);
        graph.merge(&tree_miss, 1_000).expect("initial merge");
        let plan = graph.snapshot_plan();
        let written: Vec<_> = plan.spans.iter().map(|&span| (span, 1)).collect();
        graph.snapshot_written(&written, plan.all);
        assert!(graph.dirty.nodes.is_empty());

        // Equal downloads & equal priority: must not dirty `dirty.nodes` or mutate ready.
        let ready_before = graph.ready.clone();
        graph
            .merge(
                &forest(SubmissionSource::CacheMiss, vec![base.clone()]),
                2_000,
            )
            .expect("equal remerge");
        assert!(
            graph.dirty.nodes.is_empty(),
            "equal remerge must not dirty node spans"
        );
        assert_eq!(graph.ready, ready_before);

        // Lower downloads & lower priority (Preheat < CacheMiss): still clean.
        let mut lower = base.clone();
        lower.downloads = 100;
        graph
            .merge(&forest(SubmissionSource::Preheat, vec![lower]), 3_000)
            .expect("lower remerge");
        assert!(
            graph.dirty.nodes.is_empty(),
            "lower remerge must not dirty node spans"
        );
        assert_eq!(graph.ready, ready_before);

        // Higher downloads with equal priority: dirties node span, leaves ready intact.
        let mut more_downloads = base.clone();
        more_downloads.downloads = 900;
        graph
            .merge(
                &forest(SubmissionSource::CacheMiss, vec![more_downloads]),
                4_000,
            )
            .expect("downloads bump");
        assert!(
            !graph.dirty.nodes.is_empty(),
            "higher downloads must dirty node span"
        );
        assert_eq!(graph.ready, ready_before);
        let ix = graph.node_ix(&id("hot")).expect("node");
        assert_eq!(graph.state(ix).downloads, 900);

        // Higher priority (HumanRequest > CacheMiss): dirties node span and re-keys ready.
        graph.dirty.nodes.clear();
        graph
            .merge(&forest(SubmissionSource::HumanRequest, vec![base]), 5_000)
            .expect("priority bump");
        assert!(
            !graph.dirty.nodes.is_empty(),
            "higher priority must dirty node span"
        );
        assert_ne!(graph.ready, ready_before);
    }

    #[test]
    fn rate_release_coalesces_saturated_bursts_without_stalling_sparse_or_single_slot() {
        let mut graph = Graph::default();
        let nodes = (0..30).map(|n| sub(&format!("h{n}"))).collect();
        graph
            .merge(&forest(SubmissionSource::HumanRequest, nodes), 0)
            .expect("merge");
        graph.reconcile_attempted_at = i64::MAX / 2;
        let settings = claim_settings(45, 16);
        let t0 = 3_600_000;
        // 10 runs/min, staggered every 400 ms across 4 seconds:
        // t0, t0+400, ..., t0+3600.
        graph.apply(&rate_event(Some(10)), t0);
        for k in 0..10i64 {
            let claimed = graph
                .claim_nodes(&settings, t0 + k * 400, 1)
                .expect("claim")
                .claims
                .len();
            assert_eq!(claimed, 1);
        }
        let now = t0 + 4_000;
        assert_eq!(
            graph
                .claim_nodes(&settings, now, u32::MAX)
                .expect("claim")
                .claims
                .len(),
            0
        );
        // For interactive human work, claims at t0..=t0+2000 (6 tokens) all fall
        // within HUMAN_RATE_COALESCE_WINDOW_MS (2 s) of the oldest claim t0, so
        // wake coalesces to t0 + 2_000 + 60_000 instead of waking every 400 ms.
        let expected_wake = t0 + 2_000 + DISPATCH_RATE_WINDOW_MS;
        assert_eq!(
            graph.wake_plan(now, &settings),
            queue::AlarmPlan::At(expected_wake)
        );
        // When only 2 runner slots remain free (10 in flight, cap = 12),
        // wake caps coalescing at 2 tokens (t0 and t0+400).
        let tight = claim_settings(12, 12);
        assert_eq!(
            graph.wake_plan(now, &tight),
            queue::AlarmPlan::At(t0 + 400 + DISPATCH_RATE_WINDOW_MS)
        );
        // At the coalesced instant all 6 tokens claim in one pass.
        assert_eq!(
            graph
                .claim_nodes(&settings, expected_wake, u32::MAX)
                .expect("coalesced claim")
                .claims
                .len(),
            6
        );
        // Remaining 4 old claims are at t0+2400..=t0+3600 (within 1.2s of each other):
        // coalescing stops at t0+3600 without delaying past when those claims clear.
        assert_eq!(
            graph.wake_plan(expected_wake, &settings),
            queue::AlarmPlan::At(t0 + 3_600 + DISPATCH_RATE_WINDOW_MS)
        );
    }

    #[test]
    fn bulk_rate_limit_coalesces_to_settle_interval_instead_of_spinning_every_2s() {
        let mut graph = Graph::default();
        let nodes = (0..220).map(|n| sub(&format!("bulk{n}"))).collect();
        graph
            .merge(&forest(SubmissionSource::Preheat, nodes), 0)
            .expect("merge");
        let settings = claim_settings(300, 16);
        let t0 = 3_600_000;
        graph.apply(&rate_event(Some(150)), t0);
        // Saturate 150 runs/min spread evenly every 400 ms over 60 s.
        for k in 0..150i64 {
            let claimed = graph
                .claim_nodes(&settings, t0 + k * 400, 1)
                .expect("claim")
                .claims
                .len();
            assert_eq!(claimed, 1);
        }
        let now = t0 + 59_600;
        graph.mark_reconcile_finished(now);
        assert!(graph.free_slots(&settings).0 > 0);
        assert_eq!(
            graph
                .claim_nodes(&settings, now, u32::MAX)
                .expect("claim")
                .claims
                .len(),
            0
        );
        // Bulk work aligns with the 30 s batch-settlement wake (`now + 30_000`),
        // never waking every 2 s (`t0 + 2_000 + 60_000 = now + 2_400`).
        let settle_ms = i64::from(settings.batch_settle_interval_secs) * 1_000;
        assert_eq!(
            graph.wake_plan(now, &settings),
            queue::AlarmPlan::At(now + settle_ms)
        );

        // Even with only 1 free runner slot, bulk rate-limit wakes align with
        // `next_settle_wake` while builds are in flight instead of waking 400 ms later.
        let one_free = claim_settings(151, 16);
        assert_eq!(
            graph.wake_plan(now, &one_free),
            queue::AlarmPlan::At(now + settle_ms)
        );

        // Adding interactive `Lane::Human` ready work preserves a fast wake
        // instead of waiting 30 s for the next batch-settlement pass.
        graph
            .merge(
                &forest(SubmissionSource::HumanRequest, vec![sub("human0")]),
                now,
            )
            .expect("merge human");
        assert_eq!(
            graph.wake_plan(now, &settings),
            queue::AlarmPlan::At(t0 + DISPATCH_RATE_WINDOW_MS)
        );
    }

    #[test]
    fn mark_reconcile_finished_prevents_zero_ms_re_fire_after_long_pass() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let settings = claim_settings(45, 16);
        let t0 = 3_600_000;
        let claimed = graph.claim(&settings, t0, u32::MAX).expect("claim");
        assert_eq!(claimed.len(), 1);
        graph.bind(&id("solo"), claimed[0].generation, 99, t0);

        // Simulate a pass where `reconcile_runs` ran at `t0` and GHCR verify +
        // workflow dispatch took 35 s (>= 30 s settle interval).
        graph.reconcile_runs(&[], t0);
        let pass_end = t0 + 35_000;
        assert!(graph.reconcile_due(pass_end, &settings));
        graph.mark_reconcile_finished(pass_end);
        assert!(!graph.reconcile_due(pass_end, &settings));
        let settle_ms = i64::from(settings.batch_settle_interval_secs) * 1_000;
        assert_eq!(
            graph.wake_plan(pass_end, &settings),
            queue::AlarmPlan::At(pass_end + settle_ms)
        );
    }

    #[test]
    fn cancelled_completion_requeues_without_attempt() {
        let mut graph = Graph::default();
        graph.merge(&solo(), 0).expect("merge");
        let claimed = graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim");
        graph.bind(&id("solo"), claimed[0].generation, 9, 1_000);
        let outcome = graph.run_finished(&id("solo"), completion(9, false, true, None), 2_000);
        assert_eq!(outcome, FinishOutcome::Applied);
        let ix = graph.node_ix(&id("solo")).expect("node");
        assert_eq!(graph.node(ix).status, Status::Pending);
        assert_eq!(graph.attempt_of(ix), 1);
    }

    #[test]
    fn external_runs_count_occupancy() {
        let mut graph = Graph::default();
        let outcome = graph.run_started("nobodys-task", 555, RunnerFamily::Linux, 0);
        assert_eq!(outcome, StartOutcome::External);
        assert_eq!(graph.external_total(), 1);
        graph.run_finished("nobodys-task", completion(555, true, false, None), 0);
        assert_eq!(graph.external_total(), 0);
    }

    #[test]
    fn claim_order_is_rank_then_arrival() {
        let mut graph = Graph::default();
        let mut first = sub("first");
        first.downloads = 1_000;
        graph
            .merge(&single("older", SubmissionSource::CacheMiss), 0)
            .expect("older merge");
        graph
            .merge(&single("newer", SubmissionSource::CacheMiss), 1_000)
            .expect("newer merge");
        // Same operand class: the rank reduces to time waited — the
        // older node leads regardless of downloads (stow#879).
        let claimed = graph
            .claim(&claim_settings(1, 16), 2_000, u32::MAX)
            .expect("claim");
        assert_eq!(claimed[0].task_id, id("older"));
    }

    /// The record's presence is the flag: the `Freeze` event sets it,
    /// a clear lands as `record: None` — the SQL `settings` row it
    /// replaced read exactly that way (stow#878 stage 7).
    #[test]
    fn freeze_record_applies_and_clears() {
        use stow_types::api::{
            ChannelOutcome, DispatchFreezeRecord, DispatchFreezeTrigger, SchedulerEvent,
        };
        let record = DispatchFreezeRecord {
            frozen_at: "2026-09-22T03:51:00Z".to_owned(),
            trigger: DispatchFreezeTrigger::Manual {
                actor: "test".to_owned(),
            },
            notify: ChannelOutcome::Disabled {
                reason: "test".to_owned(),
            },
        };
        let mut graph = Graph::default();
        assert!(graph.freeze().is_none());
        graph.apply(
            &SchedulerEvent::Freeze {
                at: record.frozen_at.clone(),
                trigger: record.trigger.clone(),
                record: Some(Box::new(record.clone())),
            },
            0,
        );
        assert_eq!(graph.freeze(), Some(&record));
        graph.apply(
            &SchedulerEvent::Freeze {
                at: "2026-09-22T04:00:00Z".to_owned(),
                trigger: DispatchFreezeTrigger::Manual {
                    actor: "test".to_owned(),
                },
                record: None,
            },
            0,
        );
        assert!(graph.freeze().is_none());
    }

    /// While frozen, claim returns nothing and `next_wake` plans no
    /// alarm — but merge keeps accepting misses, which dispatch on the
    /// clear. The queue-side `claim`/`next_alarm` gates it replaced
    /// read the same flag (stow#878 stage 7).
    #[test]
    fn freeze_gates_claim_and_next_wake_but_not_merge() {
        use stow_types::api::{
            ChannelOutcome, DispatchFreezeRecord, DispatchFreezeTrigger, SchedulerEvent,
        };
        let record = DispatchFreezeRecord {
            frozen_at: "2026-09-22T03:51:00Z".to_owned(),
            trigger: DispatchFreezeTrigger::Manual {
                actor: "test".to_owned(),
            },
            notify: ChannelOutcome::Disabled {
                reason: "test".to_owned(),
            },
        };
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge while frozen");
        graph.apply(
            &SchedulerEvent::Freeze {
                at: record.frozen_at.clone(),
                trigger: record.trigger.clone(),
                record: Some(Box::new(record)),
            },
            0,
        );
        assert!(
            graph
                .claim(&claim_settings(45, 16), 0, u32::MAX)
                .expect("claim")
                .is_empty()
        );
        assert_eq!(
            graph.wake_plan(0, &queue::SchedulerSettings::default()),
            queue::AlarmPlan::Delete
        );
        graph.apply(
            &SchedulerEvent::Freeze {
                at: "2026-09-22T04:00:00Z".to_owned(),
                trigger: DispatchFreezeTrigger::Manual {
                    actor: "test".to_owned(),
                },
                record: None,
            },
            0,
        );
        assert_eq!(
            graph
                .claim(&claim_settings(45, 16), 0, u32::MAX)
                .expect("claim")
                .len(),
            1
        );
    }

    /// A `solo` node claimed and moved to `running` by its accepted
    /// `in_progress` delivery, stamped at `now` — the state the
    /// delivery-staleness rule reads (stow#860).
    fn running_graph(now: i64) -> Graph {
        let mut graph = Graph::default();
        graph.merge(&solo(), now).expect("merge");
        let ix = graph.node_ix(&id("solo")).expect("node");
        graph.mark_claimed(ix, 1, now);
        assert_eq!(
            graph.run_started(&id("solo"), 42, stow_types::api::RunnerFamily::Linux, now),
            StartOutcome::Applied
        );
        graph
    }

    /// A frozen scheduler is unhealthy whatever its deliveries look
    /// like, and the body names the trigger the record carries.
    #[test]
    fn health_frozen_scheduler_is_unhealthy() {
        use stow_types::api::{
            ChannelOutcome, DispatchFreezeRecord, DispatchFreezeTrigger, HealthState,
        };
        let mut graph = Graph::default();
        graph.apply(
            &SchedulerEvent::Freeze {
                at: "2026-10-24T00:00:00Z".to_owned(),
                trigger: DispatchFreezeTrigger::Manual {
                    actor: "test".to_owned(),
                },
                record: Some(Box::new(DispatchFreezeRecord {
                    frozen_at: "2026-10-24T00:00:00Z".to_owned(),
                    trigger: DispatchFreezeTrigger::Manual {
                        actor: "test".to_owned(),
                    },
                    notify: ChannelOutcome::Disabled {
                        reason: "test".to_owned(),
                    },
                })),
            },
            0,
        );
        let health = graph.health(1_000);
        assert_eq!(health.scheduler, HealthState::Unhealthy);
        assert_eq!(health.worker, HealthState::Ok);
        assert!(health.dispatch_frozen);
        assert_eq!(health.freeze_trigger.as_deref(), Some("manual"));
    }

    /// A `running` run whose last accepted delivery aged past
    /// `build-crate.yml`'s job-timeout bound means deliveries stopped.
    #[test]
    fn health_stale_deliveries_with_a_running_run_is_unhealthy() {
        use stow_types::api::HealthState;
        let t0 = 1_000_000i64;
        let graph = {
            let mut graph = running_graph(t0);
            graph.apply(&SchedulerEvent::RunUpdate, t0);
            graph
        };
        assert_eq!(
            graph.health(t0 + Graph::DELIVERY_STALE_MS).scheduler,
            HealthState::Ok,
            "the bound itself is still inside it"
        );
        let health = graph.health(t0 + Graph::DELIVERY_STALE_MS + 1);
        assert_eq!(health.scheduler, HealthState::Unhealthy);
        assert_eq!(
            health.last_run_update_age_seconds,
            Some(u64::try_from(Graph::DELIVERY_STALE_MS + 1).expect("positive") / 1_000)
        );
    }

    /// Deliveries may be arbitrarily old when nothing runs — an idle
    /// scheduler is healthy however stale the last one is.
    #[test]
    fn health_idle_with_an_old_delivery_is_healthy() {
        use stow_types::api::HealthState;
        let mut graph = Graph::default();
        graph.apply(&SchedulerEvent::RunUpdate, 1_000);
        let health = graph.health(1_000 + Graph::DELIVERY_STALE_MS * 10);
        assert_eq!(health.scheduler, HealthState::Ok);
        assert!(!health.dispatch_frozen);
        assert_eq!(health.freeze_trigger, None);
        assert_eq!(
            health.last_run_update_age_seconds,
            Some(u64::try_from(Graph::DELIVERY_STALE_MS * 10).expect("positive") / 1_000)
        );
    }

    /// A queue that only dispatched — no `in_progress` accepted yet —
    /// is healthy: a claimed-but-not-running run is not owed a
    /// `completed` delivery.
    #[test]
    fn health_dispatched_only_is_healthy() {
        use stow_types::api::HealthState;
        let mut graph = Graph::default();
        graph.merge(&solo(), 1_000).expect("merge");
        let ix = graph.node_ix(&id("solo")).expect("node");
        graph.mark_claimed(ix, 1, 1_000);
        assert_eq!(status_of(&graph, "solo"), Some(Status::Dispatched));
        let health = graph.health(1_000 + Graph::DELIVERY_STALE_MS * 10);
        assert_eq!(health.scheduler, HealthState::Ok);
        assert_eq!(health.last_run_update_age_seconds, None);
    }

    #[test]
    fn enterprise_occupancy_reduces_free_slots_yields_preheat_when_queued_and_expires() {
        use stow_types::api::{ENTERPRISE_OCCUPANCY_TTL_MS, EnterpriseOccupancySnapshot};

        let mut graph = Graph::default();
        let settings = queue::SchedulerSettings {
            dispatch: queue::Dispatch::from_max_concurrent_jobs(10),
            max_concurrent_macos_jobs: 4,
            ..queue::SchedulerSettings::default()
        };
        assert_eq!(graph.free_slots(&settings), (10, 4));

        // Queued enterprise macOS job reduces both total and macOS slots and
        // marks bulk yielding active.
        let freed = graph.apply_enterprise_occupancy(
            &EnterpriseOccupancySnapshot {
                total: 1,
                macos: 1,
                has_queued: true,
            },
            1_000,
        );
        assert!(!freed);
        assert_eq!(graph.free_slots(&settings), (9, 3));
        assert!(graph.has_queued_enterprise_job());

        // Transitioning queued -> in_progress clears bulk yield and signals re-arm.
        let freed = graph.apply_enterprise_occupancy(
            &EnterpriseOccupancySnapshot {
                total: 1,
                macos: 1,
                has_queued: false,
            },
            2_000,
        );
        assert!(freed);
        assert_eq!(graph.free_slots(&settings), (9, 3));
        assert!(!graph.has_queued_enterprise_job());

        // Clearing active jobs frees the slot and signals re-arm.
        let freed = graph.apply_enterprise_occupancy(
            &EnterpriseOccupancySnapshot {
                total: 0,
                macos: 0,
                has_queued: false,
            },
            3_000,
        );
        assert!(freed);
        assert_eq!(graph.free_slots(&settings), (10, 4));

        // A stale polled snapshot expires after ENTERPRISE_OCCUPANCY_TTL_MS.
        graph.apply_enterprise_occupancy(
            &EnterpriseOccupancySnapshot {
                total: 1,
                macos: 0,
                has_queued: true,
            },
            10_000,
        );
        assert_eq!(graph.free_slots(&settings), (9, 4));
        graph.prune_enterprise_occupancy(10_000 + ENTERPRISE_OCCUPANCY_TTL_MS);
        assert_eq!(graph.free_slots(&settings), (10, 4));
        assert!(!graph.has_queued_enterprise_job());
    }

    /// Universal no-spin invariant (stow#1750): whenever a full claim pass at
    /// `now` produces no claims and no refusals — and no status reconcile is
    /// due — `wake_plan(now, settings)` must never ask for an immediate wake at
    /// `now`, and any scheduled wake must be strictly in the future (`t > now`).
    fn assert_no_spin_invariant(
        graph: &mut Graph,
        settings: &queue::SchedulerSettings,
        now: i64,
        context: &str,
    ) {
        let mut scans = 0u64;
        let pass = graph
            .claim_scanned(settings, now, u32::MAX, &mut scans)
            .expect("claim_scanned");
        if pass.is_empty() && !graph.reconcile_due(now, settings) {
            let plan = graph.wake_plan(now, settings);
            match plan {
                queue::AlarmPlan::Delete => {}
                queue::AlarmPlan::At(wake_at) => {
                    assert!(
                        wake_at > now,
                        "{context}: no-spin violated — claim_scanned returned empty and \
                         !reconcile_due, yet wake_plan returned At({wake_at}) <= now ({now})"
                    );
                }
            }
        }
    }

    fn graph_reconciled_at(at: i64) -> Graph {
        Graph {
            reconcile_attempted_at: at,
            ..Graph::default()
        }
    }

    fn freeze_event(frozen: bool) -> SchedulerEvent {
        use stow_types::api::{ChannelOutcome, DispatchFreezeRecord, DispatchFreezeTrigger};
        let trigger = DispatchFreezeTrigger::Manual {
            actor: "test".to_owned(),
        };
        SchedulerEvent::Freeze {
            at: "2026-11-28T00:00:00Z".to_owned(),
            trigger: trigger.clone(),
            record: frozen.then(|| {
                Box::new(DispatchFreezeRecord {
                    frozen_at: "2026-11-28T00:00:00Z".to_owned(),
                    trigger,
                    notify: ChannelOutcome::Disabled {
                        reason: "test".to_owned(),
                    },
                })
            }),
        }
    }

    /// Regression test for stow#1750 / stow#1819: while the enterprise
    /// occupancy snapshot reports `has_queued`, `wake_plan` skips bulk classes
    /// (`operand < MISS_PRIORITY`) just like `claim_scanned`, schedules
    /// recovery at the snapshot's TTL expiry, still wakes immediately for
    /// miss/human work, and recovers automatically once the TTL expires even
    /// before a mutable prune runs.
    #[test]
    fn wake_plan_yields_bulk_to_queued_enterprise_jobs_without_spinning() {
        use stow_types::api::{ENTERPRISE_OCCUPANCY_TTL_MS, EnterpriseOccupancySnapshot};

        let settings = claim_settings(10, 4);
        let t0 = 10_000_000;
        let mut graph = graph_reconciled_at(t0);
        graph
            .merge(
                &forest(
                    SubmissionSource::Preheat,
                    vec![sub("bulk-linux"), sub_on("bulk-macos", MACOS_TARGET)],
                ),
                0,
            )
            .expect("merge bulk");

        graph.apply_enterprise_occupancy(
            &EnterpriseOccupancySnapshot {
                total: 2,
                macos: 1,
                has_queued: true,
            },
            t0,
        );

        let now = t0 + 10_000;
        assert!(!graph.reconcile_due(now, &settings));
        assert_eq!(
            graph.wake_plan(now, &settings),
            queue::AlarmPlan::At(t0 + ENTERPRISE_OCCUPANCY_TTL_MS),
            "yielding bulk wakes at snapshot TTL expiry, never At(now)"
        );
        assert_no_spin_invariant(&mut graph, &settings, now, "yielding_bulk snapshot");

        // A miss task (`operand >= MISS_PRIORITY`) still wakes immediately and claims.
        graph
            .merge(&forest(SubmissionSource::CacheMiss, vec![sub("miss-1")]), 0)
            .expect("merge miss");
        assert_eq!(graph.wake_plan(now, &settings), queue::AlarmPlan::At(now));
        let mut scans = 0;
        let pass = graph
            .claim_scanned(&settings, now, u32::MAX, &mut scans)
            .expect("claim miss");
        assert_eq!(pass.claims.len(), 1, "only miss claims while yielding bulk");
        // After miss is claimed, bulk remains yielded and wake_plan does not spin.
        assert_no_spin_invariant(
            &mut graph,
            &settings,
            now,
            "yielding_bulk after miss claimed",
        );

        // A fresher snapshot extends the TTL window.
        graph.apply_enterprise_occupancy(
            &EnterpriseOccupancySnapshot {
                total: 1,
                macos: 1,
                has_queued: true,
            },
            t0 + 5_000,
        );
        let t_exp1 = t0 + ENTERPRISE_OCCUPANCY_TTL_MS;
        graph.reconcile_attempted_at = t_exp1;
        assert_eq!(
            graph.wake_plan(t_exp1, &settings),
            queue::AlarmPlan::At(t0 + 5_000 + ENTERPRISE_OCCUPANCY_TTL_MS),
            "read-only wake_plan tracks the refreshed snapshot TTL"
        );
        assert_no_spin_invariant(&mut graph, &settings, t_exp1, "after earlier TTL");

        // At the refreshed snapshot's TTL expiry (without calling prune first),
        // wake_plan wakes at once and claim_scanned prunes it and claims both bulk tasks.
        let t_exp2 = t0 + 5_000 + ENTERPRISE_OCCUPANCY_TTL_MS;
        graph.reconcile_attempted_at = t_exp2;
        assert_eq!(
            graph.wake_plan(t_exp2, &settings),
            queue::AlarmPlan::At(t_exp2),
            "enterprise occupancy snapshot expired: wake immediately to prune and claim bulk"
        );
        let pass = graph
            .claim_scanned(&settings, t_exp2, u32::MAX, &mut scans)
            .expect("claim bulk after expiry");
        assert_eq!(pass.claims.len(), 2, "both bulk tasks claim after expiry");
    }

    fn assert_cap_saturated_gates_no_spin(base_settings: &queue::SchedulerSettings, t0: i64) {
        use stow_types::api::{ENTERPRISE_OCCUPANCY_TTL_MS, EnterpriseOccupancySnapshot};

        // Total cap saturated by inflight tasks.
        let mut g = graph_reconciled_at(t0);
        g.merge(
            &forest(
                SubmissionSource::CacheMiss,
                vec![sub("c1"), sub("c2"), sub("c3")],
            ),
            0,
        )
        .expect("merge");
        assert_eq!(
            g.claim(base_settings, t0, u32::MAX).expect("claim").len(),
            2
        );
        assert_no_spin_invariant(&mut g, base_settings, t0, "gate: cap_saturated inflight");

        // Total cap saturated by running enterprise jobs.
        let mut g = graph_reconciled_at(t0);
        g.merge(&solo(), 0).expect("merge");
        g.apply_enterprise_occupancy(
            &EnterpriseOccupancySnapshot {
                total: 2,
                macos: 0,
                has_queued: false,
            },
            t0,
        );
        assert_no_spin_invariant(&mut g, base_settings, t0, "gate: cap_saturated enterprise");
        assert_eq!(
            g.wake_plan(t0, base_settings),
            queue::AlarmPlan::At(t0 + ENTERPRISE_OCCUPANCY_TTL_MS)
        );

        // macOS cap saturated by a macOS enterprise job with only macOS work ready.
        let mut g = graph_reconciled_at(t0);
        g.merge(
            &forest(
                SubmissionSource::CacheMiss,
                vec![sub_on("m1", MACOS_TARGET)],
            ),
            0,
        )
        .expect("merge");
        g.apply_enterprise_occupancy(
            &EnterpriseOccupancySnapshot {
                total: 1,
                macos: 1,
                has_queued: false,
            },
            t0,
        );
        assert_no_spin_invariant(&mut g, base_settings, t0, "gate: cap_saturated macos");
        assert_eq!(
            g.wake_plan(t0, base_settings),
            queue::AlarmPlan::At(t0 + ENTERPRISE_OCCUPANCY_TTL_MS)
        );
    }

    fn assert_freeze_and_rate_gates_no_spin(base_settings: &queue::SchedulerSettings, t0: i64) {
        // Freeze (with ready tasks, live inflight, and expired inflight).
        let mut g = graph_reconciled_at(t0);
        g.merge(
            &forest(SubmissionSource::CacheMiss, vec![sub("f1"), sub("f2")]),
            0,
        )
        .expect("merge");
        assert_eq!(g.claim(base_settings, t0, 1).expect("claim 1").len(), 1);
        g.apply(&freeze_event(true), t0);
        assert_no_spin_invariant(&mut g, base_settings, t0, "gate: freeze with live inflight");
        let expired_now = t0 + i64::from(base_settings.stale_dispatch_minutes) * 60_000 + 1;
        g.reconcile_attempted_at = expired_now;
        assert_no_spin_invariant(
            &mut g,
            base_settings,
            expired_now,
            "gate: freeze after stale reap",
        );
        assert_eq!(
            g.wake_plan(expired_now, base_settings),
            queue::AlarmPlan::Delete
        );

        // `ci_waiting` (`ci_not_before > now`).
        let mut g = graph_reconciled_at(t0);
        g.merge(&solo(), 0).expect("merge");
        g.apply(&SchedulerEvent::CiRateLimited { until: t0 + 30_000 }, t0);
        assert_no_spin_invariant(&mut g, base_settings, t0, "gate: ci_waiting");
        assert_eq!(
            g.wake_plan(t0, base_settings),
            queue::AlarmPlan::At(t0 + 30_000)
        );

        // `rate_limited` (saturated rolling window and zero rate limit).
        let mut g = graph_reconciled_at(t0);
        g.merge(
            &forest(SubmissionSource::CacheMiss, vec![sub("r1"), sub("r2")]),
            0,
        )
        .expect("merge");
        g.apply(&rate_event(Some(1)), t0);
        assert_eq!(
            g.claim(base_settings, t0, u32::MAX).expect("claim").len(),
            1
        );
        assert_no_spin_invariant(&mut g, base_settings, t0, "gate: rate_limited (1/min)");
        assert_eq!(
            g.wake_plan(t0, base_settings),
            queue::AlarmPlan::At(
                t0 + Graph::settle_interval_ms(base_settings).min(DISPATCH_RATE_WINDOW_MS)
            )
        );
        g.apply(&rate_event(Some(0)), t0);
        assert_no_spin_invariant(&mut g, base_settings, t0, "gate: rate_limited (0/min)");
    }

    /// Deterministic matrix asserting the universal no-spin invariant across
    /// every blocking gate in `claim_scanned`: `yielding_bulk`, `freeze`,
    /// `ci_waiting`, `rate_limited`, `paused`, `cap_saturated`, and
    /// `reconcile_due` (after reconcile).
    #[test]
    fn no_spin_invariant_holds_across_all_scheduler_gates() {
        use stow_types::api::{ENTERPRISE_OCCUPANCY_TTL_MS, EnterpriseOccupancySnapshot};

        let t0 = 20_000_000;
        let base_settings = claim_settings(2, 1);

        // 1. yielding_bulk (Linux + macOS bulk ready, queued enterprise job).
        let mut g = graph_reconciled_at(t0);
        g.merge(
            &forest(
                SubmissionSource::Preheat,
                vec![sub("p1"), sub_on("p2", MACOS_TARGET)],
            ),
            0,
        )
        .expect("merge");
        g.apply_enterprise_occupancy(
            &EnterpriseOccupancySnapshot {
                total: 1,
                macos: 0,
                has_queued: true,
            },
            t0,
        );
        assert_no_spin_invariant(&mut g, &base_settings, t0, "gate: yielding_bulk");
        assert_eq!(
            g.wake_plan(t0, &base_settings),
            queue::AlarmPlan::At(t0 + ENTERPRISE_OCCUPANCY_TTL_MS)
        );

        // 2-4. freeze, ci_waiting, rate_limited.
        assert_freeze_and_rate_gates_no_spin(&base_settings, t0);

        // 5. paused (with ready tasks and queued enterprise jobs).
        let paused = queue::SchedulerSettings {
            dispatch: queue::Dispatch::Paused,
            ..base_settings
        };
        let mut g = graph_reconciled_at(t0);
        g.merge(&forest(SubmissionSource::Preheat, vec![sub("p1")]), 0)
            .expect("merge");
        g.apply_enterprise_occupancy(
            &EnterpriseOccupancySnapshot {
                total: 1,
                macos: 0,
                has_queued: true,
            },
            t0,
        );
        assert_no_spin_invariant(&mut g, &paused, t0, "gate: paused");
        assert_eq!(g.wake_plan(t0, &paused), queue::AlarmPlan::Delete);

        // 6. cap_saturated (inflight total cap, enterprise total cap, macOS cap).
        assert_cap_saturated_gates_no_spin(&base_settings, t0);

        // 7. reconcile_due (wakes At(now) when due; after reconcile no spin).
        let mut g = Graph::default();
        g.merge(&forest(SubmissionSource::Preheat, vec![sub("rec1")]), 0)
            .expect("merge");
        g.apply_enterprise_occupancy(
            &EnterpriseOccupancySnapshot {
                total: 1,
                macos: 0,
                has_queued: true,
            },
            t0,
        );
        assert!(g.reconcile_due(t0, &base_settings));
        assert_eq!(g.wake_plan(t0, &base_settings), queue::AlarmPlan::At(t0));
        g.reconcile_failed(t0);
        assert!(!g.reconcile_due(t0, &base_settings));
        assert_no_spin_invariant(&mut g, &base_settings, t0, "gate: after reconcile");
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }

    fn apply_random_state_machine_action(
        graph: &mut Graph,
        settings: &mut queue::SchedulerSettings,
        rng: &mut SplitMix64,
        now: i64,
        next_task_seq: &mut u32,
        active_claims: &mut Vec<(String, u64, u64)>,
    ) {
        use stow_types::api::EnterpriseOccupancySnapshot;

        match rng.next_u64() % 10 {
            0..=2 => {
                *next_task_seq += 1;
                let name = format!("sm-{next_task_seq}");
                let source = match rng.next_u64() % 4 {
                    0 => SubmissionSource::Preheat,
                    1 => SubmissionSource::InexactHit,
                    2 => SubmissionSource::CacheMiss,
                    _ => SubmissionSource::HumanRequest,
                };
                let node = if rng.next_u64().is_multiple_of(3) {
                    sub_on(&name, MACOS_TARGET)
                } else {
                    sub(&name)
                };
                graph
                    .merge(&forest(source, vec![node]), now)
                    .expect("merge");
            }
            3..=4 => {
                let total = u32::try_from(rng.next_u64() % 5).expect("total fits u32");
                let macos =
                    u32::try_from(rng.next_u64() % u64::from(total + 1)).expect("macos fits u32");
                let has_queued = total > 0 && rng.next_u64().is_multiple_of(2);
                let _ = graph.apply_enterprise_occupancy(
                    &EnterpriseOccupancySnapshot {
                        total,
                        macos,
                        has_queued,
                    },
                    now,
                );
            }
            5 => {
                if !active_claims.is_empty() {
                    let pick = usize::try_from(rng.next_u64() % (active_claims.len() as u64))
                        .expect("index fits usize");
                    let (task_id, _gen, run_id) = active_claims.swap_remove(pick);
                    let (success, cancelled) = match rng.next_u64() % 3 {
                        0 => (true, false),
                        1 => (false, false),
                        _ => (false, true),
                    };
                    graph.run_finished(&task_id, completion(run_id, success, cancelled, None), now);
                }
            }
            6 => {
                let rate = match rng.next_u64() % 4 {
                    0 => None,
                    1 => Some(0),
                    2 => Some(1),
                    _ => Some(3),
                };
                graph.apply(&rate_event(rate), now);
            }
            7 => {
                let frozen = graph.freeze().is_none();
                graph.apply(&freeze_event(frozen), now);
            }
            8 => match rng.next_u64() % 3 {
                0 => graph.apply(
                    &SchedulerEvent::CiRateLimited {
                        until: now + 45_000,
                    },
                    now,
                ),
                1 => settings.dispatch = queue::Dispatch::Paused,
                _ => {
                    let cap = u32::try_from((rng.next_u64() % 4) + 1).expect("cap fits u32");
                    settings.dispatch = queue::Dispatch::from_max_concurrent_jobs(cap);
                    settings.max_concurrent_macos_jobs =
                        u32::try_from(rng.next_u64() % 3).expect("macos cap fits u32");
                }
            },
            _ => graph.reconcile_failed(now),
        }
    }

    /// Deterministic pseudo-random state-machine test driving submit, claim,
    /// complete, `enterprise_occupancy`, `dispatch_rate`, freeze/unfreeze,
    /// `ci_waiting`, pause, reconcile, and clock advances over 300 steps,
    /// asserting the universal no-spin invariant at every single step.
    #[test]
    fn pseudo_random_state_machine_never_spins_over_300_steps() {
        let mut rng = SplitMix64(0x1750_CAFE_BABE_0001);
        let mut graph = Graph::default();
        let mut settings = claim_settings(3, 1);
        let mut now: i64 = 100_000_000;
        let mut next_task_seq: u32 = 0;
        let mut next_run_id: u64 = 1_000;
        let mut active_claims: Vec<(String, u64, u64)> = Vec::new();

        for step in 0..300u32 {
            let dt = match rng.next_u64() % 6 {
                0 => 0,
                1 => 1_000,
                2 => 30_000,
                3 => 60_000,
                4 => 10 * 60_000,
                _ => stow_types::api::ENTERPRISE_OCCUPANCY_TTL_MS / 2,
            };
            now += dt;

            apply_random_state_machine_action(
                &mut graph,
                &mut settings,
                &mut rng,
                now,
                &mut next_task_seq,
                &mut active_claims,
            );

            let mut scans = 0u64;
            let pass = graph
                .claim_scanned(&settings, now, u32::MAX, &mut scans)
                .expect("claim_scanned");
            if !pass.claims.is_empty() {
                let minted = graph
                    .claimed(&pass, &mut graph.test_digest_source())
                    .expect("mint");
                for claimed in minted.claims {
                    next_run_id += 1;
                    let _ = graph.bind(&claimed.task_id, claimed.generation, next_run_id, now);
                    active_claims.push((claimed.task_id, claimed.generation, next_run_id));
                }
            }

            if graph.reconcile_due(now, &settings) {
                graph.reconcile_failed(now);
            }
            assert_no_spin_invariant(
                &mut graph,
                &settings,
                now,
                &format!("state-machine step {step} at now={now}"),
            );
        }
    }
}
