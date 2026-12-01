//! The graph's incremental chunked snapshot (stow#878 §3.3, stow#902).
//!
//! The persisted graph is split into fixed chunks addressed by a
//! stable key — `kind * 2^48 + range * 1024 + sub` — so a snapshot
//! rewrites only the ranges a mutation touched: node state and
//! adjacency by node/edge index range, interned strings by id range
//! (append-only, only the tail range changes), the unbounded side
//! tables by key-hash bucket, and the small global state in one
//! unconditional `meta` row. The published masks are not chunks: the
//! `published_buckets` holds them and the snapshot's storage turn
//! upserts the changes since the last one (`store.rs`); only their count
//! rides the head. A row closes at
//! `CHUNK_TEXT_BYTES` (112 KiB) of text, so a range whose items spill
//! past one row — a skewed bucket, a long run of nodes — splits into
//! sub-rows; `sub` bounds a range to `SNAPSHOT_SPAN_ROWS` of them.
//!
//! Dirty tracking lives in memory (`Graph::dirty` plus the interner's
//! `intern_committed` watermark), never persisted: a wake starts clean
//! and the replayed log tail marks its own changes. Freed (`Status::Free`)
//! nodes stay in place across incremental snapshots until
//! [`Graph::maybe_compact`] crosses its compaction threshold; a
//! compaction renumbers every index, so it marks `all` and the next
//! snapshot takes the full path — writing every range into the alternate
//! epoch and clearing the old one — which is also how a shrunk extent's
//! stale rows go.
//!
//! The node, edge and staged-mask rows are fixed-size records written
//! little-endian, back to back, as base64 (`TEXT` payloads); a node's
//! optional [`Extra`] rides its record as a length-prefixed
//! `MessagePack` blob. The side states are `MessagePack` in base64;
//! the meta row, interned strings, requests, feed pages and batches
//! are JSON. What the loader can recompute is not written: edge spans,
//! retention counts, unmet counts and every lookup table. A state's
//! slab slot is written, though: `node_digest_blocks` entries are keyed by
//! it, and the lowest-vacant-slot allocation replays only from the slab
//! the live graph had.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use orx_split_vec::PinnedVec;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::index::hash_of;
use super::node::{Extra, Flags, NO_STATE, Node, State, Status};
use super::{
    AttemptOutcome, FeedSession, Graph, IdKey, PublishedRow, RequestRecord, ResidentCounts,
    SliceId, StagedSlice,
};
use crate::errors::QueueError;

/// The payload text one row carries, about: a range's row closes once
/// its encoded items reach this size, so a row is this plus at most
/// one item. 112 KiB stays strictly under V8's 128 KiB
/// `kMaxRegularHeapObjectSize` (even plus one trailing item and string
/// header) so chunk strings stay in regular `NEW_SPACE` instead of
/// promoting to old `LO_SPACE` on first scavenge, while nearly halving
/// `snapshot_chunks` row counts relative to 64 KiB rows.
const CHUNK_TEXT_BYTES: usize = 112 * 1024;

/// The binary bytes that encode to [`CHUNK_TEXT_BYTES`] of base64.
const CHUNK_BINARY_BYTES: usize = CHUNK_TEXT_BYTES / 4 * 3;

/// Rows per ~1 MiB statement: how many [`CHUNK_TEXT_BYTES`] rows a wake
/// read or a snapshot upsert carries so that one statement holds about
/// 1 MiB of payload (9 rows of 112 KiB = 1,008 KiB).
pub const STATEMENT_ROWS: usize = (1 << 20) / CHUNK_TEXT_BYTES;

/// Rows one range may emit — the sub-key bound of a chunk key. A range
/// needing more fails the snapshot as an invariant rather than
/// silently colliding with the next range's keys.
///
/// 1024 rows of [`CHUNK_TEXT_BYTES`] is 112 MiB per span. A
/// key is `kind << 48 | range * SNAPSHOT_SPAN_ROWS + sub`; the widest
/// range ordinal is `u32::MAX`, so the product stays under
/// `2^32 * 2^10 = 2^42`, below the kind bits at 2^48 and inside `i64`,
/// and distinct ranges own disjoint runs of `SNAPSHOT_SPAN_ROWS` keys.
pub const SNAPSHOT_SPAN_ROWS: i64 = 1024;

/// Bit above every `ChunkKind` key (`0..=8` at `<< 48`) that selects
/// which of the two `snapshot_chunks` epochs a row belongs to, while
/// keeping `(1 << 52) | raw_key` inside JavaScript's
/// `Number.MAX_SAFE_INTEGER` (`2^53 - 1`).
pub const SNAPSHOT_EPOCH_SHIFT: u32 = 52;

const _: () = assert!(
    (u32::MAX as i64 + 1) * SNAPSHOT_SPAN_ROWS <= 1 << 48,
    "a span's keys must stay under the kind bits"
);
const _: () = assert!(
    (1i64 << SNAPSHOT_EPOCH_SHIFT) | (9i64 << 48) < (1i64 << 53),
    "epoch-prefixed snapshot keys must fit JS safe integers"
);

/// Interned strings per `intern` range: the dirty granularity of an
/// append-only table — only the tail range is ever rewritten, so this
/// bounds one snapshot's string rewrite. ~50 bytes a name makes a
/// range ~800 KB, about a dozen rows.
const INTERN_RANGE: u32 = 16_384;

/// Nodes per `nodes` range: ~100 bytes of node + state + a rare extra
/// in the common case makes a range ~800 KB, about a dozen rows;
/// oversize ranges sub-split further.
const NODES_RANGE: u32 = 8_192;

/// Edges per `edges` range: five fixed bytes an edge, 640 KB a range.
const EDGES_RANGE: u32 = 131_072;

/// Request-record buckets, by request-id hash: ~512 bytes of JSON a
/// record, and the request history a 345k-node graph carries stays
/// far under ~100k admissions (each admits at least one node) — 96k x
/// 512 B / 64 = ~770 KB a bucket, about a dozen rows.
const REQUESTS_BUCKETS: u32 = 64;

/// Staged-page buckets, by hour hash: staged pages live only until a
/// session delivers or expires, so the staged set is bounded by live
/// sessions, not the graph — ~50 pages x ~50 KB / 16 = ~160 KB a
/// bucket.
const FEED_BUCKETS: u32 = 16;

/// Demand-batch buckets, by batch-id hash: ~60 bytes of JSON a
/// `(id, hash, count)` entry — batches accrue for the graph's life;
/// at 64 buckets a ~780k-batch history fills a bucket at ~730 KB,
/// about a dozen rows, and the object hits its memory bound first.
const BATCHES_BUCKETS: u32 = 64;

/// Staged-report buckets, by slice: an incomplete multi-part report
/// lives only until its last part arrives or a newer one supersedes it.
/// Its metadata rides `SnapshotHead`, and its folded `(slice, key, mask)`
/// entries stream as 19-byte raw records (`Encoding::Raw`) without cloning
/// the map — ~4,527 entries per 112 KiB row, up to ~4.6M entries per bucket.
const STAGED_BUCKETS: u32 = 16;

/// How a row's payload is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    /// A JSON array of the row's items.
    Json,
    /// Base64 of the items' `MessagePack` encodings, back to back.
    Packed,
    /// Base64 of the items' fixed little-endian records, back to back.
    Raw,
}

/// A chunk kind — the high bits of every row's key, in load order:
/// `meta` first (the loader allocates against it), then the arenas,
/// then the keyed tables. `feed` rides on `meta`'s sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum ChunkKind {
    Meta,
    Intern,
    Nodes,
    Edges,
    Outcomes,
    Requests,
    Feed,
    Batches,
    Staged,
}

impl ChunkKind {
    const fn key(self) -> i64 {
        (self as i64) << 48
    }

    const fn tag(self) -> &'static str {
        match self {
            Self::Meta => "meta",
            Self::Intern => "intern",
            Self::Nodes => "nodes",
            Self::Edges => "edges",
            Self::Outcomes => "outcomes",
            Self::Requests => "requests",
            Self::Feed => "feed",
            Self::Batches => "batches",
            Self::Staged => "staged",
        }
    }

    fn of_key(key: i64) -> Result<Self, QueueError> {
        Ok(match key >> 48 {
            0 => Self::Meta,
            1 => Self::Intern,
            2 => Self::Nodes,
            3 => Self::Edges,
            4 => Self::Outcomes,
            5 => Self::Requests,
            6 => Self::Feed,
            7 => Self::Batches,
            8 => Self::Staged,
            other => {
                return Err(QueueError::Invariant(format!(
                    "unknown snapshot kind {other}"
                )));
            }
        })
    }

    const fn encoding(self) -> Encoding {
        match self {
            Self::Nodes | Self::Edges | Self::Staged => Encoding::Raw,
            Self::Outcomes => Encoding::Packed,
            Self::Meta | Self::Intern | Self::Requests | Self::Feed | Self::Batches => {
                Encoding::Json
            }
        }
    }
}

/// One dirty range of one kind — the snapshot's unit of rewrite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChunkSpan {
    kind: ChunkKind,
    /// The range ordinal: `first item index / range width` for the
    /// indexed kinds, the bucket for the keyed kinds.
    range: u32,
}

impl ChunkSpan {
    const fn new(kind: ChunkKind, range: u32) -> Self {
        Self { kind, range }
    }

    /// Split an epoch-stripped snapshot row key into its owning span
    /// and sub-row index.
    fn of_key(key: i64) -> Result<(Self, i64), QueueError> {
        let kind = ChunkKind::of_key(key)?;
        let within_kind = key & ((1i64 << 48) - 1);
        let range = u32::try_from(within_kind / SNAPSHOT_SPAN_ROWS)
            .map_err(|_| QueueError::Invariant(format!("snapshot chunk key {key} out of range")))?;
        let sub = within_kind % SNAPSHOT_SPAN_ROWS;
        Ok((Self { kind, range }, sub))
    }

    /// The first row key this span may write.
    pub(crate) const fn lo_key(self) -> i64 {
        self.kind.key() | ((self.range as i64) * SNAPSHOT_SPAN_ROWS)
    }

    /// The last row key this span may write.
    pub(crate) const fn hi_key(self) -> i64 {
        self.lo_key() + SNAPSHOT_SPAN_ROWS - 1
    }
}

/// What the next snapshot rewrites. `all` after a compaction
/// renumbered the arena — the full path writes every range into the
/// alternate epoch and clears the old one, which also retires the stale
/// rows of a shrunk extent.
#[derive(Debug)]
pub struct SnapshotPlan {
    /// Whether every chunk rewrites.
    pub all: bool,
    /// The spans to rewrite, in key order; the meta row leads.
    pub spans: Vec<ChunkSpan>,
    /// Prior persisted sub-row count parallel to `spans`, when known.
    /// `Some(counts)` lets incremental writes skip the stale-tail
    /// `DELETE` whenever a span emits at least as many rows as before;
    /// `None` always clears each span's tail.
    pub prev_rows: Option<Vec<i64>>,
}

/// The chunks a mutation dirtied — in memory only, cleared by the
/// wake and the snapshot write.
#[derive(Debug, Default)]
pub(super) struct Dirty {
    /// A compaction renumbered every index: all ranges rewrite.
    pub all: bool,
    /// Node-index ranges (`ix / NODES_RANGE`).
    pub nodes: BTreeSet<u32>,
    /// Edge-index ranges.
    pub edges: BTreeSet<u32>,
    /// Request-record buckets.
    pub requests: BTreeSet<u32>,
    /// Feed-page buckets.
    pub feed: BTreeSet<u32>,
    /// Demand-batch buckets.
    pub batches: BTreeSet<u32>,
    /// Staged-report buckets.
    pub staged: BTreeSet<u32>,
    /// The bounded outcome ring — one range, so one flag.
    pub outcomes: bool,
}

/// The staged-report map's bucket of one slice.
fn staged_bucket(slice: SliceId) -> u32 {
    (u32::from(slice.0) * 31 + u32::from(slice.1)) % STAGED_BUCKETS
}

/// A keyed map's bucket — the key's hash modulo the bucket count.
fn keyed_bucket(key: &str, buckets: u32) -> u32 {
    u32::try_from(hash_of(key) % u64::from(buckets)).unwrap_or(u32::MAX)
}

/// The feed map's bucket of one hour — a free function so a call site
/// holding a `feed_sessions` borrow never takes `&mut self`.
pub(super) fn feed_bucket(hour: &str) -> u32 {
    keyed_bucket(hour, FEED_BUCKETS)
}

/// The snapshot's first row — the scalar state, the name vocabularies,
/// and every arena's length so the loader allocates each once at its
/// final size and a missing row fails the wake.
#[derive(Serialize, Deserialize)]
struct SnapshotHead {
    next_generation: u64,
    /// The probe-only per-operation ledger. The day totals stay out of
    /// the head (stow#931): the `meter` row is their single durable
    /// source — totals written here could not account for the
    /// snapshot's own statements. `ops` cannot be re-counted on
    /// replay, so it still rides the snapshot.
    meter_ops: BTreeMap<String, (u64, u64, u64)>,
    /// The budget probe's seeded fixture size (`Graph::seeded_rows`) —
    /// probe state a `store_meta` row cannot hold without a billed
    /// statement the replay cannot re-count.
    seeded_rows: Option<u32>,
    ci_not_before: i64,
    freeze: Option<stow_types::api::DispatchFreezeRecord>,
    /// The operator's dispatch-cap setting (stow#1039) — `None` until
    /// the first `set`, when the deploy bindings apply.
    dispatch_cap: Option<stow_types::api::DispatchCapSetting>,
    /// The operator's dispatch-rate setting (stow#1568) — `None` until
    /// the first `set`, when the rate is unbounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dispatch_rate: Option<stow_types::api::DispatchRateSetting>,
    /// The claim instants of the rate bound's window (epoch ms,
    /// ascending). The `Claims` rows after the snapshot replay into the
    /// window, but the ones the snapshot's prefix covers do not, so the
    /// window rides the head: a restart never opens a fresh minute.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    recent_claims: Vec<i64>,
    /// The operator's release-priority setting (stow#1012) — `None`
    /// until the first `set`, when the default applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    release_priority: Option<stow_types::api::ReleasePrioritySetting>,
    /// The operator's minimum-CLI-version setting (stow#1605) — `None`
    /// until the first `set`, when the default applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_cli_version: Option<stow_types::api::MinCliVersionSetting>,
    /// The operator's DO SQL cost-budget override — `None` until the
    /// first `set`, when deploy bindings apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cost_budget: Option<stow_types::api::CostBudgetSetting>,
    external_runs: Vec<(u64, u8)>,
    /// The generation of the index each reported slice last applied,
    /// by target and rustc id.
    slice_generations: Vec<(SliceId, i64)>,
    /// Metadata for incomplete multi-part slice reports — their folded
    /// `(IdKey -> mask)` entries ride the `staged` raw chunks.
    staged_slices: Vec<StagedSliceHead>,
    human_budget: (i64, i64),
    freeze_history: std::collections::VecDeque<stow_types::api::DispatchFreezeTransition>,
    /// Feed sessions without their staged pages — those ride the
    /// `feed` chunks.
    feed_sessions: BTreeMap<String, FeedSession>,
    feed_watermark: Option<String>,
    /// Target names, in id order.
    targets: Vec<String>,
    /// Rustc versions, in id order.
    rustcs: Vec<String>,
    /// The trailing-day outcome tally by hour and target.
    outcome_hours: Vec<((i64, u8), (u32, u32))>,
    /// The instant the last `workflow_run` delivery was accepted
    /// (stow#860) — the health check's last-delivery age reads it.
    last_run_update_ms: Option<i64>,
    /// How many task ids hold a non-zero published mask, in the
    /// `published_buckets` table the snapshot's storage turn leaves.
    published_ids: u64,
    lens: SectionLens,
}

/// Header metadata of one incomplete multi-part slice report in
/// [`SnapshotHead`]; its folded `(IdKey -> mask)` entries ride
/// [`ChunkKind::Staged`].
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StagedSliceHead {
    slice: SliceId,
    base_generation: Option<i64>,
    generation: i64,
    parts: u32,
    received: u32,
}

/// Item counts of every decodable kind — the load check a missing row
/// fails.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct SectionLens {
    intern: usize,
    /// Bytes of the interned text.
    text: usize,
    nodes: usize,
    /// The state slab's length, vacant slots included: the vacant ones
    /// are the slots no node names, and the next allocation takes the
    /// lowest of them or the slab's end.
    states: usize,
    edges: usize,
    outcomes: usize,
    requests: usize,
    feed_pages: usize,
    batches: usize,
    staged_masks: usize,
}

/// One row being encoded.
struct ChunkWriter {
    encoding: Encoding,
    buf: Vec<u8>,
    items: u32,
}

impl ChunkWriter {
    const fn new(encoding: Encoding) -> Self {
        Self {
            encoding,
            buf: Vec::new(),
            items: 0,
        }
    }

    const fn limit(&self) -> usize {
        match self.encoding {
            Encoding::Json => CHUNK_TEXT_BYTES,
            Encoding::Packed | Encoding::Raw => CHUNK_BINARY_BYTES,
        }
    }

    /// Encode items until the row is full or the items run out;
    /// returns how many it took.
    fn fill<T: Serialize>(&mut self, items: impl Iterator<Item = T>) -> Result<u32, QueueError> {
        let limit = self.limit();
        for item in items {
            match self.encoding {
                Encoding::Json => {
                    self.buf.push(if self.items == 0 { b'[' } else { b',' });
                    serde_json::to_writer(&mut self.buf, &item).map_err(encode_error)?;
                }
                Encoding::Packed => {
                    rmp_serde::encode::write(&mut self.buf, &item).map_err(encode_error)?;
                }
                Encoding::Raw => unreachable!("raw rows fill through fill_raw"),
            }
            self.items += 1;
            if self.buf.len() >= limit {
                break;
            }
        }
        Ok(self.items)
    }

    /// Append raw records until the row is full or the items run out;
    /// returns how many it took.
    fn fill_raw<T>(
        &mut self,
        items: impl Iterator<Item = T>,
        mut write: impl FnMut(&mut Vec<u8>, T) -> Result<(), QueueError>,
    ) -> Result<u32, QueueError> {
        let limit = self.limit();
        for item in items {
            write(&mut self.buf, item)?;
            self.items += 1;
            if self.buf.len() >= limit {
                break;
            }
        }
        Ok(self.items)
    }

    fn finish(mut self) -> Result<String, QueueError> {
        match self.encoding {
            Encoding::Json => {
                if self.items > 0 {
                    self.buf.push(b']');
                }
                String::from_utf8(self.buf).map_err(encode_error)
            }
            Encoding::Packed | Encoding::Raw => {
                Ok(base64::engine::general_purpose::STANDARD.encode(&self.buf))
            }
        }
    }
}

fn encode_error(error: impl std::fmt::Display) -> QueueError {
    QueueError::Invariant(format!("snapshot encode: {error}"))
}

/// One node's snapshot record: the fixed fields, its inline state when
/// it carries one, then the extra's presence byte and — when present —
/// a `u32` length and the `MessagePack` blob.
fn write_node(
    buf: &mut Vec<u8>,
    node: &Node,
    state: Option<(&State, i64)>,
    extra: Option<&Extra>,
    demand: i64,
) -> Result<(), QueueError> {
    buf.extend_from_slice(&node.key);
    buf.extend_from_slice(&node.crate_name.to_le_bytes());
    buf.extend_from_slice(&node.version.to_le_bytes());
    buf.extend_from_slice(&node.features.to_le_bytes());
    buf.extend_from_slice(&node.edges_len.to_le_bytes());
    buf.push(node.target);
    buf.push(node.rustc);
    buf.push(node.status as u8);
    buf.push(node.flags.0);
    if let Some((state, priority)) = state {
        // The slot is part of the record: `node_digest_blocks` entries are
        // keyed by it, so a wake must give every state the slot it
        // held.
        buf.extend_from_slice(&node.state.to_le_bytes());
        buf.extend_from_slice(&state.first_requested.to_le_bytes());
        buf.extend_from_slice(&state.updated.to_le_bytes());
        buf.extend_from_slice(&priority.to_le_bytes());
        buf.extend_from_slice(&demand.to_le_bytes());
        buf.extend_from_slice(&state.downloads.to_le_bytes());
    }
    match extra {
        None => buf.push(0),
        Some(extra) => {
            buf.push(1);
            let length_at = buf.len();
            buf.extend_from_slice(&0u32.to_le_bytes());
            let payload_at = buf.len();
            rmp_serde::encode::write(&mut *buf, extra).map_err(encode_error)?;
            let length = u32::try_from(buf.len() - payload_at)
                .map_err(|_| QueueError::Invariant("node extra exceeds u32".into()))?;
            buf[length_at..payload_at].copy_from_slice(&length.to_le_bytes());
        }
    }
    Ok(())
}

/// A cursor over a record stream's bytes.
struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], QueueError> {
        let (head, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or_else(|| QueueError::Invariant("snapshot record cut short".into()))?;
        self.0 = rest;
        Ok(*head)
    }

    fn bytes(&mut self, len: usize) -> Result<&[u8], QueueError> {
        if self.0.len() < len {
            return Err(QueueError::Invariant("snapshot record cut short".into()));
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, QueueError> {
        Ok(self.take::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, QueueError> {
        Ok(u16::from_le_bytes(self.take()?))
    }

    fn u32(&mut self) -> Result<u32, QueueError> {
        Ok(u32::from_le_bytes(self.take()?))
    }

    fn u64(&mut self) -> Result<u64, QueueError> {
        Ok(u64::from_le_bytes(self.take()?))
    }

    fn i64(&mut self) -> Result<i64, QueueError> {
        Ok(i64::from_le_bytes(self.take()?))
    }

    const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn decode_base64(kind: ChunkKind, payload: &str) -> Result<Vec<u8>, QueueError> {
    base64::engine::general_purpose::STANDARD
        .decode(payload)
        .map_err(|error| QueueError::Invariant(format!("snapshot {} decode: {error}", kind.tag())))
}

/// Decode one row's items, handing each to `sink` as it decodes.
fn decode_items<T: DeserializeOwned>(
    kind: ChunkKind,
    payload: &str,
    mut sink: impl FnMut(T) -> Result<(), QueueError>,
) -> Result<(), QueueError> {
    let tag = kind.tag();
    let invalid = |error: &dyn std::fmt::Display| {
        QueueError::Invariant(format!("snapshot {tag} decode: {error}"))
    };
    match kind.encoding() {
        Encoding::Json => {
            let items: Vec<T> = serde_json::from_str(payload).map_err(|e| invalid(&e))?;
            items.into_iter().try_for_each(sink)
        }
        Encoding::Packed => {
            let bytes = decode_base64(kind, payload)?;
            let mut rest = bytes.as_slice();
            while !rest.is_empty() {
                sink(rmp_serde::from_read(&mut rest).map_err(|e| invalid(&e))?)?;
            }
            Ok(())
        }
        Encoding::Raw => unreachable!("raw rows decode through decode_raw"),
    }
}

/// Decode one raw row, handing the byte cursor to `sink` once per record.
fn decode_raw(
    kind: ChunkKind,
    payload: &str,
    mut sink: impl FnMut(&mut Bytes<'_>) -> Result<(), QueueError>,
) -> Result<(), QueueError> {
    let bytes = decode_base64(kind, payload)?;
    let mut cursor = Bytes(&bytes);
    while !cursor.is_empty() {
        sink(&mut cursor)?;
    }
    Ok(())
}

/// One keyed span's materialized entries — collected sorted at the
/// encoder's creation, bounded by the bucket's own size (the graph is
/// never copied whole).
#[derive(Default)]
struct SpanItems {
    requests: Vec<(String, RequestRecord)>,
    feed: Vec<(String, usize, Vec<stow_types::api::SchedulerDemandEntry>)>,
    batches: Vec<(String, (String, i64))>,
    outcomes: Vec<AttemptOutcome>,
}

/// The rows of one dirty span, emitted one at a time so peak memory is
/// one row plus the span's own materialization.
pub struct SpanEncoder {
    span: ChunkSpan,
    /// The next item inside the span — the absolute index for the
    /// indexed kinds, a position in `items` for the keyed kinds.
    at: u32,
    /// Last emitted `(slice, key)` for [`ChunkKind::Staged`], streamed
    /// straight from `graph.staged_slices` without cloning its maps.
    staged_cursor: Option<(SliceId, IdKey)>,
    /// The keyed kinds' entries, sorted for a stable encoding.
    items: SpanItems,
}

impl SpanEncoder {
    /// The span's next row, or `None` once it is exhausted. `graph` is
    /// the same graph the plan was made from — the store's writes ride
    /// the object's input gate, so nothing mutates it between rows.
    ///
    /// # Errors
    /// `QueueError::Invariant` on an item that fails to serialize.
    pub fn next_row(&mut self, graph: &Graph) -> Result<Option<String>, QueueError> {
        let kind = self.span.kind;
        let mut writer = ChunkWriter::new(kind.encoding());
        let at = self.at as usize;
        let taken = match kind {
            ChunkKind::Meta => {
                if self.at != 0 {
                    return Ok(None);
                }
                self.at = 1;
                return serde_json::to_string(&graph.snapshot_head())
                    .map(Some)
                    .map_err(encode_error);
            }
            ChunkKind::Intern => {
                let end = self.span_end(graph.intern.len());
                writer.fill(graph.intern.iter_from(at).take(end - at))?
            }
            ChunkKind::Nodes => {
                let end = self.span_end(graph.nodes.len());
                writer.fill_raw(at..end, |buf, ix| {
                    let node = &graph.nodes[ix];
                    let state =
                        (node.state != NO_STATE).then(|| &graph.states[node.state as usize]);
                    let extra = graph.extras.get(&node.state);
                    write_node(
                        buf,
                        node,
                        state.map(|state| (state, graph.priorities.at(state.priority))),
                        extra,
                        graph.demand.get(node.state),
                    )
                })?
            }
            ChunkKind::Edges => {
                let end = self.span_end(graph.edges.len());
                writer.fill_raw(at..end, |buf, edge| {
                    buf.extend_from_slice(&graph.edges.dep(edge).to_le_bytes());
                    buf.push(graph.edges.raw_flags(edge));
                    Ok(())
                })?
            }
            ChunkKind::Requests => writer.fill(self.items.requests[at..].iter())?,
            ChunkKind::Feed => writer.fill(self.items.feed[at..].iter())?,
            ChunkKind::Batches => writer.fill(self.items.batches[at..].iter())?,
            ChunkKind::Staged => {
                let bucket = self.span.range;
                let start = self.staged_cursor;
                let iter = graph
                    .staged_slices
                    .iter()
                    .filter(move |&(slice, _)| staged_bucket(*slice) == bucket)
                    .filter(move |&(slice, _)| start.is_none_or(|(s, _)| *slice >= s))
                    .flat_map(move |(&slice, staged)| {
                        let bound = match start {
                            Some((s, key)) if s == slice => std::ops::Bound::Excluded(key),
                            _ => std::ops::Bound::Unbounded,
                        };
                        staged
                            .masks
                            .range((bound, std::ops::Bound::Unbounded))
                            .map(move |(&key, &mask)| (slice, key, mask))
                    });
                let mut last = self.staged_cursor;
                let taken = writer.fill_raw(iter, |buf, (slice, key, mask)| {
                    buf.push(slice.0);
                    buf.push(slice.1);
                    buf.extend_from_slice(&key);
                    buf.push(mask);
                    last = Some((slice, key));
                    Ok(())
                })?;
                self.staged_cursor = last;
                taken
            }
            ChunkKind::Outcomes => writer.fill(self.items.outcomes[at..].iter())?,
        };
        if taken == 0 {
            return Ok(None);
        }
        self.at += taken;
        Ok(Some(writer.finish()?))
    }

    /// The index one past this span's last item — the range's own end
    /// or the arena's, whichever is smaller.
    fn span_end(&self, len: usize) -> usize {
        let width = match self.span.kind {
            ChunkKind::Intern => INTERN_RANGE,
            ChunkKind::Nodes => NODES_RANGE,
            ChunkKind::Edges => EDGES_RANGE,
            _ => unreachable!("only the indexed kinds range"),
        } as usize;
        ((self.span.range as usize + 1) * width).min(len)
    }
}

impl Graph {
    /// Mark node `ix`'s chunk dirty — every mutation of its record,
    /// its queue state or its extra.
    pub(super) fn touch(&mut self, ix: u32) {
        self.dirty.nodes.insert(ix / NODES_RANGE);
    }

    /// Mark edge `edge`'s chunk dirty.
    pub(super) fn touch_edge(&mut self, edge: u32) {
        self.dirty.edges.insert(edge / EDGES_RANGE);
    }

    /// Mark the request bucket of `request_id` dirty.
    pub(super) fn touch_request(&mut self, request_id: &str) {
        self.dirty
            .requests
            .insert(keyed_bucket(request_id, REQUESTS_BUCKETS));
    }

    /// Mark the feed bucket of `hour` dirty.
    pub(super) fn touch_feed(&mut self, hour: &str) {
        self.dirty.feed.insert(feed_bucket(hour));
    }

    /// Mark the batch bucket of `batch_id` dirty.
    pub(super) fn touch_batch(&mut self, batch_id: &str) {
        self.dirty
            .batches
            .insert(keyed_bucket(batch_id, BATCHES_BUCKETS));
    }

    /// Mark the staged bucket of `slice` dirty.
    pub(super) fn touch_staged(&mut self, slice: SliceId) {
        self.dirty.staged.insert(staged_bucket(slice));
    }

    /// The ranges the next snapshot rewrites — always the meta row,
    /// every dirty range, and the intern ranges the append-only
    /// interner grew past its persisted watermark.
    #[must_use]
    pub fn snapshot_plan(&self) -> SnapshotPlan {
        let all = self.dirty.all;
        let ranges = |len: usize, width: u32| {
            u32::try_from(len.div_ceil(width as usize)).unwrap_or(u32::MAX)
        };
        let mut spans = vec![ChunkSpan::new(ChunkKind::Meta, 0)];
        // Append-only: every range at or above the persisted watermark's
        // range may hold new strings.
        let intern_from = if all {
            0
        } else if self.intern.len() > self.intern_committed {
            // The persisted tail range is partial only when new
            // strings landed: rewrite from its range up.
            u32::try_from(self.intern_committed / INTERN_RANGE as usize).unwrap_or(u32::MAX)
        } else {
            ranges(self.intern.len(), INTERN_RANGE)
        };
        spans.extend(
            (intern_from..ranges(self.intern.len(), INTERN_RANGE))
                .map(|range| ChunkSpan::new(ChunkKind::Intern, range)),
        );
        let add =
            |spans: &mut Vec<ChunkSpan>, kind: ChunkKind, count: u32, dirty: &BTreeSet<u32>| {
                if all {
                    spans.extend((0..count).map(|range| ChunkSpan::new(kind, range)));
                } else {
                    spans.extend(dirty.iter().map(|&range| ChunkSpan::new(kind, range)));
                }
            };
        add(
            &mut spans,
            ChunkKind::Nodes,
            ranges(self.nodes.len(), NODES_RANGE),
            &self.dirty.nodes,
        );
        add(
            &mut spans,
            ChunkKind::Edges,
            ranges(self.edges.len(), EDGES_RANGE),
            &self.dirty.edges,
        );
        if all || self.dirty.outcomes {
            spans.push(ChunkSpan::new(ChunkKind::Outcomes, 0));
        }
        add(
            &mut spans,
            ChunkKind::Requests,
            REQUESTS_BUCKETS,
            &self.dirty.requests,
        );
        add(&mut spans, ChunkKind::Feed, FEED_BUCKETS, &self.dirty.feed);
        add(
            &mut spans,
            ChunkKind::Batches,
            BATCHES_BUCKETS,
            &self.dirty.batches,
        );
        add(
            &mut spans,
            ChunkKind::Staged,
            STAGED_BUCKETS,
            &self.dirty.staged,
        );
        let prev_rows = (!all).then(|| {
            spans
                .iter()
                .map(|span| self.snapshot_span_rows.get(span).copied().unwrap_or(0))
                .collect()
        });
        SnapshotPlan {
            all,
            spans,
            prev_rows,
        }
    }

    /// The row producer of one dirty span: the keyed kinds materialize
    /// their entries once, sorted so the encoding is stable; the
    /// indexed kinds read the arena by index at each `next_row`.
    pub fn snapshot_encoder(&self, span: ChunkSpan) -> SpanEncoder {
        let bucket = span.range;
        let mut materialized = SpanItems::default();
        match span.kind {
            ChunkKind::Requests => {
                materialized.requests = self
                    .requests
                    .iter()
                    .filter(|(id, _)| keyed_bucket(id, REQUESTS_BUCKETS) == bucket)
                    .map(|(id, record)| (id.clone(), record.clone()))
                    .collect();
            }
            ChunkKind::Feed => {
                materialized.feed = self
                    .feed_sessions
                    .iter()
                    .filter(|(hour, _)| keyed_bucket(hour, FEED_BUCKETS) == bucket)
                    .flat_map(|(hour, session)| {
                        session
                            .staged
                            .iter()
                            .enumerate()
                            .map(move |(page, entries)| (hour.clone(), page, entries.clone()))
                    })
                    .collect();
            }
            ChunkKind::Batches => {
                materialized.batches = self
                    .demand_batches
                    .iter()
                    .filter(|(id, _)| keyed_bucket(id, BATCHES_BUCKETS) == bucket)
                    .map(|(id, batch)| (id.clone(), batch.clone()))
                    .collect();
            }
            ChunkKind::Outcomes => {
                materialized.outcomes = self.attempt_outcomes.iter().cloned().collect();
            }
            _ => {}
        }
        // The indexed kinds start at their range's first index.
        let at = match span.kind {
            ChunkKind::Intern => span.range * INTERN_RANGE,
            ChunkKind::Nodes => span.range * NODES_RANGE,
            ChunkKind::Edges => span.range * EDGES_RANGE,
            _ => 0,
        };
        SpanEncoder {
            span,
            at,
            staged_cursor: None,
            items: materialized,
        }
    }

    /// The store holds every dirty range, `node_digest_blocks` holds
    /// every fresh digest, and `published_buckets` holds every
    /// published change: clear the marks, lift the intern
    /// watermark to the interner's end, update the persisted sub-row
    /// counts, and drop the changes.
    pub(crate) fn snapshot_written(&mut self, written: &[(ChunkSpan, i64)], all: bool) {
        self.clear_dirty_after_load();
        if all {
            self.snapshot_span_rows.clear();
        }
        for &(span, rows) in written {
            if rows > 0 {
                self.snapshot_span_rows.insert(span, rows);
            } else {
                self.snapshot_span_rows.remove(&span);
            }
        }
    }

    /// Clear dirty tracking after loading or committing a snapshot,
    /// keeping `snapshot_span_rows` intact.
    fn clear_dirty_after_load(&mut self) {
        self.dirty = Dirty::default();
        self.intern_committed = self.intern.len();
        self.published_flushed();
        self.digests_flushed();
    }

    /// Resolve every slot present in the unflushed `digest_overlay`,
    /// returning those digests plus the remaining slots that must be
    /// read from `node_digest_blocks`.
    #[must_use]
    pub fn split_digests(&self, slots: &[u32]) -> (super::Digests, Vec<u32>) {
        let mut digests = super::Digests::default();
        let mut missing = Vec::new();
        for &slot in slots {
            if let Some(digest) = self.digest_overlay.get(slot) {
                digests.insert(slot, digest);
            } else {
                missing.push(slot);
            }
        }
        (digests, missing)
    }

    /// Distinct `node_digest_blocks` buckets carrying unflushed entries
    /// since the last snapshot, ascending (`0..1024`).
    #[must_use]
    pub fn digest_dirty_buckets(&self) -> Vec<u16> {
        self.digest_overlay.dirty_buckets()
    }

    /// Unflushed `(slot, digest)` entries in `bucket`, sorted ascending
    /// by `slot`.
    #[must_use]
    pub fn digest_bucket_entries(&self, bucket: u16) -> Vec<super::FreshDigest> {
        self.digest_overlay.bucket_entries(bucket)
    }

    /// Number of unflushed entries held in `digest_overlay`.
    #[must_use]
    pub fn digest_overlay_len(&self) -> usize {
        self.digest_overlay.len()
    }

    /// Every unflushed `(slot, digest)` entry, for fixture seeding.
    #[must_use]
    pub fn digest_overlay_entries(&self) -> Vec<super::FreshDigest> {
        self.digest_overlay.all_entries()
    }

    /// `node_digest_blocks` holds every fresh digest: clear the overlay.
    pub fn digests_flushed(&mut self) {
        self.digest_overlay.clear();
    }

    /// Every slice carrying unflushed published changes and its
    /// ascending list of touched `published_buckets` (`0..64`).
    #[must_use]
    pub fn published_dirty_slices(&self) -> Vec<(super::SliceId, Vec<u8>)> {
        self.published.dirty_slices()
    }

    /// Unflushed `(key, mask)` entries of `slice` in `bucket`, sorted
    /// strictly ascending by `key`.
    #[must_use]
    pub fn published_bucket_entries(
        &self,
        slice: super::SliceId,
        bucket: u8,
    ) -> Vec<(super::IdKey, u8)> {
        self.published.bucket_entries(slice, bucket)
    }

    /// Up to `limit` of the published changes since the last snapshot
    /// after `after`, in key order, for fixture seeding flushes.
    pub fn published_page(&self, after: Option<&super::IdKey>, limit: usize) -> Vec<PublishedRow> {
        self.published.page(after, limit)
    }

    /// `published_buckets` holds every change: forget them.
    pub fn published_flushed(&mut self) {
        #[cfg(test)]
        {
            self.test_published = self.test_table_after_snapshot();
        }
        self.published.clear();
    }

    fn snapshot_head(&self) -> SnapshotHead {
        SnapshotHead {
            next_generation: self.next_generation,
            meter_ops: self.meter.ops.clone(),
            seeded_rows: self.seeded_rows,
            ci_not_before: self.ci_not_before,
            freeze: self.freeze.clone(),
            dispatch_cap: self.dispatch_cap.clone(),
            dispatch_rate: self.dispatch_rate.clone(),
            recent_claims: self.recent_claims.iter().copied().collect(),
            release_priority: self.release_priority.clone(),
            min_cli_version: self.min_cli_version.clone(),
            cost_budget: self.cost_budget.clone(),
            external_runs: self.external_runs.iter().map(|(&k, &v)| (k, v)).collect(),
            slice_generations: self
                .slice_generations
                .iter()
                .map(|(&slice, &generation)| (slice, generation))
                .collect(),
            staged_slices: self
                .staged_slices
                .iter()
                .map(|(&slice, staged)| StagedSliceHead {
                    slice,
                    base_generation: staged.base_generation,
                    generation: staged.generation,
                    parts: staged.parts,
                    received: staged.received,
                })
                .collect(),
            human_budget: self.human_budget,
            freeze_history: self.freeze_history.clone(),
            feed_sessions: self
                .feed_sessions
                .iter()
                .map(|(hour, session)| {
                    (
                        hour.clone(),
                        FeedSession {
                            generation: session.generation,
                            state: session.state.clone(),
                            staged_pages: session.staged_pages,
                            staged_entries: session.staged_entries,
                            applied_pages: session.applied_pages,
                            page_count: session.page_count,
                            entry_count: session.entry_count,
                            staged: Vec::new(),
                            page_hashes: session.page_hashes.clone(),
                            chain_hashes: session.chain_hashes.clone(),
                        },
                    )
                })
                .collect(),
            feed_watermark: self.feed_watermark.clone(),
            targets: self.targets.iter().map(|t| t.name.to_string()).collect(),
            rustcs: self.rustcs.iter().map(ToString::to_string).collect(),
            outcome_hours: self
                .outcome_hours
                .iter()
                .map(|(&key, &tally)| (key, tally))
                .collect(),
            last_run_update_ms: self.last_run_update_ms,
            published_ids: self.published_ids,
            lens: self.section_lens(),
        }
    }

    /// Size every arena and index for the counts the head records, so
    /// the rows that follow never grow a buffer: the arenas reserve
    /// their fragment tables, the offset array of the interner is exact,
    /// and the id and identity tables take their final size, which the
    /// rebuild after the load then reuses.
    ///
    /// The interned text and its offsets take their exact sizes too.
    fn presize(&mut self, lens: &SectionLens) {
        self.intern.reserve_exact(lens.intern, lens.text);
        self.nodes.reserve_maximum_concurrent_capacity(lens.nodes);
        self.states.reserve_maximum_concurrent_capacity(lens.states);
        self.edges.reserve(lens.edges, lens.nodes);
        self.ids.clear_for(lens.nodes);
        self.idents.clear_for(lens.nodes);
    }

    fn section_lens(&self) -> SectionLens {
        SectionLens {
            intern: self.intern.len(),
            text: self.intern.text_len(),
            nodes: self.nodes.len(),
            states: self.states.len(),
            edges: self.edges.len(),
            outcomes: self.attempt_outcomes.len(),
            requests: self.requests.len(),
            feed_pages: self
                .feed_sessions
                .values()
                .map(|session| session.staged.len())
                .sum(),
            batches: self.demand_batches.len(),
            staged_masks: self
                .staged_slices
                .values()
                .map(|staged| staged.masks.len())
                .sum(),
        }
    }
}

/// A wake's graph under construction: rows apply in key order — `meta`
/// first, then each kind's ranges and buckets — then [`Self::finish`]
/// rebuilds the derived state.
pub struct SnapshotLoader {
    graph: Graph,
    lens: Option<SectionLens>,
    /// The most bytes the loaded graph may need: the head's counts are
    /// checked against it before anything is allocated for the rows.
    budget: u64,
}

impl SnapshotLoader {
    /// A loader for a graph of at most `budget` resident bytes.
    #[must_use]
    pub fn new(budget: u64) -> Self {
        Self {
            graph: Graph::default(),
            lens: None,
            budget,
        }
    }

    /// Decode one row into the graph.
    ///
    /// # Errors
    /// `QueueError::Invariant` on an unknown kind, a row before the
    /// meta row, or a corrupt payload.
    pub fn apply(&mut self, chunk: i64, payload: &str) -> Result<(), QueueError> {
        let (span, sub) = ChunkSpan::of_key(chunk)?;
        let kind = span.kind;
        if kind != ChunkKind::Meta && self.lens.is_none() {
            return Err(QueueError::Invariant(format!(
                "snapshot {} row before the meta row",
                kind.tag()
            )));
        }
        let rows = self.graph.snapshot_span_rows.entry(span).or_insert(0);
        *rows = (*rows).max(sub + 1);
        let graph = &mut self.graph;
        match kind {
            ChunkKind::Meta => Self::apply_head(graph, &mut self.lens, payload, self.budget),
            ChunkKind::Intern => decode_items(kind, payload, |s: String| {
                graph.intern.load(&s);
                Ok(())
            }),
            ChunkKind::Nodes => decode_raw(kind, payload, |bytes| Self::load_node(graph, bytes)),
            ChunkKind::Edges => decode_raw(kind, payload, |bytes| {
                let dep = bytes.u32()?;
                let flags = bytes.u8()?;
                graph.edges.load(dep, flags);
                Ok(())
            }),
            ChunkKind::Outcomes => decode_items(kind, payload, |outcome: AttemptOutcome| {
                graph.record_attempt_outcome(outcome);
                Ok(())
            }),
            ChunkKind::Requests => {
                decode_items(kind, payload, |(id, record): (String, RequestRecord)| {
                    graph.requests.insert(id, record);
                    Ok(())
                })
            }
            ChunkKind::Feed => decode_items(
                kind,
                payload,
                |(hour, page, entries): (
                    String,
                    usize,
                    Vec<stow_types::api::SchedulerDemandEntry>,
                )| {
                    let session = graph.feed_sessions.get_mut(&hour).ok_or_else(|| {
                        QueueError::Invariant(format!("feed page for unknown hour {hour}"))
                    })?;
                    if session.staged.len() != page {
                        return Err(QueueError::Invariant(format!(
                            "feed page {page} of {hour} out of order"
                        )));
                    }
                    session.staged.push(entries);
                    Ok(())
                },
            ),
            ChunkKind::Batches => {
                decode_items(kind, payload, |(id, batch): (String, (String, i64))| {
                    graph.demand_batches.insert(id, batch);
                    Ok(())
                })
            }
            ChunkKind::Staged => {
                decode_raw(kind, payload, |bytes| Self::load_staged_mask(graph, bytes))
            }
        }
    }

    /// Decode one folded `(slice, key, mask)` entry into the staged slice
    /// metadata `apply_head` installed.
    fn load_staged_mask(graph: &mut Graph, bytes: &mut Bytes<'_>) -> Result<(), QueueError> {
        let slice = (bytes.u8()?, bytes.u8()?);
        let key: IdKey = bytes.take()?;
        let mask = bytes.u8()?;
        if mask == 0 {
            return Err(QueueError::Invariant(format!(
                "snapshot staged slice {slice:?} carries zero mask"
            )));
        }
        let staged = graph.staged_slices.get_mut(&slice).ok_or_else(|| {
            QueueError::Invariant(format!("staged mask for unknown slice {slice:?}"))
        })?;
        if staged.base_generation.is_some() {
            return Err(QueueError::Invariant(format!(
                "snapshot staged delta slice {slice:?} carries staged masks"
            )));
        }
        if staged.masks.insert(key, mask).is_some() {
            return Err(QueueError::Invariant(format!(
                "snapshot staged slice {slice:?} repeats key"
            )));
        }
        Ok(())
    }

    fn load_node(graph: &mut Graph, bytes: &mut Bytes<'_>) -> Result<(), QueueError> {
        let key: IdKey = bytes.take()?;
        let crate_name = bytes.u32()?;
        let version = bytes.u32()?;
        let features = bytes.u32()?;
        let edges_len = bytes.u16()?;
        let target = bytes.u8()?;
        let rustc = bytes.u8()?;
        let status = Status::from_byte(bytes.u8()?)?;
        let flags = Flags(bytes.u8()?);
        let (state, demand) = if status.has_state() {
            let slot = bytes.u32()?;
            let first_requested = bytes.i64()?;
            let updated = bytes.u32()?;
            let priority = bytes.i64()?;
            let demand = bytes.i64()?;
            let state = State {
                first_requested,
                downloads: bytes.u64()?,
                updated,
                priority: graph.priorities.intern(priority),
            };
            // Slots the nodes do not name are vacant: filler holds the
            // place until `rebuild_after_load` frees them.
            if slot == NO_STATE {
                return Err(QueueError::Invariant(
                    "snapshot state slot is the no-state marker".into(),
                ));
            }
            graph.fill_states(slot as usize + 1, state);
            graph.states[slot as usize] = state;
            (slot, demand)
        } else {
            (NO_STATE, 0)
        };
        let node = Node {
            key,
            crate_name,
            version,
            features,
            state,
            edges_start: 0,
            refs: 0,
            edges_len,
            unmet: 0,
            target,
            rustc,
            status,
            flags,
        };
        graph.nodes.push(node);
        graph.demand.set(state, demand);
        match bytes.u8()? {
            0 => Ok(()),
            1 => {
                let len = bytes.u32()? as usize;
                let extra: Extra =
                    rmp_serde::from_slice(bytes.bytes(len)?).map_err(encode_error)?;
                graph.extras.insert(state, extra);
                Ok(())
            }
            flag => Err(QueueError::Invariant(format!(
                "snapshot node extra flag {flag}"
            ))),
        }
    }

    fn apply_head(
        graph: &mut Graph,
        lens: &mut Option<SectionLens>,
        payload: &str,
        budget: u64,
    ) -> Result<(), QueueError> {
        if lens.is_some() {
            return Err(QueueError::Invariant("snapshot carries two heads".into()));
        }
        let head: SnapshotHead = serde_json::from_str(payload).map_err(|e| encode_error(&e))?;
        // The least the graph needs: the head does not count the ready
        // queues, so they are left out, and the check after the load
        // adds them. A graph over the line here is certain to be over it
        // then, and fails before its rows are decoded.
        let needed = ResidentCounts {
            nodes: head.lens.nodes,
            states: head.lens.states,
            edges: head.lens.edges,
            strings: head.lens.intern,
            text: head.lens.text,
            ready: 0,
            staged_masks: head.lens.staged_masks,
        }
        .bytes();
        if needed > budget {
            return Err(QueueError::GraphExceedsBudget { needed, budget });
        }
        graph.next_generation = head.next_generation;
        graph.meter.ops = head.meter_ops;
        graph.seeded_rows = head.seeded_rows;
        graph.freeze = head.freeze;
        graph.ci_not_before = head.ci_not_before;
        graph.dispatch_cap = head.dispatch_cap;
        graph.dispatch_rate = head.dispatch_rate;
        graph.recent_claims = head.recent_claims.into();
        graph.release_priority = head.release_priority;
        graph.min_cli_version = head.min_cli_version;
        graph.cost_budget = head.cost_budget;
        graph.external_runs = head.external_runs.into_iter().collect();
        graph.slice_generations = head.slice_generations.into_iter().collect();
        for meta in head.staged_slices {
            if meta.parts <= 1 || meta.received == 0 || meta.received >= meta.parts {
                return Err(QueueError::Invariant(format!(
                    "snapshot staged slice {:?} has invalid part cursor {}/{}",
                    meta.slice, meta.received, meta.parts
                )));
            }
            let staged = StagedSlice {
                base_generation: meta.base_generation,
                generation: meta.generation,
                parts: meta.parts,
                received: meta.received,
                masks: BTreeMap::new(),
            };
            if graph.staged_slices.insert(meta.slice, staged).is_some() {
                return Err(QueueError::Invariant(format!(
                    "snapshot stages slice {:?} twice",
                    meta.slice
                )));
            }
        }
        graph.human_budget = head.human_budget;
        graph.freeze_history = head.freeze_history;
        graph.feed_sessions = head.feed_sessions;
        graph.feed_watermark = head.feed_watermark;
        for (at, name) in head.targets.iter().enumerate() {
            if usize::from(graph.target_id(name)?) != at {
                return Err(QueueError::Invariant(format!(
                    "snapshot target {name} repeats"
                )));
            }
        }
        for (at, name) in head.rustcs.iter().enumerate() {
            if usize::from(graph.rustc_id(name)?) != at {
                return Err(QueueError::Invariant(format!(
                    "snapshot rustc {name} repeats"
                )));
            }
        }
        graph.outcome_hours = head.outcome_hours.into_iter().collect();
        graph.last_run_update_ms = head.last_run_update_ms;
        graph.presize(&head.lens);
        graph.published_ids = head.published_ids;
        *lens = Some(head.lens);
        Ok(())
    }

    /// The loaded graph, its derived state rebuilt and its dirty
    /// tracking reset — the replayed log tail marks what it changes.
    ///
    /// # Errors
    /// `QueueError::Invariant` when the rows decoded a different item
    /// count than the head recorded — a snapshot missing rows.
    pub fn finish(mut self) -> Result<Graph, QueueError> {
        let Some(lens) = self.lens else {
            // No snapshot yet: the log alone replays the graph.
            return Ok(self.graph);
        };
        let mut graph = std::mem::take(&mut self.graph);
        if graph.states.len() > lens.states {
            return Err(QueueError::Invariant(format!(
                "snapshot nodes name state slot {} past the {}-slot slab its head records",
                graph.states.len() - 1,
                lens.states
            )));
        }
        graph.pad_states(lens.states);
        let loaded = graph.section_lens();
        if loaded != lens {
            return Err(QueueError::Invariant(format!(
                "snapshot head records {lens:?} but its rows decoded {loaded:?}"
            )));
        }
        graph.intern.index();
        graph.rebuild_after_load()?;
        graph.clear_dirty_after_load();
        Ok(graph)
    }
}

#[cfg(test)]
mod store_tests {
    use super::*;
    use crate::scheduler::{graph::GraphCell, store, test_db};

    #[tokio::test]
    async fn incremental_snapshot_clears_many_spans_without_exceeding_sql_bindings() {
        let db = test_db::memory_db().await.expect("db");
        let spans: Vec<_> = (0..65)
            .map(|range| ChunkSpan::new(ChunkKind::Nodes, range))
            .collect();
        for span in &spans {
            for sub in 0..2 {
                db.query("INSERT INTO snapshot_chunks(chunk, payload) VALUES (?, ?)")
                    .bind(span.lo_key() + sub)
                    .bind("old")
                    .execute()
                    .await
                    .expect("seed old rows");
            }
        }
        let plan = SnapshotPlan {
            all: false,
            spans: spans[..64].to_vec(),
            prev_rows: None,
        };
        let mut current = None;
        let mut emitted = 0;
        store::write_snapshot_parts(
            &db,
            &plan,
            |span, _| {
                if current != Some(span) {
                    current = Some(span);
                    emitted = 0;
                }
                if emitted == span.range % 3 {
                    return Ok(None);
                }
                emitted += 1;
                Ok(Some("new".to_owned()))
            },
            &[],
            |_| Vec::new(),
            &[],
            |_, _| Vec::new(),
            &Graph::default().meter,
            &GraphCell::default(),
            0,
        )
        .await
        .expect("incremental snapshot");
        for span in &spans {
            let rows = db
                .query("SELECT payload FROM snapshot_chunks WHERE chunk BETWEEN ? AND ? ORDER BY chunk")
                .bind(span.lo_key())
                .bind(span.hi_key())
                .fetch_all::<Payload>()
                .await
                .expect("read span");
            let (count, payload) = if span.range == 64 {
                (2, "old")
            } else {
                (span.range % 3, "new")
            };
            assert_eq!(rows.len(), count as usize, "span {}", span.range);
            assert!(rows.iter().all(|row| row.payload == payload));
        }
    }

    #[derive(skyzen::FromRow)]
    struct Payload {
        payload: String,
    }
}
