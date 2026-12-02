//! The scheduler's flat persistence substrate (stow#878): an
//! append-only `event_log`, chunked `snapshot_chunks`, and one
//! `store_meta` row carrying the snapshot watermark, plus
//! `node_digest_blocks` holding the dependency digest of every node that
//! has queue state as of the snapshot watermark (packed into 1,024 fixed
//! modulo buckets) — the tables the in-memory [`super::graph::Graph`]
//! survives a forced eviction by. Fresh merges keep their digests in
//! the graph's in-memory `digest_overlay` (backed durably by `event_log`
//! `Submit` rows) and flush them into `node_digest_blocks` inside a
//! snapshot's storage turn; replay writes nothing, because it allocates
//! the slots the live graph did and rebuilds `digest_overlay` from the
//! tail.
//!
//! `published_buckets` holds the published masks as of the snapshot
//! watermark, packed into 64 hash buckets per slice (`key[0] & 63`).
//! The graph keeps only the changes since the last snapshot; a snapshot
//! merges them into `published_buckets` in its storage turn, and every
//! graph operation that reads a mask gets its rows from
//! [`read_published`] beforehand.
//!
//! Every accepted event is appended, stamped with the instant it was
//! accepted at, before the request or pass that produced it is
//! acknowledged; replay applies each event at its own instant, so a
//! wake rebuilds the claim, request and sample times the isolate it
//! replaces saw. On the DO the statements inside one request's input
//! gate land as one turn. A snapshot writes its chunks, then the
//! watermark, then drops the covered log rows — the drop is the commit
//! point, so a crash mid-snapshot replays the old snapshot plus the
//! full log.
//!
//! Billed rows are counted where the platform bills them — the
//! metering backend wrapped around the handle (`meter.rs`) books each
//! statement's cursor counters into `Graph::meter`. The one-row
//! `meter` table checkpoints the day's totals and the last covered
//! `event_log` seq at each wake and snapshot (stow#931); a wake
//! restores them and re-counts only the tail rows past the
//! checkpoint.
//!
//! The schema is `schema.sql`, created only by [`reset`]; request code
//! and the alarm never issue DDL, so a store nobody reset fails the
//! wake's first read.

use skyzen_services::durable::DurableDb;
use skyzen_services::{DbValue, QuerySource};
use stow_types::api::{
    SchedulerEvent, SchedulerResetReport, SubmissionNode, SubmissionSource, SubmissionTree,
};

use super::graph::{
    ChunkSpan, Digest, Digests, Fetched, FreshDigest, Graph, GraphCell, IdKey, Meter,
    PUBLISHED_BUCKETS, PublishedNeeds, PublishedRow, SNAPSHOT_EPOCH_SHIFT, SNAPSHOT_SPAN_ROWS,
    STATEMENT_ROWS, SliceId, SnapshotLoader, SnapshotPlan, SpanEncoder, ValidatedSubmission,
    digest_bucket, published_bucket, slice_column, utc_day,
};
use crate::errors::QueueError;

/// Nodes per `Submit` log part — bounds a part's serialized size far
/// under the platform's ~2 MB row bound.
const SUBMIT_PART_NODES: usize = 1024;

/// The log length (events appended since the last snapshot) that
/// triggers a snapshot at the tail of the turn that crossed it.
pub const SNAPSHOT_EVENT_THRESHOLD: u64 = stow_types::do_budgets::SNAPSHOT_EVENT_THRESHOLD;

/// The log size (bytes appended since the last snapshot) that triggers
/// one as well: whichever threshold is crossed first. Wake streams
/// `event_log` in `LOG_PAGE_ROWS` (16) pages, so peak memory stays
/// bounded while bulk submissions snapshot 4× less often than at 8 MiB.
pub const SNAPSHOT_BYTE_THRESHOLD: u64 = 32 << 20;

/// One replayed log row: the instant it was accepted at and the event.
#[derive(Debug, Clone)]
pub struct Logged {
    /// Unix milliseconds the event was accepted at.
    pub at: i64,
    /// The event.
    pub event: SchedulerEvent,
    /// The size of the row's JSON text, as appended.
    pub bytes: u64,
}

/// What an append wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appended {
    /// The last sequence number written (`0` for an empty batch).
    pub seq: i64,
    /// The JSON bytes of every row written.
    pub bytes: u64,
}

/// One `sqlite_master` row — the store objects [`reset`] drops.
#[derive(Debug, skyzen::FromRow)]
struct SchemaObject {
    kind: String,
    name: String,
}

/// Reset the scheduler store — the only code that may issue DDL on the
/// queue database. Drops every table, index, trigger and view the
/// store holds, then executes `schema.sql`; it reads no row data — a
/// schema change is applied by this reset, never by reading an older
/// shape, and the store refills from the lanes that feed it. Reached
/// from `POST /api/v1/admin/scheduler/reset` (the Durable Object's
/// `/reset` handler); `stow-admin scheduler reset --yes` is the manual
/// path.
///
/// The reset zeroes the meter along with the rest: `schema.sql`
/// reseeds `meter` to `('', 0, 0, 0)`, so the day meter drops up to
/// one full day's already-billed totals — the operator's bound for the
/// reset, taken while dispatch stays frozen.
///
/// # Errors
/// `QueueError::Sql` on a failed statement.
pub async fn reset(db: &DurableDb) -> Result<SchedulerResetReport, QueueError> {
    // The store's objects minus SQLite's own (`sqlite_sequence` and
    // friends) and the platform's internal tables — GLOB keeps the
    // `_` literals.
    let objects = db
        .query(
            "SELECT type AS kind, name FROM sqlite_master \
             WHERE type IN ('table', 'index', 'trigger', 'view') \
               AND name NOT GLOB 'sqlite_*' AND name NOT GLOB '_cf_*'",
        )
        .fetch_all::<SchemaObject>()
        .await
        .map_err(|error| format!("list scheduler store objects: {error}"))?;
    // A table's drop takes its indexes and triggers with it, so the
    // `IF EXISTS` statements below only ever fire on objects still
    // standing — an orphaned name is a no-op, never an error.
    for (kind, keyword) in [
        ("trigger", "TRIGGER"),
        ("view", "VIEW"),
        ("table", "TABLE"),
        ("index", "INDEX"),
    ] {
        for object in objects.iter().filter(|object| object.kind == kind) {
            db.query(&format!("DROP {keyword} IF EXISTS {}", object.name))
                .execute()
                .await
                .map_err(|error| format!("drop {kind} {}: {error}", object.name))?;
        }
    }
    db.query(include_str!("schema.sql"))
        .execute()
        .await
        .map_err(|error| format!("create scheduler schema: {error}"))?;
    Ok(SchedulerResetReport {
        dropped: objects.len() as u64,
    })
}

/// Serialize one event for the log.
///
/// # Errors
/// `QueueError::Invariant` when the event cannot serialize — a bug,
/// never data-dependent.
pub fn encode_event(event: &SchedulerEvent) -> Result<String, QueueError> {
    serde_json::to_string(event)
        .map_err(|error| QueueError::Invariant(format!("event encode: {error}")))
}

/// A log row attributed to the run that requested it: the event's own
/// fields plus `actor`. No [`SchedulerEvent`] variant has a top-level
/// `actor` field, and [`decode_event`] ignores the extra key, so replay
/// reads an attributed row exactly as an unattributed one.
#[derive(serde::Serialize)]
struct AttributedRow<'a> {
    actor: &'a str,
    #[serde(flatten)]
    event: &'a SchedulerEvent,
}

/// Serialize one event attributed to `actor` (stow#955).
///
/// # Errors
/// `QueueError::Invariant` when the event cannot serialize — a bug,
/// never data-dependent.
pub fn encode_attributed(actor: &str, event: &SchedulerEvent) -> Result<String, QueueError> {
    serde_json::to_string(&AttributedRow { actor, event })
        .map_err(|error| QueueError::Invariant(format!("event encode: {error}")))
}

/// Decode one log row.
///
/// # Errors
/// `QueueError::Invariant` on undecodable bytes — corrupt store.
pub fn decode_event(text: &str) -> Result<SchedulerEvent, QueueError> {
    serde_json::from_str(text)
        .map_err(|error| QueueError::Invariant(format!("event decode: {error}")))
}

/// Produce one owned `Submit` part at a time, keeping temporary nodes
/// bounded by the row limit instead of the whole submission batch.
#[must_use]
pub fn submission_events(tree: &SubmissionTree) -> SubmissionParts<'_> {
    SubmissionParts {
        tree,
        part: 0,
        parts: u32::try_from(tree.nodes.len().div_ceil(SUBMIT_PART_NODES).max(1))
            .expect("submission part count fits u32"),
    }
}

/// One log row is constructed only when its consumer requests it.
pub struct SubmissionParts<'a> {
    tree: &'a SubmissionTree,
    part: u32,
    parts: u32,
}

impl Iterator for SubmissionParts<'_> {
    type Item = SchedulerEvent;

    fn next(&mut self) -> Option<Self::Item> {
        if self.part == self.parts {
            return None;
        }
        let part = self.part;
        self.part += 1;
        let start = usize::try_from(part).expect("part fits usize") * SUBMIT_PART_NODES;
        let end = (start + SUBMIT_PART_NODES).min(self.tree.nodes.len());
        Some(SchedulerEvent::Submit {
            source: self.tree.source,
            part,
            parts: self.parts,
            roots: if part == 0 {
                self.tree.roots.clone()
            } else {
                Vec::new()
            },
            nodes: self.tree.nodes[start..end].to_vec(),
        })
    }
}

/// Append events in submission order, stamped `at`; returns the last
/// sequence number written (`0` for an empty batch) and the bytes
/// appended. One call's rows
/// land in one turn of the request that produced them — the single
/// append transaction the submit path acknowledges after.
///
/// # Errors
/// `QueueError::Sql` on a failed insert.
///
/// `actor` attributes the batch's first row to the verified `actor`
/// claim of the GitHub Actions run whose request produced it
/// (stow#955); `None` for the lanes no workflow identity reaches. The
/// attribution rides inside that row, so an attributed append writes
/// exactly the rows and statements an unattributed one does.
pub async fn append_events(
    db: &DurableDb,
    actor: Option<&str>,
    events: impl IntoIterator<Item: std::borrow::Borrow<SchedulerEvent>>,
    at: i64,
) -> Result<Appended, QueueError> {
    let mut appended = Appended { seq: 0, bytes: 0 };
    for (index, event) in events.into_iter().enumerate() {
        let event = std::borrow::Borrow::borrow(&event);
        let text = match actor {
            Some(actor) if index == 0 => encode_attributed(actor, event)?,
            _ => encode_event(event)?,
        };
        appended.bytes += u64::try_from(text.len()).expect("row length fits u64");
        appended.seq = db
            .query("INSERT INTO event_log(at, event) VALUES (?, ?) RETURNING seq")
            .bind(at)
            .bind(text)
            .fetch_scalar::<i64>()
            .await
            .map_err(|error| QueueError::Sql(format!("log append: {error}")))?;
    }
    Ok(appended)
}

#[derive(skyzen::FromRow)]
struct LogRow {
    seq: i64,
    at: i64,
    event: String,
}

/// Event-log rows one wake page reads. A page is the most event text
/// the JavaScript heap and the most decoded events the Wasm heap hold
/// at once. A row is a few hundred bytes; the widest are a full
/// slice-report part (`SLICE_REPORT_PART_BYTES`, 512 KiB) and a
/// `Submit` part of `SUBMIT_PART_NODES` nodes, so sixteen rows keep a
/// page of the widest rows at 8 MiB. At `SNAPSHOT_EVENT_THRESHOLD`
/// (8192) rows a wake reads at most `8192 / 16 + 1 = 513` pages;
/// statements are not billed.
const LOG_PAGE_ROWS: u32 = 16;

/// Read up to `limit` `event_log` rows after `seq` in order — one page
/// of the tail; the next page starts after the last `seq` returned.
///
/// # Errors
/// `QueueError::Sql` on a failed select, `QueueError::Invariant` on an
/// undecodable row.
pub async fn log_page(
    db: &DurableDb,
    seq: i64,
    limit: u32,
) -> Result<Vec<(i64, Logged)>, QueueError> {
    db.query("SELECT seq, at, event FROM event_log WHERE seq > ? ORDER BY seq LIMIT ?")
        .bind(seq)
        .bind(i64::from(limit))
        .fetch_all::<LogRow>()
        .await
        .map_err(|error| QueueError::Sql(format!("log tail: {error}")))?
        .into_iter()
        .map(|row| {
            Ok((
                row.seq,
                Logged {
                    at: row.at,
                    bytes: u64::try_from(row.event.len()).expect("row length fits u64"),
                    event: decode_event(&row.event)?,
                },
            ))
        })
        .collect()
}

#[derive(skyzen::FromRow)]
struct SnapshotMetaRow {
    key: String,
    value: i64,
}

/// Inclusive `[lo, hi]` chunk-key bounds of snapshot epoch `epoch`
/// (`0` or `1`), staying inside JavaScript's `Number.MAX_SAFE_INTEGER`
/// (`2^53 - 1`) for every `workerd` SQLite parameter binding.
const fn epoch_bounds(epoch: i64) -> (i64, i64) {
    let base = epoch << SNAPSHOT_EPOCH_SHIFT;
    (base, base + ((1i64 << SNAPSHOT_EPOCH_SHIFT) - 1))
}

const _: () = assert!(
    epoch_bounds(1).1 < (1i64 << 53),
    "epoch 1 upper bound must fit JS safe integers"
);

/// The committed snapshot `(watermark_seq, epoch)` (`(0, 0)` before the
/// first snapshot).
///
/// # Errors
/// `QueueError::Sql` on a failed read, `QueueError::Invariant` on an
/// unknown epoch.
pub(super) async fn snapshot_state(db: &DurableDb) -> Result<(i64, i64), QueueError> {
    let rows = db
        .query("SELECT key, value FROM store_meta WHERE key IN ('snapshot_seq', 'snapshot_epoch')")
        .fetch_all::<SnapshotMetaRow>()
        .await
        .map_err(|error| QueueError::Sql(format!("snapshot meta: {error}")))?;
    let mut seq = 0;
    let mut epoch = 0;
    for row in rows {
        match row.key.as_str() {
            "snapshot_seq" => seq = row.value,
            "snapshot_epoch" if matches!(row.value, 0 | 1) => epoch = row.value,
            "snapshot_epoch" => {
                return Err(QueueError::Invariant(format!(
                    "unknown snapshot_epoch {}",
                    row.value
                )));
            }
            _ => {}
        }
    }
    Ok((seq, epoch))
}

async fn clear_epoch(db: &DurableDb, epoch: i64) -> Result<(), QueueError> {
    let (lo, hi) = epoch_bounds(epoch);
    db.query("DELETE FROM snapshot_chunks WHERE chunk BETWEEN ? AND ?")
        .bind(lo)
        .bind(hi)
        .execute()
        .await
        .map_err(|error| QueueError::Sql(format!("snapshot clear: {error}")))?;
    Ok(())
}

/// The `meter` table's one row — the checkpoint the day meter
/// restores from (stow#931).
#[derive(skyzen::FromRow)]
struct MeterRow {
    day: String,
    rows_read: i64,
    rows_written: i64,
    seq: i64,
}

/// The billed cost of the meter checkpoint's `UPDATE meter ..
/// RETURNING` — the edge's only UPDATE — as `(rows_read,
/// rows_written)`. workerd bills an UPDATE one read per row it
/// changes plus one per row its RETURNING clause returns, so the
/// one-row primary-key update costs 2 reads + 1 written: release
/// gate run 40186665163's statement log measured `rows_returned 1`,
/// `rows_read 2`, `rows_written 1` on it (stow#931). Named once and
/// shared: [`checkpoint_meter`] folds it into the stored totals and
/// [`super::drives::predicted_bill_mismatch`] gates the statement on
/// it.
pub const METER_CHECKPOINT_BILL: (u64, u64) = (2, 1);

/// Write the meter checkpoint — the row's day totals are the restored
/// in-memory meter plus the isolate's unsettled counts (`cell`'s
/// `unsettled`: every billed statement no settle has folded in yet —
/// the wake's reads, the snapshot turn's appends and every snapshot
/// statement, and any other in-flight operation's counts — stow#931),
/// plus the UPDATE's own cost, [`METER_CHECKPOINT_BILL`]. `seq` is the
/// last `event_log` seq the totals cover — `covered` at a snapshot,
/// the meter's own `seq` at a wake.
///
/// Exactness rests on one rule the schema cannot enforce: between two
/// checkpoints the only billed statements are `event_log` appends —
/// replay re-counts each append at its billed 1 R + 1 W, so a settled
/// read or write after the last checkpoint dies with the isolate,
/// uncounted. Every production statement outside a wake or snapshot
/// is an append; the budget probe's seed record rides the snapshot
/// head for the same reason (stow#931).
///
/// The statement's real counters are compared with
/// [`METER_CHECKPOINT_BILL`]: a mismatch is a metering defect —
/// logged, its actual counts already booked by the metering backend,
/// never a dispatch failure. An UPDATE landing on no row means the
/// store was never reset: `QueueError::Invariant`.
///
/// # Errors
/// `QueueError::Sql` on a failed statement, `QueueError::Invariant`
/// when the row is missing.
pub async fn checkpoint_meter(
    db: &DurableDb,
    meter: &Meter,
    cell: &GraphCell,
    seq: i64,
    now_ms: i64,
) -> Result<(), QueueError> {
    let mut value = meter.clone();
    // The unsettled counts belong to this instant's UTC day.
    value.roll_to(&utc_day(now_ms));
    value.seq = seq;
    let (unsettled_read, unsettled_written) = cell.unsettled().counts();
    value.rows_read += unsettled_read + METER_CHECKPOINT_BILL.0;
    value.rows_written += unsettled_written + METER_CHECKPOINT_BILL.1;
    let mut source: &DurableDb = db;
    let result = QuerySource::query(
        &mut source,
        "UPDATE meter SET day = ?, rows_read = ?, rows_written = ?, seq = ? \
         WHERE id = 0 RETURNING id",
        &[
            DbValue::Text(value.day),
            DbValue::Integer(
                i64::try_from(value.rows_read)
                    .map_err(|_| QueueError::Invariant("meter rows_read overflows i64".into()))?,
            ),
            DbValue::Integer(
                i64::try_from(value.rows_written).map_err(|_| {
                    QueueError::Invariant("meter rows_written overflows i64".into())
                })?,
            ),
            DbValue::Integer(seq),
        ],
    )
    .await
    .map_err(|error| QueueError::Sql(format!("meter checkpoint: {error}")))?;
    if result.rows.is_empty() {
        return Err(QueueError::Invariant(
            "scheduler meter row missing — the store was never reset".into(),
        ));
    }
    if (result.rows_read, result.rows_written) != METER_CHECKPOINT_BILL {
        tracing::error!(
            rows_read = result.rows_read,
            rows_written = result.rows_written,
            "meter checkpoint billed other than the predicted {} R + {} W — the actual \
             counts are already booked",
            METER_CHECKPOINT_BILL.0,
            METER_CHECKPOINT_BILL.1
        );
    }
    Ok(())
}

/// What [`write_snapshot_parts`] committed: the log watermark and the
/// emitted sub-row count per span written.
#[derive(Debug)]
pub struct WrittenSnapshot {
    /// The `event_log` watermark covered by this snapshot.
    pub covered: i64,
    /// `(span, emitted_rows)` for every span in the plan.
    pub spans: Vec<(ChunkSpan, i64)>,
}

/// Serialize the graph into `snapshot_chunks` row by row — see
/// [`write_snapshot_parts`]. `cell` supplies the isolate's unsettled
/// counts the meter checkpoint folds in; `now_ms` stamps the
/// checkpoint's day.
///
/// # Errors
/// `QueueError::Sql`/`QueueError::Invariant` on a failed write.
pub async fn write_snapshot(
    db: &DurableDb,
    graph: &mut Graph,
    cell: &GraphCell,
    now_ms: i64,
) -> Result<i64, QueueError> {
    graph.maybe_compact();
    let plan = graph.snapshot_plan();
    let digest_buckets = graph.digest_dirty_buckets();
    let published_slices = graph.published_dirty_slices();
    let graph_ref = &*graph;
    let written = write_snapshot_parts(
        db,
        &plan,
        |span, encoder| {
            if encoder.is_none() {
                *encoder = Some(graph_ref.snapshot_encoder(span));
            }
            encoder.as_mut().expect("encoder").next_row(graph_ref)
        },
        &digest_buckets,
        |bucket| graph_ref.digest_bucket_entries(bucket),
        &published_slices,
        |slice, bucket| graph_ref.published_bucket_entries(slice, bucket),
        &graph_ref.meter,
        cell,
        now_ms,
    )
    .await?;
    graph.snapshot_written(&written.spans, plan.all);
    Ok(written.covered)
}

/// Write a snapshot's dirty spans, the rows produced one at a time by
/// a sync provider — the Durable Object's graph lives behind a lock
/// that cannot be held across an `.await`, so the caller encodes each
/// row between writes. The statements are all storage operations, held
/// under the object's input gate, so no other request mutates the
/// graph between two rows. Peak memory is one row's bytes plus the
/// span's own materialization.
///
/// Each span upserts its emitted rows (`INSERT .. ON CONFLICT`), then
/// deletes stale sub-rows only when the span shrank below its prior
/// persisted row count (`emitted < prev`, or prior count unknown). An
/// `all` plan writes every range into the alternate epoch and clears
/// the old one after the watermark commits, which also retires any
/// extents a compaction shrank. Unflushed state-slot digests follow
/// into `node_digest_blocks`, and unflushed published mask changes into
/// `published_buckets`, so both tables equal the state at the watermark
/// this turn stamps. The watermark stamps after the rows and the
/// covered log drops last: the drop is the commit point. The meter
/// checkpoint lands after it, in the same storage-only turn, covering
/// every append through `covered`.
///
/// Returns the watermark and written span row counts.
///
/// # Errors
/// `QueueError` on a failed storage op or the provider's own error.
#[expect(
    clippy::too_many_arguments,
    reason = "snapshot commit passes the store, plan, sync encoders for chunks/digests/published, meter, cell and clock"
)]
pub async fn write_snapshot_parts(
    db: &DurableDb,
    plan: &SnapshotPlan,
    mut row: impl FnMut(ChunkSpan, &mut Option<SpanEncoder>) -> Result<Option<String>, QueueError>,
    digest_buckets: &[u16],
    digests: impl FnMut(u16) -> Vec<FreshDigest>,
    published_slices: &[(SliceId, Vec<u8>)],
    published: impl FnMut(SliceId, u8) -> Vec<(IdKey, u8)>,
    meter: &Meter,
    cell: &GraphCell,
    now_ms: i64,
) -> Result<WrittenSnapshot, QueueError> {
    let (_, cur_epoch) = snapshot_state(db).await?;
    let covered = db
        .query("SELECT COALESCE(MAX(seq), 0) FROM event_log")
        .fetch_scalar::<i64>()
        .await
        .map_err(|error| QueueError::Sql(format!("snapshot watermark: {error}")))?;
    // A full (`all`) snapshot writes into the alternate epoch so an
    // interrupted multi-statement write leaves `cur_epoch` intact.
    let target_epoch = if plan.all { 1 - cur_epoch } else { cur_epoch };
    let (epoch_base, _) = epoch_bounds(target_epoch);
    if plan.all {
        clear_epoch(db, target_epoch).await?;
    }
    let mut pending: Vec<(i64, String)> = Vec::with_capacity(STATEMENT_ROWS);
    let mut stale: Vec<(i64, i64)> = Vec::new();
    let mut written_spans: Vec<(ChunkSpan, i64)> = Vec::with_capacity(plan.spans.len());
    for (index, &span) in plan.spans.iter().enumerate() {
        let mut encoder = None;
        let mut sub = 0i64;
        while let Some(payload) = row(span, &mut encoder)? {
            if sub >= SNAPSHOT_SPAN_ROWS {
                return Err(QueueError::Invariant(format!(
                    "snapshot span at key {} exceeded {SNAPSHOT_SPAN_ROWS} rows",
                    span.lo_key()
                )));
            }
            pending.push((epoch_base + span.lo_key() + sub, payload));
            if pending.len() == STATEMENT_ROWS {
                flush_upserts(db, &mut pending).await?;
            }
            sub += 1;
        }
        written_spans.push((span, sub));
        if !plan.all {
            let prev_sub = plan
                .prev_rows
                .as_ref()
                .and_then(|rows| rows.get(index).copied());
            if prev_sub.is_none_or(|prev| sub < prev) {
                let lo = epoch_base + span.lo_key() + sub;
                let span_hi = epoch_base + span.hi_key();
                if let Some((_, hi)) = stale.last_mut()
                    && *hi + 1 == lo
                {
                    *hi = span_hi;
                } else {
                    stale.push((lo, span_hi));
                }
            }
        }
    }
    flush_upserts(db, &mut pending).await?;
    if !plan.all {
        for (lo, hi) in stale {
            db.query("DELETE FROM snapshot_chunks WHERE chunk BETWEEN ? AND ?")
                .bind(lo)
                .bind(hi)
                .execute()
                .await
                .map_err(|error| QueueError::Sql(format!("snapshot span clear: {error}")))?;
        }
    }
    write_digest_changes(db, digest_buckets, digests).await?;
    write_published_changes(db, published_slices, published).await?;
    db.query(
        "INSERT INTO store_meta(key, value) VALUES ('snapshot_seq', ?), ('snapshot_epoch', ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(covered)
    .bind(target_epoch)
    .execute()
    .await
    .map_err(|error| QueueError::Sql(format!("snapshot meta: {error}")))?;
    if plan.all {
        clear_epoch(db, cur_epoch).await?;
    }
    // The row at the watermark stays: `seq` is a plain rowid, so an
    // emptied log would number the next append from 1 - under the
    // watermark, where a wake's tail read skips it. The tail read is
    // `seq > watermark`, so the kept row is never replayed.
    db.query("DELETE FROM event_log WHERE seq < ?")
        .bind(covered)
        .execute()
        .await
        .map_err(|error| QueueError::Sql(format!("snapshot drop: {error}")))?;
    // The checkpoint lands after the commit point, still inside this
    // storage-only turn: the isolate's unsettled counts — by now
    // holding the turn's appends and every statement above — fold
    // into the stored totals.
    checkpoint_meter(db, meter, cell, covered, now_ms).await?;
    Ok(WrittenSnapshot {
        covered,
        spans: written_spans,
    })
}

/// Write the buffered `(key, payload)` rows as one UPSERT: at most
/// [`STATEMENT_ROWS`] rows, about 1 MiB of payload, so the JavaScript
/// heap holds one statement's strings, never a second copy of the graph.
async fn flush_upserts(db: &DurableDb, pending: &mut Vec<(i64, String)>) -> Result<(), QueueError> {
    if pending.is_empty() {
        return Ok(());
    }
    let mut sql = String::from("INSERT INTO snapshot_chunks(chunk, payload) VALUES (?, ?)");
    for _ in 1..pending.len() {
        sql.push_str(", (?, ?)");
    }
    sql.push_str(" ON CONFLICT(chunk) DO UPDATE SET payload = excluded.payload");
    let mut query = db.query(&sql);
    for (key, payload) in pending.drain(..) {
        query = query.bind(key).bind(payload);
    }
    query
        .execute()
        .await
        .map_err(|error| QueueError::Sql(format!("snapshot chunk: {error}")))?;
    Ok(())
}

/// Fixed binary record width inside `node_digest_blocks.entries`:
/// `slot: u32 LE` (4 bytes) followed by `digest: [u8; 32]`.
const DIGEST_RECORD_BYTES: usize = 36;

/// `node_digest_blocks` buckets per batched SELECT/UPSERT statement.
///
/// At 1,000,000 state slots across 1,024 buckets, one bucket holds
/// `~977 × 36 B ≈ 35 KiB` binary (`~70 KiB` hex on read — strictly under
/// V8's 128 KiB `kMaxRegularHeapObjectSize`, so strings stay in
/// `NEW_SPACE` instead of promoting to `LO_SPACE`). Sixteen buckets cap
/// per-statement payload at `~1.1 MiB` hex read / `~560 KiB` binary
/// write, bind at most `32 <= 100` SQLite parameters, and cover all
/// 1,024 buckets in at most 64 statements.
const DIGEST_BATCH: usize = 16;

/// Fixed binary record width inside `published_buckets.entries`:
/// `key: [u8; 16]` followed by `mask: u8`.
const PUBLISHED_RECORD_BYTES: usize = 17;

/// `published_buckets` buckets per batched SELECT/UPSERT/DELETE
/// statement.
///
/// At 200,000 crates per slice across 64 buckets, one bucket holds
/// `~3,125 × 17 B ≈ 53 KiB` binary (`106 KiB` hex on read), so 32
/// buckets cap per-statement payload at `~3.4 MiB` hex read / `~1.7 MiB`
/// binary write, bind at most `96 <= 100` SQLite parameters on upsert
/// (`33 <= 100` on lookup/delete), and cover a full slice in at most 2
/// statements.
const PUBLISHED_BATCH: usize = 32;

const _: () = assert!(
    DIGEST_BATCH * 2 <= 100,
    "digest bucket upsert must stay within DO SQLite's 100-parameter limit"
);
const _: () = assert!(
    PUBLISHED_BATCH * 3 <= 100,
    "published bucket upsert must stay within DO SQLite's 100-parameter limit"
);
const _: () = assert!(
    PUBLISHED_BATCH < 100,
    "published bucket lookup/delete must stay within DO SQLite's 100-parameter limit"
);

/// Build `count` comma-separated `?` SQL parameter placeholders.
fn placeholders(count: usize) -> String {
    debug_assert!(count > 0);
    let mut sql = String::with_capacity(count * 3);
    sql.push('?');
    for _ in 1..count {
        sql.push_str(", ?");
    }
    sql
}

/// One packed bucket row read via `hex(entries)` so both host SQLite
/// and workerd return a `TEXT` value (skyzen's `CfDurableDb` decodes
/// rows through `serde_json::Value`, which rejects raw `ArrayBuffer`
/// blobs and would otherwise bloat host reads into integer arrays).
#[derive(skyzen::FromRow)]
struct BucketRow {
    bucket: i64,
    entries: String,
}

fn decode_digest_bucket_id(raw: i64) -> Result<u16, QueueError> {
    let bucket = u16::try_from(raw).map_err(|_| {
        QueueError::Invariant(format!("node_digest_blocks bucket {raw} is out of range"))
    })?;
    if u32::from(bucket) >= super::graph::DIGEST_BUCKETS {
        return Err(QueueError::Invariant(format!(
            "node_digest_blocks bucket {bucket} exceeds limit {}",
            super::graph::DIGEST_BUCKETS
        )));
    }
    Ok(bucket)
}

fn decode_published_bucket_id(raw: i64) -> Result<u8, QueueError> {
    let bucket = u8::try_from(raw).map_err(|_| {
        QueueError::Invariant(format!("published_buckets bucket {raw} is out of range"))
    })?;
    if bucket >= PUBLISHED_BUCKETS {
        return Err(QueueError::Invariant(format!(
            "published_buckets bucket {bucket} exceeds limit {PUBLISHED_BUCKETS}"
        )));
    }
    Ok(bucket)
}

fn decode_block_hex(encoded: &str, record_bytes: usize, what: &str) -> Result<Vec<u8>, QueueError> {
    let bytes = hex::decode(encoded)
        .map_err(|error| QueueError::Invariant(format!("{what} hex decode: {error}")))?;
    if !bytes.len().is_multiple_of(record_bytes) {
        return Err(QueueError::Invariant(format!(
            "{what} blob length {} is not a multiple of {record_bytes}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn digest_slot_at(bytes: &[u8], index: usize) -> u32 {
    let offset = index * DIGEST_RECORD_BYTES;
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("4-byte slot prefix"),
    )
}

fn lookup_digest_in_block(bytes: &[u8], slot: u32) -> Option<Digest> {
    let mut lo = 0usize;
    let mut hi = bytes.len() / DIGEST_RECORD_BYTES;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match digest_slot_at(bytes, mid).cmp(&slot) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                let offset = mid * DIGEST_RECORD_BYTES;
                let mut digest = Digest::default();
                digest.copy_from_slice(&bytes[offset + 4..offset + DIGEST_RECORD_BYTES]);
                return Some(digest);
            }
        }
    }
    None
}

fn merge_digest_block(existing: &[u8], updates: &[FreshDigest]) -> Vec<u8> {
    let existing_count = existing.len() / DIGEST_RECORD_BYTES;
    let mut out = Vec::with_capacity(existing.len() + updates.len() * DIGEST_RECORD_BYTES);
    let mut ei = 0usize;
    let mut ui = 0usize;
    while ei < existing_count && ui < updates.len() {
        let existing_slot = digest_slot_at(existing, ei);
        let (update_slot, update_digest) = updates[ui];
        match existing_slot.cmp(&update_slot) {
            std::cmp::Ordering::Less => {
                let offset = ei * DIGEST_RECORD_BYTES;
                out.extend_from_slice(&existing[offset..offset + DIGEST_RECORD_BYTES]);
                ei += 1;
            }
            std::cmp::Ordering::Equal => {
                out.extend_from_slice(&update_slot.to_le_bytes());
                out.extend_from_slice(&update_digest);
                ei += 1;
                ui += 1;
            }
            std::cmp::Ordering::Greater => {
                out.extend_from_slice(&update_slot.to_le_bytes());
                out.extend_from_slice(&update_digest);
                ui += 1;
            }
        }
    }
    if ei < existing_count {
        out.extend_from_slice(&existing[ei * DIGEST_RECORD_BYTES..]);
    }
    for &(slot, digest) in &updates[ui..] {
        out.extend_from_slice(&slot.to_le_bytes());
        out.extend_from_slice(&digest);
    }
    out
}

fn lookup_published_in_block(bytes: &[u8], key: &IdKey) -> u8 {
    let mut lo = 0usize;
    let mut hi = bytes.len() / PUBLISHED_RECORD_BYTES;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let offset = mid * PUBLISHED_RECORD_BYTES;
        match bytes[offset..offset + 16].cmp(key.as_slice()) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => return bytes[offset + 16],
        }
    }
    0
}

fn decode_published_block(bytes: &[u8], out: &mut Vec<(IdKey, u8)>) {
    let (records, _) = bytes.as_chunks::<PUBLISHED_RECORD_BYTES>();
    out.reserve(records.len());
    for chunk in records {
        let mut key = IdKey::default();
        key.copy_from_slice(&chunk[..16]);
        out.push((key, chunk[16]));
    }
}

fn merge_published_block(existing: &[u8], updates: &[(IdKey, u8)]) -> Vec<u8> {
    let existing_count = existing.len() / PUBLISHED_RECORD_BYTES;
    let mut out = Vec::with_capacity(existing.len() + updates.len() * PUBLISHED_RECORD_BYTES);
    let mut ei = 0usize;
    let mut ui = 0usize;
    while ei < existing_count && ui < updates.len() {
        let offset = ei * PUBLISHED_RECORD_BYTES;
        let existing_key = &existing[offset..offset + 16];
        let (update_key, update_mask) = updates[ui];
        match existing_key.cmp(update_key.as_slice()) {
            std::cmp::Ordering::Less => {
                out.extend_from_slice(&existing[offset..offset + PUBLISHED_RECORD_BYTES]);
                ei += 1;
            }
            std::cmp::Ordering::Equal => {
                if update_mask != 0 {
                    out.extend_from_slice(&update_key);
                    out.push(update_mask);
                }
                ei += 1;
                ui += 1;
            }
            std::cmp::Ordering::Greater => {
                if update_mask != 0 {
                    out.extend_from_slice(&update_key);
                    out.push(update_mask);
                }
                ui += 1;
            }
        }
    }
    if ei < existing_count {
        out.extend_from_slice(&existing[ei * PUBLISHED_RECORD_BYTES..]);
    }
    for &(key, mask) in &updates[ui..] {
        if mask != 0 {
            out.extend_from_slice(&key);
            out.push(mask);
        }
    }
    out
}

async fn fetch_digest_blocks(
    db: &DurableDb,
    buckets: &[u16],
) -> Result<std::collections::HashMap<u16, Vec<u8>>, QueueError> {
    let sql = format!(
        "SELECT bucket, hex(entries) AS entries FROM node_digest_blocks \
         WHERE bucket IN ({})",
        placeholders(buckets.len())
    );
    let mut query = db.query(&sql);
    for &bucket in buckets {
        query = query.bind(i64::from(bucket));
    }
    let rows = query
        .fetch_all::<BucketRow>()
        .await
        .map_err(|error| QueueError::Sql(format!("digest block read: {error}")))?;
    let mut blocks = std::collections::HashMap::with_capacity(rows.len());
    for row in rows {
        let bucket = decode_digest_bucket_id(row.bucket)?;
        let bytes = decode_block_hex(&row.entries, DIGEST_RECORD_BYTES, "node_digest_blocks")?;
        blocks.insert(bucket, bytes);
    }
    Ok(blocks)
}

/// Read the dependency digest of every state slot in `slots` from
/// `node_digest_blocks` into `digests`, querying each distinct bucket
/// (`slot & 1023`) at most once in batches of [`DIGEST_BATCH`] buckets.
///
/// # Errors
/// `QueueError::Invariant` when any slot is absent or a bucket blob is
/// malformed, `QueueError::Sql` on a failed read.
pub async fn read_digests_into(
    db: &DurableDb,
    slots: &[u32],
    digests: &mut Digests,
) -> Result<(), QueueError> {
    let mut by_bucket: std::collections::BTreeMap<u16, Vec<u32>> =
        std::collections::BTreeMap::new();
    for &slot in slots {
        if !digests.holds(slot) {
            by_bucket.entry(digest_bucket(slot)).or_default().push(slot);
        }
    }
    if by_bucket.is_empty() {
        return Ok(());
    }
    for bucket_slots in by_bucket.values_mut() {
        bucket_slots.sort_unstable();
        bucket_slots.dedup();
    }
    let buckets: Vec<u16> = by_bucket.keys().copied().collect();
    for chunk in buckets.chunks(DIGEST_BATCH) {
        let blocks = fetch_digest_blocks(db, chunk).await?;
        for &bucket in chunk {
            let wanted = &by_bucket[&bucket];
            let Some(bytes) = blocks.get(&bucket) else {
                return Err(QueueError::Invariant(format!(
                    "no digest row for live state slot {}",
                    wanted[0]
                )));
            };
            for &slot in wanted {
                let Some(digest) = lookup_digest_in_block(bytes, slot) else {
                    return Err(QueueError::Invariant(format!(
                        "no digest row for live state slot {slot}"
                    )));
                };
                digests.insert(slot, digest);
            }
        }
    }
    Ok(())
}

/// Merge unflushed digests for `dirty_buckets` into `node_digest_blocks`
/// in chunks of [`DIGEST_BATCH`] touched buckets (at most 1,024 rows read
/// and 1,024 rows written regardless of how many fresh slots accumulated).
///
/// # Errors
/// `QueueError::Sql`/`QueueError::Invariant` on a failed read or write.
pub async fn write_digest_changes(
    db: &DurableDb,
    dirty_buckets: &[u16],
    mut entries: impl FnMut(u16) -> Vec<FreshDigest>,
) -> Result<(), QueueError> {
    if dirty_buckets.is_empty() {
        return Ok(());
    }
    for chunk in dirty_buckets.chunks(DIGEST_BATCH) {
        let existing = fetch_digest_blocks(db, chunk).await?;
        let mut upserts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(chunk.len());
        for &bucket in chunk {
            let updates = entries(bucket);
            if updates.is_empty() {
                continue;
            }
            let current = existing.get(&bucket).map_or(&[][..], Vec::as_slice);
            upserts.push((bucket, merge_digest_block(current, &updates)));
        }
        if upserts.is_empty() {
            continue;
        }
        let mut sql = String::from("INSERT INTO node_digest_blocks(bucket, entries) VALUES (?, ?)");
        for _ in 1..upserts.len() {
            sql.push_str(", (?, ?)");
        }
        sql.push_str(" ON CONFLICT(bucket) DO UPDATE SET entries = excluded.entries");
        let mut query = db.query(&sql);
        for (bucket, bytes) in upserts {
            query = query.bind(i64::from(bucket)).bind(DbValue::Blob(bytes));
        }
        query
            .execute()
            .await
            .map_err(|error| QueueError::Sql(format!("digest block write: {error}")))?;
    }
    Ok(())
}

/// Merge `fresh` state-slot digests into `node_digest_blocks` (a slot
/// named twice keeps its last digest). Used by fixture seeding and
/// tests; live merges buffer in `Graph::digest_overlay` until snapshot.
///
/// # Errors
/// `QueueError::Sql`/`QueueError::Invariant` on a failed statement.
pub async fn write_digests(db: &DurableDb, fresh: &[FreshDigest]) -> Result<(), QueueError> {
    if fresh.is_empty() {
        return Ok(());
    }
    let mut grouped: std::collections::BTreeMap<u16, std::collections::BTreeMap<u32, Digest>> =
        std::collections::BTreeMap::new();
    for &(slot, digest) in fresh {
        grouped
            .entry(digest_bucket(slot))
            .or_default()
            .insert(slot, digest);
    }
    let dirty_buckets: Vec<u16> = grouped.keys().copied().collect();
    write_digest_changes(db, &dirty_buckets, |bucket| {
        grouped
            .remove(&bucket)
            .map_or_else(Vec::new, |slots| slots.into_iter().collect())
    })
    .await
}

async fn fetch_published_blocks(
    db: &DurableDb,
    slice_col: i64,
    buckets: &[u8],
) -> Result<std::collections::HashMap<u8, Vec<u8>>, QueueError> {
    let sql = format!(
        "SELECT bucket, hex(entries) AS entries FROM published_buckets \
         WHERE slice = ? AND bucket IN ({})",
        placeholders(buckets.len())
    );
    let mut query = db.query(&sql).bind(slice_col);
    for &bucket in buckets {
        query = query.bind(i64::from(bucket));
    }
    let rows = query
        .fetch_all::<BucketRow>()
        .await
        .map_err(|error| QueueError::Sql(format!("published bucket read: {error}")))?;
    let mut blocks = std::collections::HashMap::with_capacity(rows.len());
    for row in rows {
        let bucket = decode_published_bucket_id(row.bucket)?;
        let bytes = decode_block_hex(&row.entries, PUBLISHED_RECORD_BYTES, "published_buckets")?;
        blocks.insert(bucket, bytes);
    }
    Ok(blocks)
}

/// Read what a graph operation named in `needs` from `published_buckets`,
/// which holds the masks as of the snapshot watermark. Every key lookup
/// reads at most 64 bucket rows per slice in batches of
/// [`PUBLISHED_BATCH`]; every full-slice listing reads at most 64 bucket
/// rows in pages of [`PUBLISHED_BATCH`]. A key without an entry is held
/// as mask 0.
///
/// # Errors
/// `QueueError::Sql` on a failed read, `QueueError::Invariant` on a
/// malformed bucket blob.
pub async fn read_published(db: &DurableDb, needs: &PublishedNeeds) -> Result<Fetched, QueueError> {
    let mut fetched = Fetched::default();
    let mut by_slice: std::collections::BTreeMap<i64, std::collections::BTreeMap<u8, Vec<IdKey>>> =
        std::collections::BTreeMap::new();
    for (key, slice) in needs.keys() {
        fetched.expect(key);
        if let Some(slice) = slice {
            by_slice
                .entry(slice_column(slice))
                .or_default()
                .entry(published_bucket(&key))
                .or_default()
                .push(key);
        }
    }
    for (slice_col, by_bucket) in by_slice {
        let buckets: Vec<u8> = by_bucket.keys().copied().collect();
        for chunk in buckets.chunks(PUBLISHED_BATCH) {
            let blocks = fetch_published_blocks(db, slice_col, chunk).await?;
            for (bucket, bytes) in blocks {
                if let Some(keys) = by_bucket.get(&bucket) {
                    for key in keys {
                        let mask = lookup_published_in_block(&bytes, key);
                        if mask != 0 {
                            fetched.set_mask(*key, mask);
                        }
                    }
                }
            }
        }
    }
    for slice in needs.slices() {
        let slice_col = slice_column(slice);
        let mut members = Vec::new();
        let mut after = -1i64;
        loop {
            let rows = db
                .query(
                    "SELECT bucket, hex(entries) AS entries FROM published_buckets \
                     WHERE slice = ? AND bucket > ? ORDER BY bucket LIMIT ?",
                )
                .bind(slice_col)
                .bind(after)
                .bind(i64::try_from(PUBLISHED_BATCH).expect("published batch fits i64"))
                .fetch_all::<BucketRow>()
                .await
                .map_err(|error| QueueError::Sql(format!("published members: {error}")))?;
            let done = rows.len() < PUBLISHED_BATCH;
            for row in rows {
                let bucket = decode_published_bucket_id(row.bucket)?;
                after = i64::from(bucket);
                let bytes =
                    decode_block_hex(&row.entries, PUBLISHED_RECORD_BYTES, "published_buckets")?;
                decode_published_block(&bytes, &mut members);
            }
            if done || after >= i64::from(PUBLISHED_BUCKETS - 1) {
                break;
            }
        }
        fetched.set_members(slice, members);
    }
    Ok(fetched)
}

/// Merge unflushed published changes for `dirty_slices` into
/// `published_buckets` in batches of [`PUBLISHED_BATCH`] buckets per
/// slice (at most 64 rows read and 64 rows written/deleted per slice).
/// Buckets that become empty are deleted cleanly.
///
/// # Errors
/// `QueueError::Sql`/`QueueError::Invariant` on a failed statement.
pub async fn write_published_changes(
    db: &DurableDb,
    dirty_slices: &[(SliceId, Vec<u8>)],
    mut entries: impl FnMut(SliceId, u8) -> Vec<(IdKey, u8)>,
) -> Result<(), QueueError> {
    for (slice, buckets) in dirty_slices {
        if buckets.is_empty() {
            continue;
        }
        let slice_col = slice_column(*slice);
        for chunk in buckets.chunks(PUBLISHED_BATCH) {
            let existing = fetch_published_blocks(db, slice_col, chunk).await?;
            let mut upserts: Vec<(u8, Vec<u8>)> = Vec::new();
            let mut deletes: Vec<u8> = Vec::new();
            for &bucket in chunk {
                let updates = entries(*slice, bucket);
                if updates.is_empty() {
                    continue;
                }
                let existed = existing.contains_key(&bucket);
                let current = existing.get(&bucket).map_or(&[][..], Vec::as_slice);
                let merged = merge_published_block(current, &updates);
                if merged.is_empty() {
                    if existed {
                        deletes.push(bucket);
                    }
                } else {
                    upserts.push((bucket, merged));
                }
            }
            if !upserts.is_empty() {
                let mut sql = String::from(
                    "INSERT INTO published_buckets(slice, bucket, entries) VALUES (?, ?, ?)",
                );
                for _ in 1..upserts.len() {
                    sql.push_str(", (?, ?, ?)");
                }
                sql.push_str(
                    " ON CONFLICT(slice, bucket) DO UPDATE SET entries = excluded.entries",
                );
                let mut query = db.query(&sql);
                for (bucket, bytes) in upserts {
                    query = query
                        .bind(slice_col)
                        .bind(i64::from(bucket))
                        .bind(DbValue::Blob(bytes));
                }
                query.execute().await.map_err(|error| {
                    QueueError::Sql(format!("published bucket upsert: {error}"))
                })?;
            }
            if !deletes.is_empty() {
                let sql = format!(
                    "DELETE FROM published_buckets WHERE slice = ? AND bucket IN ({})",
                    placeholders(deletes.len())
                );
                let mut query = db.query(&sql).bind(slice_col);
                for bucket in deletes {
                    query = query.bind(i64::from(bucket));
                }
                query.execute().await.map_err(|error| {
                    QueueError::Sql(format!("published bucket delete: {error}"))
                })?;
            }
        }
    }
    Ok(())
}

/// Merge published `rows` into `published_buckets` (a non-zero mask
/// upserts, a zero mask deletes, empty buckets are removed). Used by
/// fixture seeding and tests.
///
/// # Errors
/// `QueueError::Sql`/`QueueError::Invariant` on a failed statement.
pub async fn write_published(db: &DurableDb, rows: &[PublishedRow]) -> Result<(), QueueError> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut grouped: std::collections::BTreeMap<
        SliceId,
        std::collections::BTreeMap<u8, std::collections::BTreeMap<IdKey, u8>>,
    > = std::collections::BTreeMap::new();
    for &(slice, key, mask) in rows {
        grouped
            .entry(slice)
            .or_default()
            .entry(published_bucket(&key))
            .or_default()
            .insert(key, mask);
    }
    let dirty_slices: Vec<(SliceId, Vec<u8>)> = grouped
        .iter()
        .map(|(&slice, buckets)| (slice, buckets.keys().copied().collect()))
        .collect();
    write_published_changes(db, &dirty_slices, |slice, bucket| {
        grouped
            .get_mut(&slice)
            .and_then(|buckets| buckets.remove(&bucket))
            .map_or_else(Vec::new, |keys| keys.into_iter().collect())
    })
    .await
}

#[derive(skyzen::FromRow)]
struct SnapshotRow {
    chunk: i64,
    payload: String,
}

/// Read the snapshot: the watermark, then the chunks in batches of
/// [`STATEMENT_ROWS`] rows per statement — about 1 MiB of payload, the
/// most the JavaScript heap holds live for the read — each row
/// decoding into the graph as it is read, so the serialized image is
/// never held whole. Then the meter checkpoint's row. Returns the
/// rebuilt graph — its meter carries the checkpointed day totals and
/// covered `seq` — and the snapshot watermark the log tail starts
/// after.
async fn load(db: &DurableDb, budget: u64) -> Result<(Graph, i64), QueueError> {
    let (seq, epoch) = snapshot_state(db).await?;
    let (epoch_base, epoch_end) = epoch_bounds(epoch);
    let mut loader = SnapshotLoader::new(budget);
    let mut key = epoch_base - 1;
    let limit = i64::try_from(STATEMENT_ROWS).expect("statement rows fit i64");
    loop {
        let batch = db
            .query(
                "SELECT chunk, payload FROM snapshot_chunks \
                 WHERE chunk > ? AND chunk <= ? ORDER BY chunk LIMIT ?",
            )
            .bind(key)
            .bind(epoch_end)
            .bind(limit)
            .fetch_all::<SnapshotRow>()
            .await
            .map_err(|error| QueueError::Sql(format!("snapshot read: {error}")))?;
        let done = batch.len() < STATEMENT_ROWS;
        for row in batch {
            loader.apply(row.chunk - epoch_base, &row.payload)?;
            key = row.chunk;
        }
        if done {
            break;
        }
    }
    let mut graph = loader.finish()?;
    let row = db
        .query("SELECT day, rows_read, rows_written, seq FROM meter WHERE id = 0")
        .fetch_one::<MeterRow>()
        .await
        .map_err(|error| QueueError::Sql(format!("meter row: {error}")))?;
    graph.meter.day = row.day;
    graph.meter.rows_read = u64::try_from(row.rows_read)
        .map_err(|_| QueueError::Invariant("meter rows_read went negative".into()))?;
    graph.meter.rows_written = u64::try_from(row.rows_written)
        .map_err(|_| QueueError::Invariant("meter rows_written went negative".into()))?;
    graph.meter.seq = row.seq;
    // A checkpoint seq under the watermark means a snapshot committed
    // its drop without its checkpoint — rows between the two would
    // replay with their cost never stored. Corrupt store: fail.
    if graph.meter.seq < seq {
        return Err(QueueError::Invariant(format!(
            "meter checkpoint seq {} predates the snapshot watermark {seq}",
            graph.meter.seq
        )));
    }
    Ok((graph, seq))
}

/// Restore the graph a wake serves: [`load`] the snapshot, then replay
/// the log tail page by page through [`TailReplay`] — each page of
/// [`LOG_PAGE_ROWS`] rows is applied before the next is read, so the
/// decoded events of the whole tail are never held at once. One
/// `tracing` line after each half reports the graph's occupancy and the
/// Wasm linear memory (wasm32). Returns the graph and the tail rows
/// replayed.
///
/// # Errors
/// `QueueError::Sql`/`QueueError::Invariant` on a failed read or
/// corrupt row, `QueueError::GraphExceedsBudget` when the graph needs
/// more than `budget` resident bytes.
pub async fn restore(db: &DurableDb, budget: u64) -> Result<(Graph, u64), QueueError> {
    let (mut graph, seq) = load(db, budget).await?;
    graph.ensure_within(budget)?;
    graph.trace_occupancy("scheduler wake", "snapshot loaded", "observation");
    let mut replay = TailReplay::default();
    let mut after = seq;
    let mut rows = 0u64;
    loop {
        let page = log_page(db, after, LOG_PAGE_ROWS).await?;
        let done = page.len() < LOG_PAGE_ROWS as usize;
        if let Some(&(last, _)) = page.last() {
            after = last;
        }
        rows += u64::try_from(page.len()).expect("page length fits u64");
        replay.feed(db, &mut graph, page).await?;
        // A tail that grows the graph past the line stops the replay at
        // the page that crossed it, rather than at the isolate's limit.
        graph.ensure_within(budget)?;
        if done {
            break;
        }
    }
    replay.finish(db, &mut graph).await?;
    graph.ensure_within(budget)?;
    graph.backlog = super::backlog::load_tally(db).await?;
    graph.trace_occupancy("scheduler wake", "log tail replayed", "observation");
    Ok((graph, rows))
}

/// The wake sequence `ensure_graph` and the `wake` drive share —
/// [`restore`] the snapshot plus log tail within `budget` resident
/// bytes, then write the wake
/// checkpoint: the restored totals, plus the isolate's unsettled counts
/// (this operation's own reads among them), plus the checkpoint UPDATE
/// itself — before any non-storage await opens the input gate
/// (stow#931). Returns the rebuilt graph; `woken_at_ms` and `install`
/// are the caller's.
///
/// # Errors
/// `QueueError::Sql`/`QueueError::Invariant` on a failed read or
/// checkpoint write.
pub async fn wake(
    db: &DurableDb,
    cell: &GraphCell,
    budget: u64,
    now_ms: i64,
) -> Result<Graph, QueueError> {
    let (graph, _) = restore(db, budget).await?;
    checkpoint_meter(db, &graph.meter, cell, graph.meter.seq, now_ms).await?;
    Ok(graph)
}

/// A `Submit` whose parts are still arriving.
struct PendingSubmit {
    source: SubmissionSource,
    parts: u32,
    received: u32,
    at: i64,
    roots: Vec<u32>,
    nodes: Vec<SubmissionNode>,
}

/// The state a log-tail replay carries across rows: the `Submit`
/// whose parts span them. Feed it the tail page after page with
/// [`feed`](Self::feed), then [`finish`](Self::finish).
///
/// `published_buckets` holds the masks as of the snapshot watermark
/// the tail starts after, and the graph the changes the replayed rows
/// made so far. Before each event that consults a published mask — a
/// completed `Submit`, a slice report — the replay asks the graph what
/// the event will read, as it stands at that point, reads exactly that
/// from the table and applies the event with it: the same needs and
/// apply functions the live path ran.
#[derive(Default)]
pub struct TailReplay {
    pending: Option<PendingSubmit>,
}

impl TailReplay {
    /// Apply the next rows of the tail to the graph, each event at its
    /// own instant: `Submit` parts reassemble into one merge, a slice
    /// report reads its published rows first, and every other kind goes
    /// through [`Graph::apply`]. Each row re-counts as one written row
    /// plus its `RETURNING` read on its day's meter — only rows past
    /// the checkpoint's `seq`.
    ///
    /// # Errors
    /// `QueueError::Sql` on a failed published read,
    /// `QueueError::Invariant` on a row that does not replay.
    pub async fn feed(
        &mut self,
        db: &DurableDb,
        graph: &mut Graph,
        events: impl IntoIterator<Item = (i64, Logged)>,
    ) -> Result<(), QueueError> {
        for (seq, Logged { at, event, bytes }) in events {
            graph.meter.replayed(at, seq);
            graph.log_appended(bytes, seq);
            match event {
                SchedulerEvent::Submit {
                    source,
                    part,
                    parts,
                    roots,
                    nodes,
                } => {
                    let continues = self
                        .pending
                        .as_ref()
                        .is_some_and(|p| p.source == source && p.parts == parts);
                    if !continues {
                        self.complete(db, graph).await?;
                        self.pending = Some(PendingSubmit {
                            source,
                            parts,
                            received: 0,
                            at,
                            roots: Vec::new(),
                            nodes: Vec::new(),
                        });
                    }
                    let next = self.pending.as_mut().expect("pending submit just set");
                    if part == 0 {
                        next.roots = roots;
                    }
                    next.nodes.extend(nodes);
                    next.received += 1;
                    if part + 1 == parts {
                        self.complete(db, graph).await?;
                    }
                }
                other => {
                    self.complete(db, graph).await?;
                    let mut needs = PublishedNeeds::default();
                    graph.event_needs(&other, &mut needs);
                    let mut base = read_published(db, &needs).await?;
                    graph.apply_logged(&other, at, &mut base)?;
                }
            }
        }
        Ok(())
    }

    /// End the tail: a `Submit` still missing parts — a submit whose
    /// ack never left, appended but never completed — drops, consistent
    /// with it never having been acknowledged.
    ///
    /// # Errors
    /// As [`Self::feed`].
    pub async fn finish(mut self, db: &DurableDb, graph: &mut Graph) -> Result<(), QueueError> {
        self.complete(db, graph).await
    }

    /// Merge the pending submit when every part arrived; drop it
    /// otherwise.
    async fn complete(&mut self, db: &DurableDb, graph: &mut Graph) -> Result<(), QueueError> {
        let Some(p) = self.pending.take() else {
            return Ok(());
        };
        if p.received != p.parts {
            return Ok(());
        }
        let tree = SubmissionTree {
            source: p.source,
            roots: p.roots,
            nodes: p.nodes,
        };
        let validated = ValidatedSubmission::logged(&tree)?;
        let mut needs = PublishedNeeds::default();
        graph.merge_needs(&validated, &mut needs);
        let mut base = read_published(db, &needs).await?;
        graph.merge_validated(&validated, p.at, &mut base)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduler::fixture::claim_settings;
    use crate::scheduler::test_db;
    use stow_types::api::{
        DispatchBinding, DispatchClaim, MutationKind, PublishedSliceRow, RunnerFamily,
        SubmissionNode, SubmissionSource,
    };
    use stow_types::ci::{CiRunListing, CiRunStatus};
    use stow_types::identity::{
        CrateName, CrateVersion, DependencyIdentity, FeaturesJson, TargetTriple, WireRustcVersion,
    };
    use stow_types::public_cache::{
        ExplicitSpelling, UnitInvocation, UnitKind, UnitShape, UnitSide,
    };

    const TARGET: &str = "x86_64-unknown-linux-gnu";
    const RUSTC: &str = "1.85.0";
    const NOW_MS: i64 = 0;

    fn node(name: &str) -> SubmissionNode {
        let mut node = SubmissionNode {
            task_id: String::new(),
            crate_name: CrateName::parse(name).expect("crate"),
            version: CrateVersion::new(semver::Version::new(1, 0, 0)),
            features_json: FeaturesJson::from_sorted(Vec::new()).expect("features"),
            target: TargetTriple::parse(TARGET).expect("target"),
            rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
            host_side: false,
            explicit_spelling: ExplicitSpelling::KeysAsNative,
            preserve_lockfile: false,
            dependency_identity: DependencyIdentity::from_task_ids([name]).expect("dep identity"),
            deps: Vec::new(),
            downloads: 5,
            profile: stow_types::node_profile::NodeProfile::Dev,
        };
        node.task_id =
            stow_types::task_graph::canonical_task_id(&stow_types::task_graph::TaskIdFields {
                crate_name: name,
                version: "1.0.0",
                features_json: &node.features_json.raw(),
                target: TARGET,
                rustc_version: RUSTC,
                dependency_identity: node.dependency_identity.as_str(),
                host_side: false,
                profile: stow_types::node_profile::NodeProfile::Dev,
            });
        node
    }

    /// The canonical task id of the test node `name`.
    fn id(name: &str) -> String {
        node(name).task_id
    }

    /// a → b → c (a depends on b, b on c), nodes leaf-first.
    fn chain() -> SubmissionTree {
        let mut b = node("b");
        b.deps = vec![0];
        let mut a = node("a");
        a.deps = vec![1];
        SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![2],
            nodes: vec![node("c"), b, a],
        }
    }

    fn published_row(name: &str, kind: UnitKind) -> PublishedSliceRow {
        PublishedSliceRow {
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

    fn c_rows() -> Vec<PublishedSliceRow> {
        [UnitKind::Linked, UnitKind::Unlinked]
            .map(|kind| published_row("c", kind))
            .into()
    }

    async fn store() -> DurableDb {
        test_db::memory_db().await.expect("db")
    }

    async fn read_digests(db: &DurableDb, slots: &[u32]) -> Result<Digests, QueueError> {
        let mut digests = Digests::default();
        read_digests_into(db, slots, &mut digests).await?;
        Ok(digests)
    }

    #[tokio::test]
    async fn append_failure_does_not_construct_later_submission_parts() {
        let db = test_db::memory_db_raw().await.expect("uninitialized db");
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![0],
            nodes: vec![node("part"); SUBMIT_PART_NODES * 2 + 1],
        };
        let constructed = std::cell::Cell::new(0);
        let events = submission_events(&tree).inspect(|_| constructed.set(constructed.get() + 1));
        let error = append_events(&db, None, events, 0)
            .await
            .expect_err("missing event log");
        assert!(matches!(error, QueueError::Sql(_)));
        assert_eq!(constructed.get(), 1, "later parts were never requested");
    }

    #[test]
    fn empty_submission_keeps_one_decodable_event() {
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: Vec::new(),
            nodes: Vec::new(),
        };
        let events: Vec<_> = submission_events(&tree).collect();
        assert_eq!(events.len(), 1);
        let decoded = decode_event(&encode_event(&events[0]).expect("encode")).expect("decode");
        assert!(
            matches!(decoded, SchedulerEvent::Submit { part: 0, parts: 1, roots, nodes, .. }
            if roots.is_empty() && nodes.is_empty())
        );
    }

    /// Replay `events` as one tail, the way a wake's pages do.
    async fn apply_events(db: &DurableDb, graph: &mut Graph, events: &[(i64, Logged)]) {
        let mut replay = TailReplay::default();
        replay
            .feed(db, graph, events.iter().cloned())
            .await
            .expect("replay the tail");
        replay.finish(db, graph).await.expect("end the tail");
    }

    /// [`apply_events`] on the graph a cell holds.
    async fn replay_into(
        loaded: crate::scheduler::graph::LoadedGraph<'_>,
        db: &DurableDb,
        events: &[(i64, Logged)],
    ) {
        let mut graph = loaded.with(std::mem::take);
        apply_events(db, &mut graph, events).await;
        loaded.with(|slot| *slot = graph);
    }

    /// Append `events` and apply them — the store-and-graph pair a
    /// route's commit leaves.
    async fn commit_to(db: &DurableDb, graph: &mut Graph, events: &[SchedulerEvent], at: i64) {
        let appended = append_events(db, None, events, at).await.expect("append");
        apply_events(db, graph, &logged(events, at, appended)).await;
    }

    /// The tail a wake reads, as `apply_events` takes it — the batch's
    /// appended rows carry consecutive seqs ending at `appended.seq`.
    fn logged(events: &[SchedulerEvent], at: i64, appended: Appended) -> Vec<(i64, Logged)> {
        let count = i64::try_from(events.len()).expect("event count fits i64");
        events
            .iter()
            .enumerate()
            .map(|(k, event)| {
                (
                    appended.seq - count + i64::try_from(k).expect("event index fits i64") + 1,
                    Logged {
                        at,
                        bytes: 0,
                        event: event.clone(),
                    },
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn snapshot_round_trip_replays_the_graph() {
        let db = store().await;
        let mut graph = Graph::default();
        graph.merge(&chain(), 0).expect("merge");
        let claims = graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim c");
        let generation = claims[0].generation;
        graph.bind(&id("c"), generation, 700, 1_000);
        graph.run_finished(
            &id("c"),
            crate::scheduler::graph::RunCompletion {
                run_id: 700,
                success: true,
                cancelled: false,
                source_failure: None,
                error: None,
                generation: None,
            },
            10_000,
        );
        graph.apply_slice_report(TARGET, RUSTC, None, 1, &c_rows(), &[]);

        // The log records the wave; the snapshot then drops it.
        let events = vec![
            SchedulerEvent::Claims {
                claims: vec![DispatchClaim {
                    task_id: id("c"),
                    generation: 1,
                    attempt: 1,
                }],
            },
            SchedulerEvent::Bindings {
                bindings: vec![DispatchBinding {
                    task_id: id("c"),
                    generation: 1,
                    run_id: "700".into(),
                }],
            },
            SchedulerEvent::RunFinished {
                source_failure: None,
                run_id: "700".into(),
                task_id: id("c"),
                success: true,
                cancelled: false,
                error: None,
                generation: None,
            },
        ];
        append_events(&db, None, &events, 0).await.expect("append");
        let covered = write_snapshot(&db, &mut graph, &GraphCell::default(), NOW_MS)
            .await
            .expect("snapshot");
        assert!(covered > 0);
        assert_eq!(
            log_page(&db, covered, LOG_PAGE_ROWS)
                .await
                .expect("tail")
                .len(),
            0
        );

        // Forced eviction: reload from the store only.
        let (mut restored, replayed) = restore(&db, u64::MAX).await.expect("load");
        assert_eq!(replayed, 0, "snapshot covered the whole log");
        restored.adopt_test_store(&graph);
        assert_eq!(restored.status(), graph.status());
        let claimed = restored
            .claim(&claim_settings(45, 16), 20_000, u32::MAX)
            .expect("claim b");
        assert_eq!(claimed[0].task_id, id("b"));
    }

    /// A wake after any mixture of incremental snapshots — each
    /// rewriting only the spans its wave dirtied — reassembles the
    /// live graph exactly (stow#902).
    #[tokio::test]
    async fn a_wake_after_mixed_incremental_snapshots_equals_the_live_graph() {
        let db = store().await;
        let mut graph = Graph::default();
        // Wave 1: the merge and a claim — the first snapshot is the
        // store's full write.
        commit_to(
            &db,
            &mut graph,
            &[
                SchedulerEvent::Mutate {
                    op: MutationKind::Retry,
                    task_ids: vec![id("a")],
                },
                SchedulerEvent::Demand {
                    batch_id: "wave-1".into(),
                    input_hash: "hash-1".into(),
                    entries: vec![stow_types::api::DemandEntry {
                        task_id: id("b"),
                        delta: 3,
                    }],
                },
            ],
            0,
        )
        .await;
        graph.merge(&chain(), 0).expect("merge");
        let covered = write_snapshot(&db, &mut graph, &GraphCell::default(), NOW_MS)
            .await
            .expect("snapshot 1");
        // Wave 2: claim, bind, finish and publish c — node and
        // published spans rewrite on top of the first write's rows.
        let claims = graph
            .claim(&claim_settings(45, 16), 1_000, u32::MAX)
            .expect("claim");
        let generation = claims[0].generation;
        commit_to(
            &db,
            &mut graph,
            &[
                SchedulerEvent::Claims {
                    claims: vec![DispatchClaim {
                        task_id: claims[0].task_id.clone(),
                        generation,
                        attempt: 1,
                    }],
                },
                SchedulerEvent::Bindings {
                    bindings: vec![DispatchBinding {
                        task_id: claims[0].task_id.clone(),
                        generation,
                        run_id: "700".into(),
                    }],
                },
                SchedulerEvent::RunFinished {
                    source_failure: None,
                    run_id: "700".into(),
                    task_id: claims[0].task_id.clone(),
                    success: true,
                    cancelled: false,
                    error: None,
                    generation: None,
                },
            ],
            2_000,
        )
        .await;
        graph.apply_slice_report(TARGET, RUSTC, None, 1, &c_rows(), &[]);
        let covered2 = write_snapshot(&db, &mut graph, &GraphCell::default(), NOW_MS)
            .await
            .expect("snapshot 2");
        assert!(covered2 > covered);
        // Wave 3: a cancellation and a fresh demand — a third
        // incremental write over both earlier chunk sets.
        commit_to(
            &db,
            &mut graph,
            &[SchedulerEvent::Mutate {
                op: MutationKind::Cancel,
                task_ids: vec![id("a")],
            }],
            3_000,
        )
        .await;
        let covered3 = write_snapshot(&db, &mut graph, &GraphCell::default(), NOW_MS)
            .await
            .expect("snapshot 3");
        assert!(covered3 > covered2);

        // The wake reads every chunk set and replays nothing.
        let (mut restored, replayed) = restore(&db, u64::MAX).await.expect("load");
        assert_eq!(replayed, 0);
        restored.adopt_test_store(&graph);
        assert_eq!(restored.status(), graph.status());
        assert_eq!(restored.sizes(), graph.sizes());
        let claimed = restored
            .claim(&claim_settings(45, 16), 20_000, u32::MAX)
            .expect("claim b");
        assert_eq!(claimed[0].task_id, id("b"));
    }

    /// A digest write upserts exactly its slots, a later write of a slot
    /// replaces the earlier row, a read returns exactly the slots asked
    /// for, and a slot with no row refuses.
    #[tokio::test]
    async fn digest_rows_upsert_per_slot_and_a_missing_row_refuses() {
        let db = test_db::memory_db().await.expect("db");
        let digest = |byte: u8| [byte; 32];
        // A batch that names slot 7 twice keeps its last digest, and a
        // slot far from the others costs no neighbours.
        write_digests(&db, &[(7, digest(1)), (70_000, digest(2)), (7, digest(3))])
            .await
            .expect("write");
        let read = read_digests(&db, &[70_000, 7, 7]).await.expect("read");
        assert_eq!(read.digest_for_test(7), Some(digest(3)));
        assert_eq!(read.digest_for_test(70_000), Some(digest(2)));
        // Reuse overwrites.
        write_digests(&db, &[(7, digest(9))])
            .await
            .expect("rewrite");
        let read = read_digests(&db, &[7]).await.expect("reread");
        assert_eq!(read.digest_for_test(7), Some(digest(9)));
        // A batch spanning all 1,024 buckets with many slots per bucket still lands every slot.
        let many: Vec<FreshDigest> = (0..8_197u32).map(|slot| (100 + slot, digest(4))).collect();
        write_digests(&db, &many).await.expect("many");
        let slots: Vec<u32> = many.iter().map(|&(slot, _)| slot).collect();
        let read = read_digests(&db, &slots).await.expect("many read");
        assert!(
            slots
                .iter()
                .all(|&slot| read.digest_for_test(slot) == Some(digest(4)))
        );
        // No row: a corrupt store.
        let error = read_digests(&db, &[7, 8])
            .await
            .expect_err("slot 8 has no row");
        assert!(
            matches!(&error, QueueError::Invariant(message) if message.contains("slot 8")),
            "{error:?}"
        );
    }

    /// `snapshot write`'s rows scale with the events since the last
    /// snapshot, never with the stored graph (stow#902): the same
    /// event wave over a 4×-larger fixture writes the same rows.
    #[tokio::test]
    async fn a_snapshot_writes_rows_proportional_to_the_events_not_the_graph() {
        let mut counts = Vec::new();
        for queue_rows in [1_000u32, 4_000] {
            let shape = stow_types::fixture::FixtureShape { queue_rows };
            let (db, log) = test_db::counting_memory_db().await.expect("db");
            let mut graph = crate::scheduler::fixture::build(
                shape,
                &claim_settings(45, 16),
                crate::scheduler::drives::HOST_NOW_MS,
                crate::scheduler::fixture::InMemory::default(),
            )
            .await
            .expect("build");
            write_snapshot(&db, &mut graph, &GraphCell::default(), NOW_MS)
                .await
                .expect("seed snapshot");
            log.lock().expect("log").clear();
            // The same wave: 32 demand batches against the same node
            // ids plus one slice report publishing into the live
            // map — the dirty set is identical at both sizes, so the
            // published-bucket rewrites are measured too.
            let (added, retired) = crate::scheduler::fixture::delta_slice_report(shape);
            let mut events: Vec<SchedulerEvent> = (0..32)
                .map(|k| SchedulerEvent::Demand {
                    batch_id: format!("b{k}"),
                    input_hash: format!("h{k}"),
                    entries: vec![stow_types::api::DemandEntry {
                        task_id: stow_types::fixture::fixture_task_id(u64::from(
                            stow_types::fixture::FixtureShape::HUMAN_LANE_ROWS + 1 + k,
                        )),
                        delta: 1,
                    }],
                })
                .collect();
            let live = graph
                .slice_generation(stow_types::api::CI_TARGET_TRIPLES[0], "1.85.0")
                .expect("the fixture reports its delta slice");
            events.push(SchedulerEvent::SliceReport {
                target: TargetTriple::parse(stow_types::api::CI_TARGET_TRIPLES[0]).expect("target"),
                rustc_version: WireRustcVersion::parse("1.85.0").expect("rustc"),
                base_generation: Some(live),
                generation: live + 1,
                part: 0,
                parts: 1,
                added,
                retired,
            });
            for event in &events {
                append_events(&db, None, std::slice::from_ref(event), 0)
                    .await
                    .expect("append");
            }
            apply_events(
                &db,
                &mut graph,
                &logged(
                    &events,
                    0,
                    Appended {
                        seq: i64::try_from(events.len()).expect("event count fits i64"),
                        bytes: 0,
                    },
                ),
            )
            .await;
            write_snapshot(&db, &mut graph, &GraphCell::default(), NOW_MS)
                .await
                .expect("snapshot");
            counts.push(
                log.lock()
                    .expect("log")
                    .iter()
                    .filter(|s| s.sql.contains("INSERT INTO snapshot_chunks"))
                    .count(),
            );
            // With no new events the rewrite is the meta row alone.
            log.lock().expect("log").clear();
            write_snapshot(&db, &mut graph, &GraphCell::default(), NOW_MS)
                .await
                .expect("idle snapshot");
            let idle = log
                .lock()
                .expect("log")
                .iter()
                .filter(|s| s.sql.contains("INSERT INTO snapshot_chunks"))
                .count();
            assert_eq!(idle, 1, "only the meta row rides an idle snapshot");
        }
        assert!(
            counts[0].abs_diff(counts[1]) <= 2,
            "the same 32 events rewrite {counts:?} spans at 4x the graph"
        );
        assert!(
            counts[0] > 1 && counts[1] <= 64,
            "{counts:?} chunk rows ride 33 events, not the graph"
        );
    }

    #[tokio::test]
    async fn claim_without_binding_reconciles_after_eviction() {
        let db = store().await;
        let mut graph = Graph::default();
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![0],
            nodes: vec![node("solo")],
        };
        let events: Vec<_> = submission_events(&tree).collect();
        append_events(&db, None, &events, 0).await.expect("submit");
        apply_events(
            &db,
            &mut graph,
            &logged(
                &events,
                0,
                Appended {
                    seq: i64::try_from(events.len()).expect("event count fits i64"),
                    bytes: 0,
                },
            ),
        )
        .await;
        let claims = graph
            .claim(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim");
        let generation = claims[0].generation;
        // The pass appends ONE row for the claims before posting —
        // then the isolate is evicted before the bindings land.
        append_events(
            &db,
            None,
            &[SchedulerEvent::Claims {
                claims: vec![DispatchClaim {
                    task_id: id("solo"),
                    generation,
                    attempt: 1,
                }],
            }],
            100,
        )
        .await
        .expect("claims row");

        let (mut restored, _) = restore(&db, u64::MAX).await.expect("wake");
        // The claim replays as dispatched-unbound — no dispatch is lost
        // and nothing re-dispatches.
        assert_eq!(restored.status().dispatched, 1);
        // The post-wake status reconcile binds by run title, and a
        // run listed `in_progress` moves the claim to `running`
        // (stow#940).
        restored.reconcile_runs(
            &[CiRunListing {
                workflow_run_id: 4242,
                title: format!("{RUSTC}-{}", id("solo")),
                family: Some(RunnerFamily::Linux),
                status: CiRunStatus::InProgress,
            }],
            200,
        );
        assert_eq!(restored.status().running, 1);
        let outcome = restored.run_finished(
            &id("solo"),
            crate::scheduler::graph::RunCompletion {
                run_id: 4242,
                success: true,
                cancelled: false,
                source_failure: None,
                error: None,
                generation: None,
            },
            300,
        );
        assert_eq!(outcome, super::super::graph::FinishOutcome::Applied);
        assert_eq!(restored.status().completed, 1);
    }

    /// The polyval shape of stow#1470 as a tree an older submit path
    /// accepted — polyval over libc 0.2.191 with two feature sets on
    /// the target side, `aes` over polyval, nodes leaf-first — and the
    /// slice report publishing both libc sets.
    fn disagreeing_tree() -> (SubmissionTree, SchedulerEvent) {
        let canonical = |mut node: SubmissionNode| {
            node.task_id =
                stow_types::task_graph::canonical_task_id(&stow_types::task_graph::TaskIdFields {
                    crate_name: node.crate_name.as_str(),
                    version: &node.version.to_string(),
                    features_json: &node.features_json.raw(),
                    target: TARGET,
                    rustc_version: RUSTC,
                    dependency_identity: node.dependency_identity.as_str(),
                    host_side: node.host_side,
                    profile: node.profile,
                });
            node
        };
        let libc_sets: [&[&str]; 2] = [&["default", "extra_traits", "std"], &["default", "std"]];
        let features = |set: &[&str]| {
            FeaturesJson::from_sorted(set.iter().map(|&feature| feature.to_owned()).collect())
                .expect("features")
        };
        let libc_version = CrateVersion::new(semver::Version::new(0, 2, 191));
        let libc = |set: &[&str]| {
            canonical(SubmissionNode {
                version: libc_version.clone(),
                features_json: features(set),
                ..node("libc")
            })
        };
        let polyval = canonical(SubmissionNode {
            deps: vec![0, 1],
            ..node("polyval")
        });
        let aes = canonical(SubmissionNode {
            deps: vec![2],
            ..node("aes")
        });
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![3],
            nodes: vec![libc(libc_sets[0]), libc(libc_sets[1]), polyval, aes],
        };
        let rows = libc_sets
            .iter()
            .flat_map(|set| {
                [UnitKind::Linked, UnitKind::Unlinked].map(|kind| PublishedSliceRow {
                    crate_name: CrateName::parse("libc").expect("crate"),
                    version: libc_version.clone(),
                    features_json: features(set),
                    unit_shape: UnitShape {
                        side: UnitSide::Target,
                        invocation: UnitInvocation::Native,
                        kind,
                    },
                    dependency_identity: DependencyIdentity::from_task_ids(["libc"])
                        .expect("dep identity"),
                    node_profile: stow_types::node_profile::NodeProfile::Dev,
                })
            })
            .collect();
        let report = SchedulerEvent::SliceReport {
            target: TargetTriple::parse(TARGET).expect("target"),
            rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
            base_generation: None,
            generation: 1,
            part: 0,
            parts: 1,
            added: rows,
            retired: Vec::new(),
        };
        (tree, report)
    }

    /// stow#1481: a `Submit` row logged before the submit path checked
    /// closure agreement replays as accepted; the claim pass refuses the
    /// task whose closure holds libc 0.2.191 twice on the target side
    /// instead of dispatching it, its dependent blocks as a failed
    /// build's does, no attempt outcome reaches the breaker, and the
    /// refusal replays from the log and survives the snapshot.
    #[tokio::test]
    async fn a_logged_disagreeing_closure_is_refused_at_claim() {
        let (tree, report) = disagreeing_tree();
        let (polyval_id, aes_id) = (tree.nodes[2].task_id.clone(), tree.nodes[3].task_id.clone());
        assert!(
            ValidatedSubmission::new(&tree).is_err(),
            "the submit path refuses the tree today"
        );
        let db = store().await;
        let mut graph = Graph::default();
        // Both libc sets are published, so polyval is ready on arrival.
        commit_to(&db, &mut graph, &[report], 0).await;
        let submit: Vec<_> = submission_events(&tree).collect();
        commit_to(&db, &mut graph, &submit, 0).await;
        assert_eq!(graph.status().pending, 2, "polyval and aes wait");

        let pass = graph
            .claim_nodes(&claim_settings(45, 16), 0, u32::MAX)
            .expect("claim");
        let minted = graph
            .claimed(&pass, &mut graph.test_digest_source())
            .expect("mint");
        assert!(minted.claims.is_empty(), "nothing reaches CI");
        let [refusal] = minted.refusals.as_slice() else {
            panic!("one refusal: {:?}", minted.refusals);
        };
        assert_eq!(refusal.task_id, polyval_id);
        assert_eq!(
            refusal.error,
            format!(
                "dependency closure holds libc 0.2.191 with two feature sets on the target side for {TARGET}"
            )
        );
        append_events(
            &db,
            None,
            &[SchedulerEvent::ClosuresRefused {
                refusals: minted.refusals.clone(),
            }],
            100,
        )
        .await
        .expect("refusal row");

        let (replayed, _) = restore(&db, u64::MAX).await.expect("wake");
        let covered = write_snapshot(&db, &mut graph, &GraphCell::default(), NOW_MS)
            .await
            .expect("snapshot");
        assert!(covered > 0);
        let (mut reloaded, _) = restore(&db, u64::MAX)
            .await
            .expect("wake from the snapshot");
        // A snapshot load replays no `Submit`; the listing mints ids
        // from the digests the live merge kept.
        reloaded.adopt_test_store(&graph);
        let settings = crate::freeze::FreezeSettings {
            min_outcomes: 1,
            ..Default::default()
        };
        for (label, mut state) in [
            ("live", graph),
            ("replayed", replayed),
            ("reloaded", reloaded),
        ] {
            let status = state.status();
            assert_eq!(
                (status.failed, status.pending, status.blocked),
                (1, 1, 1),
                "{label}: polyval failed, aes blocked behind it"
            );
            let failed = state
                .list(
                    &stow_types::api::QueueSelector {
                        status: Some(stow_types::api::QueueTaskStatus::Failed),
                        ..Default::default()
                    },
                    200,
                )
                .expect("failed listing");
            assert_eq!(failed.len(), 1, "{label}");
            assert_eq!(failed[0].task_id, polyval_id, "{label}");
            assert_eq!(failed[0].error, refusal.error, "{label}");
            assert!(
                state.attempt_outcomes.is_empty(),
                "{label}: no run, no outcome"
            );
            assert!(
                crate::scheduler::queue::evaluate_freeze_trip(&state, &settings, 200)
                    .expect("evaluate")
                    .is_none(),
                "{label}"
            );
            assert!(
                state
                    .claim_nodes(&claim_settings(45, 16), 200, u32::MAX)
                    .expect("claim")
                    .is_empty(),
                "{label}: neither task is claimable"
            );
            assert!(state.has_task(&aes_id));
        }
    }

    #[tokio::test]
    async fn parked_completion_applies_on_replayed_binding() {
        let db = store().await;
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![0],
            nodes: vec![node("solo")],
        };
        append_events(&db, None, submission_events(&tree), 0)
            .await
            .expect("submit");
        // completed arrives before its binding in the log — parked on
        // replay, applied when the binding lands.
        let events = vec![
            SchedulerEvent::Claims {
                claims: vec![DispatchClaim {
                    task_id: id("solo"),
                    generation: 7,
                    attempt: 1,
                }],
            },
            SchedulerEvent::RunFinished {
                source_failure: None,
                run_id: "909".into(),
                task_id: id("solo"),
                success: true,
                cancelled: false,
                error: None,
                generation: None,
            },
            SchedulerEvent::Bindings {
                bindings: vec![DispatchBinding {
                    task_id: id("solo"),
                    generation: 7,
                    run_id: "909".into(),
                }],
            },
        ];
        append_events(&db, None, &events, 0)
            .await
            .expect("deliveries");
        let (restored, _) = restore(&db, u64::MAX).await.expect("wake");
        assert_eq!(restored.status().completed, 1);
    }

    #[tokio::test]
    async fn parked_completion_survives_snapshot_before_binding() {
        use crate::scheduler::graph::{FinishOutcome, RunCompletion};

        for success in [true, false] {
            let db = store().await;
            let mut graph = Graph::default();
            let tree = SubmissionTree {
                source: SubmissionSource::CacheMiss,
                roots: vec![0],
                nodes: vec![node("solo")],
            };
            let events: Vec<_> = submission_events(&tree).collect();
            commit_to(&db, &mut graph, &events, 0).await;
            let claims = graph
                .claim(&claim_settings(45, 16), 0, u32::MAX)
                .expect("claim");
            let generation = claims[0].generation;
            append_events(
                &db,
                None,
                &[SchedulerEvent::Claims {
                    claims: vec![DispatchClaim {
                        task_id: id("solo"),
                        generation,
                        attempt: 1,
                    }],
                }],
                1,
            )
            .await
            .expect("claims");
            let proof = (!success).then_some(stow_types::api::SourceFailureVerification {
                run_id: 909,
                run_attempt: 1,
                job_id: 910,
            });
            let error = (!success).then(|| "verified source failure".to_owned());
            let completion = SchedulerEvent::RunFinished {
                source_failure: proof.clone(),
                run_id: "909".into(),
                task_id: id("solo"),
                success,
                cancelled: false,
                error: error.clone(),
                generation: None,
            };
            append_events(&db, None, &[completion], 2)
                .await
                .expect("completion");
            assert_eq!(
                graph.run_finished(
                    &id("solo"),
                    RunCompletion {
                        run_id: 909,
                        success,
                        cancelled: false,
                        source_failure: proof,
                        error,
                        generation: None,
                    },
                    2,
                ),
                FinishOutcome::Parked,
            );
            write_snapshot(&db, &mut graph, &GraphCell::default(), 3)
                .await
                .expect("snapshot with parked completion");
            drop(graph);
            let (mut restored, replayed) = restore(&db, u64::MAX).await.expect("wake");
            assert_eq!(replayed, 0, "completion is in the snapshot");
            assert!(restored.bind(&id("solo"), generation, 909, 4));
            assert_eq!(restored.status().completed, u32::from(success));
            assert_eq!(restored.status().failed, u32::from(!success));
        }
    }

    /// A submit whose tail was cut mid-parts never reached its ack, so a
    /// wake drops it rather than merging a truncated tree.
    #[tokio::test]
    async fn a_truncated_submit_drops_on_replay() {
        let db = store().await;
        let nodes: Vec<SubmissionNode> = (0..=SUBMIT_PART_NODES)
            .map(|k| node(&format!("n{k}")))
            .collect();
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![0],
            nodes,
        };
        let events: Vec<_> = submission_events(&tree).collect();
        assert_eq!(events.len(), 2);
        // Only the first part landed before the eviction.
        append_events(&db, None, &events[..1], 0)
            .await
            .expect("part 0");
        let (restored, _) = restore(&db, u64::MAX).await.expect("wake");
        assert_eq!(restored.sizes().0, 0, "the unacknowledged submit dropped");
    }

    /// A tail longer than a page replays page by page: a submit whose
    /// parts straddle the page boundary still merges once, and the
    /// truncated submit at the end of the last page still drops.
    #[tokio::test]
    async fn a_submit_spanning_pages_merges_and_a_truncated_one_drops() {
        let db = store().await;
        let tree = |prefix: &str| SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![0],
            nodes: (0..=SUBMIT_PART_NODES)
                .map(|k| node(&format!("{prefix}{k}")))
                .collect(),
        };
        let filler = SchedulerEvent::Mutate {
            op: MutationKind::Cancel,
            task_ids: Vec::new(),
        };
        // Part 0 is row 64 — the last of the first page — and part 1
        // the first of the second.
        let leading = vec![filler; LOG_PAGE_ROWS as usize - 1];
        append_events(&db, None, &leading, 0)
            .await
            .expect("fillers");
        let kept: Vec<_> = submission_events(&tree("kept")).collect();
        assert_eq!(kept.len(), 2);
        append_events(&db, None, &kept, 0).await.expect("kept");
        let dropped: Vec<_> = submission_events(&tree("dropped")).collect();
        append_events(&db, None, &dropped[..1], 0)
            .await
            .expect("part 0 of the truncated submit");
        let (restored, replayed) = restore(&db, u64::MAX).await.expect("wake");
        assert_eq!(replayed, u64::from(LOG_PAGE_ROWS) + 2);
        assert_eq!(
            restored.sizes().0,
            u64::try_from(SUBMIT_PART_NODES + 1).expect("node count fits u64")
        );
    }

    #[tokio::test]
    async fn the_meter_counts_appends_and_replays() {
        let db = store().await;
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![0],
            nodes: vec![node("one"), node("two")],
        };
        let last = append_events(&db, None, submission_events(&tree), 5_000)
            .await
            .expect("submit");
        assert_eq!(last.seq, 1, "one Submit part, one appended row");
        let events = vec![
            SchedulerEvent::Mutate {
                op: MutationKind::Retry,
                task_ids: vec![id("one")],
            },
            SchedulerEvent::Mutate {
                op: MutationKind::Cancel,
                task_ids: vec![id("two")],
            },
        ];
        let last = append_events(&db, None, &events, 5_000)
            .await
            .expect("mutations");
        assert_eq!(last.seq, 3);

        // A wake re-counts what it replays: each appended row bills
        // one written row plus its `RETURNING` read (stow#931).
        let (restored, replayed) = restore(&db, u64::MAX).await.expect("load");
        assert_eq!(replayed, 3);
        assert_eq!(restored.meter.rows_written, 3);
        assert_eq!(restored.meter.rows_read, 3);
        assert_eq!(restored.meter.seq, 3);
    }

    /// An append right after a snapshot emptied the log is replayed: the
    /// next `seq` must stay above the watermark.
    #[tokio::test]
    async fn an_append_after_a_snapshot_is_in_the_next_tail() {
        let db = store().await;
        let mut graph = Graph::default();
        append_events(
            &db,
            None,
            &[SchedulerEvent::Mutate {
                op: MutationKind::Retry,
                task_ids: Vec::new(),
            }],
            0,
        )
        .await
        .expect("append");
        let covered = write_snapshot(&db, &mut graph, &GraphCell::default(), NOW_MS)
            .await
            .expect("snapshot");
        let appended = append_events(
            &db,
            None,
            &[SchedulerEvent::Mutate {
                op: MutationKind::Cancel,
                task_ids: Vec::new(),
            }],
            1,
        )
        .await
        .expect("append");
        assert!(appended.seq > covered);
        let (_, replayed) = restore(&db, u64::MAX).await.expect("load");
        assert_eq!(replayed, 1);
    }

    /// The stored row after a fresh checkpoint must equal every row the
    /// store billed from `base` on — the reset/schema statements before
    /// it are the operator bound `reset`'s doc comment states, never a
    /// metered operation. Each operation here is a fresh `Meter::wrap`
    /// bound to the isolate's cell, the shape production's guard
    /// installs.
    /// The audit SELECTs a test issues to read the stored row bill real
    /// reads on the counting backend, but they are harness
    /// observation, not a metered operation — the marker keeps them
    /// out of [`billed`]'s sum.
    const AUDIT: &str = " /* audit */";

    /// Rows the store billed since `base`, excluding the audit reads.
    fn billed(log: &std::sync::Mutex<Vec<test_db::LoggedStatement>>, base: usize) -> (u64, u64) {
        let log = log.lock().expect("log");
        (
            log[base..]
                .iter()
                .filter(|s| !s.sql.contains(AUDIT))
                .map(|s| s.rows_read)
                .sum(),
            log[base..]
                .iter()
                .filter(|s| !s.sql.contains(AUDIT))
                .map(|s| s.rows_written)
                .sum(),
        )
    }

    /// The stored meter row, read through an audit-marked SELECT.
    async fn audit_meter(db: &DurableDb) -> MeterRow {
        db.query("SELECT day, rows_read, rows_written, seq FROM meter WHERE id = 0 /* audit */")
            .fetch_one::<MeterRow>()
            .await
            .expect("meter row")
    }

    /// The stored row equals every row the store billed since `base`,
    /// minus `lost_reads` — the settled non-append reads a restart
    /// provably drops, the one gap the appends-only rule leaves.
    async fn stored_equals_billed(
        db: &DurableDb,
        log: &std::sync::Mutex<Vec<test_db::LoggedStatement>>,
        base: usize,
        lost_reads: u64,
    ) {
        let (read, written) = billed(log, base);
        let row = audit_meter(db).await;
        assert_eq!(
            u64::try_from(row.rows_read).expect("read"),
            read - lost_reads
        );
        assert_eq!(u64::try_from(row.rows_written).expect("written"), written);
    }

    /// An alert sink that swallows the trip's transition email — the
    /// freeze evaluation needs one and the counts do not depend on it.
    struct Sink;

    impl crate::freeze::AlertSink for Sink {
        fn opened(
            &self,
            _draft: &crate::freeze::AlertDraft,
        ) -> impl std::future::Future<Output = stow_types::api::ChannelOutcome> + Send {
            core::future::ready(stow_types::api::ChannelOutcome::Sent { message_id: None })
        }
        fn updated(
            &self,
            _draft: &crate::freeze::AlertDraft,
        ) -> impl std::future::Future<Output = stow_types::api::ChannelOutcome> + Send {
            core::future::ready(stow_types::api::ChannelOutcome::Sent { message_id: None })
        }
        fn resolved(
            &self,
            _draft: &crate::freeze::AlertDraft,
        ) -> impl std::future::Future<Output = stow_types::api::ChannelOutcome> + Send {
            core::future::ready(stow_types::api::ChannelOutcome::Sent { message_id: None })
        }
    }

    /// A restart: drop the isolate's cell, wake a fresh one through a
    /// metered wrap bound to it — the same [`wake`] sequence
    /// `ensure_graph` runs — stamp `woken_at_ms`, install and settle,
    /// the way `settle_meter` ends the waking request.
    async fn restart(db: &DurableDb, now_ms: i64) -> GraphCell {
        use crate::scheduler::meter::Meter;
        let cell = GraphCell::default();
        let (metered, meter) = Meter::wrap(db.clone(), &cell);
        let mut graph = wake(&metered, &cell, u64::MAX, now_ms).await.expect("wake");
        graph.woken_at_ms = now_ms;
        let loaded = cell.install(graph);
        meter.settle(loaded, now_ms);
        cell
    }

    /// stow#931 §5.7: every row the store bills lands in the stored
    /// meter row exactly once — appends, reads, snapshots, wakes, and
    /// the real freeze path — through restarts and interleaved
    /// operations. `stored_equals_billed` runs after EVERY checkpoint
    /// so a checkpoint that drops its operation's counts fails where it
    /// lands, not at the end.
    #[tokio::test]
    async fn the_meter_row_accounts_every_billed_row_once() {
        use crate::scheduler::meter::Meter;

        let (db, log) = test_db::counting_memory_db().await.expect("db");
        let base = log.lock().expect("log").len();
        let cell = GraphCell::default();
        let loaded = cell.install(Graph::default());
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![0],
            nodes: vec![node("one"), node("two")],
        };
        let retry = [SchedulerEvent::Mutate {
            op: MutationKind::Retry,
            task_ids: vec![id("one")],
        }];

        // A request: its appends and read settle like the guard's.
        let (metered, meter) = Meter::wrap(db.clone(), &cell);
        let events: Vec<_> = submission_events(&tree).collect();
        let appended = append_events(&metered, None, &events, NOW_MS)
            .await
            .expect("submit");
        loaded.with(|graph| graph.log_appended(appended.bytes, appended.seq));
        replay_into(loaded, &metered, &logged(&events, NOW_MS, appended)).await;
        log_page(&metered, 0, u32::MAX).await.expect("tail read");
        meter.settle(loaded, NOW_MS);

        // The snapshot turn appends before snapshotting: the
        // checkpoint covers its own appends plus every snapshot
        // statement (§5.2 instances 1–2).
        let (metered, _meter) = Meter::wrap(db.clone(), &cell);
        let appended = append_events(&metered, None, &retry, NOW_MS)
            .await
            .expect("snapshot turn append");
        loaded.with(|graph| graph.log_appended(appended.bytes, appended.seq));
        crate::scheduler::routes::snapshot(loaded, &metered, NOW_MS)
            .await
            .expect("snapshot");
        stored_equals_billed(&db, &log, base, 0).await;

        // An operation that never settles: its append's seq lifts,
        // its cost stays in the cell's unsettled counts, and a later
        // wake must not re-count the row.
        let (metered, _dead) = Meter::wrap(db.clone(), &cell);
        let more = vec![
            SchedulerEvent::Mutate {
                op: MutationKind::Retry,
                task_ids: vec![id("two")],
            },
            SchedulerEvent::Mutate {
                op: MutationKind::Cancel,
                task_ids: vec![id("one")],
            },
        ];
        let appended = append_events(&metered, None, &more, NOW_MS + 1)
            .await
            .expect("tail appends");
        loaded.with(|graph| graph.log_appended(appended.bytes, appended.seq));

        // A wake: the checkpoint carries the two unsettled appends,
        // replayed at their billed cost, plus the wake's own reads.
        let cell = restart(&db, NOW_MS).await;
        stored_equals_billed(&db, &log, base, 0).await;

        // A read-only request settles reads and nothing else; the
        // restart before the next checkpoint then loses exactly its
        // reads — settled non-append statements are the one gap the
        // appends-only rule leaves (§5.7 step 3) — while the wake's
        // own reads land in its checkpoint. The tail must return
        // rows: an empty read bills nothing and proves nothing.
        let loaded = cell.loaded().expect("woken");
        let (metered, meter) = Meter::wrap(db.clone(), &cell);
        let tail = log_page(&metered, 0, u32::MAX)
            .await
            .expect("read-only tail");
        assert!(!tail.is_empty(), "the read-only step must bill rows");
        meter.settle(loaded, NOW_MS);
        let lost = u64::try_from(tail.len()).expect("tail length fits u64");
        let cell = restart(&db, NOW_MS).await;
        stored_equals_billed(&db, &log, base, lost).await;

        // The real freeze path `settle_meter` runs (`meter.rs`'s
        // `trip_and_persist`): the operation appends, the `Freeze`
        // event appends through the metered handle. A snapshot then
        // covers the freeze row's seq — had the append gone out on the
        // unmetered handle (§5.2 instance 5), the stored row would
        // lack its cost, and this assert catches it: a wake alone
        // could not, since replay re-counts any uncovered row.
        let loaded = cell.loaded().expect("woken");
        let (metered, aux) = Meter::wrap(db.clone(), &cell);
        let (op_db, meter) = Meter::wrap(db.clone(), &cell);
        let appended = append_events(&op_db, None, &retry, NOW_MS + 2)
            .await
            .expect("op append before the trip");
        loaded.with(|graph| graph.log_appended(appended.bytes, appended.seq));
        let freeze_seq = crate::scheduler::meter::trip_and_persist(
            &aux,
            &metered,
            &meter,
            loaded,
            &Sink,
            crate::scheduler::meter::CostBudgetConfig {
                multiplier: 1.0e-9,
                ..crate::scheduler::meter::CostBudgetConfig::default()
            },
            NOW_MS,
            "2026-10-25T00:00:00Z",
        )
        .await
        .expect("trip and persist");
        assert!(matches!(
            freeze_seq,
            Some(crate::freeze::FreezeTransition::Engaged(_))
        ));
        let (metered, _meter) = Meter::wrap(db.clone(), &cell);
        crate::scheduler::routes::snapshot(loaded, &metered, NOW_MS)
            .await
            .expect("snapshot over the freeze row");
        stored_equals_billed(&db, &log, base, lost).await;
        let cell = restart(&db, NOW_MS).await;
        stored_equals_billed(&db, &log, base, lost).await;

        let _ = cell;
    }

    /// stow#931: an operation that appends and then awaits non-storage
    /// I/O can interleave with another operation's snapshot — the
    /// checkpoint's `seq` covers A's row while its cost still sits
    /// unsettled. The isolate-wide `unsettled` accumulator makes the
    /// stored totals exact anyway; the old per-operation `pending`
    /// would have dropped it.
    #[tokio::test]
    async fn a_checkpoint_covers_an_interleaved_operations_appends() {
        use crate::scheduler::meter::Meter;

        let (db, log) = test_db::counting_memory_db().await.expect("db");
        let base = log.lock().expect("log").len();
        let cell = GraphCell::default();
        let loaded = cell.install(Graph::default());
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![0],
            nodes: vec![node("one")],
        };
        let (metered, meter) = Meter::wrap(db.clone(), &cell);
        let events: Vec<_> = submission_events(&tree).collect();
        let appended = append_events(&metered, None, &events, NOW_MS)
            .await
            .expect("submit");
        loaded.with(|graph| graph.log_appended(appended.bytes, appended.seq));
        replay_into(loaded, &metered, &logged(&events, NOW_MS, appended)).await;
        meter.settle(loaded, NOW_MS);

        // A appends and does not settle; B's snapshot checkpoint's seq
        // covers A's row and its totals must cover A's unsettled cost.
        let (metered_a, meter_a) = Meter::wrap(db.clone(), &cell);
        let appended = append_events(
            &metered_a,
            None,
            &[SchedulerEvent::Mutate {
                op: MutationKind::Retry,
                task_ids: vec![id("one")],
            }],
            NOW_MS + 1,
        )
        .await
        .expect("interleaved append");
        loaded.with(|graph| graph.log_appended(appended.bytes, appended.seq));
        let (metered_b, _meter_b) = Meter::wrap(db.clone(), &cell);
        crate::scheduler::routes::snapshot(loaded, &metered_b, NOW_MS)
            .await
            .expect("interleaved snapshot");
        stored_equals_billed(&db, &log, base, 0).await;
        meter_a.settle(loaded, NOW_MS);
        let cell = restart(&db, NOW_MS).await;
        stored_equals_billed(&db, &log, base, 0).await;
        let _ = cell;
    }

    /// stow#931 §5.7: a wake after the UTC day rolls writes the new
    /// day's totals alone — the old day's counters never carry over.
    /// A tail row stamped on the earlier day was still billed after
    /// the checkpoint, so replay books its 1 R + 1 W on the meter's
    /// current day: the stored day moves forward, never backwards.
    #[tokio::test]
    async fn a_day_roll_starts_the_stored_day_fresh() {
        const DAY_MS: i64 = 86_400_000;
        use crate::scheduler::meter::Meter;

        let (db, log) = test_db::counting_memory_db().await.expect("db");
        let cell = GraphCell::default();
        let (metered, _dead) = Meter::wrap(db.clone(), &cell);
        let events = vec![SchedulerEvent::Mutate {
            op: MutationKind::Retry,
            task_ids: Vec::new(),
        }];
        append_events(&metered, None, &events, NOW_MS)
            .await
            .expect("append");

        // The next day's wake: the tail re-counts under its event's
        // old day and rolls away with it — the stored row is the
        // wake's own reads plus the checkpoint.
        let base = log.lock().expect("log").len();
        let _woken = restart(&db, NOW_MS + DAY_MS).await;
        let row = audit_meter(&db).await;
        assert_eq!(row.day, utc_day(NOW_MS + DAY_MS));
        let (read, written) = billed(&log, base);
        assert_eq!(u64::try_from(row.rows_read).expect("read"), read);
        assert_eq!(u64::try_from(row.rows_written).expect("written"), written);
        let prior = (
            u64::try_from(row.rows_read).expect("read"),
            u64::try_from(row.rows_written).expect("written"),
        );

        // A row stamped on the earlier day — its operation took `at`
        // before midnight and appended after — was billed after the
        // checkpoint, so replay books its 1 R + 1 W on the meter's
        // current day. `base` is taken before the append so the stored
        // row must carry its cost: a replay that dropped it would come
        // up short.
        let base = log.lock().expect("log").len();
        append_events(
            &db,
            None,
            &[SchedulerEvent::Mutate {
                op: MutationKind::Cancel,
                task_ids: Vec::new(),
            }],
            NOW_MS,
        )
        .await
        .expect("stale-stamped append");
        let _woken = restart(&db, NOW_MS + DAY_MS).await;
        let row = audit_meter(&db).await;
        assert_eq!(row.day, utc_day(NOW_MS + DAY_MS));
        let (read, written) = billed(&log, base);
        // The restored totals survived: the replayed row's append cost
        // booked on today's meter, and the wake's own statements and
        // the checkpoint join the prior stored totals.
        assert_eq!(u64::try_from(row.rows_read).expect("read"), prior.0 + read,);
        assert_eq!(
            u64::try_from(row.rows_written).expect("written"),
            prior.1 + written,
        );
    }

    /// The checkpoint's `UPDATE meter .. RETURNING` bills exactly
    /// [`METER_CHECKPOINT_BILL`] through the counting backend — the
    /// workerd bill (release gate run 40186665163: `rows_returned 1`,
    /// `rows_read 2`, `rows_written 1`) the host backend mirrors.
    #[tokio::test]
    async fn the_checkpoint_update_bills_its_predicted_cost() {
        let (db, log) = test_db::counting_memory_db().await.expect("db");
        let base = log.lock().expect("log").len();
        checkpoint_meter(&db, &Meter::default(), &GraphCell::default(), 0, NOW_MS)
            .await
            .expect("checkpoint");
        let statement = {
            let log = log.lock().expect("log");
            assert_eq!(log.len() - base, 1, "the checkpoint is one statement");
            log[base].clone()
        };
        assert!(
            statement.sql.starts_with("UPDATE meter"),
            "the checkpoint statement: {}",
            statement.sql
        );
        assert_eq!(
            (statement.rows_read, statement.rows_written),
            METER_CHECKPOINT_BILL
        );
    }

    /// stow#955: an attributed append names the requesting run's actor
    /// on its batch's first row only, bills exactly the statements and
    /// rows an unattributed append does, and replays to the same
    /// events — the unit `StoreReset` row included.
    #[tokio::test]
    async fn an_attributed_append_names_the_actor_on_the_first_row_at_no_extra_rows() {
        let mut batch: Vec<_> = submission_events(&chain()).collect();
        batch.push(SchedulerEvent::Mutate {
            op: MutationKind::Cancel,
            task_ids: vec![id("a")],
        });
        let mut bills = Vec::new();
        let mut stored = Vec::new();
        for actor in [Some("octo-dispatcher"), None] {
            let (db, log) = test_db::counting_memory_db().await.expect("db");
            let base = log.lock().expect("log").len();
            append_events(&db, actor, &[SchedulerEvent::StoreReset], 0)
                .await
                .expect("reset row");
            append_events(&db, actor, &batch, 0).await.expect("batch");
            let statements = log.lock().expect("log").len() - base;
            bills.push((statements, billed(&log, base)));
            let rows = db
                .query(&format!(
                    "SELECT seq, at, event FROM event_log ORDER BY seq{AUDIT}"
                ))
                .fetch_all::<LogRow>()
                .await
                .expect("rows");
            stored.push(rows);
        }
        assert_eq!(
            bills[0], bills[1],
            "attribution must not add statements or rows"
        );

        let actors: Vec<Option<String>> = stored[0]
            .iter()
            .map(|row| {
                serde_json::from_str::<serde_json::Value>(&row.event).expect("row json")["actor"]
                    .as_str()
                    .map(str::to_owned)
            })
            .collect();
        let mut expected = vec![None; 1 + batch.len()];
        expected[0] = Some("octo-dispatcher".to_owned());
        expected[1] = Some("octo-dispatcher".to_owned());
        assert_eq!(
            actors, expected,
            "each append attributes its first row only"
        );

        for (attributed, plain) in stored[0].iter().zip(&stored[1]) {
            let decoded = decode_event(&attributed.event).expect("attributed row decodes");
            assert_eq!(
                encode_event(&decoded).expect("encode"),
                plain.event,
                "an attributed row decodes to the unattributed event"
            );
        }
    }

    #[tokio::test]
    async fn an_interrupted_full_snapshot_preserves_the_committed_epoch() {
        let db = test_db::memory_db().await.expect("db");
        let mut graph = Graph::default();
        commit_to(&db, &mut graph, &[], 0).await;
        graph.merge(&chain(), 0).expect("merge");
        let covered1 = write_snapshot(&db, &mut graph, &GraphCell::default(), NOW_MS)
            .await
            .expect("initial snapshot");

        // Purge `a` so compaction marks `plan.all = true`, then fail mid-write
        // after the meta row of the alternate epoch has already been flushed.
        commit_to(
            &db,
            &mut graph,
            &[
                SchedulerEvent::Mutate {
                    op: MutationKind::Cancel,
                    task_ids: vec![id("a")],
                },
                SchedulerEvent::Mutate {
                    op: MutationKind::Purge,
                    task_ids: vec![id("a")],
                },
            ],
            1_000,
        )
        .await;
        graph.compact();
        let plan = graph.snapshot_plan();
        assert!(plan.all, "compaction requests a full snapshot");
        let digest_buckets = graph.digest_dirty_buckets();
        let published_slices = graph.published_dirty_slices();
        let graph_ref = &graph;
        let mut emitted = 0usize;
        let err = write_snapshot_parts(
            &db,
            &plan,
            |span, encoder| {
                if emitted >= 2 {
                    return Err(QueueError::Sql("simulated isolate OOM mid-snapshot".into()));
                }
                if encoder.is_none() {
                    *encoder = Some(graph_ref.snapshot_encoder(span));
                }
                let next = encoder.as_mut().expect("encoder").next_row(graph_ref)?;
                if next.is_some() {
                    emitted += 1;
                }
                Ok(next)
            },
            &digest_buckets,
            |bucket| graph_ref.digest_bucket_entries(bucket),
            &published_slices,
            |slice, bucket| graph_ref.published_bucket_entries(slice, bucket),
            &graph_ref.meter,
            &GraphCell::default(),
            NOW_MS + 1_000,
        )
        .await
        .expect_err("simulated mid-snapshot failure must propagate");
        assert!(err.to_string().contains("simulated isolate OOM"));
        assert_eq!(
            snapshot_state(&db).await.expect("snapshot state"),
            (covered1, 0)
        );

        // Wake must recover cleanly from the untouched committed epoch and
        // replay the post-watermark mutations, then succeed on a retry of
        // the full snapshot across epochs.
        let (mut restored, replayed) = restore(&db, u64::MAX)
            .await
            .expect("wake from untouched committed epoch");
        assert_eq!(replayed, 2);
        restored.adopt_test_store(&graph);
        assert_eq!(restored.status(), graph.status());

        restored.compact();
        let covered2 = write_snapshot(&db, &mut restored, &GraphCell::default(), NOW_MS + 2_000)
            .await
            .expect("retried full snapshot commits into alternate epoch");
        assert!(covered2 > covered1);
        assert_eq!(
            snapshot_state(&db).await.expect("snapshot state"),
            (covered2, 1)
        );
        let (reloaded, replayed2) = restore(&db, u64::MAX)
            .await
            .expect("wake from alternate epoch");
        assert_eq!(replayed2, 0);
        assert_eq!(reloaded.status(), restored.status());
    }

    #[tokio::test]
    async fn test_db_rejects_integers_outside_js_safe_range() {
        let db = test_db::memory_db().await.expect("db");
        let err = db
            .query("DELETE FROM snapshot_chunks WHERE chunk < ?")
            .bind(1i64 << 53)
            .execute()
            .await
            .expect_err("2^53 must be rejected like workerd");
        assert!(
            err.to_string()
                .contains("exceeds JavaScript safe integer range"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn incremental_snapshot_preserves_freed_nodes_until_compact_threshold() {
        let (db, _log) = test_db::counting_memory_db().await.expect("db");
        let cell = GraphCell::default();
        let mut graph = Graph::default();
        // Build 1,100 independent nodes so freeing a small batch stays
        // below `COMPACT_FLOOR` (1,024) and freeing >= 1,024 crosses
        // both `dead >= 1,024` and `dead * 8 >= nodes.len()`.
        let names: Vec<String> = (0..1_100u32).map(|i| format!("free-node-{i:04}")).collect();
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: (0..1_100u32).collect(),
            nodes: names.iter().map(|name| node(name)).collect(),
        };
        let events: Vec<_> = submission_events(&tree).collect();
        let appended = append_events(&db, None, &events, 0).await.expect("append");
        apply_events(&db, &mut graph, &logged(&events, 0, appended)).await;
        write_snapshot(&db, &mut graph, &cell, NOW_MS)
            .await
            .expect("initial snapshot");
        assert_eq!(snapshot_state(&db).await.expect("state").1, 0);

        // Publish 10 nodes (< COMPACT_FLOOR): snapshot must stay incremental
        // (same epoch, `!plan.all`), preserve freed nodes across wake, and
        // match the live graph.
        let small_batch: Vec<_> = names[..10]
            .iter()
            .flat_map(|name| {
                [
                    published_row(name, UnitKind::Linked),
                    published_row(name, UnitKind::Unlinked),
                ]
            })
            .collect();
        let report_small = SchedulerEvent::SliceReport {
            target: TargetTriple::parse(TARGET).expect("target"),
            rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
            base_generation: None,
            generation: 1,
            part: 0,
            parts: 1,
            added: small_batch,
            retired: Vec::new(),
        };
        let appended = append_events(&db, None, std::slice::from_ref(&report_small), 1_000)
            .await
            .expect("append small report");
        apply_events(&db, &mut graph, &logged(&[report_small], 1_000, appended)).await;
        assert!(
            !graph.snapshot_plan().all,
            "freed count below COMPACT_FLOOR must stay incremental"
        );
        write_snapshot(&db, &mut graph, &cell, NOW_MS + 1_000)
            .await
            .expect("incremental snapshot with freed nodes");
        assert_eq!(
            snapshot_state(&db).await.expect("state").1,
            0,
            "incremental snapshot must stay in epoch 0"
        );

        let mut woken = wake(&db, &GraphCell::default(), u64::MAX, NOW_MS + 1_000)
            .await
            .expect("wake with freed nodes");
        assert_eq!(woken.sizes(), graph.sizes());
        assert_eq!(woken.status(), graph.status());
        assert_eq!(woken.sizes().0, 1_090);

        // Now publish 1,030 more nodes (total 1,040 >= 1,024 and 1,040 * 8 >= 1,100):
        // `maybe_compact()` compacts and triggers a full epoch-rotating snapshot.
        let large_batch: Vec<_> = names[10..1_040]
            .iter()
            .flat_map(|name| {
                [
                    published_row(name, UnitKind::Linked),
                    published_row(name, UnitKind::Unlinked),
                ]
            })
            .collect();
        let report_large = SchedulerEvent::SliceReport {
            target: TargetTriple::parse(TARGET).expect("target"),
            rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
            base_generation: Some(1),
            generation: 2,
            part: 0,
            parts: 1,
            added: large_batch,
            retired: Vec::new(),
        };
        let appended = append_events(&db, None, std::slice::from_ref(&report_large), 2_000)
            .await
            .expect("append large report");
        apply_events(&db, &mut woken, &logged(&[report_large], 2_000, appended)).await;
        write_snapshot(&db, &mut woken, &cell, NOW_MS + 2_000)
            .await
            .expect("compacting snapshot");
        assert_eq!(
            snapshot_state(&db).await.expect("state").1,
            1,
            "crossing COMPACT_FLOOR must compact and rotate to epoch 1"
        );
        let after_compact = wake(&db, &GraphCell::default(), u64::MAX, NOW_MS + 2_000)
            .await
            .expect("wake after compaction");
        assert_eq!(after_compact.sizes().0, 60);
        assert_eq!(after_compact.status(), woken.status());
    }

    #[tokio::test]
    async fn incremental_snapshot_skips_noop_deletes_and_clears_shrunk_spans() {
        let (db, log) = test_db::counting_memory_db().await.expect("db");
        let cell = GraphCell::default();
        let mut graph = Graph::default();

        // Stage a multi-row `Staged` bucket (>112 KiB -> multiple sub-rows) so we can
        // verify both: (1) non-shrinking incremental snapshots emit ZERO
        // `DELETE FROM snapshot_chunks`, and (2) completing the staged report
        // shrinks that bucket to 0 and deletes its stale sub-rows.
        let names: Vec<String> = (0..22_000u32).map(|i| format!("shrink-{i:05}")).collect();
        let part0_rows: Vec<_> = names
            .iter()
            .map(|name| published_row(name, UnitKind::Linked))
            .collect();
        let part0 = SchedulerEvent::SliceReport {
            target: TargetTriple::parse(TARGET).expect("target"),
            rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
            base_generation: None,
            generation: 1,
            part: 0,
            parts: 2,
            added: part0_rows,
            retired: Vec::new(),
        };
        let appended = append_events(&db, None, std::slice::from_ref(&part0), 1_000)
            .await
            .expect("append part0");
        apply_events(&db, &mut graph, &logged(&[part0], 1_000, appended)).await;
        write_snapshot(&db, &mut graph, &cell, NOW_MS)
            .await
            .expect("snapshot with multi-row staged span");

        // Wake fresh so `snapshot_span_rows` is populated from SQLite.
        let mut woken = wake(&db, &GraphCell::default(), u64::MAX, NOW_MS)
            .await
            .expect("wake");

        // Non-shrinking incremental snapshot (adds one node): must issue ZERO
        // `DELETE FROM snapshot_chunks` statements.
        let solo_tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: vec![0],
            nodes: vec![node("steady")],
        };
        let events: Vec<_> = submission_events(&solo_tree).collect();
        let appended = append_events(&db, None, &events, 2_000)
            .await
            .expect("append solo");
        apply_events(&db, &mut woken, &logged(&events, 2_000, appended)).await;
        log.lock().expect("log").clear();
        write_snapshot(&db, &mut woken, &cell, NOW_MS + 1_000)
            .await
            .expect("non-shrinking incremental snapshot");
        let noop_deletes = log
            .lock()
            .expect("log")
            .iter()
            .filter(|s| s.sql.starts_with("DELETE FROM snapshot_chunks"))
            .count();
        assert_eq!(
            noop_deletes, 0,
            "non-shrinking incremental snapshot must skip stale-span DELETEs"
        );

        // Complete the staged report so its 2-row `Staged` span shrinks to 0:
        // the incremental snapshot MUST delete the stale rows so a subsequent
        // wake succeeds cleanly without orphaned staged rows.
        let part1 = SchedulerEvent::SliceReport {
            target: TargetTriple::parse(TARGET).expect("target"),
            rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
            base_generation: None,
            generation: 1,
            part: 1,
            parts: 2,
            added: vec![published_row("shrink-tail", UnitKind::Linked)],
            retired: Vec::new(),
        };
        let appended = append_events(&db, None, std::slice::from_ref(&part1), 3_000)
            .await
            .expect("append part1");
        apply_events(&db, &mut woken, &logged(&[part1], 3_000, appended)).await;
        log.lock().expect("log").clear();
        write_snapshot(&db, &mut woken, &cell, NOW_MS + 2_000)
            .await
            .expect("shrinking incremental snapshot");
        let shrink_deletes = log
            .lock()
            .expect("log")
            .iter()
            .filter(|s| s.sql.starts_with("DELETE FROM snapshot_chunks"))
            .count();
        assert_eq!(
            shrink_deletes, 1,
            "shrunk staged span must issue exactly one stale-tail DELETE"
        );

        // Wake verifies zero orphaned staged rows remain in SQLite.
        let mut reloaded = wake(&db, &GraphCell::default(), u64::MAX, NOW_MS + 2_000)
            .await
            .expect("wake after shrunk span");
        assert_eq!(reloaded.sizes(), woken.sizes());

        // Subsequent idle snapshot issues zero DELETEs again.
        log.lock().expect("log").clear();
        write_snapshot(&db, &mut reloaded, &cell, NOW_MS + 3_000)
            .await
            .expect("idle snapshot");
        let idle_deletes = log
            .lock()
            .expect("log")
            .iter()
            .filter(|s| s.sql.starts_with("DELETE FROM snapshot_chunks"))
            .count();
        assert_eq!(idle_deletes, 0);
    }

    #[tokio::test]
    async fn snapshot_flushes_thousands_of_fresh_digests_into_at_most_1024_blocks() {
        let (db, log) = test_db::counting_memory_db().await.expect("db");
        let cell = GraphCell::default();
        let mut graph = Graph::default();
        let count = 3_000u32;
        let tree = SubmissionTree {
            source: SubmissionSource::CacheMiss,
            roots: (0..count).collect(),
            nodes: (0..count).map(|i| node(&format!("pack-{i:04}"))).collect(),
        };
        let events: Vec<_> = submission_events(&tree).collect();
        let appended = append_events(&db, None, &events, 0).await.expect("append");
        apply_events(&db, &mut graph, &logged(&events, 0, appended)).await;
        assert_eq!(graph.digest_overlay_len(), count as usize);

        log.lock().expect("log").clear();
        write_snapshot(&db, &mut graph, &cell, NOW_MS)
            .await
            .expect("snapshot");
        assert_eq!(graph.digest_overlay_len(), 0);

        let digest_written: u64 = log
            .lock()
            .expect("log")
            .iter()
            .filter(|s| s.sql.contains("INSERT INTO node_digest_blocks"))
            .map(|s| s.rows_written)
            .sum();
        assert!(
            digest_written > 0
                && digest_written <= u64::from(crate::scheduler::graph::DIGEST_BUCKETS),
            "3,000 fresh slots must flush into <= 1,024 digest blocks, got {digest_written}"
        );
        let stored_rows: i64 = db
            .query("SELECT COUNT(*) FROM node_digest_blocks")
            .fetch_scalar()
            .await
            .expect("count");
        assert_eq!(
            stored_rows,
            i64::from(crate::scheduler::graph::DIGEST_BUCKETS)
        );

        let slots: Vec<u32> = (0..count).collect();
        let read = read_digests(&db, &slots).await.expect("read all slots");
        for slot in slots {
            assert!(read.holds(slot), "slot {slot} missing after snapshot flush");
        }
    }

    #[tokio::test]
    async fn published_buckets_bound_full_slice_io_at_64_rows_and_delete_empty_buckets() {
        let (db, log) = test_db::counting_memory_db().await.expect("db");
        let slice: SliceId = (3, 7);
        let mut rows: Vec<PublishedRow> = Vec::with_capacity(4_000);
        for i in 0..4_000u32 {
            let hash = blake3::hash(&i.to_le_bytes());
            let mut key = IdKey::default();
            key.copy_from_slice(&hash.as_bytes()[..16]);
            rows.push((slice, key, u8::try_from((i % 7) + 1).expect("mask")));
        }

        log.lock().expect("log").clear();
        write_published(&db, &rows).await.expect("write slice");
        let written: u64 = log
            .lock()
            .expect("log")
            .iter()
            .filter(|s| s.sql.contains("INSERT INTO published_buckets"))
            .map(|s| s.rows_written)
            .sum();
        assert!(
            written > 0 && written <= u64::from(PUBLISHED_BUCKETS),
            "4,000 published keys must write <= 64 buckets, got {written}"
        );

        let mut needs = PublishedNeeds::default();
        let _ = crate::scheduler::graph::PublishedSource::members(&mut needs, slice)
            .expect("record slice");
        log.lock().expect("log").clear();
        let mut fetched = read_published(&db, &needs).await.expect("read full slice");
        let read_rows: u64 = log
            .lock()
            .expect("log")
            .iter()
            .filter(|s| s.sql.contains("FROM published_buckets"))
            .map(|s| s.rows_read)
            .sum();
        assert!(
            read_rows > 0 && read_rows <= u64::from(PUBLISHED_BUCKETS),
            "full-slice read of 4,000 keys must read <= 64 rows, got {read_rows}"
        );
        let members = crate::scheduler::graph::PublishedSource::members(&mut fetched, slice)
            .expect("members");
        assert_eq!(members.len(), 4_000);

        // Retire every key in the slice: every bucket becomes empty and must be deleted.
        let retire: Vec<PublishedRow> = rows.iter().map(|&(s, k, _)| (s, k, 0)).collect();
        write_published(&db, &retire).await.expect("retire all");
        let remaining: i64 = db
            .query("SELECT COUNT(*) FROM published_buckets")
            .fetch_scalar()
            .await
            .expect("count remaining");
        assert_eq!(remaining, 0, "empty published buckets must be deleted");
    }
}
