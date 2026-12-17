//! The backlog (stow#1501): the submissions the graph's memory lines
//! had no room for, kept losslessly in SQLite until completions free
//! room, then admitted into the graph in entry-point priority order.
//!
//! A submission is never refused for memory. What does not fit goes
//! here whole — a tree is one entry of consecutive `Submit` parts, compressed
//! individually. Admission still budgets the decoded event bytes. The graph holds only the count and
//! bytes of what the table holds ([`Tally`]); the table is read by
//! entry, one bounded read per entry, never scanned.

use std::io::Write as _;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use skyzen_services::durable::DurableDb;
use stow_types::api::{SchedulerEvent, SubmissionSource, SubmissionTree};

use super::graph::LoadedGraph;
use super::store;
use crate::errors::QueueError;

/// The `store_meta` key of one lane's entry count.
fn entries_key(lane: Lane) -> String {
    format!("backlog_entries_{}", lane.index())
}

/// The `store_meta` key of the bytes the table holds.
const BYTES_KEY: &str = "backlog_bytes";

/// The entry points in admission order: a request from stow.waterui.dev
/// first, then operations, the CLI's misses and last preheat. The
/// discriminant is the `lane` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Lane {
    /// A Turnstile-admitted human request.
    Human = 0,
    /// An operations submission.
    Operations = 1,
    /// The CLI: a cache miss or an inexact hit.
    Cli = 2,
    /// A preheat tree.
    Preheat = 3,
}

impl Lane {
    /// Every lane, in admission order.
    pub const ALL: [Self; 4] = [Self::Human, Self::Operations, Self::Cli, Self::Preheat];

    /// The lane a submission's entry point queues under.
    #[must_use]
    pub const fn of(source: SubmissionSource) -> Self {
        match source {
            SubmissionSource::HumanRequest => Self::Human,
            SubmissionSource::Operations { .. } => Self::Operations,
            SubmissionSource::CacheMiss | SubmissionSource::InexactHit => Self::Cli,
            SubmissionSource::Preheat => Self::Preheat,
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// What the backlog holds, as the graph keeps it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    /// Entries per lane, indexed by [`Lane`].
    entries: [u32; 4],
    /// Bytes of the uncompressed event text, including every part.
    bytes: u64,
}

impl Tally {
    /// Entries held across the lanes.
    #[must_use]
    pub fn entries(&self) -> u32 {
        self.entries.iter().sum()
    }

    /// Entries held in one lane.
    #[cfg(test)]
    #[must_use]
    pub const fn lane_entries(&self, lane: Lane) -> u32 {
        self.entries[lane.index()]
    }

    /// Bytes of the uncompressed event text, including every part.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The first lane holding an entry, in admission order.
    #[must_use]
    pub fn first_lane(&self) -> Option<Lane> {
        Lane::ALL
            .into_iter()
            .find(|&lane| self.entries[lane.index()] > 0)
    }

    /// Whether an entry of `lane` or of a lane admitted before it
    /// waits — the entries a new submission of `lane` must queue
    /// behind.
    #[must_use]
    pub fn waits_at_or_above(&self, lane: Lane) -> bool {
        self.entries[..=lane.index()].iter().any(|&held| held > 0)
    }

    const fn add(&mut self, lane: Lane, bytes: u64) {
        self.entries[lane.index()] += 1;
        self.bytes += bytes;
    }

    const fn remove(&mut self, lane: Lane, bytes: u64) {
        self.entries[lane.index()] -= 1;
        self.bytes -= bytes;
    }
}

/// The head entry the last admission pass could not fit: its lane and
/// the increment it needed against the most room the graph could make.
/// In memory only — a wake re-reads the head once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blocked {
    /// The lane whose head it is.
    pub lane: Lane,
    /// The bytes the entry would have added.
    pub increment: u64,
}

#[derive(skyzen::FromRow)]
struct MetaRow {
    key: String,
    value: i64,
}

/// Read the tally a wake installs: the few `store_meta` rows the
/// writes below keep.
///
/// # Errors
/// `QueueError::Sql` on a failed read, `QueueError::Invariant` on a
/// negative or unknown count.
pub async fn load_tally(db: &DurableDb) -> Result<Tally, QueueError> {
    let rows = db
        .query("SELECT key, value FROM store_meta WHERE key GLOB 'backlog_*'")
        .fetch_all::<MetaRow>()
        .await
        .map_err(|error| QueueError::Sql(format!("backlog tally: {error}")))?;
    let mut tally = Tally::default();
    for MetaRow { key, value } in rows {
        let value = u64::try_from(value)
            .map_err(|_| QueueError::Invariant(format!("backlog counter {key} went negative")))?;
        if key == BYTES_KEY {
            tally.bytes = value;
        } else if let Some(lane) = Lane::ALL.into_iter().find(|&lane| key == entries_key(lane)) {
            tally.entries[lane.index()] = u32::try_from(value)
                .map_err(|_| QueueError::Invariant(format!("backlog counter {key} overflows")))?;
        } else {
            return Err(QueueError::Invariant(format!(
                "unknown backlog counter {key}"
            )));
        }
    }
    Ok(tally)
}

/// Move the two counters of `lane` by one entry of `bytes`, in the
/// turn that writes or deletes its rows. `add` says which way.
async fn move_counters(
    db: &DurableDb,
    lane: Lane,
    bytes: u64,
    add: bool,
) -> Result<(), QueueError> {
    let sign = if add { 1i64 } else { -1 };
    let bytes = i64::try_from(bytes).expect("an entry's bytes fit i64");
    for (key, delta) in [
        (entries_key(lane), sign),
        (BYTES_KEY.to_owned(), sign * bytes),
    ] {
        db.query(
            "INSERT INTO store_meta(key, value) VALUES (?, ?) \
             ON CONFLICT(key) DO UPDATE SET value = value + excluded.value",
        )
        .bind(key)
        .bind(delta)
        .execute()
        .await
        .map_err(|error| QueueError::Sql(format!("backlog counter: {error}")))?;
    }
    Ok(())
}

/// Store `tree` whole: one row per `Submit` part, the first carrying
/// the `actor` of the request, every one the instant `submitted_ms` it
/// arrived at. The graph's tally moves with the write.
///
/// # Errors
/// `QueueError::Sql` on a failed write.
pub async fn push(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    tree: &SubmissionTree,
    actor: Option<&str>,
    submitted_ms: i64,
) -> Result<(), QueueError> {
    let lane = Lane::of(tree.source);
    let mut bytes = 0u64;
    for event in store::submission_events(tree) {
        let SchedulerEvent::Submit { part, parts, .. } = &event else {
            unreachable!("a submission's parts are Submit events");
        };
        let (part, parts) = (*part, *parts);
        let text = store::encode_event(&event)?;
        bytes += u64::try_from(text.len()).expect("row length fits u64");
        db.query(
            "INSERT INTO backlog(lane, part, parts, actor, submitted_ms, event) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(i64::from(lane as u8))
        .bind(i64::from(part))
        .bind(i64::from(parts))
        .bind(if part == 0 {
            actor.map(str::to_owned)
        } else {
            None
        })
        .bind(submitted_ms)
        .bind(pack(&text)?)
        .execute()
        .await
        .map_err(|error| QueueError::Sql(format!("backlog push: {error}")))?;
    }
    move_counters(db, lane, bytes, true).await?;
    graph.with(|graph| graph.backlog.add(lane, bytes));
    Ok(())
}

/// One stored submission: its rows' span, size and tree.
#[derive(Debug)]
pub struct Entry {
    first: i64,
    last: i64,
    lane: Lane,
    bytes: u64,
    /// The verified run behind the request that submitted it.
    pub actor: Option<String>,
    /// The unix-ms instant it was submitted at, which its merge and its
    /// log rows carry.
    pub submitted_ms: i64,
    /// The tree, reassembled from its parts.
    pub tree: SubmissionTree,
}

#[derive(skyzen::FromRow)]
struct PartRow {
    seq: i64,
    parts: i64,
    actor: Option<String>,
    submitted_ms: i64,
    event: String,
}

/// The oldest entry of `lane`, read whole: its first row, then the
/// rest of its parts, consecutive after it. Only the migration may
/// handle unconverted rows. Hold this lane in place until it finishes.
///
/// # Errors
/// `QueueError::Sql` on a failed read, `QueueError::Invariant` on an
/// entry whose rows do not make one tree.
pub async fn head(db: &DurableDb, lane: Lane) -> Result<Option<Entry>, QueueError> {
    let first = db
        .query(
            "SELECT seq, parts, actor, submitted_ms, event FROM backlog WHERE lane = ? \
             ORDER BY seq LIMIT 1",
        )
        .bind(i64::from(lane as u8))
        .fetch_all::<PartRow>()
        .await
        .map_err(|error| QueueError::Sql(format!("backlog head: {error}")))?
        .pop();
    let first = first.ok_or_else(|| {
        QueueError::Invariant(format!(
            "the backlog tally holds a {lane:?} entry the table does not"
        ))
    })?;
    let mut rows = vec![first];
    let parts = rows[0].parts;
    if parts > 1 {
        rows.extend(
            db.query(
                "SELECT seq, parts, actor, submitted_ms, event FROM backlog \
                 WHERE seq > ? ORDER BY seq LIMIT ?",
            )
            .bind(rows[0].seq)
            .bind(parts - 1)
            .fetch_all::<PartRow>()
            .await
            .map_err(|error| QueueError::Sql(format!("backlog parts: {error}")))?,
        );
    }
    let corrupt =
        |why: &str| QueueError::Invariant(format!("backlog entry at {}: {why}", rows[0].seq));
    if i64::try_from(rows.len()).ok() != Some(parts) {
        return Err(corrupt("its parts are missing"));
    }
    let mut source = None;
    let mut roots = Vec::new();
    let mut nodes = Vec::new();
    let mut bytes = 0u64;
    for (at, row) in rows.iter().enumerate() {
        if row.event.starts_with('{') {
            return Ok(None);
        }
        let text = unpack(&row.event)?;
        bytes += u64::try_from(text.len()).expect("row length fits u64");
        let SchedulerEvent::Submit {
            source: part_source,
            part,
            roots: part_roots,
            nodes: part_nodes,
            ..
        } = store::decode_event(&text)?
        else {
            return Err(corrupt("a row is not a submit part"));
        };
        if usize::try_from(part).ok() != Some(at)
            || row.parts != parts
            || row.submitted_ms != rows[0].submitted_ms
        {
            return Err(corrupt("its parts are out of order"));
        }
        if source
            .replace(part_source)
            .is_some_and(|held| held != part_source)
        {
            return Err(corrupt("its parts disagree on the source"));
        }
        if at == 0 {
            roots = part_roots;
        }
        nodes.extend(part_nodes);
    }
    let last = rows.last().expect("an entry has a part").seq;
    let first_row = rows.swap_remove(0);
    Ok(Some(Entry {
        first: first_row.seq,
        last,
        lane,
        bytes,
        actor: first_row.actor,
        submitted_ms: first_row.submitted_ms,
        tree: SubmissionTree {
            source: source.expect("an entry has a part"),
            roots,
            nodes,
        },
    }))
}

/// Delete an entry's rows — it was admitted — and move the tally.
///
/// # Errors
/// `QueueError::Sql` on a failed write.
pub async fn remove(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    entry: &Entry,
) -> Result<(), QueueError> {
    db.query("DELETE FROM backlog WHERE seq BETWEEN ? AND ?")
        .bind(entry.first)
        .bind(entry.last)
        .execute()
        .await
        .map_err(|error| QueueError::Sql(format!("backlog remove: {error}")))?;
    move_counters(db, entry.lane, entry.bytes, false).await?;
    graph.with(|graph| graph.backlog.remove(entry.lane, entry.bytes));
    Ok(())
}

impl Entry {
    /// Bytes of the uncompressed event text, including every part.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }
}

fn codec_error(error: impl std::fmt::Display) -> QueueError {
    QueueError::Invariant(format!("backlog codec: {error}"))
}

fn pack(text: &str) -> Result<String, QueueError> {
    let mut writer = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    writer.write_all(text.as_bytes()).map_err(codec_error)?;
    Ok(STANDARD.encode(writer.finish().map_err(codec_error)?))
}

fn unpack(packed: &str) -> Result<String, QueueError> {
    let input = STANDARD.decode(packed).map_err(codec_error)?;
    let mut decoder = flate2::Decompress::new(true);
    // StreamEnd requires a complete zlib trailer. Leave room for one
    // submit envelope in addition to the maximum request body.
    let mut output = Vec::with_capacity(2 * stow_types::api::REQUEST_BODY_LIMIT_BYTES);
    let status = decoder
        .decompress_vec(&input, &mut output, flate2::FlushDecompress::Finish)
        .map_err(codec_error)?;
    if status != flate2::Status::StreamEnd || decoder.total_in() != input.len() as u64 {
        return Err(codec_error(
            "invalid, oversized or trailing compressed data",
        ));
    }
    String::from_utf8(output).map_err(codec_error)
}

// One-time operator conversion. The admission path never decodes JSON
// rows. A retry can walk an already converted prefix without rewriting it.
#[derive(Debug, skyzen::FromRow)]
struct MigrationRow {
    seq: i64,
    lane: i64,
    part: i64,
    parts: i64,
    actor: Option<String>,
    submitted_ms: i64,
    event: String,
}

fn migration_error(error: impl std::fmt::Display) -> QueueError {
    QueueError::Sql(format!("backlog migration: {error}"))
}

impl MigrationRow {
    fn verify(&self, text: &str) -> Result<(), QueueError> {
        let SchedulerEvent::Submit {
            source,
            part,
            parts,
            ..
        } = store::decode_event(text)?
        else {
            return Err(codec_error(format!("non-submit row {}", self.seq)));
        };
        if self.lane != i64::from(Lane::of(source) as u8)
            || self.part != i64::from(part)
            || self.parts != i64::from(parts)
            || part >= parts
        {
            return Err(codec_error(format!("inconsistent part at {}", self.seq)));
        }
        Ok(())
    }

    async fn convert(&self, db: &DurableDb) -> Result<usize, QueueError> {
        self.verify(&self.event)?;
        let packed = pack(&self.event)?;
        if unpack(&packed)? != self.event {
            return Err(codec_error(format!("round trip failed at {}", self.seq)));
        }
        db.query("UPDATE backlog SET event = ? WHERE seq = ? AND event = ?")
            .bind(packed.clone())
            .bind(self.seq)
            .bind(self.event.clone())
            .execute()
            .await
            .map_err(migration_error)?;
        let read = db.query("SELECT seq, lane, part, parts, actor, submitted_ms, event FROM backlog WHERE seq = ?")
            .bind(self.seq).fetch_one::<Self>().await.map_err(migration_error)?;
        if read.seq != self.seq
            || read.lane != self.lane
            || read.part != self.part
            || read.parts != self.parts
            || read.actor != self.actor
            || read.submitted_ms != self.submitted_ms
            || read.event != packed
            || unpack(&read.event)? != self.event
        {
            return Err(codec_error(format!("read-back failed at {}", self.seq)));
        }
        Ok(packed.len())
    }
}

/// Convert one page in sequence order. A subsequent empty page also
/// measures database size after the last durable write.
///
/// # Errors
/// Fails on an invalid event, concurrent replacement or a failed read-back.
pub async fn migrate(
    db: &DurableDb,
    cursor: stow_types::api::BacklogCursor,
) -> Result<stow_types::api::BacklogProgress, QueueError> {
    let mut report = stow_types::api::BacklogProgress {
        cursor,
        database_bytes: db.database_size().await.map_err(migration_error)?,
        ..Default::default()
    };
    let mut processed = 0;
    // Same row bound as a log replay page. Also stop at one request body
    // of decoded bytes, plus the final row that reaches that threshold.
    for _ in 0..store::LOG_PAGE_ROWS {
        let Some(row) = db.query("SELECT seq, lane, part, parts, actor, submitted_ms, event FROM backlog WHERE seq > ? ORDER BY seq")
            .bind(report.cursor.after).fetch_optional::<MigrationRow>().await.map_err(migration_error)?
        else {
            report.done = report.converted == 0;
            break;
        };
        if row.event.starts_with('{') {
            let packed = row.convert(db).await?;
            report.converted += 1;
            report.original += row.event.len() as u64;
            report.packed += packed as u64;
            processed += row.event.len();
        } else {
            let decoded = unpack(&row.event)?;
            row.verify(&decoded)?;
            processed += decoded.len();
        }
        report.cursor.after = row.seq;
        if processed >= stow_types::api::REQUEST_BODY_LIMIT_BYTES {
            break;
        }
    }
    if report.converted > 0 {
        db.sync().await.map_err(migration_error)?;
    }
    Ok(report)
}

#[cfg(test)]
mod codec_tests {
    use super::*;

    #[test]
    fn rejects_trailing_corrupt_and_incomplete_frames() {
        let frame = pack("submit").unwrap();
        let mut bytes = STANDARD.decode(frame).unwrap();
        bytes.push(0);
        assert!(unpack(&STANDARD.encode(&bytes)).is_err());
        bytes.pop();
        bytes.pop();
        assert!(unpack(&STANDARD.encode(&bytes)).is_err());
        bytes[0] ^= 1;
        assert!(unpack(&STANDARD.encode(&bytes)).is_err());
        assert!(unpack("{}").is_err());
    }
}
