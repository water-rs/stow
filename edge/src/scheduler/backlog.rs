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
use stow_types::api::script_scan::{Page, Rewrite, Waiting};
use stow_types::api::{SchedulerEvent, SubmissionSource, SubmissionTree};

use super::graph::LoadedGraph;
use super::store;
use crate::errors::QueueError;

/// The `store_meta` key of one lane's entry count.
fn entries_key(lane: Lane) -> String {
    format!("backlog_entries_{}", lane.column())
}

/// The `store_meta` key of the bytes the table holds.
const BYTES_KEY: &str = "backlog_bytes";

/// Declaration order is admission order. The SQL values are independent
/// so a new lane never changes a stored entry or counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Lane {
    Human,
    PriorityOperations,
    Operations,
    Cli,
    Preheat,
}

impl Lane {
    pub const ALL: [Self; 5] = [
        Self::Human,
        Self::PriorityOperations,
        Self::Operations,
        Self::Cli,
        Self::Preheat,
    ];

    /// Stable identifiers shared by the backlog table and its counters.
    const fn column(self) -> i64 {
        match self {
            Self::Human => 0,
            Self::Operations => 1,
            Self::Cli => 2,
            Self::Preheat => 3,
            Self::PriorityOperations => 4,
        }
    }

    /// The trusted caller sets the priority. Use the request priority
    /// as the boundary without spending the human admission budget.
    pub(super) const fn of(source: SubmissionSource, actor: Option<&str>) -> Self {
        match source {
            SubmissionSource::HumanRequest => Self::Human,
            SubmissionSource::Operations { priority }
                if actor.is_some() && priority >= super::queue::REQUEST_PRIORITY =>
            {
                Self::PriorityOperations
            }
            SubmissionSource::Operations { .. } => Self::Operations,
            SubmissionSource::CacheMiss | SubmissionSource::InexactHit => Self::Cli,
            SubmissionSource::Preheat => Self::Preheat,
        }
    }

    /// Every operations tree can wait in the ordinary FIFO. Only the
    /// priority FIFO requires a verified actor and sufficient priority.
    fn accepts(self, source: SubmissionSource, actor: Option<&str>) -> bool {
        self == Self::of(source, None) || self == Self::of(source, actor)
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// What the backlog holds, as the graph keeps it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    /// Entries per lane, indexed by [`Lane`].
    entries: [u32; Lane::ALL.len()],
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

/// The head entry the last admission pass could not fit. Keep counts,
/// since a completion can free a slot without releasing an arena chunk.
/// In memory only — a wake re-reads the head once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blocked {
    /// The lane whose head it is.
    pub lane: Lane,
    /// What the entry would have added at the last read.
    pub(super) growth: super::graph::Growth,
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
    let lane = Lane::of(tree.source, actor);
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
        .bind(lane.column())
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

#[derive(skyzen::FromRow, Clone, PartialEq, Eq)]
struct PartRow {
    lane: i64,
    part: i64,
    seq: i64,
    parts: i64,
    actor: Option<String>,
    submitted_ms: i64,
    event: String,
}

/// The oldest entry of `lane`, read whole: its first row, then the
/// rest of its parts, consecutive after it. The tally must be nonzero.
///
/// # Errors
/// `QueueError::Sql` on a failed read, `QueueError::Invariant` on an
/// entry whose rows do not make one tree.
pub async fn head(db: &DurableDb, lane: Lane) -> Result<Entry, QueueError> {
    let first = db
        .query(
            "SELECT seq, lane, part, parts, actor, submitted_ms, event FROM backlog WHERE lane = ? \
             ORDER BY seq LIMIT 1",
        )
        .bind(lane.column())
        .fetch_all::<PartRow>()
        .await
        .map_err(|error| QueueError::Sql(format!("backlog head: {error}")))?
        .pop();
    let first = first.ok_or_else(|| {
        QueueError::Invariant(format!(
            "the backlog tally holds a {lane:?} entry the table does not"
        ))
    })?;
    decode(db, first, lane, |_, _| Ok(())).await
}

async fn decode(
    db: &DurableDb,
    first: PartRow,
    lane: Lane,
    mut inspect: impl FnMut(&PartRow, &str) -> Result<(), QueueError>,
) -> Result<Entry, QueueError> {
    let mut rows = vec![first];
    let parts = rows[0].parts;
    if parts > 1 {
        rows.extend(
            db.query(
                "SELECT seq, lane, part, parts, actor, submitted_ms, event FROM backlog \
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
        let text = unpack(&row.event)?;
        bytes += u64::try_from(text.len()).expect("row length fits u64");
        let SchedulerEvent::Submit {
            source: part_source,
            part,
            roots: part_roots,
            nodes: part_nodes,
            parts: declared,
        } = store::decode_event(&text)?
        else {
            return Err(corrupt("a row is not a submit part"));
        };
        if usize::try_from(part).ok() != Some(at)
            || i64::from(declared) != parts
            || row.parts != parts
            || i64::from(part) != row.part
            || row.seq != rows[0].seq + i64::from(part)
            || row.lane != lane.column()
            || !lane.accepts(part_source, rows[0].actor.as_deref())
            || (at != 0 && (row.actor.is_some() || !part_roots.is_empty()))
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
        inspect(row, &text)?;
        nodes.extend(part_nodes);
    }
    let last = rows.last().expect("an entry has a part").seq;
    let first_row = rows.swap_remove(0);
    Ok(Entry {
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
    })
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
    compress(text, flate2::Compression::default())
}

pub(super) fn compress(text: &str, level: flate2::Compression) -> Result<String, QueueError> {
    let mut writer = flate2::write::ZlibEncoder::new(Vec::new(), level);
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

async fn after(db: &DurableDb, cursor: i64) -> Result<Option<Entry>, QueueError> {
    inspect_after(db, cursor, |_, _| Ok(())).await
}

async fn inspect_after(
    db: &DurableDb,
    cursor: i64,
    inspect: impl FnMut(&PartRow, &str) -> Result<(), QueueError>,
) -> Result<Option<Entry>, QueueError> {
    let Some(row) = db.query("SELECT seq, lane, part, parts, actor, submitted_ms, event FROM backlog WHERE seq > ? ORDER BY seq LIMIT 1")
        .bind(cursor).fetch_optional::<PartRow>().await.map_err(storage_error)?
        else{return Ok(None)};
    let lane = Lane::ALL
        .into_iter()
        .find(|l| l.column() == row.lane)
        .ok_or_else(|| QueueError::Invariant("unknown waiting lane".into()))?;
    decode(db, row, lane, inspect).await.map(Some)
}

fn storage_error(error: impl std::fmt::Display) -> QueueError {
    QueueError::Sql(format!("backlog storage: {error}"))
}

struct Repacked {
    original: PartRow,
    packed: String,
}

impl Repacked {
    async fn replace(self, db: &DurableDb) -> Result<(), QueueError> {
        let mut row = self.original;
        db.query("UPDATE backlog SET event = ? WHERE seq = ? AND lane = ? AND part = ? AND parts = ? AND actor IS ? AND submitted_ms = ? AND event = ?")
            .bind(self.packed.clone())
            .bind(row.seq)
            .bind(row.lane)
            .bind(row.part)
            .bind(row.parts)
            .bind(row.actor.clone())
            .bind(row.submitted_ms)
            .bind(row.event)
            .execute().await.map_err(storage_error)?;
        row.event = self.packed;
        let read = db.query("SELECT seq, lane, part, parts, actor, submitted_ms, event FROM backlog WHERE seq = ?")
            .bind(row.seq).fetch_optional::<PartRow>().await.map_err(storage_error)?;
        if read.as_ref() != Some(&row) {
            return Err(codec_error(format!("backlog changed at {}", row.seq)));
        }
        Ok(())
    }
}

/// Visit complete submissions in sequence order. A part is eligible only
/// when decoding its smaller frame reproduces the exact stored event.
/// Read each changed row back, including the original scheduling metadata,
/// before acknowledging a cursor. The graph and logical tally never change.
pub(super) async fn repack(
    db: &DurableDb,
    page: stow_types::api::BacklogRepack,
) -> Result<stow_types::api::BacklogSpace, QueueError> {
    if page.after < 0 {
        return Err(codec_error("negative backlog cursor"));
    }
    let mut report = stow_types::api::BacklogSpace {
        after: page.after,
        database_bytes: db.database_size().await.map_err(storage_error)?,
        ..Default::default()
    };
    let mut bytes = 0;
    // Bound a page by one replay page or one admission body. Finish the
    // entry crossing the bound so the next cursor starts at a first part.
    while report.checked < u64::from(store::LOG_PAGE_ROWS)
        && bytes < stow_types::api::REQUEST_BODY_LIMIT_BYTES as u64
    {
        let mut changes = Vec::new();
        let entry = inspect_after(db, report.after, |row, text| {
            let packed = pack(text)?;
            report.checked += 1;
            report.original += row.event.len() as u64;
            report.packed += packed.len().min(row.event.len()) as u64;
            if packed.len() < row.event.len() {
                if unpack(&packed)? != text {
                    return Err(codec_error(format!("round trip failed at {}", row.seq)));
                }
                report.smaller += 1;
                if page.apply {
                    changes.push(Repacked {
                        original: row.clone(),
                        packed,
                    });
                }
            }
            Ok(())
        })
        .await?;
        let Some(entry) = entry else {
            report.done = true;
            break;
        };
        report.after = entry.last;
        bytes += entry.bytes();
        drop(entry);
        for change in changes {
            change.replace(db).await?;
        }
    }
    Ok(report)
}

impl Entry {
    fn preview(self) -> Waiting {
        Waiting {
            first: self.first,
            last: self.last,
            actor: self.actor,
            submitted_ms: self.submitted_ms,
            tree: self.tree,
        }
    }
}

pub(super) async fn page(db: &DurableDb, cursor: i64) -> Result<Page, QueueError> {
    Ok(Page::Waiting(after(db, cursor).await?.map(Entry::preview)))
}

pub(super) async fn rewrite(
    graph: LoadedGraph<'_>,
    db: &DurableDb,
    change: &Rewrite,
) -> Result<Page, QueueError> {
    if change.first <= 0 {
        return Err(QueueError::Invariant("invalid waiting sequence".into()));
    }
    let cursor = change.first - 1;
    let Some(entry) = after(db, cursor).await? else {
        return Ok(Page::Changed);
    };
    let old_bytes = entry.bytes;
    let prior = entry.preview();
    let invalid = |e: stow_types::error::Error| QueueError::Invariant(e.to_string());
    if prior.first != change.first || prior.digest().map_err(invalid)? != change.before {
        return Ok(Page::Changed);
    }
    let tree = prior.rewritten(change).map_err(invalid)?;
    super::graph::ValidatedSubmission::new(&tree)?;
    // Finish every validation and compression before issuing any writes.
    // Like push, all parts and the tally are written in one DO turn.
    let mut bytes = 0u64;
    let mut events = Vec::new();
    for event in store::submission_events(&tree) {
        let text = store::encode_event(&event)?;
        bytes += text.len() as u64;
        events.push(pack(&text)?);
    }
    if i64::try_from(events.len()).ok() != Some(prior.last - cursor) {
        return Err(QueueError::Invariant("waiting part count changed".into()));
    }
    let delta =
        i64::try_from(i128::from(bytes) - i128::from(old_bytes)).expect("bounded submission");
    let total = graph
        .with(|g| g.backlog.bytes.checked_add_signed(delta))
        .ok_or_else(|| QueueError::Invariant("invalid waiting byte tally".into()))?;
    for (seq, event) in (prior.first..=prior.last).zip(events) {
        db.query("UPDATE backlog SET event = ? WHERE seq = ?")
            .bind(event)
            .bind(seq)
            .execute()
            .await
            .map_err(|e| QueueError::Sql(format!("waiting update: {e}")))?;
    }
    db.query("UPDATE store_meta SET value = value + ? WHERE key = ?")
        .bind(delta)
        .bind(BYTES_KEY.to_owned())
        .execute()
        .await
        .map_err(|e| QueueError::Sql(format!("waiting bytes: {e}")))?;
    graph.with(|g| {
        g.backlog.bytes = total;
        g.backlog_blocked = None;
    });
    page(db, cursor).await
}

#[cfg(test)]
mod codec_tests {
    use super::*;

    #[tokio::test]
    async fn repack_refuses_a_changed_or_admitted_row() {
        use crate::scheduler::{drives, test_db};
        let db = test_db::memory_db().await.unwrap();
        let (tree, _) = drives::script_pair().unwrap();
        let event = store::submission_events(&tree).next().unwrap();
        let text = store::encode_event(&event).unwrap();
        let original = PartRow {
            seq: 1,
            lane: Lane::Operations.column(),
            part: 0,
            parts: 1,
            actor: Some("original".to_owned()),
            submitted_ms: drives::HOST_NOW_MS,
            event: compress(&text, flate2::Compression::none()).unwrap(),
        };
        db.query("INSERT INTO backlog(seq,lane,part,parts,actor,submitted_ms,event) VALUES (?,?,?,?,?,?,?)")
            .bind(original.seq).bind(original.lane).bind(original.part).bind(original.parts)
            .bind("replacement").bind(original.submitted_ms).bind(original.event.clone())
            .execute().await.unwrap();
        let attempt = || {
            Repacked {
                original: original.clone(),
                packed: pack(&text).unwrap(),
            }
            .replace(&db)
        };
        assert!(attempt().await.is_err());
        let current = db
            .query("SELECT seq,lane,part,parts,actor,submitted_ms,event FROM backlog WHERE seq = ?")
            .bind(original.seq)
            .fetch_one::<PartRow>()
            .await
            .unwrap();
        assert_eq!(current.event, original.event);
        assert_eq!(current.actor.as_deref(), Some("replacement"));
        db.query("DELETE FROM backlog WHERE seq = ?")
            .bind(original.seq)
            .execute()
            .await
            .unwrap();
        assert!(attempt().await.is_err());
        assert!(after(&db, 0).await.unwrap().is_none());
    }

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

#[cfg(test)]
mod lane_tests {
    use super::*;
    use crate::scheduler::queue::REQUEST_PRIORITY;

    #[test]
    fn persisted_lane_numbers_do_not_determine_admission_order() {
        assert_eq!(Lane::ALL.map(Lane::column), [0, 4, 1, 2, 3]);
        assert!(Lane::ALL.is_sorted());
        let project = SubmissionSource::Operations {
            priority: REQUEST_PRIORITY,
        };
        let bulk = SubmissionSource::Operations {
            priority: REQUEST_PRIORITY - 1,
        };
        let actor = Some("operations");
        assert!(Lane::Operations.accepts(project, actor));
        assert!(Lane::PriorityOperations.accepts(project, actor));
        assert!(!Lane::PriorityOperations.accepts(project, None));
        for source in [
            bulk,
            SubmissionSource::Preheat,
            SubmissionSource::HumanRequest,
            SubmissionSource::CacheMiss,
            SubmissionSource::InexactHit,
        ] {
            assert!(!Lane::PriorityOperations.accepts(source, actor));
        }
    }
}
