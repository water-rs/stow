-- stow#878: the scheduler's whole durable state. The dependency graph
-- lives in memory; this is the flat substrate it survives a forced
-- eviction by. `event_log` is the append-only log — one row per
-- accepted event, stamped with the instant it was accepted at and
-- dropped to the watermark after each snapshot; `snapshot_chunks`
-- carries the chunked serialized graph; `store_meta` holds the
-- snapshot watermark. `published_buckets` (below) holds the index's
-- published masks as of that watermark, packed into 64 hash buckets
-- per slice. `node_digest_blocks` holds the dependency digest of every
-- node that has queue state as of the snapshot watermark, packed into
-- 1,024 fixed modulo buckets (`slot & 1023`) of sorted 36-byte
-- `(slot: u32 LE, digest: [u8; 32])` records (keeping each bucket's
-- `hex(entries)` string under V8's 128 KiB `kMaxRegularHeapObjectSize`
-- even at 1M slots so reads stay in `NEW_SPACE`). Fresh merges stay in
-- the graph's in-memory `digest_overlay` (durably backed by `event_log`
-- `Submit` rows until the next snapshot flushes them into
-- `node_digest_blocks`), a reused slot overwrites its entry, a vacant
-- slot's stale entry is harmless until its reuse, and a replay writes
-- nothing. `meter` (stow#931) is the one-row checkpoint of
-- the day's billed totals — `seq` is the last `event_log` seq whose
-- append they already cover; request code and the alarm only UPDATE
-- the row, never create it.
CREATE TABLE IF NOT EXISTS event_log (
    seq INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    event TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshot_chunks (
    chunk INTEGER PRIMARY KEY,
    payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS store_meta (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS node_digest_blocks (
    bucket INTEGER PRIMARY KEY,
    entries BLOB NOT NULL
);
-- `published_buckets` holds the unit-shape mask of every task id the
-- index serves, as of the snapshot watermark, packed into 64 fixed
-- buckets (`key[0] & 63`) per slice: `slice` is the slice's persisted
-- target and rustc ids (target << 8 | rustc), `bucket` is `0..64`, and
-- `entries` is a sorted BLOB of 17-byte `(key: [u8; 16], mask: u8)`
-- records with non-zero masks. A key lives in one slice, since its task
-- id embeds the target and rustc. Point lookups and full-slice listings
-- each read at most 64 rows per slice. Only a snapshot's storage turn
-- writes it (merging upserts and deletes per bucket, deleting buckets
-- that become empty); the graph holds the changes since and a replay
-- rebuilds them from the log tail. The table refills from the slice
-- reports after a reset.
CREATE TABLE IF NOT EXISTS published_buckets (
    slice INTEGER NOT NULL,
    bucket INTEGER NOT NULL,
    entries BLOB NOT NULL,
    PRIMARY KEY (slice, bucket)
) WITHOUT ROWID;
-- `backlog` (stow#1501) holds the submissions the graph's memory lines
-- had no room for, verbatim: one row per `Submit` part of a tree, in
-- the JSON the event log would hold it as, so admitting an entry
-- appends its rows to `event_log` unchanged. `seq` is the arrival
-- order and an entry's parts are consecutive; `lane` ranks the entry
-- points for admission (0 the human lane, 1 operations, 2 the CLI's
-- misses, 3 preheat) and FIFO holds within one lane by `seq`. `parts`
-- is the entry's part count, on every row; `actor` is the verified
-- run behind the first part's request. The count and bytes of the
-- entries held live in `store_meta` (`backlog_entries_<lane>` and
-- `backlog_bytes`), moved in the turn that writes or deletes the rows.
CREATE TABLE IF NOT EXISTS backlog (
    seq INTEGER PRIMARY KEY,
    lane INTEGER NOT NULL,
    part INTEGER NOT NULL,
    parts INTEGER NOT NULL,
    actor TEXT,
    -- The unix-ms instant the entry was submitted: an admitted entry
    -- merges (and logs) at it, so its time in the backlog counts toward
    -- its rank.
    submitted_ms INTEGER NOT NULL,
    event TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS backlog_lane ON backlog(lane, seq);
-- `memory_line` (stow#1501) holds the operator's `memory-line set`: the
-- graph's memory lines in resident bytes, which replace the deploy
-- bindings once a row exists. It lives outside the graph so it reads
-- and sets while the graph cannot wake.
CREATE TABLE IF NOT EXISTS memory_line (
    id INTEGER PRIMARY KEY CHECK (id = 0),
    normal_line_bytes INTEGER NOT NULL,
    small_line_bytes INTEGER NOT NULL,
    small_increment_bytes INTEGER NOT NULL,
    set_at TEXT NOT NULL,
    actor TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meter (
    id INTEGER PRIMARY KEY CHECK (id = 0),
    day TEXT NOT NULL,
    rows_read INTEGER NOT NULL,
    rows_written INTEGER NOT NULL,
    seq INTEGER NOT NULL
);
INSERT INTO meter VALUES (0, '', 0, 0, 0);