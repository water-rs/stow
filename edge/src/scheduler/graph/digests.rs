//! The dependency digests task ids spell, which live in storage
//! (`node_digest_blocks`) plus an in-memory [`DigestOverlay`] for fresh
//! state slots created since the last snapshot.
//!
//! A node's task id is minted from its interned fields and the 32-byte
//! digest of its resolved dependency subgraph. No scheduling decision
//! reads the digest, so `node_digest_blocks` holds it as of the snapshot
//! watermark, packed into [`DIGEST_BUCKETS`] (1,024) fixed modulo buckets
//! (`slot & 1023`) of sorted 36-byte `(slot: u32 LE, digest: [u8; 32])`
//! records (`store.rs`). Fresh merges since the last snapshot land in
//! [`DigestOverlay`] (durably backed by `event_log` `Submit` rows until
//! the next snapshot flushes them into `node_digest_blocks`). A caller
//! that needs a task id resolves overlay slots in memory, reads only
//! the remaining slots from `node_digest_blocks`, and hands the graph a
//! [`DigestSource`]; the graph itself never awaits.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::published::{Fetched, PublishedNeeds, PublishedSource};
use super::{IdKey, SliceId};
use crate::errors::QueueError;

/// The dependency digest of one node: the 32 bytes its task id spells as
/// 64 hex digits.
pub type Digest = [u8; 32];

/// A fresh node's digest, by the state slot the merge gave it.
pub type FreshDigest = (u32, Digest);

/// Fixed number of `node_digest_blocks` buckets: modulo `slot & 1023`
/// caps any snapshot flush at 1,024 rows, keeps listing reads flat
/// across fixture sizes, and keeps each bucket's `hex(entries)` string
/// around ~70 KiB at 1M slots (strictly below V8's 128 KiB
/// `kMaxRegularHeapObjectSize` so strings never promote to `LO_SPACE`).
pub const DIGEST_BUCKETS: u32 = 1_024;

/// The `node_digest_blocks` bucket holding state slot `slot` (`0..1024`).
#[must_use]
pub const fn digest_bucket(slot: u32) -> u16 {
    (slot & (DIGEST_BUCKETS - 1)) as u16
}

/// Fresh state-slot digests allocated since the last snapshot, keyed by
/// `(bucket, slot)` so snapshot flushes drain each touched bucket in
/// ascending slot order without rescanning or sorting.
#[derive(Debug, Default)]
pub(super) struct DigestOverlay {
    changes: BTreeMap<(u16, u32), Digest>,
}

impl DigestOverlay {
    /// The digest recorded for `slot` since the last snapshot, if any.
    pub(super) fn get(&self, slot: u32) -> Option<Digest> {
        self.changes.get(&(digest_bucket(slot), slot)).copied()
    }

    /// Record or overwrite the digest of fresh/reused state slot `slot`.
    pub(super) fn insert(&mut self, slot: u32, digest: Digest) {
        self.changes.insert((digest_bucket(slot), slot), digest);
    }

    /// Drop a vacated slot from the unflushed overlay so a snapshot does
    /// not write a dead entry.
    pub(super) fn remove(&mut self, slot: u32) {
        self.changes.remove(&(digest_bucket(slot), slot));
    }

    /// Distinct buckets currently holding at least one unflushed entry,
    /// ascending (`0..1024`).
    pub(super) fn dirty_buckets(&self) -> Vec<u16> {
        if self.changes.is_empty() {
            return Vec::new();
        }
        let mut buckets = Vec::new();
        let mut bucket = 0u16;
        while let Some((&(found, _), _)) = self.changes.range((bucket, 0)..).next() {
            buckets.push(found);
            if u32::from(found) + 1 >= DIGEST_BUCKETS {
                break;
            }
            bucket = found + 1;
        }
        buckets
    }

    /// Unflushed `(slot, digest)` entries in `bucket`, sorted ascending
    /// by `slot`.
    pub(super) fn bucket_entries(&self, bucket: u16) -> Vec<FreshDigest> {
        self.changes
            .range((bucket, 0)..=(bucket, u32::MAX))
            .map(|(&(_, slot), &digest)| (slot, digest))
            .collect()
    }

    /// Every unflushed `(slot, digest)` entry, for fixture seeding flushes.
    pub(super) fn all_entries(&self) -> Vec<FreshDigest> {
        self.changes
            .iter()
            .map(|(&(_, slot), &digest)| (slot, digest))
            .collect()
    }

    pub(super) fn clear(&mut self) {
        self.changes = BTreeMap::new();
    }

    pub(super) fn len(&self) -> usize {
        self.changes.len()
    }

    /// The entries' own size, excluding the tree's node overhead.
    pub(super) fn heap_bytes(&self) -> usize {
        self.changes.len() * size_of::<((u16, u32), Digest)>()
    }
}

/// Where the graph reads a dependency digest from while it mints a
/// task id.
pub trait DigestSource {
    /// The digest stored for state slot `slot`.
    ///
    /// # Errors
    /// `QueueError::Invariant` when the source holds none: every live
    /// state slot has a row, so a missing one is a corrupt store.
    fn digest(&mut self, slot: u32) -> Result<Digest, QueueError>;
}

/// Digests resolved from `digest_overlay` and `node_digest_blocks`, by
/// state slot.
#[derive(Debug, Default, Clone)]
pub struct Digests(HashMap<u32, Digest>);

impl Digests {
    pub(crate) fn insert(&mut self, slot: u32, digest: Digest) {
        self.0.insert(slot, digest);
    }

    /// Whether a row was read for `slot`.
    pub(crate) fn holds(&self, slot: u32) -> bool {
        self.0.contains_key(&slot)
    }

    /// The digest read for `slot`, if any.
    #[cfg(test)]
    pub(crate) fn digest_for_test(&self, slot: u32) -> Option<Digest> {
        self.0.get(&slot).copied()
    }
}

impl FromIterator<FreshDigest> for Digests {
    fn from_iter<T: IntoIterator<Item = FreshDigest>>(iter: T) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl DigestSource for Digests {
    fn digest(&mut self, slot: u32) -> Result<Digest, QueueError> {
        self.0.get(&slot).copied().ok_or_else(|| {
            QueueError::Invariant(format!("no digest row was read for state slot {slot}"))
        })
    }
}

/// A source that records the rows asked of it and answers with zeros: a
/// read-only graph pass run against it names exactly the digest rows
/// and published rows a second pass, run against the real [`Reads`],
/// consults.
#[derive(Debug, Default)]
pub struct Wanted {
    slots: BTreeSet<u32>,
    published: PublishedNeeds,
}

impl Wanted {
    /// The recorded state slots, ascending.
    pub fn slots(&self) -> Vec<u32> {
        self.slots.iter().copied().collect()
    }

    /// The published rows the pass looked up.
    pub const fn published(&self) -> &PublishedNeeds {
        &self.published
    }
}

impl DigestSource for Wanted {
    fn digest(&mut self, slot: u32) -> Result<Digest, QueueError> {
        self.slots.insert(slot);
        Ok([0; 32])
    }
}

impl PublishedSource for Wanted {
    fn mask(
        &mut self,
        key: &IdKey,
        slice: impl FnOnce() -> Option<SliceId>,
    ) -> Result<u8, QueueError> {
        self.published.mask(key, slice)
    }

    fn members(&mut self, slice: SliceId) -> Result<Vec<(IdKey, u8)>, QueueError> {
        self.published.members(slice)
    }
}

/// The rows a read-only graph pass consults, read from storage: the
/// dependency digests and the published masks.
#[derive(Debug, Default)]
pub struct Reads {
    /// The resolved state-slot digests (`digest_overlay` + `node_digest_blocks`).
    pub digests: Digests,
    /// The `published_buckets` rows.
    pub published: Fetched,
}

impl DigestSource for Reads {
    fn digest(&mut self, slot: u32) -> Result<Digest, QueueError> {
        self.digests.digest(slot)
    }
}

impl PublishedSource for Reads {
    fn mask(
        &mut self,
        key: &IdKey,
        slice: impl FnOnce() -> Option<SliceId>,
    ) -> Result<u8, QueueError> {
        self.published.mask(key, slice)
    }

    fn members(&mut self, slice: SliceId) -> Result<Vec<(IdKey, u8)>, QueueError> {
        self.published.members(slice)
    }
}
