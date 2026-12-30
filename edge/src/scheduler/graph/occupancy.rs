//! What the graph holds, by structure: the occupancy line the wake and
//! the budget probe log, and the byte total it accounts for.
//!
//! Counts that the standard library does not expose are estimates from
//! the entry sizes and the B-tree's node layout; every other figure is
//! an allocated capacity. Allocator free space and transient memory
//! stay outside the total, so Wasm linear memory exceeds it by exactly
//! that slack and by the inner strings of the wire records counted
//! inline.

use std::collections::BTreeSet;

use orx_split_vec::{Collection, PinnedVec};

use super::node::{Extra, Node, State, Status};
use super::{FeedSession, Graph, RequestRecord, StagedSlice};

/// Keys a B-tree node holds at most (`2 * B - 1` with `B = 6`).
const BTREE_NODE_KEYS: usize = 11;

/// Keys an average node holds: a tree grown by inserts settles near
/// two thirds full.
const BTREE_NODE_FILL: usize = 7;

/// Heap bytes of a B-tree of `len` entries of `entry` bytes each: the
/// leaves that hold them plus the internal nodes above, an internal
/// node adding one child pointer per slot to a leaf's layout.
pub(super) const fn btree_bytes(len: usize, entry: usize) -> usize {
    // Parent pointer, then the parent index and length in one word.
    let header = 2 * size_of::<usize>();
    let leaf = header + BTREE_NODE_KEYS * entry;
    let internal = leaf + (BTREE_NODE_KEYS + 1) * size_of::<usize>();
    let leaves = len.div_ceil(BTREE_NODE_FILL);
    leaves * leaf + leaves.div_ceil(BTREE_NODE_FILL) * internal
}

/// Heap bytes of a `BTreeSet<T>` of `len` entries.
const fn set_bytes<T>(len: usize) -> usize {
    btree_bytes(len, size_of::<T>())
}

/// Heap bytes of a `BTreeMap<K, V>` of `len` entries.
pub(super) const fn map_bytes<K, V>(len: usize) -> usize {
    btree_bytes(len, size_of::<K>() + size_of::<V>())
}

/// The ready queues of one runner family: the map over the classes and
/// the set under each.
fn ready_bytes(classes: &super::ReadyClasses) -> usize {
    map_bytes::<super::ReadyClass, BTreeSet<(i64, u32)>>(classes.len())
        + classes
            .values()
            .map(|set| set_bytes::<(i64, u32)>(set.len()))
            .sum::<usize>()
}

/// A feed session's own bytes and its staged pages: each page's
/// entries inline (the inner strings of an entry are not counted) and
/// its hashes.
fn feed_session_bytes(hour: &str, session: &FeedSession) -> usize {
    size_of::<FeedSession>()
        + hour.len()
        + session.state.capacity()
        + session.staged.capacity() * size_of::<Vec<stow_types::api::SchedulerDemandEntry>>()
        + session
            .staged
            .iter()
            .map(|page| page.capacity() * size_of::<stow_types::api::SchedulerDemandEntry>())
            .sum::<usize>()
        + session
            .page_hashes
            .iter()
            .chain(&session.chain_hashes)
            .map(|hash| size_of::<String>() + hash.capacity())
            .sum::<usize>()
}

/// A request record's own bytes and its strings.
fn request_bytes(id: &str, record: &RequestRecord) -> usize {
    let optional = |text: &Option<String>| text.as_ref().map_or(0, String::capacity);
    id.len()
        + size_of::<RequestRecord>()
        + size_of::<stow_types::api::RequestAdmission>()
        + record.admission.request_id.capacity()
        + record.state.capacity()
        + optional(&record.run_id)
        + optional(&record.run_url)
        + optional(&record.outcome_json)
        + optional(&record.error)
}

/// A staged slice report's folded `(IdKey -> mask)` map and metadata.
const fn staged_bytes(staged: &StagedSlice) -> usize {
    size_of::<StagedSlice>() + map_bytes::<super::IdKey, u8>(staged.masks.len())
}

/// The counts the resident-bytes formula reads: the ones a snapshot
/// head records, the interned text, the ready entries and the folded
/// masks of any staged full slice reports. Every one is held as a count,
/// so a graph's footprint is known in O(1) per event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::scheduler) struct ResidentCounts {
    /// Node slots, freed ones included until the next compaction.
    pub(in crate::scheduler) nodes: usize,
    /// State slots, vacant ones included.
    pub(in crate::scheduler) states: usize,
    /// Dependency edges.
    pub(in crate::scheduler) edges: usize,
    /// Interned strings.
    pub(in crate::scheduler) strings: usize,
    /// Bytes of interned text and the sparse decoded profiles.
    pub(in crate::scheduler) text: usize,
    /// Entries of the ready queues.
    pub(in crate::scheduler) ready: usize,
    /// Folded `(IdKey -> mask)` entries held in staged full slice reports.
    pub(in crate::scheduler) staged_masks: usize,
}

/// What a merge adds to the structures [`resident_bytes`] counts,
/// against the graph as it stands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::scheduler) struct Growth {
    /// Nodes no live node holds the id of.
    pub(in crate::scheduler) nodes: usize,
    /// A retained node would acquire another invocation spelling.
    pub(in crate::scheduler) strengthens: bool,
    /// New and retained nodes that need a queue state slot.
    pub(in crate::scheduler) stateful: usize,
    /// Dependency edges of the new nodes.
    pub(in crate::scheduler) edges: usize,
    /// Strings the interner does not hold yet.
    pub(in crate::scheduler) strings: usize,
    /// Bytes of those strings and their sparse decoded profiles.
    pub(in crate::scheduler) text: usize,
}

impl ResidentCounts {
    /// The bytes these counts hold, by [`resident_bytes`].
    pub(in crate::scheduler) fn bytes(&self) -> u64 {
        u64::try_from(resident_bytes(self)).expect("resident bytes fit u64")
    }

    /// These counts after a merge of `growth`: a new state takes a
    /// vacant slot before it grows the slab, and each stateful node
    /// may enter the ready queue.
    pub(in crate::scheduler) const fn grown(self, growth: Growth, vacant_states: usize) -> Self {
        Self {
            nodes: self.nodes + growth.nodes,
            states: self.states + growth.stateful.saturating_sub(vacant_states),
            edges: self.edges + growth.edges,
            strings: self.strings + growth.strings,
            text: self.text + growth.text,
            ready: self.ready + growth.stateful,
            staged_masks: self.staged_masks,
        }
    }

    /// These counts once a compaction dropped `freed` node records and
    /// their edges.
    const fn compacted(self, freed: Freed) -> Self {
        Self {
            nodes: self.nodes - freed.nodes,
            edges: self.edges - freed.edges,
            ..self
        }
    }
}

/// The freed node records a compaction would drop, and their edges.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::scheduler) struct Freed {
    nodes: usize,
    edges: usize,
}

/// The room the memory lines leave a run of merges, judged by
/// increment (stow#1501).
///
/// A completion frees a node's queue state at once — the next new
/// state takes the vacant slot, which [`ResidentCounts::grown`]
/// counts — but a freed node record and its edges stay in their arenas
/// until a compaction squeezes them out, which the graph runs on its
/// own only once they are an eighth of the arena, and at every
/// snapshot. So the room is judged twice: against the counts the graph
/// holds, and, when that fails and at least `COMPACT_FLOOR` freed
/// records wait, against the counts a compaction would leave; a merge
/// that fits only the second way compacts the graph first
/// ([`Self::compact`]). Admission counts released node and edge
/// storage as reusable. Keep the existing strings in
/// this bound because a merge can immediately intern them again.
/// The graph's own compaction policy is unchanged:
/// each forced compaction drops at least `COMPACT_FLOOR` records and
/// admits the merge that needed it.
#[derive(Debug, Clone, Copy)]
pub(in crate::scheduler) struct Room {
    counts: ResidentCounts,
    vacant_states: usize,
    /// What a compaction would drop, while none is planned.
    freed: Option<Freed>,
    compact: bool,
}

impl Room {
    /// The room `graph` leaves now.
    pub(in crate::scheduler) fn of(graph: &Graph) -> Self {
        let nodes = graph.counts[Status::Free.index()] as usize;
        Self {
            counts: graph.resident_counts(),
            vacant_states: graph.vacant_states(),
            freed: (nodes >= super::COMPACT_FLOOR).then_some(Freed {
                nodes,
                edges: graph.free_edges,
            }),
            compact: false,
        }
    }

    /// The counts after reclaiming any available space,
    /// without changing the graph.
    pub(super) fn reusable_counts(&self) -> ResidentCounts {
        self.freed
            .map_or(self.counts, |freed| self.counts.compacted(freed))
    }

    /// Take a merge of `growth` when the lines admit its increment,
    /// compacting first (on paper; [`Self::compact`] says whether the
    /// graph must) when only a compaction makes room. Return the growth
    /// on refusal so the next pass can price it against current vacancies.
    pub(in crate::scheduler) fn take(
        &mut self,
        settings: &crate::scheduler::queue::SchedulerSettings,
        growth: Growth,
    ) -> Result<(), Growth> {
        let judge = |counts: ResidentCounts| {
            let after = counts.grown(growth, self.vacant_states);
            let resident = counts.bytes();
            let increment = after.bytes().saturating_sub(resident);
            (settings.admits(resident, increment), after)
        };
        let (fits, after) = judge(self.counts);
        let (fits, after) = match self.freed {
            Some(_) if !fits => {
                let judged = judge(self.reusable_counts());
                if judged.0 {
                    self.freed = None;
                    self.compact = true;
                }
                judged
            }
            _ => (fits, after),
        };
        if !fits {
            return Err(growth);
        }
        self.counts = after;
        self.vacant_states -= self.vacant_states.min(growth.stateful);
        Ok(())
    }

    /// Whether the merges taken need the graph compacted first.
    pub(in crate::scheduler) const fn compact(&self) -> bool {
        self.compact
    }
}

/// What a graph of `counts` holds, by formula: every arena, index and
/// queue sized from the counts a snapshot head records, the interned
/// text and the ready entries. It tracks the occupancy line to within
/// a percent at the density production wakes at (the test pins it).
///
/// Delegates to [`stow_types::do_budgets::ResidentCounts`] so the edge
/// and the release gate evaluate the exact same formula.
pub(in crate::scheduler) fn resident_bytes(counts: &ResidentCounts) -> usize {
    const {
        assert!(size_of::<Node>() == stow_types::do_budgets::GRAPH_NODE_BYTES);
        assert!(size_of::<State>() == stow_types::do_budgets::GRAPH_STATE_BYTES);
        assert!(size_of::<(i64, u32)>() == stow_types::do_budgets::GRAPH_READY_ENTRY_BYTES);
        assert!(
            size_of::<super::IdKey>() + size_of::<u8>()
                == stow_types::do_budgets::GRAPH_STAGED_MASK_ENTRY_BYTES
        );
    }
    let shared = stow_types::do_budgets::ResidentCounts {
        nodes: counts.nodes as u64,
        states: counts.states as u64,
        edges: counts.edges as u64,
        strings: counts.strings as u64,
        text: counts.text as u64,
        ready: counts.ready as u64,
        staged_masks: counts.staged_masks as u64,
    };
    usize::try_from(shared.resident_bytes_target()).expect("resident bytes fit usize")
}

/// Heap bytes by structure. [`Self::accounted`] is their sum.
#[derive(Debug, Clone, Copy)]
pub(super) struct Occupancy {
    pub(super) node: usize,
    pub(super) state: usize,
    pub(super) free_state: usize,
    pub(super) demand: usize,
    pub(super) intern: usize,
    pub(super) priority: usize,
    pub(super) task_id_index: usize,
    pub(super) identity_index: usize,
    pub(super) edge_array: usize,
    pub(super) edge_overlay: usize,
    pub(super) published_overlay: usize,
    pub(super) extra: usize,
    /// The seven per-status candidate bitsets.
    pub(super) by_status: usize,
    /// Both families' ready queues.
    pub(super) ready: usize,
    /// The pending index: ages, the human lane and the inflight set.
    pub(super) pending_index: usize,
    /// Requests, demand batches, external runs and feed sessions.
    pub(super) side_tables: usize,
    pub(super) staged_slices: usize,
}

impl Occupancy {
    /// Every counted byte.
    pub(super) const fn accounted(&self) -> usize {
        self.node
            + self.state
            + self.free_state
            + self.demand
            + self.intern
            + self.priority
            + self.task_id_index
            + self.identity_index
            + self.edge_array
            + self.edge_overlay
            + self.published_overlay
            + self.extra
            + self.by_status
            + self.ready
            + self.pending_index
            + self.side_tables
            + self.staged_slices
    }
}

impl Graph {
    /// Heap bytes of every structure the graph holds.
    pub(super) fn occupancy(&self) -> Occupancy {
        Occupancy {
            node: self.nodes.capacity() * size_of::<Node>(),
            state: self.states.capacity() * size_of::<State>(),
            free_state: self.free_states.heap_bytes(),
            demand: self.demand.heap_bytes(),
            intern: self.intern.heap_bytes() + self.profiles.bytes(),
            priority: self.priorities.heap_bytes(),
            task_id_index: self.ids.heap_bytes(),
            identity_index: self.idents.heap_bytes(),
            edge_array: self.edges.array_bytes(),
            edge_overlay: self.edges.overlay_bytes(),
            published_overlay: self.published.heap_bytes(),
            extra: self.extras.capacity() * size_of::<(u32, Extra)>(),
            by_status: self
                .by_status
                .iter()
                .map(|bits| size_of_val(bits.as_slice()))
                .sum(),
            ready: ready_bytes(&self.ready)
                + ready_bytes(&self.ready_macos)
                + set_bytes::<(i64, u32)>(self.deferred.len())
                + set_bytes::<(i64, u32)>(self.deferred_macos.len()),
            pending_index: map_bytes::<i64, u32>(self.pending_ages.len())
                + set_bytes::<u32>(self.human_pending.len())
                + set_bytes::<u32>(self.inflight.len()),
            side_tables: self
                .requests
                .iter()
                .map(|(id, record)| request_bytes(id, record))
                .sum::<usize>()
                + map_bytes::<String, RequestRecord>(self.requests.len())
                + self
                    .demand_batches
                    .iter()
                    .map(|(id, (hash, _))| id.len() + hash.capacity())
                    .sum::<usize>()
                + map_bytes::<String, (String, i64)>(self.demand_batches.len())
                + self
                    .feed_sessions
                    .iter()
                    .map(|(hour, session)| feed_session_bytes(hour, session))
                    .sum::<usize>()
                + map_bytes::<String, FeedSession>(self.feed_sessions.len())
                + self.external_runs.capacity() * size_of::<(u64, u8)>(),
            staged_slices: self.staged_slices.values().map(staged_bytes).sum::<usize>()
                + map_bytes::<super::SliceId, StagedSlice>(self.staged_slices.len()),
        }
    }

    /// The counts [`resident_bytes`] reads, held now. Constant time
    /// but for the ready queues, one per rank-operand class.
    pub(in crate::scheduler) fn resident_counts(&self) -> ResidentCounts {
        ResidentCounts {
            nodes: self.nodes.len(),
            states: self.states.len(),
            edges: self.edges.len(),
            strings: self.intern.len(),
            text: self.intern.text_len() + self.profiles.bytes(),
            ready: self.ready_sets().map(BTreeSet::len).sum::<usize>()
                + self.deferred.len()
                + self.deferred_macos.len(),
            staged_masks: self
                .staged_slices
                .values()
                .map(|staged| staged.masks.len())
                .sum(),
        }
    }

    /// Bytes the graph holds, by [`resident_bytes`].
    pub(in crate::scheduler) fn resident_bytes(&self) -> u64 {
        self.resident_counts().bytes()
    }

    /// Fail unless the graph's resident bytes are within `budget`.
    ///
    /// # Errors
    /// `QueueError::GraphExceedsBudget` past it.
    pub(in crate::scheduler) fn ensure_within(
        &self,
        budget: u64,
    ) -> Result<(), crate::errors::QueueError> {
        let needed = self.resident_bytes();
        if needed > budget {
            return Err(crate::errors::QueueError::GraphExceedsBudget { needed, budget });
        }
        Ok(())
    }

    /// Vacant state slots a new state takes before the slab grows.
    pub(in crate::scheduler) const fn vacant_states(&self) -> usize {
        self.free_states.len()
    }

    /// What merging `validated` would add to the counted structures,
    /// without changing the graph. A retained node costs a state slot
    /// and ready entry if its publication no longer covers it. A new node
    /// costs its record, its slots in the two indexes and its edges
    /// (kept until a compaction even when it is born published and
    /// released at once), a queue state and a ready entry when it is
    /// not published, and the strings the interner does not hold. The
    /// merge's other additions are constants: a priority value in the
    /// pool, a pending-age key per merge instant and a target or rustc
    /// id (at most 256 each), and one B-tree entry per human-lane node.
    ///
    /// The task ids the merge would report unpublished — a held node
    /// that has not published, a new one that takes a state — are
    /// pushed onto `unpublished`, as [`Graph::merge_validated`] reports
    /// them.
    ///
    /// # Errors
    /// `QueueError::Invariant` when `base` lacks a row the merge reads.
    pub(in crate::scheduler) fn merge_growth(
        &self,
        validated: &super::ValidatedSubmission<'_>,
        base: &mut impl super::PublishedSource,
        unpublished: &mut Vec<String>,
    ) -> Result<Growth, crate::errors::QueueError> {
        let super::ValidatedSubmission { tree, ids, covered } = validated;
        let mut growth = Growth::default();
        let mut configured = 0;
        let mut profiles = 0;
        let mut seen = std::collections::HashSet::new();
        let mut strings = std::collections::HashSet::new();
        for (sub, keys) in tree.nodes.iter().zip(ids) {
            if let Some(ix) = self.find_key(keys.key) {
                growth.strengthens |= self.strengthens(ix, sub);
                if !covered.contains(&keys.key)
                    && self.needs_rebuild(ix, sub, &keys.key, base)?
                    && seen.insert(keys.key)
                {
                    growth.stateful += 1;
                    unpublished.push(sub.task_id.clone());
                } else if self.node(ix).status != Status::Published {
                    unpublished.push(sub.task_id.clone());
                }
                continue;
            }
            if !seen.insert(keys.key) {
                continue;
            }
            growth.nodes += 1;
            growth.edges += sub.deps.len();
            let explicit =
                sub.explicit_spelling == stow_types::public_cache::ExplicitSpelling::KeysApart;
            let published = self.published_mask(&keys.key, base, || {
                self.slice_lookup(sub.target.as_str(), sub.rustc_version.as_str())
            })?;
            // A target the graph has not held yet has its masks by the
            // same rule the merge derives them with.
            let own = super::configured_mask(sub.host_side, &sub.profile).unwrap_or_else(|| {
                self.target_lookup(sub.target.as_str()).map_or_else(
                    || {
                        super::node_published_mask(
                            sub.host_side,
                            sub.target.as_str(),
                            sub.explicit_spelling,
                        )
                    },
                    |target| {
                        self.targets[usize::from(target)].own_masks[usize::from(sub.host_side)]
                            [usize::from(explicit)]
                    },
                )
            });
            if published & own != own {
                growth.stateful += 1;
                unpublished.push(sub.task_id.clone());
            }
            if let Some(encoded) = super::profiles::encode(&sub.profile) {
                configured += 1;
                if self.intern.get(&encoded).is_none() && strings.insert(encoded.clone()) {
                    profiles += 1;
                    growth.strings += 1;
                    growth.text += encoded.len()
                        + super::profiles::settings_bytes(
                            sub.profile.effective().expect("encoded configured profile"),
                        );
                }
            }
            let version = sub.version.to_string();
            let features = sub.features_json.raw();
            for text in [sub.crate_name.as_str(), version.as_str(), features.as_str()] {
                if self.intern.get(text).is_none() && strings.insert(text.to_owned()) {
                    growth.strings += 1;
                    growth.text += text.len();
                }
            }
        }
        growth.text += super::profiles::table_bytes(configured, profiles);
        Ok(growth)
    }

    /// Occupancy and allocated buffer sizes, with the Wasm linear memory
    /// the isolate holds (wasm32 only). `accounted_storage_bytes` sums
    /// every structure's field below, the ready queues, bitsets, pending
    /// index, side tables and staged slices included; what remains of
    /// the linear memory is allocator free space, the wire records'
    /// inner strings and transient memory.
    pub(in crate::scheduler) fn trace_occupancy(&self, drive: &str, phase: &str, boundary: &str) {
        let held = self.occupancy();
        let met_edges = self.edges.met_count();
        let fan_in = self.edges.fan_in();
        tracing::info!(
            drive,
            phase,
            boundary,
            graph_loaded = true,
            retained_nodes = self.nodes.len() - self.counts[Status::Free.index()] as usize,
            node_slots = self.nodes.len(),
            node_capacity = self.nodes.capacity(),
            node_fragments = self.nodes.fragments().len(),
            node_storage_bytes = held.node,
            active_states = self.states.len() - self.free_states.len(),
            state_slots = self.states.len(),
            state_capacity = self.states.capacity(),
            state_fragments = self.states.fragments().len(),
            state_storage_bytes = held.state,
            free_state_slots = self.free_states.len(),
            free_state_storage_bytes = held.free_state,
            demand_storage_bytes = held.demand,
            intern_storage_bytes = held.intern,
            ready_entries = self.ready_sets().map(BTreeSet::len).sum::<usize>(),
            ready_classes = self.ready.len() + self.ready_macos.len(),
            ready_storage_bytes = held.ready,
            by_status_storage_bytes = held.by_status,
            priority_values = self.priorities.len(),
            priority_storage_bytes = held.priority,
            task_id_index_bytes = held.task_id_index,
            identity_index_bytes = held.identity_index,
            dependency_edges = self.edges.len(),
            met_edges,
            fan_in_dependencies = fan_in.dependencies,
            fan_in_max = fan_in.max,
            edge_array_storage_bytes = held.edge_array,
            edge_overlay_bytes = held.edge_overlay,
            published_identities = self.published_ids,
            published_overlay_entries = self.published.len(),
            published_overlay_bytes = held.published_overlay,
            pending_age_entries = self.pending_ages.len(),
            human_pending_entries = self.human_pending.len(),
            inflight_entries = self.inflight.len(),
            pending_index_bytes = held.pending_index,
            extra_entries = self.extras.len(),
            extra_capacity = self.extras.capacity(),
            extra_entry_bytes = size_of::<(u32, Extra)>(),
            extra_storage_bytes = held.extra,
            request_entries = self.requests.len(),
            feed_session_entries = self.feed_sessions.len(),
            staged_slice_entries = self.staged_slices.len(),
            side_table_bytes = held.side_tables,
            staged_slice_bytes = held.staged_slices,
            accounted_storage_bytes = held.accounted(),
            resident_bytes = self.resident_bytes(),
            wasm_linear_bytes = super::super::memory::linear_bytes(),
            "budget graph occupancy"
        );
    }
}

#[cfg(test)]
mod tests {
    use stow_types::do_budgets::{
        DEFAULT_NORMAL_MEMORY_LINE, DEFAULT_SMALL_MEMORY_LINE, GRAPH_NODE_BYTES, GRAPH_STATE_BYTES,
        ISOLATE_MEMORY_BYTES, MEMORY_ALERT_LINE,
    };

    use super::{Node, ResidentCounts, State, btree_bytes, resident_bytes};

    #[test]
    fn admission_prices_the_same_slots_as_the_resident_tables() {
        use super::super::index::IxTable;

        let table = |entries| {
            let mut index = IxTable::default();
            index.clear_for(entries);
            index.heap_bytes()
        };
        // Stay within one arena chunk and the same bitset byte.
        let base = ResidentCounts {
            nodes: 9,
            strings: 9,
            ..ResidentCounts::default()
        };
        let more_nodes = ResidentCounts { nodes: 14, ..base };
        let more_strings = ResidentCounts {
            strings: 14,
            ..base
        };
        let extra = table(14) - table(9);
        assert_eq!(
            resident_bytes(&more_nodes) - resident_bytes(&base),
            2 * extra
        );
        assert_eq!(
            resident_bytes(&more_strings) - resident_bytes(&base),
            extra + 5 * size_of::<u32>()
        );
    }

    #[test]
    fn admission_prices_edge_fragments_at_every_boundary() {
        use super::super::edges::Edges;

        let base = ResidentCounts {
            nodes: 2,
            ..ResidentCounts::default()
        };
        let mut graph = Edges::default();
        let empty = graph.array_bytes();
        for edges in [0, 1, 7, 8, 9, 1023, 1024, 1025, 8191, 8192, 8193] {
            for i in graph.len()..edges {
                graph.load(1, u8::try_from(i % 16).unwrap()).unwrap();
            }
            graph.rebuild_reverse(base.nodes, std::iter::once((0, 0, edges)));
            let counts = ResidentCounts { edges, ..base };
            assert_eq!(
                resident_bytes(&counts) - resident_bytes(&base) + empty,
                graph.array_bytes(),
                "edge count {edges}"
            );
        }
        graph.compact(std::iter::empty(), &[0, 1]);
        graph.rebuild_reverse(base.nodes, std::iter::empty());
        assert!(graph.array_bytes() <= empty);
        graph.load(1, 1).unwrap();
        graph.rebuild_reverse(base.nodes, std::iter::once((0, 0, 1)));
        assert_eq!(graph.array_bytes(), empty);
    }

    #[test]
    fn btree_estimate_grows_with_entries_and_vanishes_when_empty() {
        assert_eq!(btree_bytes(0, 16), 0);
        assert!(btree_bytes(7, 16) > 7 * 16, "nodes carry spare slots");
        assert!(btree_bytes(7_000, 16) > 7_000 * 16 * 3 / 2);
        assert!(btree_bytes(7_000, 16) > btree_bytes(6_000, 16));
    }

    /// Pin record layouts and assert a 544k-node production wave fits within
    /// the hard 85 MB wake ceiling (`DEFAULT_SMALL_MEMORY_LINE`) on every merge.
    #[test]
    fn production_wave_544k_nodes_stays_within_memory_bounds() {
        assert_eq!(size_of::<Node>(), 44);
        assert_eq!(size_of::<State>(), 24);
        assert_eq!(size_of::<Node>(), GRAPH_NODE_BYTES);
        assert_eq!(size_of::<State>(), GRAPH_STATE_BYTES);
        assert_eq!(
            crate::scheduler::queue::DEFAULT_MEMORY_LINE,
            DEFAULT_NORMAL_MEMORY_LINE
        );
        assert_eq!(
            crate::scheduler::queue::DEFAULT_SMALL_MEMORY_LINE,
            DEFAULT_SMALL_MEMORY_LINE
        );
        assert_eq!(MEMORY_ALERT_LINE, 68_000_000);
        assert_eq!(ISOLATE_MEMORY_BYTES, 128_000_000);

        // Marginal cost per full 1024-group flag chunk.
        let base = resident_bytes(&ResidentCounts {
            nodes: 1024,
            states: 1024,
            edges: 8 * 1024,
            strings: 1024,
            text: 16_384,
            ready: 0,
            staged_masks: 0,
        });
        let plus_chunk_edges = resident_bytes(&ResidentCounts {
            nodes: 1024,
            states: 1024,
            edges: 16 * 1024,
            strings: 1024,
            text: 16_384,
            ready: 0,
            staged_masks: 0,
        });
        assert_eq!(
            plus_chunk_edges - base,
            1024 * (8 * 6 + 5),
            "eight edges have sixteen three-byte indices and five flag bytes"
        );

        // Realistic 544k-node production wave (~4.15 edges/node, ~21.4% leaves).
        let counts = ResidentCounts {
            nodes: 544_000,
            states: 544_000,
            edges: 2_257_600,
            strings: 30_000,
            text: 600_000,
            ready: 116_416,
            staged_masks: 0,
        };
        let host_bytes = u64::try_from(resident_bytes(&counts)).expect("fits u64");
        let wasm_bytes = stow_types::do_budgets::ResidentCounts {
            nodes: counts.nodes as u64,
            states: counts.states as u64,
            edges: counts.edges as u64,
            strings: counts.strings as u64,
            text: counts.text as u64,
            ready: counts.ready as u64,
            staged_masks: counts.staged_masks as u64,
        }
        .resident_bytes_wasm32();
        assert!(
            wasm_bytes <= DEFAULT_NORMAL_MEMORY_LINE,
            "544k wave wasm32 resident bytes {wasm_bytes} exceeded 75 MB normal line"
        );
        assert!(
            host_bytes <= DEFAULT_SMALL_MEMORY_LINE,
            "544k wave host resident bytes {host_bytes} exceeded 85 MB small line"
        );
    }
}
