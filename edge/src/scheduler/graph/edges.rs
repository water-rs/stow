//! Dependency edges as flat arrays (stow#878): the forward
//! edges of every node occupy one indexed span, and the
//! reverse index — dependents of a node, for the publish flip and the
//! failure block — is a CSR (offsets plus owners) rebuilt in one
//! counting sort, with the edges added since the last rebuild kept in
//! a small ordered overlay. The overlay merges into the CSR once it
//! outgrows an eighth of it, so a stream of small submissions costs
//! amortised constant work per edge.

use std::collections::BTreeSet;

use orx_split_vec::{Collection, PinnedVec};

use super::{arena::Arena, index::PackedId};
use crate::errors::QueueError;

/// The snapshot carries one byte per edge. Four shape bits correspond
/// to two Cargo invocations and two emit kinds. Bit seven means met.
const MET: u8 = 1 << 7;
const SHAPES: u8 = 0x0f;

/// Eight edges share one fulfillment byte. Keep their shape masks in
/// the same fragment so a lookup only addresses one arena record.
#[derive(Debug, Clone, Copy, Default)]
struct EdgeFlags {
    shapes: [u8; 4],
    met: u8,
}

impl EdgeFlags {
    const WIDTH: usize = u8::BITS as usize;

    const fn groups(edges: usize) -> usize {
        edges.div_ceil(Self::WIDTH)
    }

    const fn required(self, slot: usize) -> u8 {
        (self.shapes[slot / 2] >> ((slot % 2) * 4)) & SHAPES
    }

    const fn met(self, slot: usize) -> bool {
        self.met & (1 << slot) != 0
    }

    const fn set_requirement(&mut self, slot: usize, mask: u8) {
        assert!(mask & !SHAPES == 0);
        let shift = (slot % 2) * 4;
        let packed = &mut self.shapes[slot / 2];
        *packed = (*packed & !(SHAPES << shift)) | (mask << shift);
    }

    const fn set_met(&mut self, slot: usize, met: bool) {
        let bit = 1 << slot;
        self.met = (self.met & !bit) | if met { bit } else { 0 };
    }

    const fn write(&mut self, slot: usize, flags: u8) {
        self.set_requirement(slot, flags & SHAPES);
        self.set_met(slot, flags & MET != 0);
    }
}

/// Overlay entries below which the CSR is never rebuilt.
const REBUILD_FLOOR: usize = 8_192;

/// The edge arrays: forward spans plus the reverse index.
#[derive(Debug, Default)]
pub(super) struct Edges {
    /// Dep node of each edge.
    dep: Arena<PackedId>,
    flags: Arena<EdgeFlags>,
    /// `offsets[d]..offsets[d + 1]` is dep `d`'s span of `owners`;
    /// nodes past the end have no CSR entries.
    offsets: Arena<u32>,
    /// Owners of the edges onto each dep, grouped by dep.
    owners: Arena<PackedId>,
    /// `(dep, owner)` of every edge pushed since the last rebuild.
    overlay: BTreeSet<(u32, u32)>,
}

impl Edges {
    pub(super) fn len(&self) -> usize {
        self.dep.len()
    }

    /// Append one edge, `owner` onto `dep`; returns its index.
    ///
    /// # Errors
    /// `QueueError::Invariant` when the edge count overflows `u32`.
    pub(super) fn push(
        &mut self,
        owner: u32,
        dep: u32,
        required: u8,
        met: bool,
    ) -> Result<u32, QueueError> {
        let at = u32::try_from(self.dep.len())
            .map_err(|_| QueueError::Invariant("edge count overflows u32".into()))?;
        self.load(dep, required | if met { MET } else { 0 })?;
        self.overlay.insert((dep, owner));
        Ok(at)
    }

    /// Size the arrays for a load of `edges` edges over `nodes` nodes:
    /// the forward arrays and the reverse index's owners and offsets.
    pub(super) fn reserve(&mut self, edges: usize, nodes: usize) {
        self.dep.reserve_maximum_concurrent_capacity(edges);
        self.flags
            .reserve_maximum_concurrent_capacity(EdgeFlags::groups(edges));
        self.owners.reserve_maximum_concurrent_capacity(edges);
        self.offsets.reserve_maximum_concurrent_capacity(nodes + 1);
    }

    /// Append an edge from a snapshot row; the reverse index is
    /// rebuilt after the load.
    pub(super) fn load(&mut self, dep: u32, flags: u8) -> Result<(), QueueError> {
        if flags & !(SHAPES | MET) != 0 {
            return Err(QueueError::Invariant(format!(
                "invalid dependency edge flags {flags}"
            )));
        }
        let edge = self.len();
        self.dep.push(PackedId::new(dep)?);
        if edge.is_multiple_of(EdgeFlags::WIDTH) {
            self.flags.push(EdgeFlags::default());
        }
        self.write_flags(edge, flags);
        Ok(())
    }

    pub(super) fn dep(&self, edge: usize) -> u32 {
        self.dep[edge].get()
    }

    fn write_flags(&mut self, edge: usize, flags: u8) {
        self.flags[edge / EdgeFlags::WIDTH].write(edge % EdgeFlags::WIDTH, flags);
    }

    pub(super) fn required(&self, edge: usize) -> u8 {
        self.flags[edge / EdgeFlags::WIDTH].required(edge % EdgeFlags::WIDTH)
    }

    pub(super) fn met(&self, edge: usize) -> bool {
        self.flags[edge / EdgeFlags::WIDTH].met(edge % EdgeFlags::WIDTH)
    }

    pub(super) fn set_requirement(&mut self, edge: usize, mask: u8) {
        self.flags[edge / EdgeFlags::WIDTH].set_requirement(edge % EdgeFlags::WIDTH, mask);
    }

    pub(super) fn set_met(&mut self, edge: usize, met: bool) {
        self.flags[edge / EdgeFlags::WIDTH].set_met(edge % EdgeFlags::WIDTH, met);
    }

    /// The raw flag byte of an edge, for the snapshot.
    pub(super) fn raw_flags(&self, edge: usize) -> u8 {
        self.required(edge) | if self.met(edge) { MET } else { 0 }
    }

    /// The nodes holding an edge onto `dep`, once per edge. A node
    /// that has since been freed still appears until the next rebuild.
    pub(super) fn owners_of(&self, dep: u32) -> Vec<u32> {
        let d = dep as usize;
        let base = match (self.offsets.get(d), self.offsets.get(d + 1)) {
            (Some(&from), Some(&to)) => from as usize..to as usize,
            _ => 0..0,
        };
        self.owners
            .iter_over(base)
            .map(|id| id.get())
            .chain(
                self.overlay
                    .range((dep, 0)..=(dep, u32::MAX))
                    .map(|&(_, owner)| owner),
            )
            .collect()
    }

    /// Whether the overlay has outgrown its share and the reverse
    /// index should be rebuilt.
    pub(super) fn reverse_stale(&self) -> bool {
        self.overlay.len() >= REBUILD_FLOOR && self.overlay.len() * 8 >= self.owners.len()
    }

    /// Rebuild the reverse index from the forward spans of the live
    /// nodes: `spans` yields `(owner, start, len)`; `nodes` bounds the
    /// dep ids.
    pub(super) fn rebuild_reverse(
        &mut self,
        nodes: usize,
        spans: impl Iterator<Item = (u32, usize, usize)> + Clone,
    ) {
        self.offsets.resize(nodes + 1, 0);
        for offset in &mut self.offsets {
            *offset = 0;
        }
        for (_, start, len) in spans.clone() {
            for &dep in self.dep.iter_over(start..start + len) {
                self.offsets[dep.get() as usize + 1] += 1;
            }
        }
        for at in 1..self.offsets.len() {
            self.offsets[at] += self.offsets[at - 1];
        }
        self.owners
            .resize(self.offsets[nodes] as usize, PackedId::default());
        for (owner, start, len) in spans {
            let owner = PackedId::new(owner).expect("resident owner fits the node arena");
            for &dep in self.dep.iter_over(start..start + len) {
                let slot = &mut self.offsets[dep.get() as usize];
                self.owners[*slot as usize] = owner;
                *slot += 1;
            }
        }
        // Filling advances each start to its end. The preceding end is
        // the next start, so one shift restores the CSR without a cursor copy.
        for at in (0..nodes).rev() {
            self.offsets[at + 1] = self.offsets[at];
        }
        self.offsets[0] = 0;
        self.overlay.clear();
    }

    /// Drop the forward edges outside the kept spans, in place: each
    /// `(from, len)` span moves down to the running end, in ascending
    /// `from` order, and every dep id is rewritten through `remap`.
    /// The reverse index is invalid afterwards — rebuild it.
    pub(super) fn compact(&mut self, spans: impl Iterator<Item = (usize, usize)>, remap: &[u32]) {
        let mut end = 0;
        for (from, len) in spans {
            assert!(from >= end, "edge spans are ascending and disjoint");
            if from != end {
                for at in 0..len {
                    self.dep[end + at] = self.dep[from + at];
                    self.write_flags(end + at, self.raw_flags(from + at));
                }
            }
            end += len;
        }
        self.dep.truncate(end);
        self.flags.truncate(EdgeFlags::groups(end));
        // The last group can still include retired edges. Clear their
        // bits before counting fulfilled edges or reusing the tail.
        for edge in end..end.next_multiple_of(EdgeFlags::WIDTH) {
            self.write_flags(edge, 0);
        }
        for dep in &mut self.dep {
            *dep = PackedId::new(remap[dep.get() as usize])
                .expect("compaction retains live dependencies");
        }
        self.overlay.clear();
    }

    /// Allocated element storage, excluding fragment descriptors and the overlay.
    pub(super) fn array_bytes(&self) -> usize {
        self.dep.capacity() * size_of::<PackedId>()
            + self.flags.capacity() * size_of::<EdgeFlags>()
            + self.offsets.capacity() * size_of::<u32>()
            + self.owners.capacity() * size_of::<PackedId>()
    }

    /// Heap bytes of the overlay's B-tree.
    pub(super) const fn overlay_bytes(&self) -> usize {
        super::occupancy::btree_bytes(self.overlay.len(), size_of::<(u32, u32)>())
    }

    /// Heap bytes the arrays and the overlay hold.
    #[cfg(test)]
    pub(super) fn heap_bytes(&self) -> usize {
        self.array_bytes() + self.overlay_bytes()
    }

    /// Edges whose dep's published shapes already cover them.
    pub(super) fn met_count(&self) -> usize {
        self.flags
            .iter()
            .map(|group| group.met.count_ones() as usize)
            .sum()
    }

    /// How the reverse index's edges spread over their deps.
    pub(super) fn fan_in(&self) -> FanIn {
        let mut summary = FanIn::default();
        let mut previous = 0;
        for &end in &self.offsets {
            let held = end - previous;
            previous = end;
            summary.dependencies += usize::from(held > 0);
            summary.max = summary.max.max(held);
        }
        summary
    }
}

/// The reverse index's fan-in: how many deps own at least one edge onto
/// them, and the most edges onto one.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct FanIn {
    pub(super) dependencies: usize,
    pub(super) max: u32,
}

#[cfg(test)]
mod tests {
    use orx_split_vec::{Collection, PinnedVec};

    use super::Edges;

    fn assert_reverse(edges: &Edges, nodes: usize, spans: &[(u32, usize, usize)]) {
        for dep in 0..u32::try_from(nodes).expect("test nodes fit") {
            let expected: Vec<_> = spans
                .iter()
                .flat_map(|&(owner, start, len)| {
                    edges
                        .dep
                        .iter_over(start..start + len)
                        .filter(move |&&held| held.get() == dep)
                        .map(move |_| owner)
                })
                .collect();
            assert_eq!(edges.owners_of(dep), expected, "dependency {dep}");
        }
    }

    #[test]
    fn snapshot_indices_round_trip_without_truncation() {
        let mut edges = Edges::default();
        for (at, id) in [0, 0xff, 0x100, 0xffff, 0x10000, 0xff_ffff]
            .into_iter()
            .enumerate()
        {
            edges.load(id, super::MET | 3).unwrap();
            assert_eq!(edges.dep(at), id);
            assert_eq!(edges.required(at), 3);
            assert!(edges.met(at));
        }
        let before = edges.len();
        assert!(edges.load(1 << 24, 0).is_err());
        assert_eq!(edges.len(), before);
        assert_eq!(edges.flags.len(), super::EdgeFlags::groups(before));
    }

    #[test]
    fn every_flag_byte_round_trips_or_is_rejected_before_append() {
        let mut edges = Edges::default();
        let mut expected = Vec::new();
        for flags in 0..=u8::MAX {
            let before = edges.len();
            let loaded = edges.load(0, flags);
            if flags & !(super::MET | super::SHAPES) == 0 {
                loaded.unwrap();
                expected.push(flags);
            } else {
                assert!(loaded.is_err());
                assert_eq!(edges.len(), before);
            }
        }
        for (edge, flags) in expected.iter_mut().enumerate() {
            assert_eq!(edges.raw_flags(edge), *flags);
            *flags ^= super::MET | super::SHAPES;
            edges.set_met(edge, *flags & super::MET != 0);
            edges.set_requirement(edge, *flags & super::SHAPES);
        }
        assert!(
            expected
                .iter()
                .enumerate()
                .all(|(i, &flags)| edges.raw_flags(i) == flags)
        );
    }

    #[test]
    fn overlapping_compaction_clears_the_retired_tail_at_every_alignment() {
        for offset in 1..=super::EdgeFlags::WIDTH {
            for len in 0..=super::EdgeFlags::WIDTH * 2 {
                let mut edges = Edges::default();
                let mut expected = Vec::new();
                for i in 0..=(offset + len) {
                    let flags = u8::try_from(i % 16).unwrap() | super::MET;
                    edges.load(0, flags).unwrap();
                    expected.push(flags);
                }
                edges.compact(std::iter::once((offset, len)), &[0]);
                assert_eq!(edges.met_count(), len);
                for (i, &flags) in expected[offset..offset + len].iter().enumerate() {
                    assert_eq!(edges.raw_flags(i), flags);
                }
                edges.load(0, 1).unwrap();
                assert_eq!(edges.raw_flags(len), 1);
                assert_eq!(edges.met_count(), len);
            }
        }
    }

    #[test]
    fn repeated_reverse_rebuilds_preserve_forward_adjacency() {
        let mut edges = Edges::default();
        let mut spans = Vec::new();
        for (owner, deps) in [vec![1, 3, 3], vec![], vec![0, 3], vec![], vec![2], vec![]]
            .into_iter()
            .enumerate()
        {
            let start = edges.len();
            for &dep in &deps {
                edges
                    .push(u32::try_from(owner).expect("test owner"), dep, 1, false)
                    .expect("edge");
            }
            spans.push((u32::try_from(owner).expect("test owner"), start, deps.len()));
        }
        for nodes in [6, 9, 6, 6] {
            edges.rebuild_reverse(nodes, spans.iter().copied());
            assert_reverse(&edges, nodes, &spans);
        }
        let start = edges.len();
        edges.push(5, 1, 1, false).expect("new edge");
        spans[5] = (5, start, 1);
        edges.rebuild_reverse(6, spans.iter().copied());
        assert_reverse(&edges, 6, &spans);
        edges.rebuild_reverse(0, std::iter::empty());
        assert_eq!(edges.owners_of(0), [0u32; 0]);
    }

    #[test]
    fn fragmented_edges_preserve_growth_compaction_and_reload() {
        fn append(edges: &mut Edges, spans: &mut Vec<(u32, usize, usize)>, from: u32, to: u32) {
            for owner in from..to {
                let start = edges.len();
                for (dep, required) in [(owner, 1), ((owner + 1) % to, 2), (owner, 4)] {
                    edges
                        .push(owner, dep, required, owner % 2 == 0)
                        .expect("edge");
                }
                spans.push((owner, start, 3));
            }
        }

        const NODES: u32 = 1031;
        let mut edges = Edges::default();
        let mut spans = Vec::new();
        let starts = |edges: &Edges| {
            (
                &raw const edges.dep[0],
                &raw const edges.flags[0],
                &raw const edges.offsets[0],
                &raw const edges.owners[0],
            )
        };
        append(&mut edges, &mut spans, 0, 256);
        edges.rebuild_reverse(256, spans.iter().copied());
        let before = starts(&edges);
        append(&mut edges, &mut spans, 256, NODES);
        edges.rebuild_reverse(NODES as usize, spans.iter().copied());
        assert_eq!(
            starts(&edges),
            before,
            "growth retains each preceding fragment"
        );
        assert_reverse(&edges, NODES as usize, &spans);

        let remap: Vec<_> = (0..NODES).rev().collect();
        let kept: Vec<_> = spans
            .iter()
            .copied()
            .filter(|(owner, _, _)| owner % 2 == 0)
            .collect();
        let expected: Vec<_> = kept
            .iter()
            .flat_map(|&(_, from, len)| {
                (from..from + len).map(|at| (remap[edges.dep(at) as usize], edges.raw_flags(at)))
            })
            .collect();
        edges.compact(kept.iter().map(|&(_, from, len)| (from, len)), &remap);
        assert_eq!(
            (0..edges.len())
                .map(|at| (edges.dep(at), edges.raw_flags(at)))
                .collect::<Vec<_>>(),
            expected
        );
        let mut start = 0;
        let kept: Vec<_> = kept
            .into_iter()
            .map(|(owner, _, len)| {
                let span = (remap[owner as usize], start, len);
                start += len;
                span
            })
            .collect();
        edges.rebuild_reverse(NODES as usize, kept.iter().copied());
        assert_reverse(&edges, NODES as usize, &kept);

        let mut loaded = Edges::default();
        for (dep, flags) in expected {
            loaded.load(dep, flags).expect("valid snapshot edge");
        }
        loaded.rebuild_reverse(NODES as usize, kept.iter().copied());
        assert_reverse(&loaded, NODES as usize, &kept);
        for at in 0..edges.len() {
            assert_eq!(loaded.raw_flags(at), edges.raw_flags(at));
        }
    }
}
