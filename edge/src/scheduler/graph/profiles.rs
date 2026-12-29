//! Only configured nodes need an additional snapshot field. Store their
//! settings in the existing string table and decode once per distinct
//! profile. The common node layout and the default snapshot stay unchanged.

use std::collections::BTreeMap;
use stow_types::node_profile::{CompilerFlag, EffectiveProfile, NodeProfile};

use super::{Arena, Interner, Node, QueueError, index::PackedId, occupancy::map_bytes};

#[derive(Debug, Default)]
pub(super) struct Profiles {
    by_node: BTreeMap<u32, u32>,
    by_string: BTreeMap<u32, NodeProfile>,
    decoded_bytes: usize,
}

pub(super) fn encode(profile: &NodeProfile) -> Option<String> {
    profile
        .effective()
        .map(|_| serde_json::to_string(profile).expect("typed profile serializes"))
}

pub(super) fn settings_bytes(value: &EffectiveProfile) -> usize {
    // The Arc allocation has one strong and one weak counter.
    size_of::<EffectiveProfile>()
        + 2 * size_of::<usize>()
        + std::iter::once(value.library())
            .chain(value.build_script())
            .map(|unit| {
                unit.profile.opt_level.capacity()
                    + map_bytes::<Box<str>, Box<str>>(unit.deployment.iter().len())
                    + unit
                        .deployment
                        .iter()
                        .map(|(name, value)| name.len() + value.len())
                        .sum::<usize>()
                    + unit.rustflags.capacity() * size_of::<CompilerFlag>()
                    + unit
                        .rustflags
                        .iter()
                        .map(|flag| match flag {
                            CompilerFlag::Cfg(name) => name.as_str().len(),
                            CompilerFlag::SymbolManglingV0 => 0,
                        })
                        .sum::<usize>()
            })
            .sum::<usize>()
}

pub(super) const fn table_bytes(nodes: usize, profiles: usize) -> usize {
    map_bytes::<u32, u32>(nodes) + map_bytes::<u32, NodeProfile>(profiles)
}

impl Profiles {
    pub(super) const fn bytes(&self) -> usize {
        table_bytes(self.by_node.len(), self.by_string.len()) + self.decoded_bytes
    }

    pub(super) fn insert(&mut self, ix: u32, profile: &NodeProfile, intern: &mut Interner) {
        if let Some(text) = encode(profile) {
            let id = intern.intern(&text).get();
            self.by_node.insert(ix, id);
            self.by_string.entry(id).or_insert_with(|| {
                self.decoded_bytes +=
                    settings_bytes(profile.effective().expect("encoded configured profile"));
                profile.clone()
            });
        }
    }

    pub(super) fn id(&self, ix: u32) -> u32 {
        self.by_node[&ix]
    }

    pub(super) fn at(&self, ix: u32) -> &NodeProfile {
        &self.by_string[&self.id(ix)]
    }

    pub(super) fn load(&mut self, ix: u32, id: u32) {
        self.by_node.insert(ix, id);
    }

    pub(super) fn decode(
        &mut self,
        intern: &Interner,
        nodes: &Arena<Node>,
    ) -> Result<(), QueueError> {
        for (&ix, &id) in &self.by_node {
            let profile = match self.by_string.entry(id) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    if id as usize >= intern.len() {
                        return Err(QueueError::Invariant(format!(
                            "node {ix} references missing profile string {id}"
                        )));
                    }
                    let value: NodeProfile = serde_json::from_str(intern.at(PackedId::new(id)?))
                        .map_err(|err| {
                            QueueError::Invariant(format!("decode node {ix} profile: {err}"))
                        })?;
                    let settings = value.effective().ok_or_else(|| {
                        QueueError::Invariant(format!("node {ix} has no configured settings"))
                    })?;
                    self.decoded_bytes += settings_bytes(settings);
                    entry.insert(value)
                }
            };
            if profile.is_release() != nodes[ix as usize].flags.release() {
                return Err(QueueError::Invariant(format!(
                    "node {ix} profile disagrees with its scheduling class"
                )));
            }
        }
        Ok(())
    }

    pub(super) fn retain_nodes(&mut self, remap: &[u32], gone: u32) {
        self.by_node = std::mem::take(&mut self.by_node)
            .into_iter()
            .filter_map(|(ix, id)| {
                let kept = remap[ix as usize];
                (kept != gone).then_some((kept, id))
            })
            .collect();
    }

    pub(super) fn mark_strings(&self, remap: &mut [PackedId]) {
        for &id in self.by_node.values() {
            remap[id as usize] = PackedId::default();
        }
    }

    pub(super) fn remap_strings(&mut self, remap: &[PackedId]) {
        let mut kept = BTreeMap::new();
        self.decoded_bytes = 0;
        for id in self.by_node.values_mut() {
            let old = *id;
            *id = remap[old as usize].get();
            kept.entry(*id).or_insert_with(|| {
                let profile = &self.by_string[&old];
                self.decoded_bytes +=
                    settings_bytes(profile.effective().expect("configured settings"));
                profile.clone()
            });
        }
        self.by_string = kept;
    }
}
