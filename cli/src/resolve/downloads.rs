//! Select the builds Cargo actually runs, then visit their signed dependencies.
//! A package can have a linked host unit even in a check-only project.

use std::collections::{BTreeMap, BTreeSet};

use stow_types::api::ResolvedDependencyGraphEntry;
use stow_types::index::ArtifactIndexRow;
use stow_types::public_cache::{UnitInvocation, UnitShape};

use super::{
    DepChainIdentity, PrefetchArtifactRow, PrefetchPlan, ReachableRows, UnitKey, unit_key,
};
use crate::index::UnitPreference;
use crate::workspace_deps::UnitOutputs;

pub struct Downloads {
    invocation: UnitInvocation,
    shapes: BTreeMap<UnitKey, BTreeSet<UnitShape>>,
}

impl Downloads {
    #[cfg(test)]
    pub(super) fn both_modes(entries: &[ResolvedDependencyGraphEntry], target: &str) -> Self {
        use stow_types::public_cache::UnitKind;
        let outputs = entries
            .iter()
            .map(|entry| {
                (
                    unit_key(entry),
                    BTreeSet::from([UnitKind::Linked, UnitKind::Unlinked]),
                )
            })
            .collect();
        Self::new(entries, &outputs, target, false)
    }

    pub fn new(
        entries: &[ResolvedDependencyGraphEntry],
        outputs: &UnitOutputs,
        target: &str,
        explicit: bool,
    ) -> Self {
        let invocation = if explicit {
            UnitInvocation::Target
        } else {
            UnitInvocation::Native
        };
        let mut shapes = BTreeMap::new();
        if let Some(runner) = stow_types::api::runner_family(target) {
            let native = UnitInvocation::for_task(target, runner.host_triple());
            for entry in entries {
                let key = unit_key(entry);
                // Cargo can merge host and target into a single physical compile.
                let Some(kinds) = outputs.get(&key) else {
                    continue;
                };
                let available =
                    entry
                        .profile
                        .required_shapes(entry.host_side, native, entry.explicit_spelling);
                // A target spelled explicitly can share the native key. When
                // the publisher owes both spellings, use the one Cargo chose.
                let distinct = available.iter().any(|shape| shape.invocation == invocation);
                let needed = available
                    .into_iter()
                    .filter(|shape| {
                        kinds.contains(&shape.kind) && (!distinct || shape.invocation == invocation)
                    })
                    .collect();
                shapes.insert(key, needed);
            }
        }
        Self { invocation, shapes }
    }

    pub(super) fn select(
        &self,
        reachable: &ReachableRows<'_>,
    ) -> stow_types::error::Result<PrefetchPlan> {
        let selected = reachable
            .candidates
            .iter()
            .enumerate()
            .filter(|(_, candidate)| {
                self.shapes
                    .get(&candidate.key)
                    .is_some_and(|shapes| shapes.contains(&candidate.row.unit_shape))
            })
            .map(|(i, _)| i)
            .collect();
        reachable.plan(&selected, self.invocation)
    }
}

/// One local artifact slot. A local proc macro has dependencies but no bundle.
#[derive(Clone, Copy)]
struct Slot<'a> {
    requested: bool,
    superset: bool,
    row: Option<&'a ArtifactIndexRow>,
    dependencies: &'a [DepChainIdentity],
}

impl Slot<'_> {
    fn rank(&self, preference: UnitPreference) -> impl Ord + '_ {
        (self.requested, self.row.map(|row| preference.rank(row)))
    }
}

impl ReachableRows<'_> {
    #[cfg(test)]
    pub(super) fn closure_artifacts(&self, selected: &BTreeSet<usize>) -> PrefetchPlan {
        self.plan(selected, UnitInvocation::Native)
            .expect("reachable closure")
    }

    fn plan(
        &self,
        selected: &BTreeSet<usize>,
        invocation: UnitInvocation,
    ) -> stow_types::error::Result<PrefetchPlan> {
        let preference = UnitPreference {
            side: None,
            invocation,
        };
        let mut slots = BTreeMap::new();
        let candidates = self
            .candidates
            .iter()
            .enumerate()
            .map(|(index, candidate)| {
                (
                    candidate.row.c_metadata.as_str(),
                    Slot {
                        requested: selected.contains(&index),
                        superset: candidate.superset,
                        row: Some(candidate.row),
                        dependencies: &candidate.dependency_identities,
                    },
                )
            });
        let chain = self.chain_rows.iter().map(|member| {
            (
                member.c_metadata.as_str(),
                Slot {
                    requested: false,
                    superset: false,
                    row: member.row,
                    dependencies: &member.dependency_identities,
                },
            )
        });
        for (key, slot) in candidates.chain(chain) {
            let current = slots.entry(key).or_insert(slot);
            if let (Some(row), Some(other)) = (slot.row, current.row)
                && row.compile_key != other.compile_key
            {
                return Err(stow_types::stow_error!(
                    "conflicting prefetch compile keys at {key}"
                ));
            }
            if slot.rank(preference) > current.rank(preference) {
                *current = slot;
            }
        }
        let mut depths = BTreeMap::new();
        let mut verified = BTreeSet::new();
        let mut artifacts = Vec::with_capacity(selected.len());
        for &index in selected {
            let candidate = &self.candidates[index];
            let metadata = candidate.row.c_metadata.as_str();
            depth(metadata, &slots, &mut depths, &mut artifacts)?;
            if slots
                .get(metadata)
                .and_then(|slot| slot.row)
                .is_some_and(|row| {
                    row.bundle_digest == candidate.row.bundle_digest
                        || row.output_instance.is_some()
                            && row.output_instance == candidate.row.output_instance
                })
            {
                verified.insert(&candidate.key);
            }
        }
        artifacts.sort_unstable_by(|a, b| {
            (a.depth, &a.crate_name, &a.c_metadata).cmp(&(b.depth, &b.crate_name, &b.c_metadata))
        });
        Ok(PrefetchPlan {
            artifacts,
            verified_units: verified.len(),
        })
    }
}

/// Longest path from a leaf. A local program participates in ordering even
/// though only its libraries are downloaded.
fn depth<'a>(
    key: &'a str,
    slots: &BTreeMap<&'a str, Slot<'a>>,
    depths: &mut BTreeMap<&'a str, Option<usize>>,
    artifacts: &mut Vec<PrefetchArtifactRow>,
) -> stow_types::error::Result<usize> {
    if let Some(depth) = depths.get(key) {
        return depth.ok_or_else(|| stow_types::stow_error!("cyclic prefetch dependency at {key}"));
    }
    let slot = slots
        .get(key)
        .ok_or_else(|| stow_types::stow_error!("missing prefetch dependency at {key}"))?;
    depths.insert(key, None);
    let mut level = 0;
    for dependency in slot.dependencies {
        level = level.max(1 + depth(&dependency.c_metadata, slots, depths, artifacts)?);
    }
    if let Some(row) = slot.row {
        artifacts.push(PrefetchArtifactRow {
            crate_name: row.crate_name.clone(),
            c_metadata: row.c_metadata.clone(),
            bundle_digest: row.bundle_digest.clone(),
            side: row.unit_shape.side,
            depth: level,
            superset: slot.requested && slot.superset,
        });
    }
    depths.insert(key, Some(level));
    Ok(level)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_edge_or_cycle_cannot_produce_a_download_plan() {
        for (target, reason) in [("unresolved", "missing"), ("self", "cyclic")] {
            let edges = [DepChainIdentity {
                crate_name: "derive".to_owned(),
                c_metadata: target.to_owned(),
            }];
            let slots = BTreeMap::from([(
                "self",
                Slot {
                    requested: false,
                    superset: false,
                    row: None,
                    dependencies: &edges,
                },
            )]);
            let error = depth("self", &slots, &mut BTreeMap::new(), &mut Vec::new()).unwrap_err();
            assert!(error.to_string().contains(reason));
        }
    }
}
