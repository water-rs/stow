//! A cursor is a read hint. Only a matching submission digest and a
//! verified set of host-to-target edges can authorize a rewrite.

use super::{
    BuildTaskPayload, ResolvedTaskGraph, ResolvedTaskNode, SubmissionTree, TaskNodeIdentity,
    TaskSubgraph, submission_context_key,
};
use crate::{error::Result, identity::WireRustcVersion, stow_error};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// One bounded operation on the resident or waiting queue.
#[derive(Serialize, Deserialize, utoipa::ToSchema, Debug)]
pub enum Scan {
    /// Start at this arena slot, returning possible queued roots only.
    Resident {
        /// Inclusive slot.
        start: u32,
        /// Compiler installed on the operations runner.
        version: WireRustcVersion,
    },
    /// Read the next whole submission after this sequence.
    Waiting(i64),
    /// Update only the exact submission read by the runner.
    Apply(Rewrite),
}

/// A read page, or the persisted result of a rewrite.
#[derive(Serialize, Deserialize, utoipa::ToSchema, Debug)]
pub enum Page {
    /// Resident root IDs and the next slot, absent at the end.
    Resident {
        /// Candidate IDs in slot order.
        ids: Vec<String>,
        /// Resume here after this page.
        next: Option<u32>,
    },
    /// The next entry, absent at the end.
    Waiting(Option<Waiting>),
    /// A submission was admitted or changed since the preview.
    Changed,
}

/// Metadata travels with the tree to bind both preview and readback.
#[derive(Serialize, Deserialize, utoipa::ToSchema, PartialEq, Eq, Debug)]
pub struct Waiting {
    /// First stored part.
    pub first: i64,
    /// Last stored part.
    pub last: i64,
    /// Source actor of the submission.
    pub actor: Option<String>,
    /// Original admission time.
    pub submitted_ms: i64,
    /// The complete original submission.
    pub tree: SubmissionTree,
}

/// Only additions between existing node indexes travel back to the scheduler.
#[derive(Serialize, Deserialize, utoipa::ToSchema, Clone, Debug)]
pub struct Rewrite {
    /// Original first part.
    pub first: i64,
    /// Digest including the source, actor, position, time and all nodes.
    pub before: String,
    /// Host and target slots, in the original tree.
    pub pins: BTreeMap<usize, usize>,
    /// Expected IDs of exactly the roots affected by the pins.
    pub roots: BTreeMap<usize, String>,
}

impl Waiting {
    /// Stable preview fingerprint.
    ///
    /// # Errors
    /// The submission cannot be encoded.
    pub fn digest(&self) -> Result<String> {
        let mut hash = blake3::Hasher::new();
        serde_json::to_writer(&mut hash, self)
            .map_err(|e| stow_error!("encode waiting tree: {e}"))?;
        Ok(hash.finalize().to_string())
    }

    /// Verify the complete stored graph before projecting any one of its roots.
    ///
    /// # Errors
    /// Invalid edges, identities or roots.
    pub fn verified(&self) -> Result<ResolvedTaskGraph> {
        let graph = self.resolve()?;
        for (i, n) in self.tree.nodes.iter().enumerate() {
            if graph.task_id(i) != Some(&n.task_id)
                || graph.dependency_identity(i) != Some(&n.dependency_identity)
            {
                return Err(stow_error!("invalid waiting identity at {i}"));
            }
        }
        if self
            .tree
            .roots
            .iter()
            .any(|&r| r as usize >= self.tree.nodes.len())
        {
            return Err(stow_error!("invalid waiting root"));
        }
        Ok(graph)
    }

    fn resolve(&self) -> Result<ResolvedTaskGraph> {
        ResolvedTaskGraph::resolve(
            self.tree
                .nodes
                .iter()
                .map(|n| ResolvedTaskNode {
                    identity: TaskNodeIdentity {
                        host_side: n.host_side,
                        ..submission_context_key(n)
                    },
                    dependencies: n.deps.iter().map(|&d| d as usize).collect(),
                    explicit_spelling: n.explicit_spelling,
                })
                .collect(),
        )
    }

    /// Project a root for the same pinned wrapper used by resident migration.
    ///
    /// # Errors
    /// Invalid root or subgraph.
    pub fn task(&self, graph: &ResolvedTaskGraph, i: usize) -> Result<BuildTaskPayload> {
        let n = self
            .tree
            .nodes
            .get(i)
            .ok_or_else(|| stow_error!("missing waiting root {i}"))?;
        Ok(BuildTaskPayload {
            task_id: n.task_id.clone(),
            attempt: 0,
            crate_name: n.crate_name.clone(),
            version: n.version.clone(),
            features_json: n.features_json.clone(),
            target: n.target.clone(),
            rustc_version: n.rustc_version.clone(),
            preserve_lockfile: n.preserve_lockfile,
            host_side: n.host_side,
            profile: n.profile,
            explicit_spelling: n.explicit_spelling,
            dependency_subgraph: TaskSubgraph::from_resolved(graph, i)?,
        })
    }

    /// Validate changed roots independently, including roots sharing a
    /// dependency. No edge may change the set of nodes in any closure.
    ///
    /// # Errors
    /// A stale preview, unproved change, duplicate, cycle or lost dependency.
    pub fn rewritten(&self, change: &Rewrite) -> Result<SubmissionTree> {
        if self.first != change.first
            || self.digest()? != change.before
            || change.pins.is_empty()
            || self.tree.nodes.iter().any(|n| n.preserve_lockfile)
        {
            return Err(stow_error!("stale, empty or preserved waiting rewrite"));
        }
        let old = self.verified()?;
        let slots: BTreeMap<_, _> = self
            .tree
            .nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.task_id.as_str(), i))
            .collect();
        if slots.len() != self.tree.nodes.len() {
            return Err(stow_error!("duplicate input waiting identity"));
        }
        let mut output = Variants::new(&self.tree);
        let mut covered = BTreeSet::new();
        let mut roots = BTreeMap::new();
        for &root in &self.tree.roots {
            let i = root as usize;
            let before = self.task(&old, i)?.verified_dependency_graph()?;
            let mut original = Vec::with_capacity(before.nodes().len());
            for index in 0..before.nodes().len() {
                original.push(
                    before
                        .task_id(index)
                        .and_then(|id| slots.get(id))
                        .copied()
                        .ok_or_else(|| stow_error!("unknown dependency in waiting root {i}"))?,
                );
            }
            let positions: BTreeMap<_, _> = original
                .iter()
                .enumerate()
                .map(|(pos, &slot)| (slot, pos))
                .collect();
            // A shared host can also be a standalone root, or be consumed
            // through a chain that has no target twin in this Cargo graph.
            let mut nodes = before.nodes().to_vec();
            let mut changed = false;
            for (pos, &slot) in original.iter().enumerate() {
                if let Some(&target) = change.pins.get(&slot).and_then(|t| positions.get(t)) {
                    if nodes[pos].dependencies.contains(&target) {
                        return Err(stow_error!("existing shared-script edge"));
                    }
                    nodes[pos].dependencies.push(target);
                    covered.insert(slot);
                    changed = true;
                }
            }
            if changed {
                let next = ResolvedTaskGraph::resolve(nodes)?;
                if !next.adds_script_pins_to(&before) {
                    return Err(stow_error!("waiting root {i} changes beyond script pins"));
                }
                roots.insert(
                    i,
                    next.task_id(0)
                        .ok_or_else(|| stow_error!("missing waiting root"))?
                        .to_owned(),
                );
                output.merge(&original, &next)?;
            } else {
                output.merge(&original, &before)?;
            }
        }
        if roots != change.roots || !change.pins.keys().all(|i| covered.contains(i)) {
            return Err(stow_error!("unproved waiting root or unreachable pin"));
        }
        output.finish()
    }
}

// Keep each original slot for its first resolved identity. Append a
// variant only where another root actually needs a different subtree.
struct Variants<'a> {
    original: &'a SubmissionTree,
    tree: SubmissionTree,
    visited: BTreeSet<usize>,
    slots: BTreeMap<String, u32>,
}

impl<'a> Variants<'a> {
    fn new(original: &'a SubmissionTree) -> Self {
        Self {
            original,
            tree: SubmissionTree {
                source: original.source,
                roots: Vec::new(),
                nodes: original.nodes.clone(),
            },
            visited: BTreeSet::new(),
            slots: BTreeMap::new(),
        }
    }

    fn merge(&mut self, original: &[usize], graph: &ResolvedTaskGraph) -> Result<()> {
        let mut mapped = Vec::with_capacity(original.len());
        let mut fresh = Vec::new();
        for (pos, &source) in original.iter().enumerate() {
            let id = graph
                .task_id(pos)
                .ok_or_else(|| stow_error!("missing waiting identity"))?;
            let first = self.visited.insert(source);
            if let Some(&slot) = self.slots.get(id) {
                let input = &self.original.nodes[source];
                self.tree.nodes[slot as usize].merge_requirements(
                    input.explicit_spelling,
                    input.downloads,
                    input.preserve_lockfile,
                );
                mapped.push(slot);
                continue;
            }
            let slot = if first {
                source
            } else {
                self.tree.nodes.push(self.original.nodes[source].clone());
                self.tree.nodes.len() - 1
            };
            let node = &mut self.tree.nodes[slot];
            id.clone_into(&mut node.task_id);
            node.dependency_identity = graph
                .dependency_identity(pos)
                .ok_or_else(|| stow_error!("missing waiting digest"))?
                .clone();
            let slot = u32::try_from(slot).map_err(|_| stow_error!("waiting slot overflow"))?;
            self.slots.insert(id.to_owned(), slot);
            mapped.push(slot);
            fresh.push((slot, pos));
        }
        for (slot, pos) in fresh {
            self.tree.nodes[slot as usize].deps = graph.nodes()[pos]
                .dependencies
                .iter()
                .map(|&i| mapped[i])
                .collect();
        }
        self.tree.roots.push(mapped[0]);
        Ok(())
    }

    fn finish(self) -> Result<SubmissionTree> {
        if self.visited.len() != self.original.nodes.len() {
            return Err(stow_error!("unreachable waiting node"));
        }
        // Convergence leaves unreferenced copies in the original slots.
        // Compact only after every root has chosen its own variant.
        let tree = if self.slots.len() == self.tree.nodes.len() {
            self.tree
        } else {
            let mut members: Vec<_> = self.slots.into_values().collect();
            self.tree.subset(&mut members)
        };
        if super::json_len(&tree)? > super::REQUEST_BODY_LIMIT_BYTES {
            return Err(stow_error!(
                "rewritten submission exceeds the request limit"
            ));
        }
        Ok(tree)
    }
}
