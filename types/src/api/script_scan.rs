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
        let mut nodes = old.nodes().to_vec();
        for (&host, &target) in &change.pins {
            let n = nodes
                .get_mut(host)
                .ok_or_else(|| stow_error!("unknown host slot"))?;
            if n.dependencies.contains(&target) {
                return Err(stow_error!("existing shared-script edge"));
            }
            n.dependencies.push(target);
        }
        let next = ResolvedTaskGraph::resolve(nodes)?;
        let mut roots = BTreeMap::new();
        let mut covered = BTreeSet::new();
        for &r in &self.tree.roots {
            let i = r as usize;
            if old.task_id(i) == next.task_id(i) {
                continue;
            }
            let before = self.task(&old, i)?.verified_dependency_graph()?;
            let mut task = self.task(&next, i)?;
            task.task_id = next
                .task_id(i)
                .ok_or_else(|| stow_error!("missing resolved slot {i}"))?
                .into();
            if !task
                .verified_dependency_graph()?
                .adds_script_pins_to(&before)
            {
                return Err(stow_error!("waiting root {i} changes beyond script pins"));
            }
            roots.insert(i, task.task_id);
            let mut stack = vec![i];
            while let Some(ix) = stack.pop() {
                if covered.insert(ix) {
                    stack.extend(&old.nodes()[ix].dependencies);
                }
            }
        }
        if roots != change.roots || !change.pins.keys().all(|i| covered.contains(i)) {
            return Err(stow_error!("unproved waiting root or unreachable pin"));
        }
        let mut tree = self.tree.clone();
        let mut unique = BTreeSet::new();
        for (i, n) in tree.nodes.iter_mut().enumerate() {
            if let Some(&dep) = change.pins.get(&i) {
                n.deps
                    .push(u32::try_from(dep).map_err(|_| stow_error!("pin overflow"))?);
            }
            n.task_id = next
                .task_id(i)
                .ok_or_else(|| stow_error!("missing resolved slot {i}"))?
                .into();
            n.dependency_identity = next
                .dependency_identity(i)
                .ok_or_else(|| stow_error!("missing resolved slot {i}"))?
                .clone();
            if !unique.insert(&n.task_id) {
                return Err(stow_error!("duplicate waiting identity"));
            }
        }
        Ok(tree)
    }
}
