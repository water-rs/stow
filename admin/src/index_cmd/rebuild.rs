//! One-time re-admission of the dependency graphs retired by input binding.
use std::collections::{BTreeMap, BTreeSet};

use clap::Args;
use futures_util::{StreamExt as _, TryStreamExt as _};
use stow_types::api::{SubmissionNode, SubmissionSource, SubmissionTree};
use stow_types::error::Result;
use stow_types::identity::{DependencyIdentity, TargetTriple, WireRustcVersion};
use stow_types::index::{ArtifactIndex, ArtifactIndexRow, IndexChannel};
use stow_types::public_cache::{ExplicitSpelling, UnitInvocation};
use stow_types::records::{Withdrawals, published_tag, record_to_index_row};
use stow_types::stow_error;
use stow_types::task_graph::TaskNodeIdentity;
use stow_types::trusted_builder::TrustedWorkflow;

use super::{PullContext, SliceHistory};
use crate::Edge;

#[derive(Args)]
pub struct RebuildArgs {
    #[arg(long)]
    rustc_version: String,
    /// Target to signed index manifest digest, captured before the fold.
    #[arg(long)]
    manifests: String,
    #[arg(long)]
    priority: i64,
    /// First root in sorted task-id order.
    #[arg(long, default_value_t = 0)]
    offset: usize,
    /// Maximum roots in this batch, excluding dependencies.
    #[arg(long)]
    limit: Option<std::num::NonZeroUsize>,
    /// Submit the verified tree through operations.
    #[arg(long, requires = "limit")]
    pub yes: bool,
}

struct Input {
    identity: TaskNodeIdentity,
    deps: Vec<String>,
    rebuild: bool,
    explicit: ExplicitSpelling,
}

#[derive(Default)]
struct Inputs(BTreeMap<String, Input>);

impl Inputs {
    fn row(
        &mut self,
        target: &TargetTriple,
        rustc: &WireRustcVersion,
        row: ArtifactIndexRow,
    ) -> Result<()> {
        let identity = TaskNodeIdentity::of_published_row(
            &row.crate_name,
            &row.version,
            &row.features_json,
            target,
            rustc,
            row.unit_shape.side,
            row.node_profile,
        );
        let task = identity.task_id(&row.dependency_identity()?);
        let rebuild = Withdrawals::default().excludes_row(&row);
        let explicit = !identity.host_side
            && row.unit_shape.invocation == UnitInvocation::Target
            && stow_types::api::runner_family(target.as_str())
                .is_some_and(|family| family.host_triple() == target.as_str());
        let input = self.0.entry(task).or_insert_with(|| Input {
            identity,
            deps: row.dependency_task_ids,
            rebuild,
            explicit: ExplicitSpelling::KeysAsNative,
        });
        input.rebuild |= rebuild;
        if explicit {
            input.explicit = ExplicitSpelling::KeysApart;
        }
        Ok(())
    }

    fn add(&mut self, index: ArtifactIndex) -> Result<()> {
        for row in index.rows {
            self.row(&index.header.target, &index.header.rustc_version, row)?;
        }
        for program in index.local_programs {
            self.0.entry(program.task_id()?).or_insert(Input {
                identity: program.node,
                deps: program.dependency_task_ids,
                rebuild: false,
                explicit: ExplicitSpelling::KeysAsNative,
            });
        }
        Ok(())
    }

    fn missing(&self) -> BTreeSet<String> {
        let mut pending = self
            .0
            .iter()
            .filter(|(_, node)| node.rebuild)
            .map(|(id, _)| id)
            .collect::<Vec<_>>();
        let mut visited = BTreeSet::new();
        let mut missing = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if visited.insert(id) {
                if let Some(input) = self.0.get(id) {
                    pending.extend(&input.deps);
                } else {
                    missing.insert(id.clone());
                }
            }
        }
        missing
    }

    fn batch(&mut self, offset: usize, limit: usize) -> usize {
        let mut count = 0;
        for input in self.0.values_mut().filter(|input| input.rebuild) {
            input.rebuild = (offset..offset.saturating_add(limit)).contains(&count);
            count += 1;
        }
        count
    }

    fn tree(&self, priority: i64) -> Result<SubmissionTree> {
        let mut pending: Vec<_> = self
            .0
            .iter()
            .filter(|(_, input)| input.rebuild)
            .map(|(id, _)| id.as_str())
            .collect();
        let mut ids = BTreeMap::new();
        while let Some(id) = pending.pop() {
            if ids.contains_key(id) {
                continue;
            }
            let input = self
                .0
                .get(id)
                .ok_or_else(|| stow_error!("missing signed input {id}"))?;
            ids.insert(id, u32::try_from(ids.len())?);
            pending.extend(input.deps.iter().map(String::as_str));
        }
        let mut ordered: Vec<_> = ids.iter().collect();
        ordered.sort_unstable_by_key(|(_, ix)| **ix);
        let mut tree = SubmissionTree {
            source: SubmissionSource::Operations { priority },
            roots: Vec::new(),
            nodes: Vec::with_capacity(ids.len()),
        };
        for (&id, &ix) in ordered {
            let input = &self.0[id];
            if input.rebuild {
                tree.roots.push(ix);
            }
            let identity = &input.identity;
            let dependency_identity =
                DependencyIdentity::from_task_ids(input.deps.iter().map(String::as_str))?;
            tree.nodes.push(SubmissionNode {
                task_id: id.to_owned(),
                crate_name: identity.crate_name.clone(),
                version: identity.version.clone(),
                features_json: identity.features_json.clone(),
                target: identity.target.clone(),
                rustc_version: identity.rustc_version.clone(),
                host_side: identity.host_side,
                profile: identity.profile,
                explicit_spelling: input.explicit,
                preserve_lockfile: false,
                dependency_identity,
                deps: input.deps.iter().map(|dep| ids[dep.as_str()]).collect(),
                downloads: 0,
            });
        }
        // Select the batch in task-id order first. The splitter walks roots
        // in order, so keep consumers of the same platform libraries together
        // without changing offsets or the dependency indexes in the tree.
        let key = |ix: u32| {
            let node = &tree.nodes[ix as usize];
            (node.target.as_str(), node.profile, node.task_id.as_str())
        };
        tree.roots.sort_unstable_by(|&a, &b| key(a).cmp(&key(b)));
        tree.ensure_target_side_keys()?;
        tree.ensure_closure_agreement()?;
        tree.ensure_context_coherence()?;
        if let std::borrow::Cow::Owned(updated) = tree.with_required_spellings()? {
            return Ok(updated);
        }
        Ok(tree)
    }
}

// A withdrawn dependency can still be reconstructed from its signed marker.
// Its graph is data for a new build. No bundle is consumed here.
async fn recover(context: &PullContext, rustc: &WireRustcVersion, id: String) -> Result<Inputs> {
    let tag = published_tag(rustc.as_str(), &id);
    let Some(pulled) = stow_oci::pull_optional_records_by_tag(&context.session, &tag).await? else {
        return Ok(Inputs::default());
    };
    let policy = stow_oci::verify::ReleaseIdentity::new(TrustedWorkflow::BUILD);
    if pulled.task_id != id
        || !pulled.verify_marker(
            &context.trust,
            &context.repository.reference_base(),
            rustc.as_str(),
            &policy,
        )
    {
        return Err(stow_error!("unverified build marker for {id}"));
    }
    let mut inputs = Inputs::default();
    for record in pulled.records.artifacts {
        if record.rustc_version == *rustc
            && record.artifact_kind != stow_types::artifact::ArtifactKind::BuildScript
        {
            inputs.row(&record.target, rustc, record_to_index_row(&record))?;
        }
    }
    let node = inputs
        .0
        .remove(&id)
        .ok_or_else(|| stow_error!("marker lacks {id}"))?;
    Ok(Inputs(BTreeMap::from([(id, node)])))
}

async fn recover_missing(
    context: &PullContext,
    rustc: &WireRustcVersion,
    inputs: &mut Inputs,
    mut previous: BTreeMap<TargetTriple, String>,
) -> Result<()> {
    let mut checked = BTreeSet::new();
    loop {
        let missing = inputs.missing();
        if missing.is_empty() {
            break;
        }
        let mut reads = futures_util::stream::iter(
            missing
                .iter()
                .filter(|id| checked.insert((*id).clone()))
                .cloned()
                .map(|id| recover(context, rustc, id)),
        )
        .buffer_unordered(super::RECORDS_PULL_CONCURRENCY);
        while let Some(recovered) = reads.try_next().await? {
            for (id, mut node) in recovered.0 {
                node.rebuild = false;
                inputs.0.insert(id, node);
            }
        }
        // Unsigned markers carry no authority. Follow the signed history of
        // the missing task's own slice back through the withdrawal instead.
        let missing: BTreeSet<_> = missing
            .iter()
            .filter(|id| !inputs.0.contains_key(*id))
            .collect();
        let needed = previous
            .iter()
            .filter(|(target, _)| {
                let segment = format!(
                    "-{}-{}-d",
                    stow_types::api::task_id_segment(target.as_str()),
                    stow_types::api::task_id_segment(rustc.as_str())
                );
                missing.iter().any(|id| id.contains(&segment))
            })
            .map(|(target, digest)| (target.clone(), digest.clone()))
            .collect::<Vec<_>>();
        let mut history = futures_util::stream::iter(
            needed
                .iter()
                .map(|(target, digest)| context.linked(target, rustc, digest)),
        )
        .buffer_unordered(2);
        while let Some(snapshot) = history.try_next().await? {
            let target = snapshot.index.header.target.clone();
            previous.remove(&target);
            if let Some(digest) = snapshot.previous {
                previous.insert(target, digest);
            }
            let mut prior = Inputs::default();
            prior.add(snapshot.index)?;
            for &id in &missing {
                if let Some(mut node) = prior.0.remove(id) {
                    node.rebuild = false;
                    inputs.0.insert(id.clone(), node);
                }
            }
        }
        if needed.is_empty()
            && let Some(id) = missing.first()
        {
            return Err(stow_error!("missing signed input {id}"));
        }
    }
    Ok(())
}

pub async fn run(args: RebuildArgs, edge: Option<&Edge>) -> Result<()> {
    let rustc = WireRustcVersion::parse(args.rustc_version)?;
    let manifests: BTreeMap<TargetTriple, String> = serde_json::from_str(&args.manifests)?;
    if manifests.is_empty()
        || !manifests
            .values()
            .all(|digest| stow_types::registry::is_sha256_digest(digest))
    {
        return Err(stow_error!("expected signed index manifest digests"));
    }
    let context = PullContext::connect_in(&rustc, IndexChannel::Live).await?;
    let mut inputs = Inputs::default();
    // Keep at most two decoded snapshots resident while projecting the graph.
    let mut snapshots = futures_util::stream::iter(
        manifests
            .iter()
            .map(|(target, digest)| context.linked(target, &rustc, digest)),
    )
    .buffer_unordered(2);
    let mut previous = BTreeMap::new();
    while let Some(snapshot) = snapshots.try_next().await? {
        if let Some(digest) = snapshot.previous {
            previous.insert(snapshot.index.header.target.clone(), digest);
        }
        inputs.add(snapshot.index)?;
    }
    let total = inputs.batch(
        args.offset,
        args.limit.map_or(usize::MAX, std::num::NonZeroUsize::get),
    );
    recover_missing(&context, &rustc, &mut inputs, previous).await?;
    let tree = inputs.tree(args.priority)?;
    let roots = tree.roots.len();
    let nodes = tree.nodes.len();
    let bodies = SubmissionTree::into_bodies(
        std::iter::once(&tree).filter(|tree| !tree.nodes.is_empty()),
        stow_types::api::REQUEST_BODY_LIMIT_BYTES,
    )?;
    let (outcome, preview) = if let Some(edge) = edge {
        (
            Some(crate::projects::submit_bodies(edge, &bodies).await?),
            None,
        )
    } else {
        let mut bytes = 0;
        for body in &bodies {
            bytes += stow_types::api::json_len(body)?;
        }
        let submitted: usize = bodies.iter().flatten().map(|piece| piece.nodes.len()).sum();
        (
            None,
            Some(serde_json::json!({"batches":bodies.len(),"bytes":bytes,"submitted":submitted})),
        )
    };
    crate::render::emit_line(&serde_json::to_string(
        &serde_json::json!({"total":total,"offset":args.offset,"roots":roots,"nodes":nodes,"outcome":outcome,"preview":preview}),
    )?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index_cmd::tests::{prev_index, record};

    #[test]
    fn pack_shared_dependencies_after_selecting_the_task_id_range() {
        use stow_types::api::json_len;
        let mut inputs = Inputs::default();
        let mut expected = BTreeMap::new();
        for target in ["aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"] {
            let mut index = prev_index(Vec::new(), 7);
            index.header.target = TargetTriple::parse(target).unwrap();
            let mut leaf = record_to_index_row(&record("aaaa1111"));
            leaf.crate_name = "serde_core".parse().unwrap();
            let dep = index.row_task_id(&leaf).unwrap();
            index.rows.push(leaf);
            for name in ["serde", "serde_json"] {
                let mut row = record_to_index_row(&record("bbbb2222"));
                row.crate_name = name.parse().unwrap();
                row.output_instance = None;
                row.dependency_task_ids = vec![dep.clone()];
                expected.insert(index.row_task_id(&row).unwrap(), dep.clone());
                index.rows.push(row);
            }
            index.header.row_count = u64::try_from(index.rows.len()).unwrap();
            inputs.add(index).unwrap();
        }
        let tree = inputs.tree(1).unwrap();
        // The two equally sized platforms each fit one body, but two
        // roots from different platforms would require four nodes.
        let smallest = tree
            .nodes
            .iter()
            .map(|node| json_len(node).unwrap())
            .min()
            .unwrap();
        let limit = json_len(&[&tree]).unwrap() - 3 * smallest;
        let pieces = SubmissionTree::into_bodies([&tree], limit).unwrap();
        assert_eq!(pieces.len(), 2);
        let mut actual = BTreeMap::new();
        for body in pieces {
            assert!(json_len(&body).unwrap() <= limit);
            for piece in body {
                assert_eq!(piece.nodes.len(), 3);
                for ix in piece.roots {
                    let root = &piece.nodes[ix as usize];
                    let dep = &piece.nodes[root.deps[0] as usize];
                    assert!(
                        actual
                            .insert(root.task_id.clone(), dep.task_id.clone())
                            .is_none()
                    );
                }
            }
        }
        assert_eq!(actual, expected);
        assert_eq!(inputs.batch(1, 2), 4);
        let batch = inputs.tree(1).unwrap();
        let selected = batch
            .roots
            .iter()
            .map(|&ix| &batch.nodes[ix as usize].task_id)
            .collect::<BTreeSet<_>>();
        assert_eq!(selected, expected.keys().skip(1).take(2).collect());
    }

    #[test]
    fn restore_only_the_closed_graph_of_unbound_roots() {
        let mut leaf = record_to_index_row(&record("aaaa1111"));
        leaf.crate_name = "serde_core".parse().unwrap();
        let index = prev_index(vec![leaf.clone()], 7);
        let leaf_id = index.row_task_id(&leaf).unwrap();
        let mut parent = record_to_index_row(&record("bbbb2222"));
        parent.dependency_task_ids = vec![leaf_id.clone()];
        parent.output_instance = None;
        let parent_id = index.row_task_id(&parent).unwrap();
        let mut missing = Inputs::default();
        missing.add(prev_index(vec![parent.clone()], 7)).unwrap();
        assert_eq!(missing.missing(), BTreeSet::from([leaf_id.clone()]));
        assert!(missing.tree(1).is_err());
        assert_eq!(missing.batch(1, 1), 1);
        assert!(missing.missing().is_empty());
        let mut other = leaf.clone();
        other.crate_name = "itoa".parse().unwrap();
        let mut inputs = Inputs::default();
        inputs
            .add(prev_index(
                vec![parent.clone(), leaf.clone(), other, parent.clone()],
                7,
            ))
            .unwrap();
        assert_eq!(inputs.batch(0, 1), 1);
        let tree = inputs.tree(1).unwrap();
        assert_eq!(tree.nodes.len(), 2);
        assert_eq!(tree.roots.len(), 1);
        let root = &tree.nodes[tree.roots[0] as usize];
        assert_eq!(root.task_id, parent_id);
        assert_eq!(tree.nodes[root.deps[0] as usize].task_id, leaf_id);
        parent.output_instance = Some("b".repeat(64));
        let mut current = Inputs::default();
        current
            .add(prev_index(vec![leaf.clone(), parent], 8))
            .unwrap();
        assert_eq!(current.tree(1).unwrap().nodes, []);
        leaf.output_instance = None;
        let mut retired = Inputs::default();
        retired.add(prev_index(vec![leaf], 7)).unwrap();
        assert_eq!(retired.tree(1).unwrap().nodes[0].task_id, leaf_id);
    }
}
