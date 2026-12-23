//! One-time re-admission of dependency graphs retired by input binding or withdrawal.
use std::collections::{BTreeMap, BTreeSet};

use clap::Args;
use futures_util::{StreamExt as _, TryStreamExt as _};
use stow_types::api::{
    BuildTaskPayload, EnqueueRequest, EnqueueSource, SubmissionNode, SubmissionSource,
    SubmissionTree, TaskSubgraph,
};
use stow_types::error::Result;
use stow_types::identity::{DependencyIdentity, TargetTriple, WireRustcVersion};
use stow_types::index::{ArtifactIndex, ArtifactIndexRow, IndexChannel};
use stow_types::public_cache::{ExplicitSpelling, UnitInvocation};
use stow_types::records::{Withdrawals, published_tag, record_to_index_row};
use stow_types::stow_error;
use stow_types::task_graph::{ResolvedTaskGraph, ResolvedTaskNode, TaskNodeIdentity};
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
    /// Select roots publishing these exact bundle digests instead of unbound rows.
    #[arg(long = "bundle", conflicts_with = "changed_hosts_only")]
    bundles: Vec<String>,
    /// Revisit a submitted range for roots whose runner host changed.
    #[arg(long)]
    changed_hosts_only: bool,
    /// Submit the verified tree through operations.
    #[arg(long, requires = "limit")]
    pub yes: bool,
}

/// Keep all requested digests throughout the scan. Several rows may share
/// a bundle and all of their publishing tasks must be rebuilt.
#[derive(Default)]
struct Selection {
    requested: BTreeMap<String, bool>,
    owners: BTreeSet<String>,
    explicit: BTreeSet<String>,
}

impl Selection {
    fn new(bundles: Vec<String>) -> Result<Self> {
        let mut requested = BTreeMap::new();
        for digest in bundles {
            if !stow_types::registry::is_sha256_digest(&digest) {
                return Err(stow_error!("invalid bundle digest {digest:?}"));
            }
            requested.insert(digest, false);
        }
        Ok(Self {
            requested,
            ..Self::default()
        })
    }

    fn selects(&mut self, row: &ArtifactIndexRow) -> bool {
        if self.requested.is_empty() {
            return Withdrawals::default().excludes_row(row);
        }
        self.selects_digest(&row.bundle_digest)
    }

    fn selects_digest(&mut self, digest: &str) -> bool {
        if let Some(found) = self.requested.get_mut(digest) {
            *found = true;
            return true;
        }
        false
    }

    fn ensure_complete(self) -> Result<BTreeSet<String>> {
        if let Some((digest, _)) = self.requested.into_iter().find(|(_, found)| !found) {
            return Err(stow_error!(
                "no node row for bundle {digest} in the signed snapshots"
            ));
        }
        Ok(self.owners)
    }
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
        rebuild: bool,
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
        self.add_selected(index, &mut Selection::default())
    }

    fn add_selected(&mut self, index: ArtifactIndex, selection: &mut Selection) -> Result<()> {
        if !selection.requested.is_empty() {
            for (owner, keys) in &index.outputs.missing {
                if keys
                    .values()
                    .any(|output| output.invocation == UnitInvocation::Target)
                {
                    selection.explicit.insert(owner.clone());
                }
            }
            for (owner, keys) in index.outputs.scripts.iter().chain(&index.outputs.missing) {
                for output in keys.values() {
                    if selection.selects_digest(&output.bundle_digest) {
                        selection.owners.insert(owner.clone());
                    }
                }
            }
        }
        for row in index.rows {
            let rebuild = selection.selects(&row);
            self.row(
                &index.header.target,
                &index.header.rustc_version,
                row,
                rebuild,
            )?;
        }
        for program in index.local_programs {
            self.program(program)?;
        }
        for (id, repair) in index.outputs.repairs {
            let deps = repair.dependency_task_ids;
            if repair.node.target != index.header.target
                || repair.node.rustc_version != index.header.rustc_version
                || repair.node.task_id(&DependencyIdentity::from_task_ids(
                    deps.iter().map(String::as_str),
                )?) != id
                || !index.outputs.missing.contains_key(&id)
            {
                return Err(stow_error!("inconsistent signed repair input {id}"));
            }
            self.0.entry(id).or_insert(Input {
                identity: repair.node,
                deps,
                rebuild: false,
                explicit: ExplicitSpelling::KeysAsNative,
            });
        }
        Ok(())
    }

    fn program(&mut self, program: super::LocalProcMacro) -> Result<()> {
        self.0.entry(program.task_id()?).or_insert(Input {
            identity: program.node,
            deps: program.dependency_task_ids,
            rebuild: false,
            explicit: ExplicitSpelling::KeysAsNative,
        });
        Ok(())
    }

    fn restore_spellings(&mut self, explicit: BTreeSet<String>) {
        for owner in explicit {
            if let Some(node) = self.0.get_mut(&owner)
                && !node.identity.host_side
                && stow_types::api::runner_family(node.identity.target.as_str())
                    .is_some_and(|family| family.host_triple() == node.identity.target.as_str())
            {
                node.explicit = ExplicitSpelling::KeysApart;
            }
        }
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

    fn batch(
        &mut self,
        offset: usize,
        limit: usize,
        mut owners: BTreeSet<String>,
    ) -> (usize, BTreeSet<String>) {
        let mut count = 0;
        let mut absent = BTreeSet::new();
        let range = offset..offset.saturating_add(limit);
        for (id, input) in &mut self.0 {
            while owners.first().is_some_and(|owner| owner < id) {
                let owner = owners.pop_first().expect("checked first owner");
                if range.contains(&count) {
                    absent.insert(owner);
                }
                count += 1;
            }
            input.rebuild |= owners.remove(id);
            if input.rebuild {
                input.rebuild = range.contains(&count);
                count += 1;
            }
        }
        for owner in owners {
            if range.contains(&count) {
                absent.insert(owner);
            }
            count += 1;
        }
        (count, absent)
    }

    /// Split after selecting historical offsets. An old runner needs a new
    /// host graph. A host dependency and its target shadow may also share
    /// a script run that older graphs omitted. Resolve their consumers
    /// again so Cargo decides which script contexts need a new identity.
    fn take_changed_roots(
        &mut self,
        tree: &SubmissionTree,
        changed_hosts_only: bool,
    ) -> Result<Vec<BuildTaskPayload>> {
        let mut consumers = vec![Vec::new(); tree.nodes.len()];
        let mut pending = Vec::new();
        for (ix, node) in tree.nodes.iter().enumerate() {
            let host = stow_types::api::runner_family(node.target.as_str())
                .ok_or_else(|| stow_error!("no runner for {}", node.target))?
                .host_triple();
            for &dep in &node.deps {
                let child = &tree.nodes[dep as usize];
                if child.host_side
                    && (child.target.as_str() != host
                        || (!changed_hosts_only && needs_script_resolution(tree, node, child)))
                {
                    pending.push(ix);
                }
                consumers[dep as usize].push(ix);
            }
        }
        if pending.is_empty() {
            return Ok(Vec::new());
        }
        let mut changed = vec![false; tree.nodes.len()];
        while let Some(ix) = pending.pop() {
            if !std::mem::replace(&mut changed[ix], true) {
                pending.extend_from_slice(&consumers[ix]);
            }
        }
        let graph = ResolvedTaskGraph::resolve(
            tree.nodes
                .iter()
                .map(|node| ResolvedTaskNode {
                    identity: self.0[&node.task_id].identity.clone(),
                    explicit_spelling: node.explicit_spelling,
                    dependencies: node.deps.iter().map(|&ix| ix as usize).collect(),
                })
                .collect(),
        )?;
        let mut tasks = Vec::new();
        for ix in tree
            .roots
            .iter()
            .map(|&ix| ix as usize)
            .filter(|&ix| changed[ix])
        {
            let node = &tree.nodes[ix];
            if graph.task_id(ix) != Some(&node.task_id) {
                return Err(stow_error!("inconsistent historical task {}", node.task_id));
            }
            self.0
                .get_mut(&node.task_id)
                .expect("selected signed root")
                .rebuild = false;
            tasks.push(BuildTaskPayload {
                task_id: node.task_id.clone(),
                attempt: 1,
                crate_name: node.crate_name.clone(),
                version: node.version.clone(),
                features_json: node.features_json.clone(),
                target: node.target.clone(),
                rustc_version: node.rustc_version.clone(),
                host_side: node.host_side,
                profile: node.profile,
                explicit_spelling: node.explicit_spelling,
                dependency_subgraph: TaskSubgraph::from_resolved(&graph, ix)?,
                preserve_lockfile: false,
            });
        }
        Ok(tasks)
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
            inputs.row(&record.target, rustc, record_to_index_row(&record), false)?;
        }
    }
    for program in pulled.records.local_programs {
        if program.node.rustc_version == *rustc {
            inputs.program(program)?;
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
    absent_roots: &BTreeSet<String>,
) -> Result<()> {
    let mut checked = BTreeSet::new();
    loop {
        let mut missing = inputs.missing();
        missing.extend(
            absent_roots
                .iter()
                .filter(|id| !inputs.0.contains_key(*id))
                .cloned(),
        );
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
                node.rebuild = absent_roots.contains(&id);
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
                    node.rebuild = absent_roots.contains(id);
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

fn write_rebuild_wrapper(
    root: &std::path::Path,
    task: &BuildTaskPayload,
) -> Result<std::path::PathBuf> {
    let manifest = root.join("Cargo.toml");
    std::fs::create_dir(root.join("src"))?;
    std::fs::write(root.join("src/lib.rs"), "")?;
    std::fs::write(&manifest, stow_types::wrapper::wrapper_manifest(task)?)?;
    if task.host_side {
        // Match the builder's wrapper. Cargo skips build-dependencies
        // entirely when the consuming package has no custom build.
        std::fs::write(root.join("build.rs"), "fn main() {}\n")?;
    }
    Ok(manifest)
}

/// The old graph supplies package and feature pins only. Cargo must
/// evaluate target conditions and native sharing on the new runner.
pub fn resolve_runner(
    resolver: &stow_resolver::Resolver,
    runtime: &tokio::runtime::Handle,
    task: &BuildTaskPayload,
) -> Result<EnqueueRequest> {
    let units = runner_units(resolver, runtime, task)?;
    project_runner(&units, task)
}

fn runner_units(
    resolver: &stow_resolver::Resolver,
    runtime: &tokio::runtime::Handle,
    task: &BuildTaskPayload,
) -> Result<Vec<stow_resolver::StowUnit>> {
    use stow_types::wrapper::pinned_lockfile;
    let scratch = tempfile::tempdir()?;
    let root = scratch.path();
    let manifest = write_rebuild_wrapper(root, task)?;
    let path = root.join("Cargo.lock");
    let mut lock = pinned_lockfile(task, None)?;
    let outputs = loop {
        std::fs::write(&path, &lock)?;
        match resolver.resolve(
            &manifest,
            &stow_resolver::ResolveOptions::default(),
            &[task.target.to_string()],
        ) {
            Ok(outputs) => break outputs,
            Err(error) => {
                let Some(updated) =
                    runtime.block_on(stow_types::wrapper::extend_resolution_lock(
                        task,
                        &format!("{error:#}"),
                        &lock,
                        crate::crates_io::index_body,
                    ))?
                else {
                    return Err(stow_error!(
                        "resolve {} for current runner: {error:#}",
                        task.task_id
                    ));
                };
                lock = updated;
            }
        }
    };
    let [(_, output)] = outputs
        .try_into()
        .map_err(|_| stow_error!("expected one resolution for {}", task.task_id))?;
    Ok(output.units)
}

/// Prove the pinned graph lost its root specifically to a macOS cdylib.
/// The diagnostic projection never leaves this function as a submission.
pub fn split_evidence(
    resolver: &stow_resolver::Resolver,
    runtime: &tokio::runtime::Handle,
    task: &BuildTaskPayload,
) -> Result<String> {
    let mut units = runner_units(resolver, runtime, task)?;
    verify_split(&mut units, task)
}

fn verify_split(units: &mut [stow_resolver::StowUnit], task: &BuildTaskPayload) -> Result<String> {
    use stow_types::artifact::RustCrateType;
    let before = task.verified_dependency_graph()?;
    let current = stow_resolver::resolved_task_graph(units, &task.rustc_version, task.profile)
        .map_err(|error| stow_error!("resolve {} graph: {error:#}", task.task_id))?;
    if current
        .nodes()
        .iter()
        .any(|node| node.identity == task.task_node_identity())
    {
        return Err(stow_error!("root is still cacheable"));
    }
    let mut evidence = None;
    for unit in units.iter_mut() {
        if !unit.is_crates_io
            || unit.key.side != stow_resolver::StowSide::Target
            || unit.key.kind != stow_resolver::StowUnitKind::Lib
            || !unit.crate_types.contains(&RustCrateType::Cdylib)
        {
            continue;
        }
        for (index, node) in before.nodes().iter().enumerate() {
            let key = &node.identity;
            let id = before.task_id(index).expect("verified node");
            if key.crate_name.as_str() == unit.name
                && key.version.to_string() == unit.version
                && key.features_json.features() == unit.features
                && key.target.as_str() == unit.key.platform
                && before.contains_local_cdylib(id)
            {
                if evidence.replace(id.to_owned()).is_some() {
                    return Err(stow_error!("ambiguous local-only library"));
                }
                unit.crate_types
                    .retain(|kind| *kind != RustCrateType::Cdylib);
            }
        }
    }
    let id =
        evidence.ok_or_else(|| stow_error!("no matching macOS cdylib in the recorded graph"))?;
    let diagnostic = project_runner(units, task)?.resolved_dependency_graph()?;
    // A cdylib owner can already have the current script context. Its
    // exact Merkle root proves equality without a handoff to a new ID.
    if diagnostic.task_id(0) != Some(task.task_id.as_str())
        && !diagnostic.adds_script_pins_to(&before)
    {
        return Err(stow_error!("closure changed beyond shared-script pins"));
    }
    Ok(id)
}

fn project_runner(
    units: &[stow_resolver::StowUnit],
    task: &BuildTaskPayload,
) -> Result<EnqueueRequest> {
    let graph = stow_resolver::resolved_task_graph(units, &task.rustc_version, task.profile)
        .map_err(|error| stow_error!("resolve {} graph: {error:#}", task.task_id))?;
    let expected = task.task_node_identity();
    let ix = graph
        .nodes()
        .iter()
        .position(|node| node.identity == expected)
        .ok_or_else(|| {
            stow_error!(
                "current runner did not resolve the requested root {}",
                task.task_id
            )
        })?;
    Ok(EnqueueRequest {
        crate_name: task.crate_name.clone(),
        version: task.version.clone(),
        features_json: task.features_json.clone(),
        target: task.target.clone(),
        rustc_version: task.rustc_version.clone(),
        downloads: 0,
        source: EnqueueSource::CrateUpdate,
        dependency_subgraph: TaskSubgraph::from_resolved(&graph, ix)?,
        host_side: task.host_side,
        profile: task.profile,
        explicit_spelling: graph.nodes()[ix].explicit_spelling,
        preserve_lockfile: false,
    })
}

fn resolve_changed(tasks: &[BuildTaskPayload], priority: i64) -> Result<SubmissionTree> {
    let mut pool = crate::resolve::ResolvePool::new(&tasks[0].rustc_version)?;
    let mut resolved = Vec::with_capacity(tasks.len());
    pool.run(
        tasks,
        |resolver, runtime, task| {
            resolve_runner(resolver, runtime, task).map_err(|error| error.to_string())
        },
        |ix, _, result| resolved.push((ix, result)),
    )?;
    resolved.sort_unstable_by_key(|(ix, _)| *ix);
    let requests = resolved
        .into_iter()
        .map(|(_, item)| item.map_err(|error| stow_error!("{error}")))
        .collect::<Result<Vec<_>>>()?;
    SubmissionTree::from_enqueue_requests(SubmissionSource::Operations { priority }, &requests)
}

fn needs_script_resolution(
    tree: &SubmissionTree,
    parent: &SubmissionNode,
    host: &SubmissionNode,
) -> bool {
    parent.deps.iter().any(|&other| {
        let twin = &tree.nodes[other as usize];
        !twin.host_side
            && twin.crate_name == host.crate_name
            && twin.version == host.version
            && twin.features_json == host.features_json
            && twin.target == host.target
            && twin.rustc_version == host.rustc_version
            && host.profile.host_can_share_target(twin.profile)
            && !host.deps.contains(&other)
    })
}

fn rebuild_trees(
    mut inputs: Inputs,
    priority: i64,
    changed_only: bool,
) -> Result<Vec<SubmissionTree>> {
    let original = inputs.tree(priority)?;
    let tasks = inputs.take_changed_roots(&original, changed_only)?;
    let mut trees = Vec::new();
    if !changed_only {
        let kept = if tasks.is_empty() {
            original
        } else {
            inputs.tree(priority)?
        };
        if !kept.roots.is_empty() {
            trees.push(kept);
        }
    }
    if !tasks.is_empty() {
        trees.push(resolve_changed(&tasks, priority)?);
    }
    for tree in &mut trees {
        if let std::borrow::Cow::Owned(updated) = tree.with_required_spellings()? {
            *tree = updated;
        }
        tree.ensure_target_side_keys()?;
        tree.ensure_closure_agreement()?;
        tree.ensure_context_coherence()?;
    }
    Ok(trees)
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
    let mut selection = Selection::new(args.bundles)?;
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
        inputs.add_selected(snapshot.index, &mut selection)?;
    }
    let explicit = std::mem::take(&mut selection.explicit);
    let (total, absent) = inputs.batch(
        args.offset,
        args.limit.map_or(usize::MAX, std::num::NonZeroUsize::get),
        selection.ensure_complete()?,
    );
    recover_missing(&context, &rustc, &mut inputs, previous, &absent).await?;
    inputs.restore_spellings(explicit);
    let trees = tokio::task::spawn_blocking(move || {
        rebuild_trees(inputs, args.priority, args.changed_hosts_only)
    })
    .await
    .map_err(|error| stow_error!("rebuild signed trees: {error}"))??;
    let roots: usize = trees.iter().map(|tree| tree.roots.len()).sum();
    let nodes: usize = trees.iter().map(|tree| tree.nodes.len()).sum();
    let bodies = SubmissionTree::into_bodies(&trees, stow_types::api::REQUEST_BODY_LIMIT_BYTES)?;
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
    fn split_verifies_the_exact_manifest_even_without_new_script_pins() {
        use stow_types::artifact::RustCrateType;
        let mut task = BuildTaskPayload {
            task_id: String::new(),
            attempt: 1,
            crate_name: "dprint-plugin-typescript".parse().unwrap(),
            version: "0.96.1".parse().unwrap(),
            features_json: stow_types::identity::FeaturesJson::default(),
            target: TargetTriple::parse("aarch64-apple-darwin").unwrap(),
            rustc_version: WireRustcVersion::parse("1.100.1").unwrap(),
            host_side: false,
            preserve_lockfile: false,
            profile: stow_types::node_profile::NodeProfile::Dev,
            explicit_spelling: ExplicitSpelling::KeysAsNative,
            dependency_subgraph: TaskSubgraph::default(),
        };
        task.task_id = task
            .dependency_subgraph
            .resolve(&task.task_node_identity(), task.explicit_spelling)
            .unwrap()
            .task_id(0)
            .unwrap()
            .to_owned();
        let manifest = serde_json::json!({
            "pkg": "dprint-plugin-typescript@0.96.1",
            "platform": task.target,
            "side": "target",
            "kind": "lib",
            "name": task.crate_name,
            "version": task.version,
            "unit_kind": "lib",
            "crate_types": ["lib"],
            "features": [],
            "is_crates_io": true,
            "deps": []
        });
        let mut unit: stow_resolver::StowUnit = serde_json::from_value(manifest).unwrap();
        assert!(verify_split(std::slice::from_mut(&mut unit), &task).is_err());
        unit.crate_types.push(RustCrateType::Cdylib);
        assert_eq!(
            verify_split(&mut [unit.clone()], &task).unwrap(),
            task.task_id
        );
        unit.features.push("default".into());
        assert!(verify_split(&mut [unit], &task).is_err());
    }

    #[test]
    fn only_consumers_of_a_former_runner_are_resolved_again() {
        let mut inputs = Inputs::default();
        let mut host = record_to_index_row(&record("aaaa1111"));
        host.crate_name = "tracing-attributes".parse().unwrap();
        host.unit_shape.side = stow_types::public_cache::UnitSide::Host;
        let mut native = prev_index(vec![host.clone()], 7);
        native.header.target = TargetTriple::parse("x86_64-unknown-linux-gnu").unwrap();
        let host_id = native.row_task_id(&host).unwrap();
        inputs.add(native).unwrap();
        for target in ["aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"] {
            let mut index = prev_index(Vec::new(), 7);
            index.header.target = TargetTriple::parse(target).unwrap();
            let mut dep = record_to_index_row(&record("bbbb2222"));
            dep.crate_name = "tracing".parse().unwrap();
            dep.dependency_task_ids = vec![host_id.clone()];
            let mut root = record_to_index_row(&record("cccc3333"));
            root.crate_name = "tracing-subscriber".parse().unwrap();
            root.dependency_task_ids = vec![index.row_task_id(&dep).unwrap()];
            root.output_instance = None;
            index.rows.extend([dep, root]);
            inputs.add(index).unwrap();
        }
        assert_eq!(inputs.batch(0, 2, BTreeSet::new()).0, 2);
        let original = inputs.tree(1).unwrap();
        let moved = inputs.take_changed_roots(&original, true).unwrap();
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].target.as_str(), "aarch64-unknown-linux-gnu");
        assert!(moved[0].verified_dependency_graph().is_err());
        let kept = inputs.tree(1).unwrap();
        kept.ensure_target_side_keys().unwrap();
        assert_eq!(kept.roots.len(), 1);
        let root = &kept.nodes[kept.roots[0] as usize];
        assert_eq!(root.target.as_str(), "x86_64-unknown-linux-gnu");
        assert!(
            original
                .nodes
                .iter()
                .any(|node| node.task_id == root.task_id)
        );
        assert!(kept.nodes.iter().any(|node| node.task_id == host_id));
    }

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
        assert_eq!(inputs.batch(1, 2, BTreeSet::new()).0, 4);
        let batch = inputs.tree(1).unwrap();
        let selected = batch
            .roots
            .iter()
            .map(|&ix| &batch.nodes[ix as usize].task_id)
            .collect::<BTreeSet<_>>();
        assert_eq!(selected, expected.keys().skip(1).take(2).collect());
    }

    fn assert_wrapper_targets(task: &BuildTaskPayload) {
        let dir = tempfile::tempdir().unwrap();
        let manifest = write_rebuild_wrapper(dir.path(), task).unwrap();
        let result = std::process::Command::new(env!("CARGO"))
            .args([
                "metadata",
                "--offline",
                "--no-deps",
                "--format-version",
                "1",
                "--manifest-path",
            ])
            .arg(manifest)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let metadata: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        let package = &metadata["packages"][0];
        let has_script = package["targets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|target| target["kind"][0] == "custom-build");
        assert_eq!(has_script, task.host_side);
        let root = package["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|dep| dep["name"] == task.crate_name.as_str())
            .unwrap();
        assert_eq!(root["kind"] == "build", has_script);
    }

    #[test]
    fn script_context_resolves_consumers_with_both_sides_and_their_parents() {
        let mut inputs = Inputs::default();
        let mut index = prev_index(Vec::new(), 7);
        index.header.target = TargetTriple::parse("x86_64-unknown-linux-gnu").unwrap();
        let target = record_to_index_row(&record("aaaa1111"));
        let mut host = target.clone();
        host.unit_shape.side = stow_types::public_cache::UnitSide::Host;
        let mut single = record_to_index_row(&record("bbbb2222"));
        single.crate_name = "single".parse().unwrap();
        single.output_instance = None;
        single.dependency_task_ids = vec![index.row_task_id(&host).unwrap()];
        let mut both = single.clone();
        both.crate_name = "both".parse().unwrap();
        both.dependency_task_ids
            .push(index.row_task_id(&target).unwrap());
        both.dependency_task_ids.sort();
        let mut parent = single.clone();
        parent.crate_name = "parent".parse().unwrap();
        parent.dependency_task_ids = vec![index.row_task_id(&both).unwrap()];
        let mut host_consumer = both.clone();
        host_consumer.crate_name = "host-consumer".parse().unwrap();
        host_consumer.unit_shape.side = stow_types::public_cache::UnitSide::Host;
        index
            .rows
            .extend([target, host, single, both, parent, host_consumer]);
        inputs.add(index).unwrap();
        let tree = inputs.tree(1).unwrap();
        assert_eq!(
            inputs.take_changed_roots(&tree, true).unwrap(),
            [] as [stow_types::api::BuildTaskPayload; 0]
        );
        let moved = inputs.take_changed_roots(&tree, false).unwrap();
        assert_eq!(
            moved
                .iter()
                .map(|t| t.crate_name.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["both", "host-consumer", "parent"])
        );
        for task in &moved {
            assert_wrapper_targets(task);
        }
        let kept = inputs.tree(1).unwrap();
        assert_eq!(kept.roots.len(), 1);
        assert_eq!(
            kept.nodes[kept.roots[0] as usize].crate_name.as_str(),
            "single"
        );
    }

    #[test]
    fn exact_bundles_select_bound_roots_across_snapshots_without_moving_old_offsets() {
        let mut leaf = record_to_index_row(&record("aaaa1111"));
        leaf.crate_name = "serde_core".parse().unwrap();
        let index = prev_index(vec![leaf.clone()], 7);
        let leaf_id = index.row_task_id(&leaf).unwrap();
        let mut selected = record_to_index_row(&record("bbbb2222"));
        selected.dependency_task_ids = vec![leaf_id.clone()];
        let mut retired = record_to_index_row(&record("cccc3333"));
        retired.crate_name = "itoa".parse().unwrap();
        retired.output_instance = None;
        let mut sibling = selected.clone();
        sibling.bundle_digest = record("dddd4444").bundle_digest;
        let parents = prev_index(vec![selected.clone(), sibling, retired.clone()], 7);
        let mut historical = Inputs::default();
        historical.add(parents.clone()).unwrap();
        let old = historical.tree(1).unwrap();
        assert_eq!(old.nodes.len(), 1);
        assert_eq!(old.nodes[0].task_id, parents.row_task_id(&retired).unwrap());

        let mut selection = Selection::new(vec![selected.bundle_digest.clone()]).unwrap();
        let mut inputs = Inputs::default();
        inputs.add_selected(parents, &mut selection).unwrap();
        inputs.add_selected(index.clone(), &mut selection).unwrap();
        selection.ensure_complete().unwrap();
        assert_eq!(inputs.batch(0, 1, BTreeSet::new()).0, 1);
        let tree = inputs.tree(1).unwrap();
        assert_eq!(tree.roots.len(), 1);
        assert_eq!(tree.nodes.len(), 2);
        let root = &tree.nodes[tree.roots[0] as usize];
        assert_eq!(root.task_id, index.row_task_id(&selected).unwrap());
        assert_eq!(tree.nodes[root.deps[0] as usize].task_id, leaf_id);
    }

    #[test]
    fn fully_withdrawn_root_survives_a_new_signed_history() {
        let leaf = record_to_index_row(&record("aaaa1111"));
        let mut root = record_to_index_row(&record("bbbb2222"));
        root.crate_name = "serde_json".parse().unwrap();
        let mut index = prev_index(vec![leaf.clone()], 1);
        let leaf_id = index.row_task_id(&leaf).unwrap();
        root.dependency_task_ids.push(leaf_id.clone());
        let owner = index.row_task_id(&root).unwrap();
        let digest = root.bundle_digest.clone();
        index.rows.push(root);
        super::super::apply_withdrawals(&mut index, &Withdrawals::parse(&digest).unwrap()).unwrap();
        assert_eq!(index.rows, [leaf]);
        let encoded = stow_shim::encode_index(&index).unwrap();
        let mut selection = Selection::new(vec![digest]).unwrap();
        let mut inputs = Inputs::default();
        inputs
            .add_selected(ArtifactIndex::decode(&encoded).unwrap(), &mut selection)
            .unwrap();
        assert_eq!(
            inputs.batch(0, 1, selection.ensure_complete().unwrap()),
            (1, BTreeSet::new())
        );
        let tree = inputs.tree(1).unwrap();
        let selected = &tree.nodes[tree.roots[0] as usize];
        assert_eq!(selected.task_id, owner);
        assert_eq!(tree.nodes[selected.deps[0] as usize].task_id, leaf_id);
    }

    #[test]
    fn missing_explicit_variant_restores_both_invocations() {
        let native = record_to_index_row(&record("aaaa1111"));
        let mut index = prev_index(vec![native.clone()], 9);
        let owner = index.row_task_id(&native).unwrap();
        let mut target = record_to_index_row(&record("bbbb2222"));
        target.unit_shape.invocation = UnitInvocation::Target;
        let digest = target.bundle_digest.clone();
        index.rows.push(target);
        super::super::apply_withdrawals(&mut index, &Withdrawals::parse(&digest).unwrap()).unwrap();
        assert_eq!(index.rows, [native]);
        let mut selection = Selection::new(vec![digest]).unwrap();
        let mut inputs = Inputs::default();
        inputs.add_selected(index, &mut selection).unwrap();
        let explicit = std::mem::take(&mut selection.explicit);
        assert_eq!(
            inputs.batch(0, 1, selection.ensure_complete().unwrap()),
            (1, BTreeSet::new())
        );
        inputs.restore_spellings(explicit);
        assert_eq!(inputs.0[&owner].explicit, ExplicitSpelling::KeysApart);
    }

    #[test]
    fn shared_script_selects_existing_and_fully_withdrawn_owners_once() {
        let row = record_to_index_row(&record("aaaa1111"));
        let mut index = prev_index(vec![row.clone()], 9);
        let owner = index.row_task_id(&row).unwrap();
        let mut lost = row;
        lost.crate_name = "zerocopy".parse().unwrap();
        let other = index.row_task_id(&lost).unwrap();
        let script = record("bbbb2222");
        for task in [&owner, &other] {
            index
                .outputs
                .scripts
                .entry(task.clone())
                .or_default()
                .insert(
                    script.compile_key.clone(),
                    stow_types::index::TaskOutput {
                        bundle_digest: script.bundle_digest.clone(),
                        invocation: script.unit_shape.invocation,
                    },
                );
        }
        let mut selection = Selection::new(vec![script.bundle_digest]).unwrap();
        let mut inputs = Inputs::default();
        inputs.add_selected(index, &mut selection).unwrap();
        let owners = selection.ensure_complete().unwrap();
        assert_eq!(inputs.batch(1, 1, owners), (2, BTreeSet::from([other])));
        assert!(!inputs.0[&owner].rebuild);
    }

    #[test]
    fn exact_bundles_reject_invalid_and_partially_matched_requests() {
        assert!(Selection::new(vec!["sha256:abc".to_owned()]).is_err());
        let row = record_to_index_row(&record("aaaa1111"));
        let missing = record("bbbb2222").bundle_digest;
        let mut selection =
            Selection::new(vec![row.bundle_digest.clone(), missing.clone()]).unwrap();
        assert!(selection.selects(&row));
        assert!(selection.selects(&row));
        assert!(
            selection
                .ensure_complete()
                .unwrap_err()
                .to_string()
                .contains(&missing)
        );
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
        assert_eq!(missing.batch(1, 1, BTreeSet::new()).0, 1);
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
        assert_eq!(inputs.batch(0, 1, BTreeSet::new()).0, 1);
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
