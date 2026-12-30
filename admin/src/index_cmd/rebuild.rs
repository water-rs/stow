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
use stow_types::public_cache::{ExplicitSpelling, UnitInvocation, UnitKind};
use stow_types::records::Withdrawals;
use stow_types::stow_error;
use stow_types::task_graph::{ResolvedTaskGraph, ResolvedTaskNode, TaskNodeIdentity};

use super::{PullContext, SliceHistory};
use crate::Edge;
use crate::script_context::{native_target, unpinned_twins};

mod recovery;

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
    /// Select owners still missing signed library or build-script outputs.
    #[arg(long, conflicts_with_all = ["bundles", "changed_hosts_only"])]
    missing: bool,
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
    missing_only: bool,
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

    fn missing() -> Self {
        Self {
            missing_only: true,
            ..Self::default()
        }
    }

    fn selects(&mut self, row: &ArtifactIndexRow) -> bool {
        if self.missing_only {
            // A hole belongs to a task, even when none of its rows survived.
            return false;
        }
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

impl Input {
    fn program(program: super::LocalProcMacro) -> Result<(String, Self)> {
        Ok((
            program.verified_task_id()?,
            Self {
                identity: program.node,
                deps: program.dependency_task_ids,
                rebuild: false,
                explicit: ExplicitSpelling::KeysAsNative,
            },
        ))
    }
}

#[derive(Default)]
struct Inputs(BTreeMap<String, Input>);

/// The publisher expands a verified shared capture into two rows differing
/// only by invocation. Match those rows within one signed source, before
/// merging requirements from other publications.
fn spelling(rows: &mut [&mut ArtifactIndexRow]) -> ExplicitSpelling {
    if rows
        .iter()
        .all(|row| row.unit_shape.invocation == UnitInvocation::Native)
    {
        return ExplicitSpelling::KeysAsNative;
    }
    rows.sort_unstable_by(|a, b| a.compile_key.cmp(&b.compile_key));
    let mut linked = false;
    let mut unlinked = false;
    for group in rows.chunk_by_mut(|a, b| a.compile_key == b.compile_key) {
        let [a, b] = group else {
            return ExplicitSpelling::KeysApart;
        };
        if a.unit_shape.invocation == b.unit_shape.invocation {
            return ExplicitSpelling::KeysApart;
        }
        // These owned rows have already been checked for selection. Compare
        // every field after normalizing the sole difference the publisher adds.
        b.unit_shape.invocation = a.unit_shape.invocation;
        if a != b
            || Withdrawals::default().excludes_row(a)
            || blake3::Hash::from_hex(&a.compile_key).is_err()
            || !stow_types::registry::is_sha256_digest(&a.bundle_digest)
        {
            return ExplicitSpelling::KeysApart;
        }
        match a.unit_shape.kind {
            UnitKind::Linked => linked = true,
            UnitKind::Unlinked => unlinked = true,
        }
    }
    if linked && unlinked {
        ExplicitSpelling::KeysAsNative
    } else {
        ExplicitSpelling::KeysApart
    }
}

impl Inputs {
    fn rows(
        &mut self,
        target: &TargetTriple,
        rustc: &WireRustcVersion,
        mut rows: Vec<ArtifactIndexRow>,
        mut selects: impl FnMut(&ArtifactIndexRow) -> bool,
    ) -> Result<()> {
        let mut tasks = BTreeMap::new();
        for row in &mut rows {
            let identity = TaskNodeIdentity::of_published_row(
                &row.crate_name,
                &row.version,
                &row.features_json,
                target,
                rustc,
                row.unit_shape.side,
                row.node_profile.clone(),
            );
            let task = identity.task_id(&row.dependency_identity()?);
            let (_, rebuild, group) = tasks
                .entry(task)
                .or_insert_with(|| (identity, false, Vec::new()));
            *rebuild |= selects(row);
            group.push(row);
        }
        for (task, (identity, rebuild, mut group)) in tasks {
            let explicit = if !identity.host_side && native_target(target.as_str())? {
                spelling(&mut group)
            } else {
                ExplicitSpelling::KeysAsNative
            };
            self.insert(
                task,
                Input {
                    identity,
                    deps: std::mem::take(&mut group[0].dependency_task_ids),
                    rebuild,
                    explicit,
                },
            );
        }
        Ok(())
    }

    // Rows and repeated publications can describe different invocations
    // of one task. Neither pull order nor row order may lose a requirement.
    fn insert(&mut self, id: String, node: Input) {
        self.0
            .entry(id)
            .and_modify(|existing| {
                existing.rebuild |= node.rebuild;
                existing.explicit = existing.explicit.max(node.explicit);
            })
            .or_insert(node);
    }

    fn add(&mut self, index: ArtifactIndex) -> Result<()> {
        let mut selection = Selection::default();
        self.add_selected(index, &mut selection)?;
        self.restore_spellings(selection.explicit)
    }

    fn add_selected(&mut self, index: ArtifactIndex, selection: &mut Selection) -> Result<()> {
        for (owner, keys) in &index.outputs.missing {
            if selection.missing_only
                && !keys.is_empty()
                && !index
                    .outputs
                    .local_builds
                    .get(owner)
                    .is_some_and(stow_types::eligibility::GeneratedConflict::is_current)
            {
                selection.owners.insert(owner.clone());
            }
            if keys
                .values()
                .any(|output| output.invocation == UnitInvocation::Target)
            {
                selection.explicit.insert(owner.clone());
            }
        }
        if !selection.requested.is_empty() {
            for (owner, keys) in index.outputs.scripts.iter().chain(&index.outputs.missing) {
                for output in keys.values() {
                    if selection.selects_digest(&output.bundle_digest) {
                        selection.owners.insert(owner.clone());
                    }
                }
            }
        }
        self.rows(
            &index.header.target,
            &index.header.rustc_version,
            index.rows,
            |row| selection.selects(row),
        )?;
        for program in index.local_programs {
            let (id, node) = Input::program(program)?;
            if selection.missing_only {
                selection.owners.remove(&id);
            }
            self.insert(id, node);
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
            self.insert(
                id,
                Input {
                    identity: repair.node,
                    deps,
                    rebuild: false,
                    explicit: ExplicitSpelling::KeysAsNative,
                },
            );
        }
        Ok(())
    }

    fn restore_spellings(&mut self, explicit: BTreeSet<String>) -> Result<()> {
        for owner in explicit {
            if let Some(node) = self.0.get_mut(&owner)
                && !node.identity.host_side
                && native_target(node.identity.target.as_str())?
            {
                node.explicit = ExplicitSpelling::KeysApart;
            }
        }
        Ok(())
    }

    // Cargo derives library spellings from --extern edges. An explicit
    // build script can still be missing for a library with one shared key.
    // Reattach that requirement only if the full task identity survived.
    fn restore_resolved_spellings(&self, tree: &mut SubmissionTree) {
        for node in &mut tree.nodes {
            if let Some(signed) = self.0.get(&node.task_id) {
                node.explicit_spelling = node.explicit_spelling.max(signed.explicit);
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
                if child.host_side && child.target.as_str() != host {
                    pending.push(ix);
                }
                consumers[dep as usize].push(ix);
            }
        }
        if changed_hosts_only && pending.is_empty() {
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
        for &root in &tree.roots {
            let ix = root as usize;
            let node = &tree.nodes[ix];
            // A script can be shared across two different branches of the
            // root, even when no single parent depends on both twins.
            if !changed[ix]
                && (changed_hosts_only
                    || !native_target(node.target.as_str())?
                    || unpinned_twins(&graph, ix).is_empty())
            {
                continue;
            }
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
                profile: node.profile.clone(),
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
                profile: identity.profile.clone(),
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
            (
                node.target.as_str(),
                node.profile.clone(),
                node.task_id.as_str(),
            )
        };
        tree.roots.sort_unstable_by(|&a, &b| key(a).cmp(&key(b)));
        Ok(tree)
    }
}

async fn recover_missing(
    context: &PullContext,
    rustc: &WireRustcVersion,
    inputs: &mut Inputs,
    mut previous: BTreeMap<TargetTriple, String>,
    absent_roots: &BTreeSet<String>,
) -> Result<()> {
    let mut checked = BTreeSet::new();
    let mut folded = recovery::Folded::default();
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
        let unchecked = missing.difference(&checked).cloned().collect::<Vec<_>>();
        folded
            .recover(context, rustc, &unchecked, inputs, absent_roots)
            .await?;
        checked.extend(unchecked);
        // No current record names the task. Continue through signed snapshots
        // of its own slice, even when another target still has a longer history.
        let missing: BTreeSet<_> = missing
            .iter()
            .filter(|id| !inputs.0.contains_key(*id))
            .collect();
        let needed = previous
            .iter()
            .filter(|(target, _)| {
                missing
                    .iter()
                    .any(|id| recovery::belongs_to(id, target.as_str(), rustc))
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
                    inputs.insert(id.clone(), node);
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
fn runner_graph(
    resolver: &stow_resolver::Resolver,
    runtime: &tokio::runtime::Handle,
    task: &BuildTaskPayload,
) -> Result<ResolvedTaskGraph> {
    let units = runner_units(resolver, runtime, task)?;
    stow_resolver::resolved_task_graph(&units, &task.rustc_version, &task.profile)
        .map_err(|error| stow_error!("resolve {} graph: {error:#}", task.task_id))
}

pub fn resolve_scripts(
    resolver: &stow_resolver::Resolver,
    runtime: &tokio::runtime::Handle,
    task: &BuildTaskPayload,
) -> Result<EnqueueRequest> {
    let old = task.verified_dependency_graph()?;
    let current = runner_graph(resolver, runtime, task)?;
    let graph = crate::script_context::repin(&old, &current)?;
    project_runner(&graph, task)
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

fn project_runner(graph: &ResolvedTaskGraph, task: &BuildTaskPayload) -> Result<EnqueueRequest> {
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
        dependency_subgraph: TaskSubgraph::from_resolved(graph, ix)?,
        host_side: task.host_side,
        profile: task.profile.clone(),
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
            runner_graph(resolver, runtime, task)
                .and_then(|graph| project_runner(&graph, task))
                .map_err(|error| error.to_string())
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
        let mut resolved = resolve_changed(&tasks, priority)?;
        inputs.restore_resolved_spellings(&mut resolved);
        trees.push(resolved);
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
    let mut selection = if args.missing {
        Selection::missing()
    } else {
        Selection::new(args.bundles)?
    };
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
    inputs.restore_spellings(explicit)?;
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
    use crate::index_cmd::tests::{evidence_task, local_program_pair, prev_index, record};
    use stow_types::api::ArtifactRecord;
    use stow_types::records::record_to_index_row;

    pub(super) fn shared_records() -> Vec<ArtifactRecord> {
        let mut rows = Vec::new();
        for (kind, digit) in [(UnitKind::Linked, "a"), (UnitKind::Unlinked, "b")] {
            let mut row = record(&digit.repeat(16));
            row.compile_key = digit.repeat(64);
            row.output_instance = Some(digit.repeat(64));
            row.unit_shape.kind = kind;
            if kind == UnitKind::Unlinked {
                row.emit = vec!["metadata".to_owned()];
            }
            rows.push(row.clone());
            row.unit_shape.invocation = UnitInvocation::Target;
            rows.push(row);
        }
        rows
    }

    #[test]
    fn shared_keys_do_not_force_explicit_builds_of_retained_consumers() {
        let rows = shared_records().iter().map(record_to_index_row).collect();
        let mut index = prev_index(rows, 7);
        let leaf = index.row_task_id(&index.rows[0]).unwrap();
        let mut parent = record_to_index_row(&record("cccc3333"));
        parent.crate_name = "serde_json".parse().unwrap();
        parent.dependency_task_ids.push(leaf.clone());
        let owner = index.row_task_id(&parent).unwrap();
        let digests = vec![
            index.rows[0].bundle_digest.clone(),
            index.rows[2].bundle_digest.clone(),
            parent.bundle_digest.clone(),
        ];
        index.rows.push(parent);
        for _ in 0..2 {
            index.rows.reverse();
            let mut selection = Selection::new(digests.clone()).unwrap();
            let mut inputs = Inputs::default();
            inputs.add_selected(index.clone(), &mut selection).unwrap();
            assert_eq!(
                inputs.batch(0, 2, selection.ensure_complete().unwrap()),
                (2, BTreeSet::new())
            );
            let trees = rebuild_trees(inputs, 1, false).unwrap();
            let [tree] = trees.as_slice() else {
                panic!("expected a retained tree")
            };
            assert_eq!(tree.roots.len(), 2);
            assert_eq!(
                tree.nodes
                    .iter()
                    .map(|n| &n.task_id)
                    .collect::<BTreeSet<_>>(),
                BTreeSet::from([&leaf, &owner])
            );
            assert!(
                tree.nodes
                    .iter()
                    .all(|n| n.explicit_spelling == ExplicitSpelling::KeysAsNative)
            );
        }
    }

    #[test]
    fn incomplete_or_distinct_rows_keep_the_explicit_requirement() {
        let shared: Vec<_> = shared_records().iter().map(record_to_index_row).collect();
        let mut cases = vec![shared[..2].to_vec(), shared[1..].to_vec()];
        for edit in [
            |r: &mut ArtifactIndexRow| r.output_instance = None,
            |r: &mut ArtifactIndexRow| r.output_instance = Some("e".repeat(64)),
            |r: &mut ArtifactIndexRow| r.compile_key = "e".repeat(64),
            |r: &mut ArtifactIndexRow| r.bundle_digest = format!("sha256:{}", "e".repeat(64)),
            |r: &mut ArtifactIndexRow| r.emit.push("dep-info".to_owned()),
        ] {
            let mut rows = shared.clone();
            edit(&mut rows[1]);
            cases.push(rows);
        }
        let mut unbound = shared.clone();
        for row in &mut unbound {
            row.output_instance = None;
        }
        cases.push(unbound);
        let mut conflicting = shared.clone();
        let mut duplicate = conflicting[0].clone();
        duplicate.output_instance = Some("f".repeat(64));
        conflicting.push(duplicate);
        cases.push(conflicting.clone());
        conflicting.reverse();
        cases.push(conflicting);
        let mut extra = shared;
        let mut distinct = extra[1].clone();
        distinct.compile_key = "f".repeat(64);
        extra.push(distinct);
        cases.push(extra);
        for rows in cases {
            let mut inputs = Inputs::default();
            inputs.add(prev_index(rows, 7)).unwrap();
            assert_eq!(inputs.0.len(), 1);
            assert_eq!(
                inputs.0.first_key_value().unwrap().1.explicit,
                ExplicitSpelling::KeysApart
            );
        }
    }

    #[test]
    fn signed_history_keeps_a_missing_explicit_key_over_surviving_pairs() {
        let mut index = prev_index(
            shared_records().iter().map(record_to_index_row).collect(),
            7,
        );
        let owner = index.row_task_id(&index.rows[0]).unwrap();
        index
            .outputs
            .missing
            .entry(owner.clone())
            .or_default()
            .insert(
                "c".repeat(64),
                stow_types::index::TaskOutput {
                    invocation: UnitInvocation::Target,
                    bundle_digest: record("cccc3333").bundle_digest,
                },
            );
        let mut inputs = Inputs::default();
        inputs.add(index).unwrap();
        assert_eq!(inputs.0[&owner].explicit, ExplicitSpelling::KeysApart);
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
    fn historical_roots_check_for_script_twins_across_separate_branches() {
        let mut index = prev_index(Vec::new(), 7);
        index.header.target = TargetTriple::parse("x86_64-unknown-linux-gnu").unwrap();
        let target = record_to_index_row(&record("aaaa1111"));
        let mut host = target.clone();
        host.unit_shape.side = stow_types::public_cache::UnitSide::Host;
        let mut pinned = host.clone();
        pinned.dependency_task_ids = vec![index.row_task_id(&target).unwrap()];
        let consumer = |name: &str, deps: &[&ArtifactIndexRow]| {
            let mut row = record_to_index_row(&record("bbbb2222"));
            row.crate_name = name.parse().unwrap();
            row.output_instance = None;
            row.dependency_task_ids = deps.iter().map(|d| index.row_task_id(d).unwrap()).collect();
            row.dependency_task_ids.sort();
            row
        };
        let host_only = consumer("host-branch", &[&host]);
        let target_only = consumer("target-branch", &[&target]);
        let both = consumer("both-branches", &[&host_only, &target_only]);
        let correct = consumer("already-pinned", &[&pinned, &target_only]);
        index
            .rows
            .extend([target, host, pinned, host_only, target_only, both, correct]);
        let mut inputs = Inputs::default();
        inputs.add(index).unwrap();
        let tree = inputs.tree(1).unwrap();
        assert_eq!(tree.roots.len(), 4);
        assert_eq!(
            inputs.take_changed_roots(&tree, true).unwrap(),
            [] as [stow_types::api::BuildTaskPayload; 0]
        );
        let moved = inputs.take_changed_roots(&tree, false).unwrap();
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].crate_name.as_str(), "both-branches");
        moved[0].verified_dependency_graph().unwrap();
        let kept = inputs.tree(1).unwrap();
        assert_eq!(kept.roots.len(), 3);
        assert!(
            kept.roots
                .iter()
                .all(|&i| kept.nodes[i as usize].task_id != moved[0].task_id)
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
        for mut selection in [Selection::new(vec![digest]).unwrap(), Selection::missing()] {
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
    }

    #[test]
    fn resolved_parent_keeps_the_missing_script_of_an_unselected_dependency() {
        let mut library = record_to_index_row(&record("aaaa1111"));
        library.output_instance = None;
        let mut index = prev_index(vec![library], 9);
        let leaf = index.row_task_id(&index.rows[0]).unwrap();
        let mut parent = record_to_index_row(&record("bbbb2222"));
        parent.crate_name = "parent".parse().unwrap();
        parent.dependency_task_ids.push(leaf.clone());
        parent.output_instance = None;
        let root = index.row_task_id(&parent).unwrap();
        index.rows.push(parent);
        let mut fresh = Inputs::default();
        fresh.add(index.clone()).unwrap();
        let script = record("cccc3333");
        let keys = BTreeMap::from([(
            script.compile_key,
            stow_types::index::TaskOutput {
                bundle_digest: script.bundle_digest,
                invocation: UnitInvocation::Target,
            },
        )]);
        index.outputs.scripts.insert(leaf.clone(), keys.clone());
        index.outputs.missing.insert(leaf.clone(), keys);
        let mut signed = Inputs::default();
        signed.add(index).unwrap();
        for inputs in [&mut fresh, &mut signed] {
            inputs.0.get_mut(&leaf).unwrap().rebuild = false;
        }
        let mut tree = fresh.tree(1).unwrap();
        assert_eq!(tree.roots.len(), 1);
        assert_eq!(tree.nodes[tree.roots[0] as usize].task_id, root);
        assert!(
            tree.nodes
                .iter()
                .all(|n| n.explicit_spelling == ExplicitSpelling::KeysAsNative)
        );
        signed.restore_resolved_spellings(&mut tree);
        assert_eq!(tree, signed.tree(1).unwrap());
        assert!(
            tree.with_required_spellings()
                .unwrap()
                .nodes
                .iter()
                .all(|n| n.explicit_spelling == ExplicitSpelling::KeysApart)
        );
    }

    #[test]
    fn resolved_requirements_merge_by_task_id_and_never_weaken() {
        let mut row = record_to_index_row(&record("aaaa1111"));
        row.output_instance = None;
        let mut index = prev_index(vec![row.clone()], 9);
        let original = index.row_task_id(&row).unwrap();
        let mut signed = Inputs::default();
        signed.add(index.clone()).unwrap();
        let mut tree = signed.tree(1).unwrap();
        tree.nodes[0].explicit_spelling = ExplicitSpelling::KeysApart;
        signed.restore_resolved_spellings(&mut tree);
        assert_eq!(tree.nodes[0].explicit_spelling, ExplicitSpelling::KeysApart);
        signed
            .restore_spellings(BTreeSet::from([original.clone()]))
            .unwrap();
        let mut retained = Inputs::default();
        retained.add(index.clone()).unwrap();
        let mut tree = retained.tree(1).unwrap();
        signed.restore_resolved_spellings(&mut tree);
        assert_eq!(tree.nodes[0].explicit_spelling, ExplicitSpelling::KeysApart);

        let mut dep = record_to_index_row(&record("bbbb2222"));
        dep.crate_name = "child".parse().unwrap();
        row.dependency_task_ids = vec![index.row_task_id(&dep).unwrap()];
        assert_ne!(index.row_task_id(&row).unwrap(), original);
        index.rows = vec![row, dep];
        let mut changed = Inputs::default();
        changed.add(index).unwrap();
        let mut tree = changed.tree(1).unwrap();
        assert_eq!(tree.nodes.len(), 2);
        signed.restore_resolved_spellings(&mut tree);
        assert!(
            tree.nodes
                .iter()
                .all(|n| n.explicit_spelling == ExplicitSpelling::KeysAsNative)
        );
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
        inputs.restore_spellings(explicit).unwrap();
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
    fn missing_is_independent_of_bundle_and_changed_host_ranges() {
        use clap::Parser as _;
        let args = [
            "stow-admin",
            "preheat",
            "rebuild-inputs",
            "--rustc-version",
            "1.88.0",
            "--manifests",
            "{}",
            "--priority",
            "1",
            "--missing",
        ];
        assert!(crate::Cli::try_parse_from(args).is_ok());
        let digest = record("aaaa1111").bundle_digest;
        for extra in [
            &["--bundle", digest.as_str()][..],
            &["--changed-hosts-only"],
        ] {
            let error = crate::Cli::try_parse_from(args.into_iter().chain(extra.iter().copied()))
                .err()
                .expect("selectors conflict");
            assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn missing_ranges_use_only_outstanding_owners_even_for_shared_scripts() {
        let mut historical = record_to_index_row(&record("11111111"));
        historical.output_instance = None;
        let mut library = record_to_index_row(&record("22222222"));
        library.crate_name = "zerocopy".parse().unwrap();
        let mut index = prev_index(vec![historical.clone(), library.clone()], 9);
        let existing = index.row_task_id(&library).unwrap();
        let mut other = library.clone();
        other.crate_name = "syn".parse().unwrap();
        let absent = index.row_task_id(&other).unwrap();
        let mut local = library;
        local.crate_name = "quote".parse().unwrap();
        let task = evidence_task(&index, &local);
        let proof = stow_types::eligibility::GeneratedConflict::observed(
            &task,
            "rustc 1.88.0 (04b871bb4 2026-01-01)",
            UnitInvocation::Native,
            BTreeSet::new(),
            "6".repeat(64),
            ["7".repeat(64), "8".repeat(64)],
            ["1".repeat(64), "1".repeat(64)],
        )
        .unwrap();
        index.header.rustc_full_version = Some(proof.rustc_full_version.clone());
        index
            .outputs
            .local_builds
            .insert(task.task_id.clone(), proof);
        let script = record("33333333");
        let output = stow_types::index::TaskOutput {
            bundle_digest: script.bundle_digest,
            invocation: UnitInvocation::Target,
        };
        let (_, program) = local_program_pair();
        let program_id = program.verified_task_id().unwrap();
        index.local_programs.push(program);
        for id in [&existing, &absent, &task.task_id, &program_id] {
            let keys = BTreeMap::from([(script.compile_key.clone(), output.clone())]);
            index.outputs.scripts.insert(id.clone(), keys.clone());
            index.outputs.missing.insert(id.clone(), keys);
        }
        index
            .outputs
            .missing
            .get_mut(&existing)
            .unwrap()
            .insert(record("44444444").compile_key, output);
        let encoded = stow_shim::encode_index(&index).unwrap();
        let sorted = BTreeSet::from([existing.clone(), absent.clone()]);
        for (offset, id) in sorted.iter().enumerate() {
            let mut inputs = Inputs::default();
            let mut selection = Selection::missing();
            inputs
                .add_selected(ArtifactIndex::decode(&encoded).unwrap(), &mut selection)
                .unwrap();
            let explicit = std::mem::take(&mut selection.explicit);
            let (total, recover) = inputs.batch(offset, 1, selection.ensure_complete().unwrap());
            assert_eq!(total, 2);
            assert_eq!(recover.contains(&absent), id == &absent);
            inputs.restore_spellings(explicit).unwrap();
            assert_eq!(inputs.0[&existing].explicit, ExplicitSpelling::KeysApart);
            assert_eq!(inputs.0[&existing].rebuild, id == &existing);
            assert!(!inputs.0[&program_id].rebuild);
            assert!(!inputs.0[&index.row_task_id(&historical).unwrap()].rebuild);
        }
        let mut inputs = Inputs::default();
        inputs.add(index).unwrap();
        assert_eq!(inputs.batch(0, usize::MAX, BTreeSet::new()).0, 1);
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
