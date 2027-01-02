//! The build job's cache consumption (stow#299): fetch, verify and stage
//! the already-published artifacts this task's dependency closure needs,
//! so each sandboxed rustc unit can be served the same verified bundle a
//! user's CLI would inject instead of compiling the crate's whole
//! dependency closure from source.
//!
//! Everything on this side of the sandbox is ordinary host code — the
//! untrusted job already fetches the crate and its registry sources here.
//! The chain is the CLI's own: pull the signed index slice, digest-check
//! each bundle against the row's `bundle_digest`, cosign-verify it against
//! the pinned `build-crate.yml` identity, then stage it under a read-only
//! grant for the capture wrapper to inject. A bundle that never arrived
//! is skipped — the unit compiles — and nothing unverified is ever
//! injected. A slice that cannot be read fails the build: the scheduler
//! dispatched the task because its dependencies are published, so a build
//! that cannot see them would compile its whole closure instead of the
//! one crate it was dispatched for (stow#817).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use tempfile::TempDir;

use futures_util::StreamExt;
use stow_cli::build_consume::{self, ConsumeConfig, IndexSlice};
use stow_types::api::BuildTaskPayload;
use stow_types::bundle::PublishedDependency;
use stow_types::error::Context as _;
use stow_types::index::ArtifactIndexRow;
use stow_types::public_cache::canonical_crate_name;

use crate::dep_scan;

/// How many candidates are fetched, verified and staged at once.
///
/// Measured from a runner against the registry the builders pull from
/// (stow#717, run 38482237026; bundles average about 2 MB): one in
/// flight carried 400 bundles' worth at 73 ms each, eight at 10.9 ms,
/// sixteen at 5.2 ms, and thirty-two, sixty-four and a hundred and
/// twenty-eight stayed inside the noise of sixteen — the link is full
/// there, and more in flight only makes each request longer. The
/// registry refused nothing at any level.
pub const PREFETCH_CONCURRENCY: usize = 16;

/// Verified bundle digest by (slice target, compile key), exactly as staged on disk.
pub type StagedBundles = BTreeMap<(String, String), String>;

/// Which script records the phase needs in addition to pinned libraries.
#[derive(Clone, Copy, Default)]
pub struct ScriptSlices {
    /// A host script can be served or was claimed as consumed.
    pub host: bool,
    /// Only the task's target slice records its outstanding script keys.
    pub owner: bool,
}

/// What [`prefetch`] staged for the capture wrapper to serve: the read-only
/// store the sandbox grant covers and the verified bundles it holds.
#[derive(Default)]
pub struct Consumption {
    /// Signed declarations permitting dependency proc macros to compile locally.
    pub local_programs: Vec<stow_types::records::LocalProcMacro>,
    /// Compile-key-addressed bundle store, ready to grant the phases.
    pub store_dir: Option<TempDir>,
    /// Verified bundles staged under `store_dir`.
    pub artifacts: StagedBundles,
}

/// Fetch each signed dependency slice once. Scripts run on the host, but
/// their repair obligations live in the owner's target slice even if the
/// task has no target dependencies. A new target may have an empty index.
///
/// # Errors
/// A slice that cannot be fetched or verified aborts the build.
pub async fn slices_for_task(
    config: &ConsumeConfig,
    task: &BuildTaskPayload,
    scripts: ScriptSlices,
    provisional: bool,
    rustc_full_version: &str,
) -> stow_types::error::Result<Vec<IndexSlice>> {
    slices_for_task_with(task, scripts, |target, rustc_version| {
        let expected_full = rustc_full_version.to_owned();
        Box::pin(async move {
            confirmed_slice(config, &target, &rustc_version, provisional, &expected_full).await
        })
    })
    .await
}

pub async fn confirmed_slice(
    config: &ConsumeConfig,
    target: &str,
    rustc: &str,
    provisional: bool,
    full: &str,
) -> stow_types::error::Result<IndexSlice> {
    if provisional {
        build_consume::ensure_provisional_slice(config, target, rustc, full).await
    } else {
        let slice = build_consume::ensure_slice(config, target, rustc).await?;
        check_live_compiler(&slice, full)?;
        Ok(slice)
    }
}

fn check_live_compiler(slice: &IndexSlice, full: &str) -> stow_types::error::Result<()> {
    // A missing registry tag yields an empty, unpublished bootstrap slice.
    let header = &slice.index.header;
    if slice.manifest_digest.is_some() && header.rustc_full_version.as_deref() != Some(full) {
        return Err(stow_types::stow_error!(
            "live slice for {} was built with {:?}, expected {full}",
            header.target,
            header.rustc_full_version
        ));
    }
    Ok(())
}

/// [`slices_for_task`] with the slice fetch injected, so a test answers
/// from its own source instead of the process's config — the failure a
/// real fetch produces needs no environment to reach the error path.
pub async fn slices_for_task_with<'s>(
    task: &BuildTaskPayload,
    scripts: ScriptSlices,
    fetch: impl Fn(
        String,
        String,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = stow_types::error::Result<IndexSlice>> + Send + 's>,
    >,
) -> stow_types::error::Result<Vec<IndexSlice>> {
    let nodes = &task.dependency_subgraph.nodes;
    let mut targets = BTreeSet::new();
    if scripts.owner || nodes.iter().any(|node| !node.host_side) {
        targets.insert(task.target.as_str().to_owned());
    }
    if scripts.host || nodes.iter().any(|node| node.host_side) {
        targets.insert(crate::task::compile_host(task).await?);
    }
    let rustc_version = task.rustc_version.as_str().to_owned();
    futures_util::future::try_join_all(targets.iter().map(|target| {
        futures_util::TryFutureExt::map_err(
            fetch(target.clone(), rustc_version.clone()),
            move |error| error.wrap_err(format!("index slice for {target}")),
        )
    }))
    .await
}

/// Inputs pinned for a single invocation of the builder. The publisher
/// always constructs its own, independent of the untrusted build.
pub struct StageInputs {
    pub withdrawals: stow_types::records::Withdrawals,
    pub(super) marker: tokio::sync::OnceCell<Arc<crate::MarkerCoverage>>,
    config: tokio::sync::OnceCell<ConsumeConfig>,
}

impl StageInputs {
    pub async fn load() -> stow_types::error::Result<Self> {
        Ok(Self {
            withdrawals: smol::unblock(stow_types::records::Withdrawals::load).await?,
            config: tokio::sync::OnceCell::new(),
            marker: tokio::sync::OnceCell::new(),
        })
    }

    pub async fn config(&self) -> stow_types::error::Result<&ConsumeConfig> {
        self.config
            .get_or_try_init(|| smol::unblock(ConsumeConfig::load))
            .await
            .wrap_err("load the cache-consumption config")
    }
}

/// The HTTP client and the reactor it uses must have the same lifetime.
/// The build stage is driven by smol and only its network phase needs Tokio.
#[derive(Default)]
pub struct Prefetch {
    network: tokio::sync::OnceCell<Arc<Network>>,
}

struct Network {
    inputs: StageInputs,
    runtime: tokio::runtime::Runtime,
}

impl Prefetch {
    async fn run<T: Send + 'static>(
        &self,
        work: impl AsyncFnOnce(&StageInputs) -> T + Send + 'static,
    ) -> stow_types::error::Result<T> {
        let network = self
            .network
            .get_or_try_init(|| async {
                let (inputs, runtime) = futures_util::try_join!(
                    StageInputs::load(),
                    smol::unblock(crate::tokio_runtime),
                )?;
                stow_types::error::Result::Ok(Arc::new(Network { inputs, runtime }))
            })
            .await?;
        let network = Arc::clone(network);
        Ok(smol::unblock(move || network.runtime.block_on(work(&network.inputs))).await)
    }
}

/// Fetch and stage the published artifacts this task's dependencies can be
/// served from: every signed-index row published by a node of the task's
/// pinned dependency subtree, and the build scripts `scripts` names — the
/// ones of the build workspace's own cargo unit graph, which the caller
/// computed from the same cargo invocations the build phases run
/// (stow#589). The wrapper's compile-key lookup then decides a hit.
///
/// # Errors
///
/// Returns an error when the config, the index slices or the registry
/// session cannot be obtained, and when a bundle the signed index vouches
/// for arrived and failed verification — see
/// [`build_consume::StageFailure`]. A bundle that could not be *fetched*
/// is logged and skipped: it removes one candidate, never the task.
pub async fn prefetch(
    network: &Prefetch,
    task: &BuildTaskPayload,
    scripts: Vec<dep_scan::ConsumablePackage>,
    provisional: bool,
    rustc_full_version: &str,
) -> stow_types::error::Result<Consumption> {
    let task = task.clone();
    let rustc_full_version = rustc_full_version.to_owned();
    network
        .run(async move |inputs| {
            stage_candidates(inputs, &task, &scripts, provisional, &rustc_full_version).await
        })
        .await?
}

/// The network half of [`prefetch`], on a Tokio runtime.
///
/// # Errors
///
/// Returns an error when consumption cannot be set up — no config, an
/// unreadable slice, no registry session — or when a bundle the signed
/// index vouches for did not verify.
async fn stage_candidates(
    inputs: &StageInputs,
    task: &BuildTaskPayload,
    scripts: &[dep_scan::ConsumablePackage],
    provisional: bool,
    rustc_full_version: &str,
) -> stow_types::error::Result<Consumption> {
    let config = inputs.config().await?;
    let owner = canonical_crate_name(task.crate_name.as_str());
    let slices = slices_for_task(
        config,
        task,
        ScriptSlices {
            host: !scripts.is_empty(),
            owner: scripts.iter().any(|script| {
                canonical_crate_name(&script.crate_name) == owner
                    && &script.version == task.version.as_semver()
            }),
        },
        provisional,
        rustc_full_version,
    )
    .await?;
    let dependencies = pinned_dependency_ids(task)?;
    let mut local_programs = Vec::new();
    for program in slices.iter().flat_map(|slice| &slice.index.local_programs) {
        if dependencies.contains(program.verified_task_id()?.as_str()) {
            local_programs.push(program.clone());
        }
    }
    let candidates = candidates(&slices, &dependencies, scripts, task)?;

    // The prefetch pulls bundle blobs straight from GHCR by digest — the
    // offline-edge build never touches the byte path (stow#455). One
    // anonymous session mints one bearer for the whole batch.
    let registry = stow_oci::RegistryBase::parse(config.registry_base_url())?;
    let http = config.registry_http().await?;
    let session = registry.session(
        &stow_types::registry::cache_repository(&task.rustc_version),
        &http,
    );

    let candidates = candidates
        .into_iter()
        .filter(|(_, row)| !inputs.withdrawals.excludes_row(row))
        .collect::<Vec<_>>();
    let candidate_count = candidates.len();

    let started = Instant::now();
    let store_dir = TempDir::new()?;
    let staged = stage_into(store_dir.path(), candidates, |slice, row, entry| {
        fetch_and_stage(config, &session, slice, row, entry)
    })
    .await?;

    tracing::info!(
        task_id = %task.task_id,
        staged = staged.len(),
        candidates = candidate_count,
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "cache-consumption prefetch staged verified bundles"
    );
    Ok(Consumption {
        local_programs,
        store_dir: (!staged.is_empty()).then_some(store_dir),
        artifacts: staged,
    })
}

pub type Candidate<'a> = (&'a IndexSlice, &'a ArtifactIndexRow);
type StageKey<'a> = (&'a str, &'a str);

fn stage_key((slice, row): Candidate<'_>) -> StageKey<'_> {
    (slice.index.header.target.as_str(), row.compile_key.as_str())
}

// Only competing bundles need a private directory. Keep unselected
// bytes outside the read-only store granted to the sandbox.
async fn stage_into<'a, Stage, Staging>(
    store: &Path,
    candidates: Vec<Candidate<'a>>,
    stage: Stage,
) -> stow_types::error::Result<StagedBundles>
where
    Stage: Fn(&'a IndexSlice, &'a ArtifactIndexRow, std::path::PathBuf) -> Staging + Send + Sync,
    Staging: Future<Output = Result<Vec<PublishedDependency>, build_consume::StageFailure>> + Send,
{
    use futures_util::TryStreamExt as _;
    let mut seen = BTreeSet::new();
    let mut scratch = BTreeMap::new();
    for key in candidates.iter().copied().map(stage_key) {
        if !seen.insert(key)
            && let std::collections::btree_map::Entry::Vacant(slot) = scratch.entry(key)
        {
            slot.insert(TempDir::new()?);
        }
    }
    let private = |dir: &TempDir, digest: &str| dir.path().join(digest.replace(':', "-"));
    let Selection {
        bundles: staged,
        omitted,
    } = stage_all(candidates, |slice, row| {
        let key = stage_key((slice, row));
        let entry = scratch.get(&key).map_or_else(
            || store.join(key.0).join(key.1),
            |dir| private(dir, &row.bundle_digest),
        );
        stage(slice, row, entry)
    })
    .await?;
    // Never grant the sandbox access to a rejected bundle.
    futures_util::stream::iter(omitted.into_iter().map(|key| {
        let private = scratch.contains_key(&key);
        async move {
            let entry = store.join(key.0).join(key.1);
            if !private {
                smol::fs::remove_dir_all(&entry).await?;
            }
            smol::fs::create_dir_all(store.join(key.0)).await?;
            smol::fs::write(conflict_marker(&store.join(key.0), key.1), []).await
        }
    }))
    .buffer_unordered(PREFETCH_CONCURRENCY)
    .try_for_each(|()| std::future::ready(Ok(())))
    .await?;
    futures_util::stream::iter(scratch.iter().filter_map(|(&(target, key), dir)| {
        let digest = staged.get(&(target.to_owned(), key.to_owned()))?;
        let src = private(dir, digest);
        let dest = store.join(target);
        Some(async move {
            smol::fs::create_dir_all(&dest).await?;
            smol::fs::rename(src, dest.join(key)).await
        })
    }))
    .buffer_unordered(PREFETCH_CONCURRENCY)
    .try_for_each(|()| std::future::ready(Ok(())))
    .await?;
    Ok(staged)
}

#[derive(Debug)]
struct BindingFailure<'a> {
    search: VecDeque<usize>,
    error: stow_types::error::Error,
    conflict: Option<Box<[StageKey<'a>; 2]>>,
}

struct Choice<'a> {
    alternatives: Vec<Candidate<'a>>,
    preferred: Candidate<'a>,
    bound: Option<(Candidate<'a>, StageKey<'a>)>,
    pending: usize,
}

/// Each (slice target, compile key) has exactly one staging directory.
/// Only ambiguous outputs wait for potential parents. Index metadata
/// identifies the parents, but the signed bundle decides the instance.
struct StagingChoices<'a> {
    parents: BTreeMap<&'a str, Vec<Candidate<'a>>>,
    ready: Vec<usize>,
    positions: BTreeMap<StageKey<'a>, usize>,
    choices: Vec<Choice<'a>>,
    children: BTreeMap<StageKey<'a>, Vec<usize>>,
}

impl<'a> StagingChoices<'a> {
    fn new(candidates: Vec<Candidate<'a>>) -> stow_types::error::Result<Self> {
        let mut parents = BTreeMap::<_, Vec<_>>::new();
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        for candidate in candidates {
            groups
                .entry(stage_key(candidate))
                .or_default()
                .push(candidate);
            for dep in candidate.1.dependency_c_metadata_json.entries() {
                parents
                    .entry(dep.c_metadata.as_str())
                    .or_default()
                    .push(candidate);
            }
        }
        let mut ready = Vec::new();
        let mut children = BTreeMap::<_, Vec<_>>::new();
        let mut positions = BTreeMap::new();
        let mut choices = Vec::with_capacity(groups.len());
        for (key, mut alternatives) in groups {
            let position = choices.len();
            positions.insert(key, position);
            let mut preferred = alternatives[0];
            let mut pending = 0;
            if alternatives.len() > 1 {
                let sources = parents
                    .get(preferred.1.c_metadata.as_str())
                    .into_iter()
                    .flatten();
                // Task demand breaks ties when no signed edge binds this key.
                let rank = |(slice, row): Candidate<'a>| -> stow_types::error::Result<_> {
                    let id = slice.index.row_task_id(row)?;
                    let demand = sources
                        .clone()
                        .filter(|(_, parent)| parent.dependency_task_ids.contains(&id))
                        .map(|(_, parent)| {
                            parent.unit_shape.invocation == row.unit_shape.invocation
                        })
                        .max();
                    Ok((demand, row.output_preference()))
                };
                // Keep the same ranking for the initial choice, a signed
                // constraint and the stack of retries after a conflict.
                let mut ranked = alternatives
                    .iter()
                    .copied()
                    .map(|candidate| rank(candidate).map(|score| (score, candidate)))
                    .collect::<stow_types::error::Result<Vec<_>>>()?;
                ranked.sort_unstable_by_key(|&(score, _)| score);
                for (slot, (_, candidate)) in alternatives.iter_mut().zip(ranked) {
                    *slot = candidate;
                }
                preferred = alternatives[alternatives.len() - 1];
                if alternatives
                    .iter()
                    .any(|(_, other)| other.output_instance != preferred.1.output_instance)
                {
                    for source in sources.copied().map(stage_key) {
                        children.entry(source).or_default().push(position);
                        pending += 1;
                    }
                }
            }
            if pending == 0 {
                ready.push(position);
            }
            choices.push(Choice {
                alternatives,
                preferred,
                bound: None,
                pending,
            });
        }
        Ok(Self {
            parents,
            ready,
            positions,
            choices,
            children,
        })
    }

    fn bind(
        &mut self,
        source: StageKey<'a>,
        edges: &[PublishedDependency],
    ) -> Result<(), BindingFailure<'a>> {
        for edge in edges {
            let instance =
                crate::validate::bound_instance(&edge.key.compile_key, edge.instance.as_deref())
                    .map_err(|error| BindingFailure {
                        search: VecDeque::from([self.positions[&source]]),
                        error,
                        conflict: None,
                    })?;
            let key = (edge.target.as_str(), edge.key.compile_key.as_str());
            let Some(&pinned) = self.positions.get(&key) else {
                // Candidates include build scripts for other unit shapes.
                // Only a key in this task's staging set has a choice here.
                continue;
            };
            let choice = &self.choices[pinned];
            let selected = choice
                .alternatives
                .iter()
                .copied()
                .rfind(|(_, row)| row.output_instance.as_deref() == Some(instance))
                .ok_or_else(|| BindingFailure {
                    search: self.parents_of(pinned).collect(),
                    error: stow_types::stow_error!(
                        "no pinned output {instance} for {} on {}",
                        key.1,
                        key.0
                    ),
                    conflict: None,
                })?;
            if let Some(((_, previous), parent)) = choice.bound
                && previous.output_instance != selected.1.output_instance
            {
                return Err(BindingFailure {
                    search: self.parents_of(pinned).collect(),
                    error: stow_types::stow_error!(
                        "conflicting signed outputs for {} on {}",
                        key.1,
                        key.0
                    ),
                    conflict: Some(Box::new([parent, source])),
                });
            }
            self.choices[pinned].bound = Some((selected, source));
        }
        Ok(())
    }

    fn parents_of(&self, child: usize) -> impl Iterator<Item = usize> {
        let metadata = &self.choices[child].preferred.1.c_metadata;
        self.parents
            .get(metadata.as_str())
            .into_iter()
            .flatten()
            .map(|&parent| self.positions[&stage_key(parent)])
    }

    fn finished(&mut self, key: StageKey<'a>) {
        for child in self.children.remove(&key).into_iter().flatten() {
            let choice = &mut self.choices[child];
            choice.pending -= 1;
            if choice.pending == 0 {
                self.ready.push(child);
            }
        }
    }

    fn next_ready(&mut self) -> Option<Candidate<'a>> {
        let choice = &self.choices[self.ready.pop()?];
        Some(choice.bound.map_or(choice.preferred, |(row, _)| row))
    }
}

// An unbound local macro invalidates its immediate consumer. A conflicting
// pin starts at the parents that supplied it. Either can have a valid sibling.
fn alternatives<'a>(
    choices: &StagingChoices<'a>,
    mut pending: VecDeque<usize>,
) -> Option<(StageKey<'a>, Vec<&'a str>)> {
    let mut visited = BTreeSet::new();
    while let Some(i) = pending.pop_front() {
        if !visited.insert(i) {
            continue;
        }
        let parent = &choices.choices[i];
        let mut seen = BTreeSet::new();
        let digests = parent
            .alternatives
            .iter()
            .map(|(_, row)| row.bundle_digest.as_str())
            .filter(|digest| seen.insert(*digest))
            .collect::<Vec<_>>();
        if digests.len() > 1 {
            return Some((stage_key(parent.preferred), digests));
        }
        pending.extend(choices.parents_of(i));
    }
    None
}

#[derive(Debug)]
struct Selection<'a> {
    bundles: StagedBundles,
    omitted: Vec<StageKey<'a>>,
}

#[derive(Default, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SelectionPlan<'a> {
    pins: BTreeMap<StageKey<'a>, &'a str>,
    omitted: BTreeMap<StageKey<'a>, StageKey<'a>>,
}

impl<'a> SelectionPlan<'a> {
    fn choices(
        &self,
        candidates: &[Candidate<'a>],
    ) -> stow_types::error::Result<StagingChoices<'a>> {
        StagingChoices::new(
            candidates
                .iter()
                .copied()
                .filter(|&c| {
                    let key = stage_key(c);
                    !self.omitted.contains_key(&key)
                        && self
                            .pins
                            .get(&key)
                            .is_none_or(|digest| *digest == c.1.bundle_digest.as_str())
                })
                .collect(),
        )
    }

    // A host library may have a second key when Cargo shares its
    // children with target units. Defer only a verified source of the
    // conflict, never a target, a shared key or a referenced dependency.
    fn try_siblings(
        &self,
        candidates: &[Candidate<'a>],
        sources: [StageKey<'a>; 2],
        plans: &mut Vec<Self>,
    ) -> stow_types::error::Result<()> {
        for key in sources {
            let mut owners = candidates.iter().copied().filter(|&c| stage_key(c) == key);
            let (slice, row) = owners.next().expect("a pin comes from a staged row");
            if owners.next().is_some()
                || row.unit_shape.side != stow_types::public_cache::UnitSide::Host
                || row.artifact_kind != stow_types::artifact::ArtifactKind::Rlib
                || self.omitted.values().any(|k| *k == key)
                || candidates.iter().any(|&(_, other)| {
                    other
                        .dependency_c_metadata_json
                        .entries()
                        .iter()
                        .any(|d| d.c_metadata == row.c_metadata)
                })
            {
                continue;
            }
            let owner = slice.index.row_task_id(row)?;
            for &candidate in candidates {
                let (other_slice, other) = candidate;
                let sibling = stage_key(candidate);
                if sibling.0 == key.0
                    && sibling != key
                    && other.unit_shape == row.unit_shape
                    && other.artifact_kind == row.artifact_kind
                    && other.crate_name == row.crate_name
                    && other.profile == row.profile
                    && other.emit == row.emit
                    && !self.omitted.contains_key(&sibling)
                    && other.crate_types == row.crate_types
                    && other_slice.index.row_task_id(other)? == owner
                    && !candidates
                        .iter()
                        .any(|&c| stage_key(c) == sibling && c.1 != other)
                {
                    let mut branch = self.clone();
                    branch.omitted.insert(key, sibling);
                    plans.push(branch);
                }
            }
        }
        Ok(())
    }
}

fn conflict_marker(dir: &Path, key: &str) -> std::path::PathBuf {
    dir.join(key).with_extension("conflict")
}

pub fn check_staged_key(dir: &Path, key: &str) -> stow_types::error::Result<()> {
    if conflict_marker(dir, key).try_exists()? {
        return Err(stow_types::stow_error!(
            "requested host key {key} has conflicting signed dependencies"
        ));
    }
    Ok(())
}

fn verified_edges(
    row: &ArtifactIndexRow,
    outcome: Result<Vec<PublishedDependency>, build_consume::StageFailure>,
) -> stow_types::error::Result<Option<Vec<PublishedDependency>>> {
    Ok(match outcome {
        Ok(deps) => Some(deps),
        Err(build_consume::StageFailure::Unavailable(error)) => {
            tracing::warn!(
                crate_name = %row.crate_name.as_str(),
                version = %row.version,
                compile_key = %row.compile_key,
                %error,
                "skipping cache-consumption bundle; the unit compiles instead"
            );
            None
        }
        Err(build_consume::StageFailure::Unverifiable(error)) => {
            return Err(stow_types::stow_error!(
                "the signed index vouches for `{}` {} (compile key {}) but its bundle did not verify: {error}",
                row.crate_name.as_str(),
                row.version,
                row.compile_key
            ));
        }
    })
}

/// Stage compatible candidates, `PREFETCH_CONCURRENCY` at a time.
///
/// Independent candidates remain concurrent (stow#717). A candidate
/// that could not be fetched is logged and skipped and its unit
/// compiles; one the signed index vouches for that did not verify fails
/// the stage, and the candidates still in flight are dropped with it.
async fn stage_all<'a, Stage, Staging>(
    candidates: Vec<(&'a IndexSlice, &'a ArtifactIndexRow)>,
    stage: Stage,
) -> stow_types::error::Result<Selection<'a>>
where
    Stage: Fn(&'a IndexSlice, &'a ArtifactIndexRow) -> Staging + Send + Sync,
    Staging: Future<Output = Result<Vec<PublishedDependency>, build_consume::StageFailure>> + Send,
{
    // A compile key and even its output instance can have several signed
    // bundles with different pins. Reuse verified bytes across choices.
    let mut verified = BTreeMap::<_, Option<Vec<PublishedDependency>>>::new();
    let mut plans = vec![SelectionPlan::default()];
    // Exhaust complete selections before withholding any host key.
    let mut deferred = Vec::new();
    let mut visited = BTreeSet::new();
    let mut failure = None;
    while let Some(plan) = plans.pop().or_else(|| deferred.pop()) {
        if !plan.omitted.is_empty() && !visited.insert(plan.clone()) {
            continue;
        }
        let mut choices = plan.choices(&candidates)?;
        let mut staged = StagedBundles::new();
        let mut in_flight = futures_util::stream::FuturesUnordered::new();
        let mut conflict = None;
        let mut unavailable = false;
        loop {
            while conflict.is_none() && in_flight.len() < PREFETCH_CONCURRENCY {
                let Some((slice, row)) = choices.next_ready() else {
                    break;
                };
                let key = stage_key((slice, row));
                let id = (key, row.bundle_digest.as_str());
                let fetch = (!verified.contains_key(&id)).then(|| stage(slice, row));
                in_flight.push(async move {
                    let outcome = match fetch {
                        Some(fetch) => Some(fetch.await),
                        None => None,
                    };
                    (id, row, outcome)
                });
            }
            let Some((id, row, outcome)) = in_flight.next().await else {
                break;
            };
            let (key, _) = id;
            if let Some(outcome) = outcome {
                let result = verified_edges(row, outcome)?;
                verified.insert(id, result);
            }
            if let Some(deps) = &verified[&id] {
                if conflict.is_none() {
                    conflict = choices.bind(key, deps).err();
                }
                staged.insert(
                    (key.0.to_owned(), row.compile_key.clone()),
                    row.bundle_digest.clone(),
                );
            } else if plan.pins.contains_key(&key) {
                unavailable = true;
            }
            choices.finished(key);
        }
        if unavailable {
            continue;
        }
        if let Some(reason) = conflict {
            failure.get_or_insert(reason.error);
            if let Some((key, digests)) = alternatives(&choices, reason.search) {
                for digest in digests {
                    let mut branch = plan.clone();
                    branch.pins.insert(key, digest);
                    plans.push(branch);
                }
            } else if let Some(sources) = reason.conflict {
                plan.try_siblings(&candidates, *sources, &mut deferred)?;
            }
            continue;
        }
        if !choices.children.is_empty() {
            return Err(stow_types::stow_error!(
                "cycle in signed staging dependencies"
            ));
        }
        if plan
            .omitted
            .values()
            .all(|&(t, k)| staged.contains_key(&(t.to_owned(), k.to_owned())))
        {
            return Ok(Selection {
                bundles: staged,
                omitted: plan.omitted.into_keys().collect(),
            });
        }
    }
    Err(failure.expect("only a conflicting signed pin starts a search"))
}

/// The task ids of the nodes of the task's pinned dependency subtree —
/// every node below the root, which is the task's own node and never
/// served to it (#1415).
///
/// # Errors
///
/// Returns an error when the payload's subgraph does not verify.
pub fn pinned_dependency_ids(
    task: &BuildTaskPayload,
) -> stow_types::error::Result<BTreeSet<String>> {
    let graph = task.verified_dependency_graph()?;
    Ok((1..graph.nodes().len())
        .filter_map(|index| graph.task_id(index))
        .map(str::to_owned)
        .collect())
}

/// Whether the node that published `row` into `slice` is one of the
/// `pinned` nodes. A compile key records no side, so on a native triple
/// one key can sit on rows of several nodes of one crate; only the node
/// identity says whose row it is (#1415).
///
/// # Errors
///
/// Returns an error when the row's dependency edges do not hash.
pub fn published_by_pinned_node(
    pinned: &BTreeSet<String>,
    slice: &IndexSlice,
    row: &ArtifactIndexRow,
) -> stow_types::error::Result<bool> {
    Ok(pinned.contains(&slice.index.row_task_id(row)?))
}

/// A usable host copy published by another task cannot close a hole in
/// this task's signed records. Library holes do not force script rebuilds.
pub fn missing_script_keys(
    task: &BuildTaskPayload,
    slices: &[IndexSlice],
) -> BTreeMap<String, String> {
    let Some(slice) = slices.iter().find(|slice| {
        slice.index.header.target == task.target
            && slice.index.header.rustc_version == task.rustc_version
    }) else {
        return BTreeMap::new();
    };
    let outputs = &slice.index.outputs;
    let (Some(scripts), Some(missing)) = (
        outputs.scripts.get(&task.task_id),
        outputs.missing.get(&task.task_id),
    ) else {
        return BTreeMap::new();
    };
    missing
        .iter()
        .filter(|(key, _)| scripts.contains_key(*key))
        .map(|(key, old)| (key.clone(), old.bundle_digest.clone()))
        .collect()
}

/// The `(slice, row)` pairs a build may serve: library rows published by
/// a node of the task's pinned dependency subtree, and the build-script
/// rows matching a build script of the build's own unit graph by
/// canonical name, exact version and activated feature set.
///
/// A build script is an output of its crate's node whose row records the
/// host shape whichever side the node is on, so its row names no node
/// side to derive an identity from; the unit graph's script set is the
/// only node-level evidence there is for it.
///
/// # Errors
///
/// Returns an error when a row's dependency edges do not hash.
fn candidates<'a>(
    slices: &'a [IndexSlice],
    pinned: &BTreeSet<String>,
    scripts: &[dep_scan::ConsumablePackage],
    task: &BuildTaskPayload,
) -> stow_types::error::Result<Vec<(&'a IndexSlice, &'a ArtifactIndexRow)>> {
    let missing = missing_script_keys(task, slices);
    let mut scripts_by_name = BTreeMap::<_, Vec<_>>::new();
    for script in scripts {
        scripts_by_name
            .entry(canonical_crate_name(&script.crate_name))
            .or_default()
            .push(script);
    }
    let mut selected = Vec::new();
    for slice in slices {
        for row in slice.index.rows.iter().chain(&slice.index.build_scripts) {
            let serves = if row.artifact_kind == stow_types::artifact::ArtifactKind::BuildScript {
                !missing.contains_key(&row.compile_key)
                    && scripts_by_name
                        .get(&canonical_crate_name(row.crate_name.as_str()))
                        .is_some_and(|candidates| {
                            let features = row
                                .features_json
                                .features()
                                .iter()
                                .cloned()
                                .collect::<BTreeSet<_>>();
                            candidates.iter().any(|script| {
                                script.version.to_string() == row.version.to_string()
                                    && script.features == features
                            })
                        })
            } else {
                published_by_pinned_node(pinned, slice, row)?
            };
            if serves {
                selected.push((slice, row));
            }
        }
    }
    Ok(selected)
}

/// One row through the CLI's own verified-download chain: the bundle blob
/// pulled from GHCR by digest — not the edge byte path, which a fully
/// offline build cannot reach (stow#455) — hashed against `bundle_digest`,
/// manifest/config identity byte-compared against the signature-covered
/// `oci/config.json`, cosign signature verified against the pinned
/// `build-crate.yml` identity — then staged under the row's compile key
/// inside the slice's own target namespace for the read-only sandbox grant.
///
/// The namespace is the served-is-vouched invariant: the serve path looks
/// a compile key up only inside `store_dir/<the unit's effective target>`,
/// which is also the slice target the publish stage's vouch check
/// requires the row in. A catalog row whose compile key embeds a target
/// its slice's `target` column does not carry (registered before records
/// stored the honest target) sits in a directory no unit can be served
/// from — the unit compiles instead of serving a hit the index will not
/// vouch for.
async fn fetch_and_stage(
    config: &ConsumeConfig,
    session: &stow_oci::RegistrySession,
    slice: &IndexSlice,
    row: &ArtifactIndexRow,
    entry_dir: std::path::PathBuf,
) -> Result<Vec<PublishedDependency>, build_consume::StageFailure> {
    let bytes = session
        .pull_blob(&row.bundle_digest)
        .await
        .map_err(|error| {
            build_consume::StageFailure::Unavailable(stow_types::stow_error!(
                "pull bundle {} for `{}` {}: {error}",
                row.bundle_digest,
                row.crate_name.as_str(),
                row.version
            ))
        })?;
    stow_types::registry::verify_oci_digest(&bytes, &row.bundle_digest).map_err(|error| {
        build_consume::StageFailure::Unverifiable(stow_types::stow_error!(
            "bundle for `{}` {} did not hash to the index's bundle_digest: {error}",
            row.crate_name.as_str(),
            row.version
        ))
    })?;
    build_consume::stage_bundle_bytes(config, slice, row, &entry_dir, bytes).await
}

/// Pull exactly the rows validated by the publisher, without a second
/// selection among producers sharing the compile key.
pub async fn verified_rows(
    config: &ConsumeConfig,
    task: &BuildTaskPayload,
    rows: Vec<Candidate<'_>>,
) -> stow_types::error::Result<Vec<stow_types::bundle::ArtifactBlobConfig>> {
    use futures_util::TryStreamExt as _;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let registry = stow_oci::RegistryBase::parse(config.registry_base_url())?;
    let http = config.registry_http().await?;
    let session = registry.session(
        &stow_types::registry::cache_repository(&task.rustc_version),
        &http,
    );
    let session = &session;
    let rows = &rows;
    futures_util::stream::iter((0..rows.len()).map(|index| async move {
        let (slice, row) = rows[index];
        let bytes = session.pull_blob(&row.bundle_digest).await.map_err(|e| {
            stow_types::stow_error!("fetch signed dependency {}: {e}", row.crate_name)
        })?;
        build_consume::verified_config(config, slice, row, bytes).await
    }))
    .buffered(PREFETCH_CONCURRENCY)
    .try_collect()
    .await
}

/// Index and task fixtures the consumption and validation tests share.
#[cfg(test)]
pub mod test_support {
    use stow_cli::build_consume::IndexSlice;
    use stow_types::api::{BuildTaskPayload, SubgraphNode, TaskSubgraph};
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::identity::{
        CMetadata, CrateName, CrateVersion, DependencyCMetadataJson, FeaturesJson, TargetTriple,
        WireRustcVersion,
    };
    use stow_types::index::{ArtifactIndex, ArtifactIndexHeader, ArtifactIndexRow};
    use stow_types::node_profile::NodeProfile;
    use stow_types::platform::{PanicStrategy, Profile, StripLevel};
    use stow_types::public_cache::{UnitInvocation, UnitKind, UnitShape, UnitSide};

    /// The slice every fixture row lives in: on a native triple host and
    /// target units share it.
    pub const SLICE_TARGET: &str = "x86_64-unknown-linux-gnu";

    /// A one-slice fixture around `rows`.
    pub fn index_slice(rows: Vec<ArtifactIndexRow>) -> IndexSlice {
        IndexSlice {
            manifest_digest: Some("sha256:".to_owned() + &"cd".repeat(32)),
            index: std::sync::Arc::new(ArtifactIndex {
                outputs: stow_types::index::TaskOutputs::default(),
                header: ArtifactIndexHeader {
                    format_version: stow_types::index::ARTIFACT_INDEX_FORMAT_VERSION,
                    target: TargetTriple::parse(SLICE_TARGET).unwrap(),
                    rustc_version: WireRustcVersion::parse("1.99.0").unwrap(),
                    rustc_full_version: None,
                    provisional: false,
                    generated_at: String::new(),
                    generation: 1,
                    row_count: rows.len() as u64,
                },
                rows,
                build_scripts: Vec::new(),
                local_programs: Vec::new(),
            }),
        }
    }

    #[test]
    fn only_an_unpublished_bootstrap_slice_can_lack_a_compiler() {
        let full = "rustc 1.99.0 (aaaaaaaaa 2026-08-17)";
        let mut slice = index_slice(Vec::new());
        assert!(super::check_live_compiler(&slice, full).is_err());
        let manifest = slice.manifest_digest.take();
        super::check_live_compiler(&slice, full).unwrap();
        slice.manifest_digest = manifest;
        std::sync::Arc::make_mut(&mut slice.index)
            .header
            .rustc_full_version = Some(full.into());
        super::check_live_compiler(&slice, full).unwrap();
        assert!(super::check_live_compiler(&slice, "rustc 1.99.0 (bbbbbbbbb 2026-08-19)").is_err());
    }

    pub fn mark_script_missing(slice: &mut IndexSlice, task: &str, key: &str) {
        let outputs = &mut std::sync::Arc::make_mut(&mut slice.index).outputs;
        let entry = stow_types::index::TaskOutput {
            bundle_digest: format!("sha256:{}", "e".repeat(64)),
            invocation: stow_types::public_cache::UnitInvocation::Target,
        };
        for map in [&mut outputs.scripts, &mut outputs.missing] {
            map.entry(task.to_owned())
                .or_default()
                .insert(key.to_owned(), entry.clone());
        }
    }

    /// An index row fixture: `compile_key` hashes to `c_metadata`'s prefix
    /// (canonical rows are keyed so); `side` sets the row's `unit_shape`.
    pub fn index_row(
        name: &str,
        version: &str,
        c_metadata: &str,
        features: &[&str],
        side: UnitSide,
    ) -> ArtifactIndexRow {
        ArtifactIndexRow {
            output_instance: Some("a".repeat(64)),
            dependency_task_ids: Vec::new(),
            crate_name: CrateName::parse(name).unwrap(),
            version: CrateVersion::new(semver::Version::parse(version).unwrap()),
            features_json: FeaturesJson::canonicalize(
                features.iter().map(|f| (*f).to_owned()).collect(),
            )
            .unwrap(),
            dependency_c_metadata_json: DependencyCMetadataJson::canonicalize(vec![]).unwrap(),
            c_metadata: CMetadata::parse(c_metadata).unwrap(),
            compile_key: format!("{c_metadata}{c_metadata}{c_metadata}"),
            bundle_digest: "sha256:".to_owned() + &"ab".repeat(32),
            bundle_size: 1,
            compile_millis: 0,
            artifact_kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Lib],
            profile: Profile {
                opt_level: "0".to_owned(),
                debuginfo: 1,
                debug_assertions: true,
                overflow_checks: true,
                panic: PanicStrategy::Unwind,
                strip: StripLevel::None,
            },
            emit: vec![],
            unit_shape: shape(side),
            min_glibc: None,
            node_profile: NodeProfile::Dev,
        }
    }

    fn shape(side: UnitSide) -> UnitShape {
        UnitShape {
            side,
            invocation: UnitInvocation::Native,
            kind: UnitKind::Linked,
        }
    }

    /// The task id of the node that published `row` into [`SLICE_TARGET`]'s
    /// slice.
    pub fn published_task_id(row: &ArtifactIndexRow) -> String {
        index_slice(Vec::new()).index.row_task_id(row).unwrap()
    }

    /// The `serde 1.0.229 [std]` rows of #1415 on a native triple, all
    /// holding one compile key: a node's row differs from another's only
    /// by its side and the dependencies it was built against.
    pub fn serde_row(side: UnitSide, dependency_task_ids: Vec<String>) -> ArtifactIndexRow {
        let mut row = index_row("serde", "1.0.229", "aaaaaaaaaaaaaaaa", &["std"], side);
        row.dependency_task_ids = dependency_task_ids;
        row
    }

    /// `itoa 1.0.18`, a leaf target-side node.
    pub fn itoa_row() -> ArtifactIndexRow {
        index_row("itoa", "1.0.18", "bbbbbbbbbbbbbbbb", &[], UnitSide::Target)
    }

    /// The row of the pinned twin of [`twinned_host_task`]: the
    /// target-side `serde [std]` node built against `itoa`.
    pub fn twin_row() -> ArtifactIndexRow {
        serde_row(UnitSide::Target, vec![published_task_id(&itoa_row())])
    }

    /// An outcome-3 host task (#723): `serde 1.0.229 [std]` on the host
    /// side of `x86_64-unknown-linux-gnu`, pinning its same-feature
    /// target twin — which differs from it in its dependencies — and
    /// `itoa`, the twin's one dependency.
    pub fn twinned_host_task() -> BuildTaskPayload {
        let serde = |host_side, deps| SubgraphNode {
            crate_name: CrateName::parse("serde").unwrap(),
            version: CrateVersion::new(semver::Version::new(1, 0, 229)),
            features_json: FeaturesJson::canonicalize(vec!["std".to_owned()]).unwrap(),
            host_side,
            keys_apart: false,
            deps,
            profile: NodeProfile::Dev,
        };
        let mut task = BuildTaskPayload {
            task_id: String::new(),
            attempt: 1,
            crate_name: CrateName::parse("serde").unwrap(),
            version: CrateVersion::new(semver::Version::new(1, 0, 229)),
            features_json: FeaturesJson::canonicalize(vec!["std".to_owned()]).unwrap(),
            target: TargetTriple::parse(SLICE_TARGET).unwrap(),
            rustc_version: WireRustcVersion::parse("1.99.0").unwrap(),
            preserve_lockfile: false,
            host_side: true,
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
            dependency_subgraph: TaskSubgraph {
                root_deps: vec![0],
                nodes: vec![
                    serde(false, vec![1]),
                    SubgraphNode {
                        crate_name: CrateName::parse("itoa").unwrap(),
                        version: CrateVersion::new(semver::Version::new(1, 0, 18)),
                        features_json: FeaturesJson::default(),
                        host_side: false,
                        keys_apart: false,
                        deps: Vec::new(),
                        profile: NodeProfile::Dev,
                    },
                ],
            },
            profile: NodeProfile::Dev,
        };
        task.task_id = task
            .dependency_subgraph
            .resolve(&task.task_node_identity(), task.explicit_spelling)
            .expect("fixture subgraph resolves")
            .task_id(0)
            .expect("root node")
            .to_owned();
        task
    }

    /// The row of [`twinned_host_task`]'s own node, published by an
    /// earlier run of the same task: host-side, built against its twin.
    pub fn own_row() -> ArtifactIndexRow {
        serde_row(UnitSide::Host, vec![published_task_id(&twin_row())])
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stow_cli::build_consume::StageFailure;
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::public_cache::UnitSide;

    use super::test_support::{
        index_row, index_slice, itoa_row, own_row, published_task_id, serde_row, twin_row,
        twinned_host_task,
    };
    use crate::dep_scan;

    /// The chain this module reuses resolves DNS through a Tokio reactor
    /// and panics — "there is no reactor running" — without one, while the
    /// build stage runs on smol. Whatever else changes, the network phase
    /// has to reach the wire from inside a Tokio runtime.
    #[test]
    fn the_network_phase_runs_inside_a_tokio_runtime() {
        smol::block_on(async {
            assert!(tokio::runtime::Handle::try_current().is_err());
            let stage = super::Prefetch::default();
            let inspect = async |inputs: &super::StageInputs| {
                let initialized = inputs.config.initialized();
                inputs.config().await.unwrap();
                (tokio::runtime::Handle::current().id(), initialized)
            };
            let (runtime, initialized) = stage.run(inspect).await.unwrap();
            assert!(!initialized);
            assert_eq!(stage.run(inspect).await.unwrap(), (runtime, true));
            let (other, initialized) = super::Prefetch::default().run(inspect).await.unwrap();
            assert!(!initialized);
            assert_ne!(runtime, other);
        });
    }

    /// #1415: a library row is a candidate only when the node that
    /// published it is in the task's pinned subtree. Result A: the
    /// pinned twin's row stages although two unrelated nodes published
    /// the same compile key. Result B: the key of the task's own unit,
    /// published by a target node the task does not pin, stages nothing —
    /// and neither does the row of the task's own node.
    #[test]
    fn candidates_are_the_rows_of_the_pinned_subtrees_nodes() {
        let task = twinned_host_task();
        let pinned = super::pinned_dependency_ids(&task).expect("pinned subtree");

        let twin = twin_row();
        let unpinned_host = serde_row(UnitSide::Host, vec!["itoa-1.0.17-unpinned".to_owned()]);
        let unpinned_target = serde_row(UnitSide::Target, vec!["bytes-1.11.0-unpinned".to_owned()]);
        let slice = index_slice(vec![
            itoa_row(),
            twin.clone(),
            unpinned_host,
            unpinned_target,
            own_row(),
        ]);

        let slices = [slice];
        let hits = super::candidates(&slices, &pinned, &[], &task).expect("candidates");
        let staged = hits
            .iter()
            .map(|(slice, row)| slice.index.row_task_id(row).expect("task id"))
            .collect::<BTreeSet<_>>();
        assert_eq!(
            staged,
            BTreeSet::from([published_task_id(&itoa_row()), published_task_id(&twin)]),
            "only the rows of the twin and its dependency stage; the unpinned nodes' rows holding the twin's key and the task's own row do not"
        );
    }

    /// stow#579: a row still labelled with cargo metadata's
    /// platform-agnostic resolve features is a different node from the
    /// pinned one — its feature set is in its identity — and stages
    /// nothing.
    #[test]
    fn a_row_at_another_feature_set_is_another_node() {
        let task = twinned_host_task();
        let pinned = super::pinned_dependency_ids(&task).expect("pinned subtree");
        let mut mislabelled = twin_row();
        mislabelled.features_json =
            stow_types::identity::FeaturesJson::canonicalize(vec!["std".into(), "alloc".into()])
                .unwrap();
        let slices = [index_slice(vec![mislabelled])];
        assert!(
            super::candidates(&slices, &pinned, &[], &task)
                .expect("candidates")
                .is_empty()
        );
    }

    #[test]
    fn the_publisher_reads_the_owner_even_without_dependencies_or_claims() {
        let mut task = twinned_host_task();
        task.target = stow_types::identity::TargetTriple::parse("wasm32-unknown-unknown").unwrap();
        task.dependency_subgraph.nodes.clear();
        task.dependency_subgraph.root_deps.clear();
        task.host_side = false;
        for owner in [false, true] {
            let slices = smol::block_on(super::slices_for_task_with(
                &task,
                super::ScriptSlices { host: false, owner },
                |target, rustc| {
                    assert_eq!(target, task.target.as_str());
                    assert_eq!(rustc, task.rustc_version.as_str());
                    Box::pin(async { Ok(index_slice(Vec::new())) })
                },
            ))
            .unwrap();
            assert_eq!(slices.len(), usize::from(owner));
        }
    }

    #[test]
    fn repair_skips_only_the_owners_missing_host_script() {
        let mut task = twinned_host_task();
        task.target = stow_types::identity::TargetTriple::parse("wasm32-unknown-unknown").unwrap();
        let mut owner = index_slice(Vec::new());
        std::sync::Arc::make_mut(&mut owner.index).header.target = task.target.clone();
        let mut host = index_slice(Vec::new());
        let script = |metadata| {
            let mut row = index_row("serde", "1.0.229", metadata, &["std"], UnitSide::Host);
            row.artifact_kind = ArtifactKind::BuildScript;
            row.crate_types = vec![RustCrateType::Bin];
            row
        };
        let first = script("aaaaaaaaaaaaaaaa");
        let second = script("bbbbbbbbbbbbbbbb");
        super::test_support::mark_script_missing(&mut owner, &task.task_id, &first.compile_key);
        super::test_support::mark_script_missing(&mut owner, "other", &second.compile_key);
        let available = second.compile_key.clone();
        std::sync::Arc::make_mut(&mut host.index).build_scripts = vec![first, second];
        let packages = [dep_scan::ConsumablePackage {
            crate_name: "serde".to_owned(),
            version: semver::Version::new(1, 0, 229),
            features: BTreeSet::from(["std".to_owned()]),
        }];
        let slices = [host, owner];
        let missing = super::missing_script_keys(&task, &slices);
        assert_eq!(missing.len(), 1);
        let hits = super::candidates(&slices, &BTreeSet::new(), &packages, &task).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1.compile_key, available);
    }

    #[test]
    fn target_libraries_prefetch_their_host_build_script() {
        let task = twinned_host_task();
        let mut script = index_row(
            "demo",
            "1.0.0",
            "aaaaaaaaaaaaaaaa",
            &["std"],
            UnitSide::Host,
        );
        script.artifact_kind = ArtifactKind::BuildScript;
        script.crate_types = vec![RustCrateType::Bin];
        let mut slice = index_slice(Vec::new());
        std::sync::Arc::make_mut(&mut slice.index)
            .build_scripts
            .push(script);
        let packages = [dep_scan::ConsumablePackage {
            crate_name: "demo".to_owned(),
            version: semver::Version::new(1, 0, 0),
            features: BTreeSet::from(["std".to_owned()]),
        }];
        let slices = [slice];
        let pinned = BTreeSet::new();
        let hits = super::candidates(&slices, &pinned, &packages, &task).expect("candidates");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1.artifact_kind, ArtifactKind::BuildScript);
        let mut different_features = packages;
        different_features[0].features.clear();
        assert!(
            super::candidates(&slices, &pinned, &different_features, &task)
                .expect("candidates")
                .is_empty()
        );
    }

    /// stow#717: the candidates are independent round trips, so they
    /// stage `PREFETCH_CONCURRENCY` at a time — the most ever in flight
    /// reaches the bound exactly, never above it.
    #[test]
    fn candidates_are_staged_concurrently_under_the_bound() {
        smol::block_on(async {
            const COUNT: usize = 3 * super::PREFETCH_CONCURRENCY;
            let slice = index_slice(
                (0..COUNT)
                    .map(|index| {
                        index_row(
                            &format!("crate-{index}"),
                            "1.0.0",
                            &format!("{index:016x}"),
                            &[],
                            UnitSide::Target,
                        )
                    })
                    .collect(),
            );
            let candidates = slice
                .index
                .rows
                .iter()
                .map(|row| (&slice, row))
                .collect::<Vec<_>>();

            let in_flight = AtomicUsize::new(0);
            let most_in_flight = AtomicUsize::new(0);
            let super::Selection {
                bundles: staged, ..
            } = super::stage_all(candidates, |_, _| {
                let in_flight = &in_flight;
                let most_in_flight = &most_in_flight;
                async move {
                    let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    most_in_flight.fetch_max(now, Ordering::SeqCst);
                    for _ in 0..3 {
                        futures_lite::future::yield_now().await;
                    }
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    Ok(Vec::new())
                }
            })
            .await
            .expect("every candidate stages");

            assert_eq!(staged.len(), COUNT);
            assert_eq!(
                most_in_flight.load(Ordering::SeqCst),
                super::PREFETCH_CONCURRENCY
            );
        });
    }

    /// A candidate that could not be fetched is logged and skipped — its
    /// unit compiles — and the rest of the stage still lands.
    #[test]
    fn an_unfetchable_candidate_is_skipped_and_the_rest_are_staged() {
        smol::block_on(async {
            let slice = index_slice(vec![
                index_row("absent", "1.0.0", "0000000000000001", &[], UnitSide::Target),
                index_row(
                    "present-a",
                    "1.0.0",
                    "0000000000000002",
                    &[],
                    UnitSide::Target,
                ),
                index_row(
                    "present-b",
                    "1.0.0",
                    "0000000000000003",
                    &[],
                    UnitSide::Target,
                ),
            ]);
            let candidates = slice
                .index
                .rows
                .iter()
                .map(|row| (&slice, row))
                .collect::<Vec<_>>();

            let super::Selection {
                bundles: staged, ..
            } = super::stage_all(candidates, |_, row| async move {
                if row.crate_name.as_str() == "absent" {
                    Err(StageFailure::Unavailable(stow_types::stow_error!(
                        "no such blob"
                    )))
                } else {
                    Ok(Vec::new())
                }
            })
            .await
            .expect("a missing bundle does not fail the stage");

            assert_eq!(staged.len(), 2);
        });
    }

    /// A bundle the signed index vouched for that did not verify fails
    /// the whole stage — the row it names is in the error. The never-
    /// resolving sibling stands in for the candidates still in flight,
    /// which the return drops.
    #[test]
    fn an_unverifiable_candidate_fails_the_stage() {
        smol::block_on(async {
            let slice = index_slice(vec![
                index_row("forged", "2.3.4", "0000000000000004", &[], UnitSide::Target),
                index_row(
                    "genuine",
                    "1.0.0",
                    "0000000000000005",
                    &[],
                    UnitSide::Target,
                ),
            ]);
            let candidates = slice
                .index
                .rows
                .iter()
                .map(|row| (&slice, row))
                .collect::<Vec<_>>();

            let error = super::stage_all(candidates, |_, row| async move {
                if row.crate_name.as_str() == "forged" {
                    Err(StageFailure::Unverifiable(stow_types::stow_error!(
                        "signature did not check out"
                    )))
                } else {
                    futures_lite::future::pending::<()>().await;
                    Ok(Vec::new())
                }
            })
            .await
            .expect_err("an unverifiable candidate fails the stage");

            let text = error.to_string();
            assert!(text.contains("forged"), "the row's crate name: {text}");
            assert!(text.contains("2.3.4"), "the row's version: {text}");
            assert!(text.contains("did not verify"), "the verdict: {text}");
        });
    }

    fn dedup_candidates(
        candidates: Vec<super::Candidate<'_>>,
    ) -> stow_types::error::Result<Vec<super::Candidate<'_>>> {
        let choices = super::StagingChoices::new(candidates)?;
        Ok(choices.choices.iter().map(|c| c.preferred).collect())
    }

    fn bind_parent(
        parent: &mut stow_types::index::ArtifactIndexRow,
        child: &stow_types::index::ArtifactIndexRow,
    ) {
        use stow_types::identity::{DependencyCMetadataIdentity, DependencyCMetadataJson};
        parent.dependency_task_ids = vec![published_task_id(child)];
        parent.dependency_c_metadata_json =
            DependencyCMetadataJson::from_sorted(vec![DependencyCMetadataIdentity {
                crate_name: child.crate_name.clone(),
                c_metadata: child.c_metadata.clone(),
            }])
            .unwrap();
    }

    fn edge((slice, row): super::Candidate<'_>) -> super::PublishedDependency {
        super::PublishedDependency {
            key: stow_types::identity::DependencyCompileKeyIdentity {
                crate_name: row.crate_name.clone(),
                compile_key: row.compile_key.clone(),
            },
            target: slice.index.header.target.clone(),
            instance: row.output_instance.clone(),
        }
    }

    #[test]
    fn a_library_reexporting_a_local_macro_needs_a_bound_alternative() {
        let child = itoa_row();
        let mut parent = serde_row(UnitSide::Host, vec![]);
        bind_parent(&mut parent, &child);
        let mut other = parent.clone();
        other.bundle_digest = format!("sha256:{}", "0".repeat(64));
        other.unit_shape.side = UnitSide::Target;
        let slice = index_slice(vec![parent, other, child]);
        let rows = &slice.index.rows;
        let candidates = rows[..2].iter().map(|r| (&slice, r)).collect::<Vec<_>>();
        let preferred = super::StagingChoices::new(candidates.clone())
            .unwrap()
            .next_ready()
            .unwrap()
            .1;
        let stage = |slice: &super::IndexSlice, row: &stow_types::index::ArtifactIndexRow| {
            let mut pin = edge((slice, &rows[2]));
            if row == preferred {
                pin.instance = None;
            }
            std::future::ready(Ok(vec![pin]))
        };
        let error = smol::block_on(super::stage_all(vec![(&slice, preferred)], stage)).unwrap_err();
        assert!(error.to_string().contains("local proc macro"));
        let selected = smol::block_on(super::stage_all(candidates, stage)).unwrap();
        assert_eq!(selected.bundles.len(), 1);
        assert_ne!(
            selected.bundles.values().next().unwrap(),
            &preferred.bundle_digest
        );
    }

    #[test]
    fn signed_instances_override_ranking_down_the_chain() {
        let mut child = itoa_row();
        let mut parent = serde_row(UnitSide::Host, vec![]);
        bind_parent(&mut parent, &child);
        let mut root = index_row(
            "serde_json",
            "1.0.149",
            "cccccccccccccccc",
            &[],
            UnitSide::Target,
        );
        bind_parent(&mut root, &parent);
        let mut rows = vec![root, parent.clone(), child.clone()];
        for row in [&mut child, &mut parent] {
            row.bundle_digest = format!("sha256:{}", "0".repeat(64));
            row.output_instance = Some("b".repeat(64));
            row.unit_shape.side = match row.unit_shape.side {
                UnitSide::Host => UnitSide::Target,
                UnitSide::Target => UnitSide::Host,
            };
            rows.push(row.clone());
        }
        let slice = index_slice(rows);
        let super::Selection {
            bundles: staged, ..
        } = smol::block_on(super::stage_all(
            slice.index.rows.iter().map(|row| (&slice, row)).collect(),
            |slice, row| async move {
                let rows = &slice.index.rows;
                Ok(if row == &rows[0] {
                    vec![edge((slice, &rows[4]))]
                } else if row == &rows[4] {
                    vec![edge((slice, &rows[3]))]
                } else {
                    vec![]
                })
            },
        ))
        .unwrap();
        assert_eq!(staged.len(), 3);
        for row in [child, parent] {
            assert_eq!(
                staged[&(slice.index.header.target.to_string(), row.compile_key)],
                row.bundle_digest
            );
        }
    }

    fn competing_parents() -> super::IndexSlice {
        // The two anstyle-wincon rows in #2209 have identical outputs.
        // Only one shares the anstyle instance required by a second key.
        let child = itoa_row();
        let mut twin = child.clone();
        twin.output_instance = Some("b".repeat(64));
        twin.bundle_digest = format!("sha256:{}", "b".repeat(64));
        twin.unit_shape.side = UnitSide::Host;
        let mut parent = serde_row(UnitSide::Target, vec![]);
        bind_parent(&mut parent, &child);
        let mut alternate = parent.clone();
        alternate.bundle_digest = format!("sha256:{}", "0".repeat(64));
        alternate.unit_shape.side = UnitSide::Host;
        bind_parent(&mut alternate, &twin);
        let mut fixed = index_row(
            "serde_json",
            "1.0.149",
            "cccccccccccccccc",
            &[],
            UnitSide::Host,
        );
        bind_parent(&mut fixed, &twin);
        index_slice(vec![child, twin, parent, alternate, fixed])
    }

    fn host_variants() -> super::IndexSlice {
        let child = itoa_row();
        let mut twin = child.clone();
        twin.output_instance = Some("b".repeat(64));
        twin.bundle_digest = format!("sha256:{}", "b".repeat(64));
        let mut target = serde_row(UnitSide::Target, vec![]);
        bind_parent(&mut target, &child);
        let mut host = index_row("serde", "1.0.229", "dddddddddddddddd", &[], UnitSide::Host);
        bind_parent(&mut host, &twin);
        let mut sibling = index_row("serde", "1.0.229", "eeeeeeeeeeeeeeee", &[], UnitSide::Host);
        bind_parent(&mut sibling, &child);
        index_slice(vec![child, twin, target, host, sibling])
    }

    #[test]
    fn only_the_unused_host_variant_is_withheld_from_the_store() {
        let slice = host_variants();
        let rows = &slice.index.rows;
        for reverse in [false, true] {
            let mut candidates = rows.iter().map(|r| (&slice, r)).collect::<Vec<_>>();
            if reverse {
                candidates.reverse();
            }
            let store = tempfile::tempdir().unwrap();
            let staged = smol::block_on(super::stage_into(
                store.path(),
                candidates,
                |slice, row, entry| async move {
                    smol::fs::create_dir_all(entry.parent().unwrap())
                        .await
                        .unwrap();
                    smol::fs::create_dir(entry).await.unwrap();
                    let rows = &slice.index.rows;
                    Ok(if row == &rows[3] {
                        vec![edge((slice, &rows[1]))]
                    } else if row == &rows[2] || row == &rows[4] {
                        vec![edge((slice, &rows[0]))]
                    } else {
                        vec![]
                    })
                },
            ))
            .unwrap();
            assert_eq!(staged.len(), 3);
            let target = slice.index.header.target.as_str();
            let dir = store.path().join(target);
            for i in [0, 2, 4] {
                let key = &rows[i].compile_key;
                assert_eq!(
                    staged[&(target.to_owned(), key.clone())],
                    rows[i].bundle_digest
                );
                assert!(dir.join(key).is_dir());
                super::check_staged_key(&dir, key).unwrap();
            }
            let key = &rows[3].compile_key;
            assert!(!dir.join(key).exists());
            let error = super::check_staged_key(&dir, key).unwrap_err();
            assert!(error.to_string().contains(key));
        }
    }

    #[test]
    fn required_host_pins_and_missing_or_untrusted_siblings_remain_fatal() {
        for reason in [
            "referenced",
            "target",
            "other task",
            "unavailable",
            "bad signature",
            "missing pin",
        ] {
            let mut slice = host_variants();
            let rows = &mut std::sync::Arc::make_mut(&mut slice.index).rows;
            match reason {
                "referenced" => {
                    let mut parent = index_row(
                        "serde_json",
                        "1.0.149",
                        "cccccccccccccccc",
                        &[],
                        UnitSide::Host,
                    );
                    bind_parent(&mut parent, &rows[3]);
                    rows.push(parent);
                }
                "target" => {
                    rows[3].unit_shape.side = UnitSide::Target;
                    rows[4].unit_shape.side = UnitSide::Target;
                }
                "other task" => rows[4].dependency_task_ids.clear(),
                _ => {}
            }
            let candidates = slice.index.rows.iter().map(|r| (&slice, r)).collect();
            let error = smol::block_on(super::stage_all(candidates, |slice, row| async move {
                let rows = &slice.index.rows;
                if row == &rows[4] {
                    match reason {
                        "unavailable" => {
                            return Err(StageFailure::Unavailable(stow_types::stow_error!(
                                "unavailable"
                            )));
                        }
                        "bad signature" => {
                            return Err(StageFailure::Unverifiable(stow_types::stow_error!(
                                "bad signature"
                            )));
                        }
                        _ => {}
                    }
                }
                Ok(if row == &rows[3] {
                    let mut pin = edge((slice, &rows[1]));
                    if reason == "missing pin" {
                        pin.instance = Some("c".repeat(64));
                    }
                    vec![pin]
                } else if row == &rows[2] || row == &rows[4] {
                    vec![edge((slice, &rows[0]))]
                } else {
                    vec![]
                })
            }))
            .unwrap_err();
            let expected = match reason {
                "bad signature" => "bad signature",
                "missing pin" => "no pinned output",
                _ => "conflicting signed outputs",
            };
            assert!(error.to_string().contains(expected), "{reason}: {error}");
        }
    }

    #[test]
    fn incompatible_or_unverifiable_alternatives_never_relax_a_pin() {
        let slice = competing_parents();
        let rows = &slice.index.rows;
        for reason in ["conflicting signed outputs", "bad signature", "unavailable"] {
            let candidates = rows.iter().map(|r| (&slice, r)).collect();
            let error = smol::block_on(super::stage_all(candidates, |slice, row| async move {
                let rows = &slice.index.rows;
                if row == &rows[3] {
                    match reason {
                        "bad signature" => {
                            return Err(StageFailure::Unverifiable(stow_types::stow_error!(
                                "bad signature"
                            )));
                        }
                        "unavailable" => {
                            return Err(StageFailure::Unavailable(stow_types::stow_error!(
                                "unavailable"
                            )));
                        }
                        _ => {}
                    }
                }
                Ok(if row == &rows[4] {
                    vec![edge((slice, &rows[1]))]
                } else if row == &rows[2] || row == &rows[3] {
                    vec![edge((slice, &rows[0]))]
                } else {
                    vec![]
                })
            }))
            .unwrap_err();
            let expected = if reason == "unavailable" {
                "conflicting signed outputs"
            } else {
                reason
            };
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn equal_parent_outputs_can_pin_different_child_instances() {
        let slice = competing_parents();
        let rows = &slice.index.rows;
        for reverse in [false, true] {
            for delayed in [2, 4] {
                let mut candidates = rows.iter().map(|r| (&slice, r)).collect::<Vec<_>>();
                if reverse {
                    candidates.reverse();
                }
                let store = tempfile::tempdir().unwrap();
                let staged = smol::block_on(super::stage_into(
                    store.path(),
                    candidates,
                    |slice, row, entry| async move {
                        // A second fetch of the same candidate fails create_dir.
                        smol::fs::create_dir_all(entry.parent().unwrap())
                            .await
                            .unwrap();
                        smol::fs::create_dir(&entry).await.unwrap();
                        smol::fs::write(entry.join("digest"), &row.bundle_digest)
                            .await
                            .unwrap();
                        let rows = &slice.index.rows;
                        if row == &rows[delayed] {
                            smol::future::yield_now().await;
                        }
                        Ok(if row == &rows[2] {
                            vec![edge((slice, &rows[0]))]
                        } else if row == &rows[3] || row == &rows[4] {
                            vec![edge((slice, &rows[1]))]
                        } else {
                            vec![]
                        })
                    },
                ))
                .unwrap();
                assert_eq!(staged.len(), 3);
                let target = store.path().join(slice.index.header.target.as_str());
                assert_eq!(target.read_dir().unwrap().count(), 3);
                for i in [1, 3, 4] {
                    assert_eq!(
                        std::fs::read_to_string(target.join(&rows[i].compile_key).join("digest"))
                            .unwrap(),
                        rows[i].bundle_digest
                    );
                    assert_eq!(
                        staged[&(
                            slice.index.header.target.to_string(),
                            rows[i].compile_key.clone()
                        )],
                        rows[i].bundle_digest
                    );
                }
            }
        }
    }

    #[test]
    fn retries_prefer_the_same_compatible_instance_after_a_repack() {
        for (a, b) in [("1", "f"), ("f", "1")] {
            let mut slice = competing_parents();
            let rows = &mut std::sync::Arc::make_mut(&mut slice.index).rows;
            rows[3].output_instance = Some("3".repeat(64));
            rows[3].bundle_digest = format!("sha256:{}", a.repeat(64));
            let mut other = rows[3].clone();
            other.output_instance = Some("2".repeat(64));
            other.bundle_digest = format!("sha256:{}", b.repeat(64));
            rows.push(other);
            let rows = &slice.index.rows;
            for reverse in [false, true] {
                let mut candidates = rows.iter().map(|r| (&slice, r)).collect::<Vec<_>>();
                if reverse {
                    candidates.reverse();
                }
                let selection =
                    smol::block_on(super::stage_all(candidates, |slice, row| async move {
                        let rows = &slice.index.rows;
                        Ok(if row == &rows[2] {
                            vec![edge((slice, &rows[0]))]
                        } else if row == &rows[3] || row == &rows[4] || row == &rows[5] {
                            vec![edge((slice, &rows[1]))]
                        } else {
                            vec![]
                        })
                    }))
                    .unwrap();
                assert_eq!(
                    selection.bundles[&(
                        slice.index.header.target.to_string(),
                        rows[3].compile_key.clone()
                    )],
                    rows[3].bundle_digest
                );
            }
        }
    }

    #[test]
    fn cyclic_instance_choices_fail_without_starting_a_download() {
        let mut first = itoa_row();
        let mut second = serde_row(UnitSide::Host, vec![]);
        bind_parent(&mut first, &second);
        bind_parent(&mut second, &first);
        let mut rows = vec![first.clone(), second.clone()];
        for row in [&mut first, &mut second] {
            row.output_instance = Some("b".repeat(64));
            rows.push(row.clone());
        }
        let slice = index_slice(rows);
        let error = smol::block_on(super::stage_all(
            slice.index.rows.iter().map(|row| (&slice, row)).collect(),
            |_, _| async { panic!("no candidate is ready") },
        ))
        .unwrap_err();
        assert!(error.to_string().contains("cycle"));
    }

    #[test]
    fn all_parents_must_agree_on_a_pinned_instance() {
        let child = itoa_row();
        let mut twin = child.clone();
        twin.output_instance = Some("b".repeat(64));
        twin.unit_shape.side = UnitSide::Host;
        let mut parent = serde_row(UnitSide::Host, vec![]);
        let mut other = index_row(
            "serde_json",
            "1.0.149",
            "cccccccccccccccc",
            &[],
            UnitSide::Target,
        );
        bind_parent(&mut parent, &child);
        bind_parent(&mut other, &twin);
        let slice = index_slice(vec![child, twin, parent, other]);
        let rows = &slice.index.rows;
        let mut choices =
            super::StagingChoices::new(rows.iter().map(|row| (&slice, row)).collect()).unwrap();
        let first = choices.next_ready().unwrap();
        let second = choices.next_ready().unwrap();
        choices
            .bind(super::stage_key(first), &[edge((&slice, &rows[0]))])
            .unwrap();
        choices.finished(super::stage_key(first));
        assert!(choices.next_ready().is_none());
        let mut absent = edge((&slice, &rows[1]));
        absent.instance = Some("c".repeat(64));
        assert!(
            choices
                .bind(super::stage_key(second), &[absent])
                .unwrap_err()
                .error
                .to_string()
                .contains("no pinned output")
        );
        assert!(
            choices
                .bind(super::stage_key(second), &[edge((&slice, &rows[1]))])
                .unwrap_err()
                .error
                .to_string()
                .contains("conflicting signed outputs")
        );
    }

    #[test]
    fn unbound_twins_keep_the_target_output_across_repackaging() {
        let mut target = index_row(
            "foldhash",
            "0.1.5",
            "90305334d290b1eb",
            &[],
            UnitSide::Target,
        );
        target.output_instance = Some("3".repeat(64));
        let mut host = target.clone();
        host.unit_shape.side = UnitSide::Host;
        host.unit_shape.invocation = stow_types::public_cache::UnitInvocation::Target;
        host.output_instance = Some("7".repeat(64));
        for (a, b) in [("0", "f"), ("f", "0")] {
            target.bundle_digest = format!("sha256:{}", a.repeat(64));
            host.bundle_digest = format!("sha256:{}", b.repeat(64));
            let slice = index_slice(vec![host.clone(), target.clone()]);
            let rows = &slice.index.rows;
            for (one, two) in [(&rows[0], &rows[1]), (&rows[1], &rows[0])] {
                let choices =
                    || super::StagingChoices::new(vec![(&slice, one), (&slice, two)]).unwrap();
                assert_eq!(choices().next_ready().unwrap().1, &target);
                let mut pinned = choices();
                pinned
                    .bind(
                        super::stage_key((&slice, &rows[0])),
                        &[edge((&slice, &rows[0]))],
                    )
                    .unwrap();
                assert_eq!(pinned.next_ready().unwrap().1, &host);
            }
        }
    }

    #[test]
    fn a_parent_selects_its_pinned_twin_even_when_both_nodes_are_staged() {
        use stow_types::public_cache::UnitInvocation;
        let target = index_row(
            "unicode-ident",
            "1.0.27",
            "493381dfdae4fe41",
            &[],
            UnitSide::Target,
        );
        let mut host = target.clone();
        host.unit_shape.side = UnitSide::Host;
        host.unit_shape.invocation = UnitInvocation::Target;
        host.bundle_digest = format!("sha256:{}", "0".repeat(64));
        host.output_instance = Some("b".repeat(64));
        let mut parent = index_row(
            "proc-macro2",
            "1.0.107",
            "0f203bc5fe050f06",
            &[],
            UnitSide::Host,
        );
        parent.unit_shape.invocation = UnitInvocation::Target;
        bind_parent(&mut parent, &host);
        let slice = index_slice(vec![host.clone(), target.clone(), parent]);
        let selected =
            dedup_candidates(slice.index.rows.iter().map(|row| (&slice, row)).collect()).unwrap();
        assert_eq!(selected.len(), 2);
        assert!(selected.iter().any(|(_, row)| **row == host));
        assert!(!selected.iter().any(|(_, row)| **row == target));
    }

    #[test]
    fn dedup_candidates_keys_by_slice_target_and_compile_key() {
        let mut target_slice = index_slice(vec![index_row(
            "crc32fast",
            "1.5.5",
            "0000000000000001",
            &[],
            UnitSide::Target,
        )]);
        std::sync::Arc::make_mut(&mut target_slice.index)
            .header
            .target =
            stow_types::identity::TargetTriple::parse("aarch64-unknown-linux-gnu").unwrap();
        let mut host_slice = index_slice(vec![index_row(
            "crc32fast",
            "1.5.5",
            "0000000000000001",
            &[],
            UnitSide::Host,
        )]);
        std::sync::Arc::make_mut(&mut host_slice.index)
            .header
            .target =
            stow_types::identity::TargetTriple::parse("x86_64-unknown-linux-gnu").unwrap();
        // Same compile_key across two slices stays distinct; a duplicate inside
        // the same slice collapses.
        let shared_key = target_slice.index.rows[0].compile_key.clone();
        std::sync::Arc::make_mut(&mut host_slice.index).rows[0].compile_key = shared_key;

        let distinct = dedup_candidates(vec![
            (&target_slice, &target_slice.index.rows[0]),
            (&target_slice, &target_slice.index.rows[0]),
            (&host_slice, &host_slice.index.rows[0]),
        ])
        .unwrap();
        assert_eq!(distinct.len(), 2);
        assert_eq!(
            distinct[0].0.index.header.target.as_str(),
            "aarch64-unknown-linux-gnu"
        );
        assert_eq!(
            distinct[1].0.index.header.target.as_str(),
            "x86_64-unknown-linux-gnu"
        );
    }
}
