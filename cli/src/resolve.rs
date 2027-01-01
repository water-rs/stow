//! Local dependency-graph analysis over a verified index slice
//! (stow#194).
//!
//! Ported from the edge's `db::analyze_dependency_graph` +
//! `dependency_resolver::expand_scheduler_requests`: where the edge read
//! candidate rows out of D1 and feature graphs out of crates.io, the CLI
//! walks the decoded [`ArtifactIndexRow`] slice and cargo's own
//! recorded feature sets — the dependency graph never leaves
//! the machine.
//!
//! The semantic split the edge ran stays: *candidates* are canonical rows
//! whose `(crate, version, features)` matches an expanded-graph node,
//! *chain rows* are every other canonical row a candidate's dep closure
//! may reference, and a node is covered only when its candidate's whole
//! dependency chain resolves inside the slice.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use semver::Version;
use stow_types::api::{ResolvedDependencyGraphEntry, runner_family};
use stow_types::feature_sets::{ClosureAgreement, ClosureHeld, ClosureKey, closure_members};
use stow_types::glibc::GlibcVersion;
use stow_types::identity::{
    CMetadata, CrateName, CrateVersion, DependencyIdentity, FeaturesJson, TargetTriple,
    WireRustcVersion,
};
use stow_types::index::ArtifactIndexRow;
use stow_types::node_profile::NodeProfile;
use stow_types::public_cache::{UnitSide, stable_c_metadata_for_compile_key};
use stow_types::task_graph::{DigestEntry, TaskNodeIdentity, shared_task_graph};
use stow_types::versioning::is_semver_compatible_upgrade;

use crate::fetch::SemanticFetchRequest;

/// Upper bound on the client-supplied expanded graph — same limit the
/// edge enforced, so pathological graphs fail fast locally instead of
/// burning the resolver's budget.
const MAX_EXPANDED_TASKS: usize = 4096;

/// One package node in the exact dependency graph — crate name plus the
/// resolved version cargo pinned.
///
/// Serialized as `"name@version"` so it can key a JSON map — the graph
/// cache encodes `BTreeMap<PackageKey, _>` and `serde_json` admits only
/// string keys. `@` can never appear in a crates.io name, so the split is
/// unambiguous.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageKey {
    /// Crate name as published on crates.io.
    pub crate_name: CrateName,
    /// Exact resolved version.
    pub version: Version,
}

impl serde::Serialize for PackageKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{}@{}", self.crate_name, self.version))
    }
}

impl<'de> serde::Deserialize<'de> for PackageKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let (crate_name, version) = raw
            .split_once('@')
            .ok_or_else(|| serde::de::Error::custom("package key missing '@'"))?;
        Ok(Self {
            crate_name: crate_name.parse().map_err(serde::de::Error::custom)?,
            version: version.parse().map_err(serde::de::Error::custom)?,
        })
    }
}

/// A semver-compatible version with strictly more cached artifacts than
/// the entry's current pin — the local equivalent of the edge's
/// `RecommendedDependencyVersion`.
#[derive(Debug, Clone)]
pub struct RecommendedVersion {
    /// The recommended version.
    pub version: Version,
    /// How many artifacts the slice carries for it.
    pub artifact_count: u32,
}

/// A direct registry dependency. Its side stays local to Cargo's graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DirectUnit {
    pub crate_name: CrateName,
    pub version: Version,
    pub features: Vec<String>,
    pub host_side: bool,
}

/// Per-entry analysis row — the local equivalent of the edge's
/// `DependencyGraphAnalysisEntry`.
#[derive(Debug, Clone)]
pub struct AnalysisEntry {
    /// The requested dependency this row describes.
    pub dependency: DirectUnit,
    /// How many exact artifacts cover the requested identity.
    pub current_artifact_count: u32,
    /// The exact artifacts covering it.
    pub current_artifacts: Vec<CMetadata>,
    /// A better-covered semver-compatible version, when one exists.
    pub recommended: Option<RecommendedVersion>,
}

/// One exact artifact the driver should prefetch: its identity plus the
/// content digest the bundle blob lives under in the registry.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PrefetchArtifactRow {
    /// Crate name as published.
    pub crate_name: CrateName,
    /// Exact artifact identity.
    pub c_metadata: CMetadata,
    /// `sha256:…` digest of the bundle blob in the OCI registry.
    pub bundle_digest: String,
}

/// The local equivalent of the edge's `DependencyGraphAnalysisOutcome`:
/// the per-entry analysis plus the prefetch plan, resolved entirely from
/// the verified index slice. Misses are not turned into enqueue requests
/// here — the caller posts the graph to `/api/v1/admissions` and the edge
/// re-derives the enqueue set against its own catalog.
#[derive(Debug, Default)]
pub struct GraphAnalysis {
    pub(crate) local_units: crate::unit_node::LocalUnits,
    /// Per-entry analysis rows, one per requested [`DirectUnit`].
    pub entries: Vec<AnalysisEntry>,
    /// Units in the transitive expansion that have full cache coverage.
    pub expanded_cached: usize,
    /// Total units the transitive expansion resolved.
    pub expanded_total: usize,
    /// Distinct requested units with a host-servable, reachable download.
    pub verified_units: usize,
    /// Exact artifacts the driver should fetch to satisfy the graph.
    pub prefetch_artifacts: Vec<PrefetchArtifactRow>,
    /// Units the build serves inexactly — covered only
    /// through a superset candidate (stow#882). Each is a node whose
    /// exact chain the inexact report asks the scheduler to build.
    pub inexact_keys: BTreeSet<UnitKey>,
}

/// A library must be reusable even on hosts with no glibc requirement.
#[must_use]
pub fn row_servable_on_host(row: &ArtifactIndexRow, host_glibc: Option<GlibcVersion>) -> bool {
    row_refusal(row, host_glibc).is_none()
}

pub fn row_refusal(
    row: &ArtifactIndexRow,
    host_glibc: Option<GlibcVersion>,
) -> Option<&'static str> {
    match (row.min_glibc, host_glibc) {
        (Some(required), Some(host)) if required > host => {
            Some("artifact needs a newer glibc than this host")
        }
        _ => None,
    }
}

/// The glibc release this host runs, read through `gnu_get_libc_version`.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[must_use]
pub fn host_glibc() -> Option<GlibcVersion> {
    // Safe: glibc returns a pointer into its own static storage, valid
    // for the process's lifetime.
    let raw = unsafe { libc::gnu_get_libc_version() };
    if raw.is_null() {
        return None;
    }
    let text = unsafe { std::ffi::CStr::from_ptr(raw) }.to_str().ok()?;
    text.parse().ok()
}

/// Like [`host_glibc`]; reads glibc's in-process version string without
/// spawning a subprocess.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[must_use]
pub fn host_glibc_with_gate(_gate: &crate::wrapper_shim::ExecWriteGate) -> Option<GlibcVersion> {
    host_glibc()
}

/// The glibc release this Linux host runs, probed via `getconf
/// GNU_LIBC_VERSION`. A static musl `stow` binary does not link glibc
/// itself yet still runs on glibc hosts where `rustc` loads
/// glibc-linked proc-macros and build scripts (stow#948). On a pure
/// musl host (e.g. Alpine) `getconf GNU_LIBC_VERSION` fails or omits
/// the `glibc ` prefix, returning `None`.
#[cfg(all(target_os = "linux", not(target_env = "gnu")))]
#[must_use]
pub fn host_glibc() -> Option<GlibcVersion> {
    host_glibc_with_gate(&crate::wrapper_shim::ExecWriteGate::default())
}

/// Like [`host_glibc`], coordinating the `getconf` probe through `gate` on
/// static musl Linux builds so concurrent daemon executable writes cannot hit
/// `ETXTBSY`.
#[cfg(all(target_os = "linux", not(target_env = "gnu")))]
#[must_use]
pub fn host_glibc_with_gate(gate: &crate::wrapper_shim::ExecWriteGate) -> Option<GlibcVersion> {
    let mut cmd = std::process::Command::new("getconf");
    cmd.arg("GNU_LIBC_VERSION");
    let output = gate.output_command(&mut cmd).ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = std::str::from_utf8(&output.stdout).ok()?;
    parse_getconf_glibc_version(stdout)
}

/// `None`: on non-Linux hosts the `min_glibc` field is not applicable and
/// every row is servable.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub const fn host_glibc() -> Option<GlibcVersion> {
    None
}

/// Like [`host_glibc`]; always `None` on non-Linux hosts.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub const fn host_glibc_with_gate(
    _gate: &crate::wrapper_shim::ExecWriteGate,
) -> Option<GlibcVersion> {
    None
}

#[cfg(any(test, all(target_os = "linux", not(target_env = "gnu"))))]
fn parse_getconf_glibc_version(stdout: &str) -> Option<GlibcVersion> {
    stdout.trim().strip_prefix("glibc ")?.trim().parse().ok()
}

/// Analyze the workspace's dependency graph against the verified index
/// slice: coverage and upgrade recommendations per direct dep, the
/// exact-artifact prefetch set, and the enqueue requests covering the
/// misses.
///
/// `entries` are the unit graph's direct registry dependencies —
/// cargo's own recorded identities and feature sets — so the analysis
/// semantic key is the recorded set serialized, the same identity the
/// expanded entries carry. `host_glibc` is the caller's read of the
/// host libc ([`host_glibc`]): a covered row whose floor exceeds it
/// still counts as covered — no rebuild can lower the floor — but
/// leaves the prefetch set, because downloading a bundle rustc cannot
/// `dlopen` is a wasted round trip.
///
/// `target`/`rustc_version` are the build's own toolchain coordinates —
/// each expanded node's dependency digest resolves against them, and
/// coverage counts a node only when the slice carries an artifact
/// published under that node's own context (stow#790).
///
/// # Errors
///
/// Returns an error when `expanded_entries` is missing or malformed
/// (duplicate node, dangling edge, missing root, an unresolvable
/// dependency subgraph), or when an index row carries a `compile_key`
/// the canonical-metadata check cannot read.
#[cfg(test)]
pub fn analyze_dependency_graph(
    rows: &[ArtifactIndexRow],
    entries: &[DirectUnit],
    expanded_entries: &[ResolvedDependencyGraphEntry],
    target: &str,
    rustc_version: &str,
    host_glibc: Option<GlibcVersion>,
    local_programs: &[stow_types::records::LocalProcMacro],
) -> stow_types::error::Result<GraphAnalysis> {
    analyze_dependency_graph_with_non_additive(
        rows,
        entries,
        expanded_entries,
        target,
        rustc_version,
        host_glibc,
        local_programs,
        &entries
            .iter()
            .map(|entry| {
                (
                    (entry.crate_name.clone(), entry.version.clone()),
                    BTreeSet::new().into(),
                )
            })
            .collect(),
        &BTreeSet::new(),
    )
}

/// [`analyze_dependency_graph`] excluding per-package `non_additive` features
/// from superset selection (stow#1668).
#[allow(clippy::too_many_arguments)]
pub fn analyze_dependency_graph_with_non_additive(
    rows: &[ArtifactIndexRow],
    entries: &[DirectUnit],
    expanded_entries: &[ResolvedDependencyGraphEntry],
    target: &str,
    rustc_version: &str,
    host_glibc: Option<GlibcVersion>,
    local_programs: &[stow_types::records::LocalProcMacro],
    non_additive: &BTreeMap<(CrateName, Version), stow_types::non_additive::FeatureEvidence>,
    local_tasks: &BTreeSet<&str>,
) -> stow_types::error::Result<GraphAnalysis> {
    if entries.is_empty() && expanded_entries.is_empty() {
        return Ok(GraphAnalysis::default());
    }

    let exact_graph = graph_with_evidence(
        entries,
        expanded_entries,
        target,
        rustc_version,
        local_tasks,
        local_programs,
    )?;

    let crate_names = entries
        .iter()
        .map(|entry| entry.crate_name.as_str())
        .collect::<HashSet<_>>();

    // Index only rows belonging to crates in this project's direct or
    // expanded graph once, eliminating repeated O(N) scans across catalog
    // construction and superset candidate selection (stow#705).
    let mut needed_crates = crate_names.clone();
    for (key, _) in exact_graph.requests.keys() {
        needed_crates.insert(key.crate_name.as_str());
    }
    let mut rows_by_crate =
        HashMap::<&str, Vec<&ArtifactIndexRow>>::with_capacity(needed_crates.len());
    for row in rows {
        if needed_crates.contains(row.crate_name.as_str()) {
            rows_by_crate
                .entry(row.crate_name.as_str())
                .or_default()
                .push(row);
        }
    }

    let catalog_rows = crate_names
        .iter()
        .filter_map(|name| rows_by_crate.get(name))
        .flat_map(|bucket| bucket.iter().copied())
        .collect::<Vec<_>>();
    let mut canonical_cache = HashMap::<*const ArtifactIndexRow, bool>::new();
    let upgrades = upgrade_catalog(&catalog_rows, &mut canonical_cache)?;
    let non_additive_by_key = non_additive
        .iter()
        .map(|((crate_name, version), set)| {
            (
                PackageKey {
                    crate_name: crate_name.clone(),
                    version: version.clone(),
                },
                set.clone(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let plan = expanded_scheduler_plan(
        &exact_graph,
        rows,
        &rows_by_crate,
        &mut canonical_cache,
        |row| row_servable_on_host(row, host_glibc),
        local_programs,
        &non_additive_by_key,
    )?;

    let response_entries = entries
        .iter()
        .map(|entry| entry.analyze(&plan.exact, &exact_graph.requests, &upgrades))
        .collect::<stow_types::error::Result<Vec<_>>>()?;
    Ok(GraphAnalysis {
        local_units: exact_graph.local_units,
        entries: response_entries,
        expanded_cached: plan.expanded_cached,
        expanded_total: plan.expanded_total,
        prefetch_artifacts: plan.prefetch.artifacts,
        verified_units: plan.prefetch.verified_units,
        inexact_keys: plan.inexact_keys,
    })
}

/// The exact-graph expansion + coverage plan, resolved in memory.
/// `complete_chain_rows` — the edge's iterative D1 fetch of
/// chain-referenced rows — is subsumed: the slice already holds every
/// canonical row the target/rustc pair can serve, so a referenced
/// `c_metadata` that is absent here is simply absent.
fn expanded_scheduler_plan<'a>(
    exact_graph: &ExactExpandedGraph,
    rows: &'a [ArtifactIndexRow],
    rows_by_crate: &HashMap<&'a str, Vec<&'a ArtifactIndexRow>>,
    canonical_cache: &mut HashMap<*const ArtifactIndexRow, bool>,
    servable: impl Fn(&ArtifactIndexRow) -> bool,
    local_programs: &[stow_types::records::LocalProcMacro],
    non_additive: &BTreeMap<PackageKey, stow_types::non_additive::FeatureEvidence>,
) -> stow_types::error::Result<ExpandedSchedulerPlan> {
    let cached = cached_artifacts(
        rows,
        rows_by_crate,
        canonical_cache,
        exact_graph,
        servable,
        local_programs,
        non_additive,
    )?;
    let expanded_total = exact_graph.total;
    let expanded_cached = cached.covered.len();

    Ok(ExpandedSchedulerPlan {
        exact: cached.exact,
        expanded_cached,
        expanded_total,
        prefetch: cached.prefetch,
        inexact_keys: cached.inexact_keys,
    })
}

struct ExpandedSchedulerPlan {
    exact: ExactArtifactCatalog,
    expanded_cached: usize,
    expanded_total: usize,
    prefetch: PrefetchPlan,
    inexact_keys: BTreeSet<UnitKey>,
}

/// Cargo resolves one set of features and one profile per package and side.
/// The dependency digest binds the children, never the root's own settings.
pub type UnitKey = (PackageKey, bool);
type Requests = BTreeMap<UnitKey, RequestedUnit>;

struct RequestedUnit {
    features: FeaturesJson,
    profile: NodeProfile,
    dependencies: DependencyIdentity,
    local: bool,
}

impl RequestedUnit {
    fn matches(&self, row: &ArtifactIndexRow) -> stow_types::error::Result<bool> {
        Ok(!self.local
            && self.profile == row.node_profile
            && self.features == row.features_json
            && self.dependencies == row.dependency_identity()?)
    }
}

struct ExactExpandedGraph {
    local_units: crate::unit_node::LocalUnits,
    requests: Requests,
    root_keys: BTreeSet<UnitKey>,
    total: usize,
}

fn graph_with_evidence(
    entries: &[DirectUnit],
    expanded_entries: &[ResolvedDependencyGraphEntry],
    target: &str,
    rustc_version: &str,
    local_tasks: &BTreeSet<&str>,
    local_programs: &[stow_types::records::LocalProcMacro],
) -> stow_types::error::Result<ExactExpandedGraph> {
    if local_programs.is_empty() {
        return exact_graph_from_request(
            entries,
            expanded_entries,
            target,
            rustc_version,
            local_tasks,
        );
    }
    let program_ids = local_programs
        .iter()
        .map(stow_types::records::LocalProcMacro::verified_task_id)
        .collect::<stow_types::error::Result<Vec<_>>>()?;
    let local_tasks = local_tasks
        .iter()
        .copied()
        .chain(program_ids.iter().map(String::as_str))
        .collect();
    exact_graph_from_request(
        entries,
        expanded_entries,
        target,
        rustc_version,
        &local_tasks,
    )
}

fn unit_key(entry: &ResolvedDependencyGraphEntry) -> UnitKey {
    (
        PackageKey {
            crate_name: entry.crate_name.clone(),
            version: entry.version.clone(),
        },
        entry.host_side,
    )
}

/// Check both sides even when a target has no signed slice.
fn validate_requests(
    roots: &[DirectUnit],
    expanded_entries: &[ResolvedDependencyGraphEntry],
) -> stow_types::error::Result<BTreeSet<UnitKey>> {
    let units = expanded_entries
        .iter()
        .map(|entry| (unit_key(entry), entry))
        .collect::<BTreeMap<_, _>>();
    if units.len() != expanded_entries.len() {
        return Err(stow_types::stow_error!(
            "duplicate expanded dependency on the same side"
        ));
    }
    let mut root_keys = BTreeSet::new();
    for root in roots {
        let key = root.key();
        let Some(unit) = units.get(&key) else {
            return Err(stow_types::stow_error!(
                "expanded dependency graph is missing root {} {} (host_side={})",
                root.crate_name,
                root.version,
                root.host_side
            ));
        };
        let features = FeaturesJson::canonicalize(root.features.clone())?;
        if features != FeaturesJson::canonicalize(unit.features.clone())? {
            return Err(stow_types::stow_error!(
                "expanded dependency features differ for {} {} (host_side={})",
                root.crate_name,
                root.version,
                root.host_side
            ));
        }
        root_keys.insert(key);
    }
    for entry in expanded_entries {
        for dependency in &entry.dependencies {
            let package = PackageKey {
                crate_name: dependency.crate_name.clone(),
                version: dependency.version.clone(),
            };
            if units
                .get(&(package, dependency.host_side))
                .is_none_or(|unit| unit.profile != dependency.profile)
            {
                return Err(stow_types::stow_error!(
                    "expanded dependency graph is missing {} {} (host_side={}, profile={}) required by {} {}",
                    dependency.crate_name,
                    dependency.version,
                    dependency.host_side,
                    dependency.profile,
                    entry.crate_name,
                    entry.version
                ));
            }
        }
    }
    Ok(root_keys)
}

fn exact_graph_from_request(
    roots: &[DirectUnit],
    expanded_entries: &[ResolvedDependencyGraphEntry],
    target: &str,
    rustc_version: &str,
    local_tasks: &BTreeSet<&str>,
) -> stow_types::error::Result<ExactExpandedGraph> {
    if expanded_entries.is_empty() {
        return Err(stow_types::stow_error!(
            "dependency graph request is missing expanded_entries"
        ));
    }
    if expanded_entries.len() > MAX_EXPANDED_TASKS {
        return Err(stow_types::stow_error!(
            "expanded dependency graph entries: got {}, limit {MAX_EXPANDED_TASKS}",
            expanded_entries.len()
        ));
    }

    let roots = validate_requests(roots, expanded_entries)?;
    let mut graph = ExactExpandedGraph {
        local_units: BTreeSet::new(),
        requests: BTreeMap::new(),
        root_keys: roots,
        total: expanded_entries.len(),
    };
    // A non-CI target has no signed slice.
    let host_triple = runner_family(target).map(stow_types::api::RunnerFamily::host_triple);
    let rustc_version_typed = WireRustcVersion::parse(rustc_version)
        .map_err(|error| stow_types::stow_error!("parse rustc version {rustc_version}: {error}"))?;

    let Some(host_triple) = host_triple else {
        return Ok(graph);
    };
    let identities = expanded_entries
        .iter()
        .map(|entry| {
            Ok(TaskNodeIdentity {
                crate_name: entry.crate_name.clone(),
                version: CrateVersion::new(entry.version.clone()),
                features_json: FeaturesJson::canonicalize(entry.features.clone())?,
                target: TargetTriple::parse(if entry.host_side { host_triple } else { target })?,
                rustc_version: rustc_version_typed.clone(),
                host_side: entry.host_side,
                profile: entry.profile.clone(),
            })
        })
        .collect::<stow_types::error::Result<Vec<_>>>()?;
    let digest_entries = expanded_entries
        .iter()
        .zip(&identities)
        .map(|(entry, identity)| DigestEntry {
            identity,
            root_spelling: entry.explicit_spelling,
            subgraph: &entry.dependency_subgraph,
        })
        .collect::<Vec<_>>();
    let resolved = shared_task_graph(&digest_entries)
        .map_err(|error| stow_types::stow_error!("dependency subgraphs do not resolve: {error}"))?;
    for i in resolved.local_roots(local_tasks) {
        graph.local_units.insert(unit_key(&expanded_entries[i]));
    }
    for ((entry, identity), dependencies) in expanded_entries
        .iter()
        .zip(&identities)
        .zip(resolved.root_digests()?)
    {
        let key = unit_key(entry);
        let local = graph.local_units.contains(&key);
        graph.requests.insert(
            key,
            RequestedUnit {
                local,
                features: identity.features_json.clone(),
                profile: identity.profile.clone(),
                dependencies,
            },
        );
    }
    Ok(graph)
}

struct CachedArtifacts {
    exact: ExactArtifactCatalog,
    covered: BTreeSet<UnitKey>,
    /// Semantic keys whose only reachable coverage is a superset
    /// candidate (stow#882) — the nodes this build serves inexactly.
    inexact_keys: BTreeSet<UnitKey>,
    prefetch: PrefetchPlan,
}

/// The in-memory equivalent of the edge's `load_cached_artifacts`: every
/// servable row for the slice is already resident, so the
/// crate-name-`IN` query and the chain-completion fetch collapse to one
/// pass over the slice.
#[allow(clippy::too_many_arguments)]
fn cached_artifacts<'a>(
    rows: &'a [ArtifactIndexRow],
    rows_by_crate: &HashMap<&'a str, Vec<&'a ArtifactIndexRow>>,
    canonical_cache: &mut HashMap<*const ArtifactIndexRow, bool>,
    graph: &ExactExpandedGraph,
    servable: impl Fn(&ArtifactIndexRow) -> bool,
    local_programs: &[stow_types::records::LocalProcMacro],
    non_additive: &BTreeMap<PackageKey, stow_types::non_additive::FeatureEvidence>,
) -> stow_types::error::Result<CachedArtifacts> {
    let ExactExpandedGraph {
        requests,
        root_keys,
        ..
    } = graph;
    if requests.is_empty() {
        return Ok(CachedArtifacts {
            covered: BTreeSet::new(),
            exact: BTreeMap::new(),
            inexact_keys: BTreeSet::new(),
            prefetch: PrefetchPlan::default(),
        });
    }

    let row_refs: Vec<&'a ArtifactIndexRow> = rows.iter().collect();
    let reachable = resolve_reachable_cached_row_refs(
        requests,
        &row_refs,
        Some(rows_by_crate),
        canonical_cache,
        local_programs,
        non_additive,
    )?;
    let mut exact = ExactArtifactCatalog::new();
    for candidate in &reachable.candidates {
        if !candidate.superset && root_keys.contains(&candidate.key) {
            exact
                .entry(candidate.key.clone())
                .or_default()
                .insert(candidate.row.c_metadata.clone());
        }
    }
    let mut covered = reachable
        .candidates
        .iter()
        .map(|candidate| candidate.key.clone())
        .collect::<BTreeSet<_>>();
    for program in local_programs {
        if let Some(key) = requested_program(requests, program)?
            && reachable
                .chain_by_c_metadata
                .contains_key(program.c_metadata.as_str())
        {
            covered.insert(key);
        }
    }
    // stow#882: a key covered only through a `superset` candidate is a
    // node served inexactly — its exact chain is the chain the inexact
    // report asks the scheduler to build.
    let inexact_keys = reachable
        .candidates
        .iter()
        .filter(|candidate| candidate.superset)
        .map(|candidate| candidate.key.clone())
        .collect::<BTreeSet<_>>();
    // Coverage counts the catalog as it stands: a row this host's glibc
    // cannot load is still covered — rebuilding it would mint the same
    // floor, so it must not become an enqueue miss. Prefetch, though, is
    // real download: rerun the same reachability over only the rows this
    // host can `dlopen` when any row is excluded by `host_glibc`, so an
    // unservable candidate or chain member never joins the fetch set.
    let all_rows_servable = rows.iter().all(&servable);
    let prefetch = if all_rows_servable {
        let selected_prefetch_rows = select_prefetch_candidates(root_keys, &reachable);
        reachable.closure_artifacts(&selected_prefetch_rows)
    } else {
        let servable_rows: Vec<&ArtifactIndexRow> =
            rows.iter().filter(|row| servable(row)).collect();
        let servable_reachable = resolve_reachable_cached_row_refs(
            requests,
            &servable_rows,
            None,
            canonical_cache,
            local_programs,
            non_additive,
        )?;
        let selected_prefetch_rows = select_prefetch_candidates(root_keys, &servable_reachable);
        // Prefetch the full closure of every selected candidate: the CLI's
        // injection walk loads chain dependencies locally and pays a
        // per-artifact network round trip for each one not prefetched.
        servable_reachable.closure_artifacts(&selected_prefetch_rows)
    };
    Ok(CachedArtifacts {
        exact,
        covered,
        inexact_keys,
        prefetch,
    })
}

fn requested_program(
    requests: &Requests,
    program: &stow_types::records::LocalProcMacro,
) -> stow_types::error::Result<Option<UnitKey>> {
    let key = (
        PackageKey {
            crate_name: program.node.crate_name.clone(),
            version: program.node.version.as_semver().clone(),
        },
        program.node.host_side,
    );
    if let Some(request) = requests.get(&key)
        && request.features == program.node.features_json
        && request.profile == program.node.profile
        && request.dependencies == program.dependency_identity()?
    {
        return Ok(Some(key));
    }
    Ok(None)
}

#[cfg(test)]
fn resolve_reachable_cached_rows<'a>(
    requests: &Requests,
    rows: &'a [ArtifactIndexRow],
    local_programs: &[stow_types::records::LocalProcMacro],
) -> stow_types::error::Result<ReachableRows<'a>> {
    resolve_reachable_cached_rows_with_non_additive(
        requests,
        rows,
        local_programs,
        &requests
            .keys()
            .map(|(key, _)| (key.clone(), BTreeSet::new().into()))
            .collect(),
    )
}

#[cfg(test)]
fn resolve_reachable_cached_rows_with_non_additive<'a>(
    requests: &Requests,
    rows: &'a [ArtifactIndexRow],
    local_programs: &[stow_types::records::LocalProcMacro],
    non_additive: &BTreeMap<PackageKey, stow_types::non_additive::FeatureEvidence>,
) -> stow_types::error::Result<ReachableRows<'a>> {
    let row_refs: Vec<&'a ArtifactIndexRow> = rows.iter().collect();
    let mut canonical_cache = HashMap::new();
    resolve_reachable_cached_row_refs(
        requests,
        &row_refs,
        None,
        &mut canonical_cache,
        local_programs,
        non_additive,
    )
}

/// On-demand memoized reachability state for one `c_metadata` node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReachState {
    Visiting,
    Reachable,
    Unreachable,
}

fn dep_identities_for_row(row: &ArtifactIndexRow) -> Vec<DepChainIdentity> {
    canonicalize_dependency_identities(
        row.dependency_c_metadata_json
            .entries()
            .iter()
            .map(|entry| DepChainIdentity {
                crate_name: entry.crate_name.as_str().to_owned(),
                c_metadata: entry.c_metadata.as_str().to_owned(),
            })
            .collect(),
    )
}

struct ReachabilityIndex<'a> {
    candidates: Vec<ReachableCandidateRow<'a>>,
    candidate_index: HashMap<(String, &'a str, bool), usize>,
    candidate_by_c_metadata: HashMap<&'a str, Vec<usize>>,
    rows_by_c_metadata: HashMap<&'a str, Vec<&'a ArtifactIndexRow>>,
    local_programs: Vec<ChainRow<'a>>,
    local_programs_by_c_metadata: HashMap<String, Vec<usize>>,
    canonical_cache: HashMap<*const ArtifactIndexRow, bool>,
    c_metadata_state: HashMap<String, ReachState>,
    reachable_candidates: BTreeSet<usize>,
    reachable_chain_keys: HashSet<(String, &'a str, bool)>,
    kept_chain: Vec<ChainRow<'a>>,
    reachable_local_programs: BTreeSet<usize>,
}

impl<'a> ReachabilityIndex<'a> {
    fn is_canonical(&mut self, row: &'a ArtifactIndexRow) -> stow_types::error::Result<bool> {
        let ptr = std::ptr::from_ref(row);
        if let Some(&cached) = self.canonical_cache.get(&ptr) {
            return Ok(cached);
        }
        let canonical = cached_row_has_canonical_metadata(row)?;
        self.canonical_cache.insert(ptr, canonical);
        Ok(canonical)
    }

    /// Whether every dependency edge of a candidate/chain/local-program row is
    /// reachable in the slice.
    fn deps_reachable(&mut self, dep_c_metadatas: &[String]) -> stow_types::error::Result<bool> {
        for dep_c_metadata in dep_c_metadatas {
            if !self.c_metadata_reachable(dep_c_metadata)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn c_metadata_reachable(&mut self, c_metadata: &str) -> stow_types::error::Result<bool> {
        if let Some(&state) = self.c_metadata_state.get(c_metadata) {
            return Ok(state == ReachState::Reachable);
        }
        self.c_metadata_state
            .insert(c_metadata.to_owned(), ReachState::Visiting);

        let mut any_reachable = false;

        // Check candidate rows carrying this `c_metadata`.
        let candidate_indices = self
            .candidate_by_c_metadata
            .get(c_metadata)
            .cloned()
            .unwrap_or_default();
        for index in candidate_indices {
            if self.candidate_reachable(index)? {
                any_reachable = true;
            }
        }

        // Check local proc-macro chain entries carrying this `c_metadata`.
        let local_indices = self
            .local_programs_by_c_metadata
            .get(c_metadata)
            .cloned()
            .unwrap_or_default();
        for index in local_indices {
            let deps: Vec<String> = self.local_programs[index]
                .dependency_identities
                .iter()
                .map(|dep| dep.c_metadata.clone())
                .collect();
            if self.deps_reachable(&deps)? {
                self.reachable_local_programs.insert(index);
                any_reachable = true;
            }
        }

        // Check non-candidate artifact rows carrying this `c_metadata`.
        let matching_rows = self
            .rows_by_c_metadata
            .get(c_metadata)
            .cloned()
            .unwrap_or_default();
        for row in matching_rows {
            if !self.is_canonical(row)? {
                continue;
            }
            let identity_key = (
                canonical_crate_name(row.crate_name.as_str()),
                row.c_metadata.as_str(),
                row.unit_shape.side == UnitSide::Host,
            );
            if self.candidate_index.contains_key(&identity_key) {
                continue;
            }
            let deps: Vec<String> = row
                .dependency_c_metadata_json
                .entries()
                .iter()
                .map(|entry| entry.c_metadata.as_str().to_owned())
                .collect();
            if self.deps_reachable(&deps)? {
                any_reachable = true;
                if self.reachable_chain_keys.insert(identity_key) {
                    self.kept_chain.push(ChainRow {
                        row: Some(row),
                        c_metadata: row.c_metadata.as_str().to_owned(),
                        dependency_identities: dep_identities_for_row(row),
                    });
                }
            }
        }

        self.c_metadata_state.insert(
            c_metadata.to_owned(),
            if any_reachable {
                ReachState::Reachable
            } else {
                ReachState::Unreachable
            },
        );
        Ok(any_reachable)
    }

    fn candidate_reachable(&mut self, index: usize) -> stow_types::error::Result<bool> {
        if self.reachable_candidates.contains(&index) {
            return Ok(true);
        }
        let deps: Vec<String> = self.candidates[index]
            .dependency_identities
            .iter()
            .map(|dep| dep.c_metadata.clone())
            .collect();
        if self.deps_reachable(&deps)? {
            self.reachable_candidates.insert(index);
            Ok(true)
        } else {
            Ok(false)
        }
    }
    fn build(
        requests: &Requests,
        rows: &[&'a ArtifactIndexRow],
        canonical_cache: &mut HashMap<*const ArtifactIndexRow, bool>,
        local_programs: &[stow_types::records::LocalProcMacro],
    ) -> stow_types::error::Result<Self> {
        // Fast lookup of requested (crate_name, version) pairs so non-project rows
        // never allocate `PackageKey` or `DepChainIdentity` during partitioning.
        let requested_packages: HashSet<(&str, &Version)> = requests
            .keys()
            .map(|(pkg, _)| (pkg.crate_name.as_str(), &pkg.version))
            .collect();

        let mut candidates = Vec::<ReachableCandidateRow<'a>>::new();
        let mut candidate_index = HashMap::<(String, &'a str, bool), usize>::new();
        let mut candidate_by_c_metadata = HashMap::<&'a str, Vec<usize>>::new();
        let mut rows_by_c_metadata =
            HashMap::<&'a str, Vec<&'a ArtifactIndexRow>>::with_capacity(rows.len());

        for &row in rows {
            rows_by_c_metadata
                .entry(row.c_metadata.as_str())
                .or_default()
                .push(row);

            if !requested_packages.contains(&(row.crate_name.as_str(), row.version.as_semver())) {
                continue;
            }
            let ptr = std::ptr::from_ref(row);
            let canonical = if let Some(&cached) = canonical_cache.get(&ptr) {
                cached
            } else {
                let value = cached_row_has_canonical_metadata(row)?;
                canonical_cache.insert(ptr, value);
                value
            };
            if !canonical {
                continue;
            }
            let package_key = PackageKey {
                crate_name: row.crate_name.clone(),
                version: row.version.as_semver().clone(),
            };
            let unit = (package_key, row.unit_shape.side == UnitSide::Host);
            let Some(request) = requests.get(&unit) else {
                continue;
            };
            if !request.matches(row)? {
                continue;
            }
            let dependency_identities = dep_identities_for_row(row);
            let identity_key = (
                canonical_crate_name(row.crate_name.as_str()),
                row.c_metadata.as_str(),
                unit.1,
            );
            if let Some(existing_index) = candidate_index.get(&identity_key).copied() {
                if !deduplicate_cached_candidate(
                    &candidates[existing_index],
                    &unit,
                    row,
                    &dependency_identities,
                ) {
                    return Err(stow_types::stow_error!(
                        "conflicting cached artifact identity {} {}",
                        identity_key.0,
                        identity_key.1
                    ));
                }
                continue;
            }
            let idx = candidates.len();
            candidate_index.insert(identity_key, idx);
            candidate_by_c_metadata
                .entry(row.c_metadata.as_str())
                .or_default()
                .push(idx);
            candidates.push(ReachableCandidateRow {
                key: unit,
                row,
                dependency_identities,
                superset: false,
            });
        }

        let local_program_tables = build_local_program_tables(local_programs)?;

        Ok(Self {
            candidates,
            candidate_index,
            candidate_by_c_metadata,
            rows_by_c_metadata,
            local_programs: local_program_tables.rows,
            local_programs_by_c_metadata: local_program_tables.by_c_metadata,
            canonical_cache: std::mem::take(canonical_cache),
            c_metadata_state: HashMap::new(),
            reachable_candidates: BTreeSet::new(),
            reachable_chain_keys: HashSet::new(),
            kept_chain: Vec::new(),
            reachable_local_programs: BTreeSet::new(),
        })
    }

    fn run_initial_reachability(
        &mut self,
        requests: &Requests,
        local_programs: &[stow_types::records::LocalProcMacro],
    ) -> stow_types::error::Result<()> {
        for idx in 0..self.candidates.len() {
            self.candidate_reachable(idx)?;
        }
        // A local program can be a requested root even when no row references it.
        for (idx, program) in local_programs.iter().enumerate() {
            if requested_program(requests, program)?.is_some() {
                let deps: Vec<String> = self.local_programs[idx]
                    .dependency_identities
                    .iter()
                    .map(|dep| dep.c_metadata.clone())
                    .collect();
                if self.deps_reachable(&deps)? {
                    self.reachable_local_programs.insert(idx);
                }
            }
        }
        Ok(())
    }

    fn into_reachable_rows(self) -> ReachableRows<'a> {
        let mut kept_candidates = Vec::with_capacity(self.reachable_candidates.len());
        for (index, candidate) in self.candidates.into_iter().enumerate() {
            if self.reachable_candidates.contains(&index) {
                kept_candidates.push(candidate);
            }
        }
        let mut kept_chain = self.kept_chain;
        for (index, chain_row) in self.local_programs.into_iter().enumerate() {
            if self.reachable_local_programs.contains(&index) {
                kept_chain.push(chain_row);
            }
        }

        let candidate_by_c_metadata = by_c_metadata(&kept_candidates, |candidate| {
            candidate.row.c_metadata.as_str()
        });
        let chain_by_c_metadata =
            by_c_metadata(&kept_chain, |chain_row| chain_row.c_metadata.as_str());
        ReachableRows {
            candidates: kept_candidates,
            candidate_by_c_metadata,
            chain_rows: kept_chain,
            chain_by_c_metadata,
        }
    }
}

struct LocalProgramTables<'a> {
    rows: Vec<ChainRow<'a>>,
    by_c_metadata: HashMap<String, Vec<usize>>,
}

fn build_local_program_tables<'a>(
    local_programs: &[stow_types::records::LocalProcMacro],
) -> stow_types::error::Result<LocalProgramTables<'a>> {
    let mut rows = Vec::with_capacity(local_programs.len());
    let mut by_c_metadata = HashMap::<String, Vec<usize>>::new();
    for program in local_programs {
        program.verified_task_id()?;
        let idx = rows.len();
        by_c_metadata
            .entry(program.c_metadata.as_str().to_owned())
            .or_default()
            .push(idx);
        rows.push(ChainRow {
            row: None,
            c_metadata: program.c_metadata.as_str().to_owned(),
            dependency_identities: program
                .dependency_c_metadata_json
                .entries()
                .iter()
                .map(|dep| DepChainIdentity {
                    crate_name: dep.crate_name.as_str().to_owned(),
                    c_metadata: dep.c_metadata.as_str().to_owned(),
                })
                .collect(),
        });
    }
    Ok(LocalProgramTables {
        rows,
        by_c_metadata,
    })
}

fn resolve_reachable_cached_row_refs<'a>(
    requests: &Requests,
    rows: &[&'a ArtifactIndexRow],
    rows_by_crate: Option<&HashMap<&'a str, Vec<&'a ArtifactIndexRow>>>,
    canonical_cache: &mut HashMap<*const ArtifactIndexRow, bool>,
    local_programs: &[stow_types::records::LocalProcMacro],
    non_additive: &BTreeMap<PackageKey, stow_types::non_additive::FeatureEvidence>,
) -> stow_types::error::Result<ReachableRows<'a>> {
    let mut solver = ReachabilityIndex::build(requests, rows, canonical_cache, local_programs)?;
    solver.run_initial_reachability(requests, local_programs)?;

    // stow#881: a node whose exact chain is not published may still be
    // served — by the smallest published set containing its requested
    // one, when that set's whole chain is published. Skip the superset pass
    // outright when every requested node is already covered by exact rows.
    let covered = solver
        .reachable_candidates
        .iter()
        .map(|&index| solver.candidates[index].key.clone())
        .collect::<BTreeSet<_>>();
    if covered.len() < requests.len() {
        let before = solver.candidates.len();
        add_superset_candidates(
            &mut solver.candidates,
            requests,
            &covered,
            rows,
            rows_by_crate,
            &solver.rows_by_c_metadata,
            &mut solver.canonical_cache,
            non_additive,
        )?;
        if solver.candidates.len() > before {
            for idx in before..solver.candidates.len() {
                let c_metadata = solver.candidates[idx].row.c_metadata.as_str();
                solver
                    .candidate_by_c_metadata
                    .entry(c_metadata)
                    .or_default()
                    .push(idx);
            }
            // Newly added superset candidates can make previously-unreachable
            // c_metadata entries reachable, so clear any negative memos.
            solver
                .c_metadata_state
                .retain(|_, state| *state == ReachState::Reachable);
            for idx in before..solver.candidates.len() {
                solver.candidate_reachable(idx)?;
            }
        }
    }

    *canonical_cache = std::mem::take(&mut solver.canonical_cache);
    Ok(solver.into_reachable_rows())
}

/// `c_metadata` → the indices of every row carrying it. A slice can hold
/// two rows under one `c_metadata` (a linked and an unlinked unit shape),
/// and a dependency edge — which records `c_metadata` alone — is
/// satisfied by any of them (stow#578, mirroring the consume-side walk in
/// stow#581).
fn by_c_metadata<Row>(rows: &[Row], row_of: impl Fn(&Row) -> &str) -> BTreeMap<String, Vec<usize>> {
    let mut map = BTreeMap::<String, Vec<usize>>::new();
    for (index, entry) in rows.iter().enumerate() {
        map.entry(row_of(entry).to_owned()).or_default().push(index);
    }
    map
}

fn cached_row_has_canonical_metadata(row: &ArtifactIndexRow) -> stow_types::error::Result<bool> {
    let stable_c_metadata =
        stable_c_metadata_for_compile_key(&row.compile_key).map_err(|error| {
            stow_types::stow_error!(
                "compute stable c_metadata for {} {} {}: {error}",
                row.crate_name,
                row.version,
                row.compile_key
            )
        })?;
    Ok(stable_c_metadata == row.c_metadata.as_str())
}

fn canonicalize_dependency_identities(
    mut dependency_identities: Vec<DepChainIdentity>,
) -> Vec<DepChainIdentity> {
    dependency_identities.sort_by(|left, right| {
        canonical_crate_name(&left.crate_name)
            .cmp(&canonical_crate_name(&right.crate_name))
            .then(left.c_metadata.cmp(&right.c_metadata))
    });
    dependency_identities
}

fn deduplicate_cached_candidate(
    existing: &ReachableCandidateRow<'_>,
    key: &UnitKey,
    row: &ArtifactIndexRow,
    dependency_identities: &[DepChainIdentity],
) -> bool {
    if &existing.key != key || existing.dependency_identities != dependency_identities {
        return false;
    }
    row.c_metadata.as_str() == existing.row.c_metadata.as_str()
}

/// The superset pass (stow#881): for every requested `(pkg, S)` no
/// reachable exact candidate covers, compute the serving set `T` — the
/// smallest feature set the slice publishes for `pkg` that contains `S`
/// — and add its canonical target-side rows as candidates under the
/// *node's* semantic key. The row's `dependency_identity` is `T`'s build
/// context, so the digest equality the exact pass requires cannot hold;
/// publication of the whole chain the serving build needs is what
/// reachability proves instead. A node whose own set is
/// published — reachable or not — is never moved: its `S` is already the
/// smallest containing set, and an unreachable exact chain keeps the
/// node on the miss path it has.
///
/// A serving row joins only when its whole recorded chain agrees with
/// the build (stow#1470, stow#1487): every target-side row in the chain
/// holds the set the build requests for its package and the set the
/// chains accepted so far hold, and the version the build and those
/// chains hold in its crate's compatibility range, so a build never
/// holds two sets of one package or two versions cargo would unify. The
/// node's own package is the one that moves, so its feature set is
/// exempt from the request but not from those chains. Nodes are taken in
/// key order, so the outcome is a function of the request and the slice.
/// Collect canonical target-side rows belonging to `uncovered_packages`,
/// using the pre-built per-crate index when available (stow#705).
fn collect_uncovered_published_rows<'a>(
    uncovered_packages: &HashMap<(&str, &Version), &NodeProfile>,
    rows: &[&'a ArtifactIndexRow],
    rows_by_crate: Option<&HashMap<&'a str, Vec<&'a ArtifactIndexRow>>>,
    canonical_cache: &mut HashMap<*const ArtifactIndexRow, bool>,
) -> stow_types::error::Result<HashMap<(&'a str, &'a Version), Vec<&'a ArtifactIndexRow>>> {
    let mut published = HashMap::<(&'a str, &'a Version), Vec<&'a ArtifactIndexRow>>::new();
    let mut consider_row = |row: &'a ArtifactIndexRow| -> stow_types::error::Result<()> {
        if row.unit_shape.side != UnitSide::Target
            || uncovered_packages
                .get(&(row.crate_name.as_str(), row.version.as_semver()))
                .copied()
                != Some(&row.node_profile)
        {
            return Ok(());
        }
        let ptr = std::ptr::from_ref(row);
        let canonical = if let Some(v) = canonical_cache.get(&ptr).copied() {
            v
        } else {
            let v = cached_row_has_canonical_metadata(row)?;
            canonical_cache.insert(ptr, v);
            v
        };
        if canonical {
            published
                .entry((row.crate_name.as_str(), row.version.as_semver()))
                .or_default()
                .push(row);
        }
        Ok(())
    };
    if let Some(by_crate) = rows_by_crate {
        let uncovered_crates: HashSet<&str> =
            uncovered_packages.keys().map(|(name, _)| *name).collect();
        for crate_name in uncovered_crates {
            if let Some(bucket) = by_crate.get(crate_name) {
                for &row in bucket {
                    consider_row(row)?;
                }
            }
        }
    } else {
        for &row in rows {
            consider_row(row)?;
        }
    }
    Ok(published)
}

#[allow(clippy::too_many_arguments)]
fn add_superset_candidates<'a>(
    candidates: &mut Vec<ReachableCandidateRow<'a>>,
    requests: &Requests,
    covered: &BTreeSet<UnitKey>,
    rows: &[&'a ArtifactIndexRow],
    rows_by_crate: Option<&HashMap<&'a str, Vec<&'a ArtifactIndexRow>>>,
    rows_by_c_metadata: &HashMap<&'a str, Vec<&'a ArtifactIndexRow>>,
    canonical_cache: &mut HashMap<*const ArtifactIndexRow, bool>,
    non_additive: &BTreeMap<PackageKey, stow_types::non_additive::FeatureEvidence>,
) -> stow_types::error::Result<()> {
    let mut pending = Vec::new();
    let mut uncovered_packages = HashMap::new();
    let mut requested_sets = ClosureAgreement::default();
    for (key @ (pkg, host), unit) in requests {
        if *host {
            continue;
        }
        for (key, held) in
            package_members(&pkg.crate_name, &pkg.version, &unit.features, &unit.profile)
        {
            requested_sets.replace(key, held);
        }
        if !unit.local && !covered.contains(key) {
            uncovered_packages.insert((pkg.crate_name.as_str(), &pkg.version), &unit.profile);
            pending.push((key, unit.features.features()));
        }
    }
    if uncovered_packages.is_empty() {
        return Ok(());
    }

    let published = collect_uncovered_published_rows(
        &uncovered_packages,
        rows,
        rows_by_crate,
        canonical_cache,
    )?;

    let mut pinned = ClosureAgreement::default();
    let mut added = BTreeSet::new();
    for (key_pair, requested) in pending {
        let Some(pkg_rows) = published.get(&(key_pair.0.crate_name.as_str(), &key_pair.0.version))
        else {
            continue;
        };
        let unknown = stow_types::non_additive::FeatureEvidence::default();
        let forbidden = non_additive.get(&key_pair.0).unwrap_or(&unknown);
        let Some(serving) = stow_types::feature_sets::smallest_containing_set_respecting(
            requested,
            pkg_rows.iter().map(|row| row.features_json.features()),
            forbidden,
        ) else {
            continue;
        };
        if serving == requested {
            // The node's own set is published; only its chain was
            // unreachable — a superset move is never warranted over an
            // existing exact artifact.
            continue;
        }
        for &row in pkg_rows {
            if row.features_json.features() != serving {
                continue;
            }
            // The row's whole recorded chain must agree with the build,
            // in feature sets and in versions per compatibility range:
            // the node's own package moves, so only the chain's other
            // packages answer to the request's feature sets.
            let chain = chain_members(rows_by_c_metadata, canonical_cache, row)?;
            let moving = |key: &PackageClosureKey<'_>| {
                matches!(key, ClosureKey::Package { crate_name, version, .. }
                    if **crate_name == key_pair.0.crate_name && **version == key_pair.0.version)
            };
            let agrees = requested_sets
                .disagreement(
                    chain
                        .iter()
                        .filter(|(key, _)| !moving(key))
                        .map(|(key, held)| (key, held)),
                )
                .is_none()
                && pinned
                    .disagreement(chain.iter().map(|(key, held)| (key, held)))
                    .is_none();
            if !agrees {
                continue;
            }
            let dependency_identities = dep_identities_for_row(row);
            if added.insert((&row.c_metadata, key_pair)) {
                pinned.hold(chain.iter().map(|(key, held)| (key, held)));
                candidates.push(ReachableCandidateRow {
                    key: key_pair.clone(),
                    row,
                    dependency_identities,
                    superset: true,
                });
            }
        }
    }
    Ok(())
}

/// A closure key of the superset pass: every pool row and request is
/// target-side, so the target and side carry nothing.
type PackageClosureKey<'a> = ClosureKey<&'a CrateName, &'a Version, ()>;

/// What a package holds under a [`PackageClosureKey`].
type PackageClosureHeld<'a> = ClosureHeld<&'a Version, (&'a FeaturesJson, &'a NodeProfile)>;

/// A superset may change its own features. Every other selected package
/// must keep both its resolved features and its effective Cargo profile.
fn package_members<'a>(
    crate_name: &'a CrateName,
    version: &'a Version,
    features: &'a FeaturesJson,
    profile: &'a NodeProfile,
) -> [(PackageClosureKey<'a>, PackageClosureHeld<'a>); 2] {
    closure_members(
        &crate_name,
        version,
        &version,
        (),
        false,
        (features, profile),
    )
}

/// The closure members of every canonical target-side row in the recorded chain
/// of `start`, itself included. An edge names `c_metadata` alone, so every
/// canonical target-side row carrying it is a member.
fn chain_members<'a>(
    rows_by_c_metadata: &HashMap<&'a str, Vec<&'a ArtifactIndexRow>>,
    canonical_cache: &mut HashMap<*const ArtifactIndexRow, bool>,
    start: &'a ArtifactIndexRow,
) -> stow_types::error::Result<Vec<(PackageClosureKey<'a>, PackageClosureHeld<'a>)>> {
    let mut seen = HashSet::<*const ArtifactIndexRow>::new();
    let mut stack = vec![start];
    let mut sets = Vec::new();
    while let Some(row) = stack.pop() {
        let ptr = std::ptr::from_ref(row);
        if !seen.insert(ptr) {
            continue;
        }
        sets.extend(package_members(
            &row.crate_name,
            row.version.as_semver(),
            &row.features_json,
            &row.node_profile,
        ));
        for entry in row.dependency_c_metadata_json.entries() {
            if let Some(dep_rows) = rows_by_c_metadata.get(entry.c_metadata.as_str()) {
                for &dep_row in dep_rows {
                    if dep_row.unit_shape.side != UnitSide::Target {
                        continue;
                    }
                    let dep_ptr = std::ptr::from_ref(dep_row);
                    let canonical = if let Some(v) = canonical_cache.get(&dep_ptr).copied() {
                        v
                    } else {
                        let v = cached_row_has_canonical_metadata(dep_row)?;
                        canonical_cache.insert(dep_ptr, v);
                        v
                    };
                    if canonical {
                        stack.push(dep_row);
                    }
                }
            }
        }
    }
    Ok(sets)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DepChainIdentity {
    crate_name: String,
    c_metadata: String,
}

#[derive(Debug)]
struct ReachableCandidateRow<'a> {
    key: UnitKey,
    row: &'a ArtifactIndexRow,
    dependency_identities: Vec<DepChainIdentity>,
    /// `true` when the row serves `key`'s node from a published
    /// superset of the requested features rather than an exact match
    /// (stow#881) — such a row sits outside every exact candidate's
    /// recorded closure, so prefetch must select it itself.
    superset: bool,
}

/// A canonical row that is not a semantic match for the current request but
/// participates in candidates' dependency closures.
#[derive(Debug)]
struct ChainRow<'a> {
    row: Option<&'a ArtifactIndexRow>,
    c_metadata: String,
    dependency_identities: Vec<DepChainIdentity>,
}

/// Reachability result: semantic candidates plus the chain-only rows their
/// closures may traverse, both restricted to fully-resolvable nodes.
/// Dependency edges key on `c_metadata` alone — the recorded dep name is
/// the `--extern` alias, which `[lib] name` may rename away from the
/// row's package name (stow#578).
#[derive(Debug)]
struct ReachableRows<'a> {
    candidates: Vec<ReachableCandidateRow<'a>>,
    candidate_by_c_metadata: BTreeMap<String, Vec<usize>>,
    chain_rows: Vec<ChainRow<'a>>,
    chain_by_c_metadata: BTreeMap<String, Vec<usize>>,
}

#[derive(Default)]
struct PrefetchPlan {
    artifacts: Vec<PrefetchArtifactRow>,
    verified_units: usize,
}

impl ReachableRows<'_> {
    /// Every artifact row in the transitive closure of the selected
    /// candidate indices — the exact set the driver must fetch to inject
    /// those candidates without per-artifact index lookups.
    fn closure_artifacts(&self, selected: &BTreeSet<usize>) -> PrefetchPlan {
        let mut visited_candidates = BTreeSet::<usize>::new();
        let mut visited_chain = BTreeSet::<usize>::new();
        let mut artifacts = BTreeMap::<(String, String, &str), &ArtifactIndexRow>::new();
        let mut stack: Vec<(bool, usize)> = selected.iter().map(|&index| (false, index)).collect();
        while let Some((is_chain, index)) = stack.pop() {
            let (row, identities) = if is_chain {
                if !visited_chain.insert(index) {
                    continue;
                }
                let chain_row = &self.chain_rows[index];
                (chain_row.row, &chain_row.dependency_identities)
            } else {
                if !visited_candidates.insert(index) {
                    continue;
                }
                let candidate = &self.candidates[index];
                (Some(candidate.row), &candidate.dependency_identities)
            };
            if let Some(row) = row {
                artifacts.insert(
                    (
                        canonical_crate_name(row.crate_name.as_str()),
                        row.c_metadata.as_str().to_owned(),
                        row.bundle_digest.as_str(),
                    ),
                    row,
                );
            }
            for identity in identities {
                // The edge records `c_metadata` alone — every row carrying
                // it (a slice may hold linked and unlinked unit shapes
                // under one `c_metadata`) is a member of the closure.
                for &dependency_index in self
                    .candidate_by_c_metadata
                    .get(identity.c_metadata.as_str())
                    .into_iter()
                    .flatten()
                {
                    stack.push((false, dependency_index));
                }
                for &dependency_index in self
                    .chain_by_c_metadata
                    .get(identity.c_metadata.as_str())
                    .into_iter()
                    .flatten()
                {
                    stack.push((true, dependency_index));
                }
            }
        }
        // Check and link can need separate downloads for a single unit.
        // A chain-only artifact may not even belong to the requested graph.
        let verified_units = visited_candidates
            .into_iter()
            .map(|index| &self.candidates[index].key)
            .collect::<BTreeSet<_>>()
            .len();
        let artifacts = artifacts
            .into_values()
            .map(|row| PrefetchArtifactRow {
                crate_name: row.crate_name.clone(),
                c_metadata: row.c_metadata.clone(),
                bundle_digest: row.bundle_digest.clone(),
            })
            .collect();
        PrefetchPlan {
            artifacts,
            verified_units,
        }
    }
}

fn select_prefetch_candidates(
    root_keys: &BTreeSet<UnitKey>,
    reachable: &ReachableRows<'_>,
) -> BTreeSet<usize> {
    // Keep both check and link outputs. A superset can satisfy a child
    // whose new metadata is absent from its parent's recorded chain.
    reachable
        .candidates
        .iter()
        .enumerate()
        .filter_map(|(idx, candidate)| {
            (candidate.superset || root_keys.contains(&candidate.key)).then_some(idx)
        })
        .collect()
}

fn canonical_crate_name(crate_name: impl AsRef<str>) -> String {
    crate_name.as_ref().replace('-', "_")
}

type ExactArtifactCatalog = BTreeMap<UnitKey, BTreeSet<CMetadata>>;

impl DirectUnit {
    fn key(&self) -> UnitKey {
        (
            PackageKey {
                crate_name: self.crate_name.clone(),
                version: self.version.clone(),
            },
            self.host_side,
        )
    }

    fn analyze(
        &self,
        exact: &ExactArtifactCatalog,
        requests: &Requests,
        upgrades: &UpgradeCatalog,
    ) -> stow_types::error::Result<AnalysisEntry> {
        let key = self.key();
        let current_artifacts: Vec<_> = exact.get(&key).into_iter().flatten().cloned().collect();
        let current_artifact_count = u32::try_from(current_artifacts.len()).map_err(|_| {
            stow_types::stow_error!("too many exact artifacts for {}", self.crate_name)
        })?;
        let recommended = upgrades.best_upgrade_for(&key, requests, current_artifact_count)?;
        Ok(AnalysisEntry {
            dependency: self.clone(),
            current_artifact_count,
            current_artifacts,
            recommended,
        })
    }
}

type UpgradeKey = (CrateName, FeaturesJson, bool, NodeProfile);
type ArtifactsByVersion = BTreeMap<Version, BTreeSet<CMetadata>>;

/// A potential upgrade has no resolved dependency graph yet. Rank versions
/// by distinct canonical artifacts for the same unit settings. Current
/// coverage comes from the actual reachable candidates, never this catalog.
#[derive(Default)]
struct UpgradeCatalog {
    versions: BTreeMap<UpgradeKey, ArtifactsByVersion>,
}

fn upgrade_catalog(
    rows: &[&ArtifactIndexRow],
    canonical_cache: &mut HashMap<*const ArtifactIndexRow, bool>,
) -> stow_types::error::Result<UpgradeCatalog> {
    let mut catalog = UpgradeCatalog::default();
    for &row in rows {
        let canonical = match canonical_cache.entry(std::ptr::from_ref(row)) {
            std::collections::hash_map::Entry::Occupied(value) => *value.get(),
            std::collections::hash_map::Entry::Vacant(slot) => {
                *slot.insert(cached_row_has_canonical_metadata(row)?)
            }
        };
        if canonical {
            let key = (
                row.crate_name.clone(),
                row.features_json.clone(),
                row.unit_shape.side == UnitSide::Host,
                row.node_profile.clone(),
            );
            catalog
                .versions
                .entry(key)
                .or_default()
                .entry(row.version.as_semver().clone())
                .or_default()
                .insert(row.c_metadata.clone());
        }
    }
    Ok(catalog)
}

impl UpgradeCatalog {
    fn best_upgrade_for(
        &self,
        unit @ (package, host): &UnitKey,
        requests: &Requests,
        current: u32,
    ) -> stow_types::error::Result<Option<RecommendedVersion>> {
        let mut best: Option<RecommendedVersion> = None;
        let Some(request) = requests.get(unit) else {
            return Ok(None);
        };
        if request.local {
            return Ok(None);
        }
        let key = (
            package.crate_name.clone(),
            request.features.clone(),
            *host,
            request.profile.clone(),
        );
        let Some(versions) = self.versions.get(&key) else {
            return Ok(None);
        };
        for (version, artifacts) in versions {
            let artifact_count = u32::try_from(artifacts.len()).map_err(|_| {
                stow_types::stow_error!("too many artifacts for {} {}", package.crate_name, version)
            })?;
            if artifact_count > current
                && is_semver_compatible_upgrade(&package.version, version)
                && best.as_ref().is_none_or(|prior| {
                    (artifact_count, version) > (prior.artifact_count, &prior.version)
                })
            {
                best = Some(RecommendedVersion {
                    version: version.clone(),
                    artifact_count,
                });
            }
        }
        Ok(best)
    }
}

/// Exact lookup for commands with no Cargo unit preference. Several
/// signed instances of one compile key may share the requested metadata.
#[must_use]
pub fn find_exact_artifact<'a>(
    rows: &'a [ArtifactIndexRow],
    c_metadata: &str,
) -> Option<&'a ArtifactIndexRow> {
    rows.iter()
        .filter(|row| row.c_metadata.as_str() == c_metadata)
        .max_by_key(|row| row.output_preference())
}

/// The identity half of a semantic request — crate, features, dep chain,
/// profile, crate types, kind — shared by [`find_semantic_artifact`] and
/// the serve path's refusal check, widened to feature supersets only for
/// `c_metadata`s whose whole downstream chain the build's graph analysis
/// already proved is published in the slice (`stow#881`).
pub fn semantic_identity_match(
    row: &ArtifactIndexRow,
    request: &SemanticFetchRequest,
    allowed_superset_c_metadatas: Option<&BTreeSet<String>>,
) -> bool {
    let Ok(version) = Version::parse(&request.version) else {
        return false;
    };
    let parsed_features = if allowed_superset_c_metadatas.is_some() {
        serde_json::from_str::<Vec<String>>(&request.features_json).ok()
    } else {
        None
    };
    semantic_identity_match_preparsed(
        row,
        request,
        &version,
        parsed_features.as_deref(),
        allowed_superset_c_metadatas,
    )
}

fn semantic_identity_match_preparsed(
    row: &ArtifactIndexRow,
    request: &SemanticFetchRequest,
    requested_version: &Version,
    requested_features: Option<&[String]>,
    allowed_superset_c_metadatas: Option<&BTreeSet<String>>,
) -> bool {
    if row.crate_name.as_str() != request.crate_name
        || row.version.as_semver() != requested_version
        || row.artifact_kind != request.kind
        || row.crate_types != request.crate_types
        || row.profile != request.profile
        || !request.consumer.matches_node(
            &row.node_profile,
            row.emit.iter().any(|mode| mode == "link"),
            row.artifact_kind == stow_types::artifact::ArtifactKind::BuildScript,
        )
        || row.dependency_c_metadata_json.raw() != request.dependency_c_metadata_json
    {
        return false;
    }
    if row.features_json.raw() == request.features_json {
        return true;
    }
    if allowed_superset_c_metadatas.is_some_and(|set| set.contains(row.c_metadata.as_str())) {
        return requested_features.is_some_and(|requested| {
            stow_types::feature_sets::contains_additively(
                row.features_json.features(),
                requested,
                &request.non_additive_features,
            )
        });
    }
    false
}

/// The wrapper's semantic lookup, resolved locally: the index row whose
/// exact version and identity match `request` (differing only in Cargo's
/// local `-C metadata` or a wider covering `--emit` set), also admitting
/// graph-validated feature-superset `c_metadata`s (`allowed_superset_c_metadatas`)
/// when background prefetch has not landed them locally yet or hit its
/// `CacheBudget` deadline (`stow#881`, `stow#1631`). Exact feature matches
/// always outrank supersets; supersets rank by smallest containing feature set,
/// ties broken by sorted feature list.
///
/// Semver-compatible upgrades belong strictly in lockfile resolution
/// (`stow-resolver` / `--silent-compatible-upgrades`), never in substituting
/// another release's `.rmeta`/`.rlib` behind Cargo's back (stow#1656).
///
/// # Errors
///
/// Returns an error when `request`'s identity fields are malformed or its
/// `emit` list is not sorted and deduplicated — the canonical shape
/// rustc-arg parsing produces.
pub fn find_semantic_artifact<'a>(
    rows: impl IntoIterator<Item = &'a ArtifactIndexRow>,
    request: &SemanticFetchRequest,
    allowed_superset_c_metadatas: Option<&BTreeSet<String>>,
    host_glibc: Option<GlibcVersion>,
) -> stow_types::error::Result<Option<&'a ArtifactIndexRow>> {
    validate_emit_sorted(&request.emit)?;
    let requested_version = Version::parse(&request.version).map_err(|error| {
        stow_types::stow_error!(
            "parse semantic request version {}: {error}",
            request.version
        )
    })?;
    let requested_features = if allowed_superset_c_metadatas.is_some() {
        serde_json::from_str::<Vec<String>>(&request.features_json).ok()
    } else {
        None
    };

    let mut candidates = rows
        .into_iter()
        .filter(|row| {
            semantic_identity_match_preparsed(
                row,
                request,
                &requested_version,
                requested_features.as_deref(),
                allowed_superset_c_metadatas,
            ) && row_servable_on_host(row, host_glibc)
                && emit_covers_request(&row.emit, &request.emit)
        })
        .collect::<Vec<_>>();

    candidates.sort_by(|left, right| {
        left.features_json
            .features()
            .len()
            .cmp(&right.features_json.features().len())
            .then_with(|| {
                left.features_json
                    .features()
                    .cmp(right.features_json.features())
            })
            .then_with(|| row_has_canonical_metadata(right).cmp(&row_has_canonical_metadata(left)))
            .then_with(|| left.emit.len().cmp(&right.emit.len()))
            .then_with(|| right.output_preference().cmp(&left.output_preference()))
    });

    Ok(candidates.into_iter().next())
}

/// The canonical-metadata check as a ranking predicate — a malformed
/// `compile_key` ranks non-canonical rather than failing the lookup.
fn row_has_canonical_metadata(row: &ArtifactIndexRow) -> bool {
    stable_c_metadata_for_compile_key(&row.compile_key)
        .is_ok_and(|stable| stable == row.c_metadata.as_str())
}

fn validate_emit_sorted(emit: &[String]) -> stow_types::error::Result<()> {
    let mut previous: Option<&str> = None;
    for value in emit {
        if previous.is_some_and(|last| last >= value.as_str()) {
            return Err(stow_types::stow_error!(
                "emit list must be strictly sorted and deduplicated"
            ));
        }
        previous = Some(value.as_str());
    }
    Ok(())
}

fn emit_covers_request(candidate_emit: &[String], requested_emit: &[String]) -> bool {
    let candidate_set = candidate_emit.iter().collect::<BTreeSet<_>>();
    requested_emit
        .iter()
        .all(|requested| candidate_set.contains(requested))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use semver::Version;
    use stow_types::api::{ResolvedDependencyGraphDependency, ResolvedDependencyGraphEntry};
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::glibc::GlibcVersion;
    use stow_types::identity::{
        CMetadata, CrateName, CrateVersion, DependencyCMetadataIdentity, DependencyCMetadataJson,
        FeaturesJson,
    };
    use stow_types::index::ArtifactIndexRow;
    use stow_types::platform::{PanicStrategy, Profile, StripLevel};

    use super::{
        DirectUnit, PackageKey, UnitSide, analyze_dependency_graph, exact_graph_from_request,
        find_exact_artifact, find_semantic_artifact, resolve_reachable_cached_rows,
        row_servable_on_host, semantic_identity_match, upgrade_catalog,
    };
    use crate::fetch::SemanticFetchRequest;

    const TARGET: &str = "x86_64-unknown-linux-gnu";
    const RUSTC: &str = "1.91.1";

    fn key(name: &str, version: &str) -> PackageKey {
        PackageKey {
            crate_name: CrateName::parse(name).unwrap(),
            version: Version::parse(version).unwrap(),
        }
    }

    fn leaf_requests(key_pairs: &BTreeSet<(PackageKey, String)>) -> super::Requests {
        key_pairs
            .iter()
            .map(|(package, features)| {
                (
                    (package.clone(), false),
                    super::RequestedUnit {
                        features: FeaturesJson::canonicalize(
                            serde_json::from_str(features).unwrap(),
                        )
                        .unwrap(),
                        profile: stow_types::node_profile::NodeProfile::Dev,
                        dependencies: stow_types::identity::DependencyIdentity::leaf().unwrap(),
                        local: false,
                    },
                )
            })
            .collect()
    }

    /// An index row whose `compile_key[..16]` equals `c_metadata` — the
    /// canonical identity every analysis path requires.
    fn row(
        crate_name: &str,
        version: &str,
        c_metadata: &str,
        features: &[&str],
        deps: &[(&str, &str)],
    ) -> ArtifactIndexRow {
        row_with_compile_key(
            crate_name,
            version,
            c_metadata,
            &format!("{c_metadata}{c_metadata}"),
            features,
            deps,
        )
    }

    fn row_with_compile_key(
        crate_name: &str,
        version: &str,
        c_metadata: &str,
        compile_key: &str,
        features: &[&str],
        deps: &[(&str, &str)],
    ) -> ArtifactIndexRow {
        ArtifactIndexRow {
            output_instance: None,
            dependency_task_ids: Vec::new(),
            crate_name: CrateName::parse(crate_name).expect("name"),
            version: CrateVersion::new(Version::parse(version).expect("version")),
            features_json: FeaturesJson::canonicalize(
                features
                    .iter()
                    .map(|feature| (*feature).to_owned())
                    .collect(),
            )
            .expect("features"),
            dependency_c_metadata_json: DependencyCMetadataJson::canonicalize(
                deps.iter()
                    .map(|(name, meta)| DependencyCMetadataIdentity {
                        crate_name: CrateName::parse(*name).expect("dep name"),
                        c_metadata: CMetadata::parse(*meta).expect("dep c_metadata"),
                    })
                    .collect(),
            )
            .expect("deps"),
            c_metadata: CMetadata::parse(c_metadata).expect("c_metadata"),
            compile_key: compile_key.to_owned(),
            bundle_digest:
                "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
            bundle_size: 1,
            compile_millis: 0,
            artifact_kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Rlib],
            profile: Profile {
                opt_level: "0".to_owned(),
                debuginfo: 0,
                debug_assertions: true,
                overflow_checks: true,
                panic: PanicStrategy::Unwind,
                strip: StripLevel::None,
            },
            emit: vec!["link".to_owned()],
            min_glibc: None,
            unit_shape: stow_types::public_cache::UnitShape {
                side: stow_types::public_cache::UnitSide::Target,
                invocation: stow_types::public_cache::UnitInvocation::Native,
                kind: stow_types::public_cache::UnitKind::Linked,
            },
            node_profile: stow_types::node_profile::NodeProfile::Dev,
        }
    }

    #[test]
    fn exact_graph_preserves_client_resolved_lockfile_versions() {
        let humansize_key = key("humansize", "2.1.3");
        let libm_key = key("libm", "0.2.8");
        let unexpected_libm_key = key("libm", "0.2.16");
        let exact_graph = exact_graph_from_request(
            &[DirectUnit {
                host_side: false,
                crate_name: humansize_key.crate_name.clone(),
                version: humansize_key.version.clone(),
                features: vec!["std".to_owned()],
            }],
            &[
                ResolvedDependencyGraphEntry {
                    crate_name: humansize_key.crate_name.clone(),
                    version: humansize_key.version.clone(),
                    features: vec!["std".to_owned()],
                    host_side: false,
                    dependencies: vec![ResolvedDependencyGraphDependency {
                        crate_name: libm_key.crate_name.clone(),
                        version: libm_key.version.clone(),
                        host_side: false,
                        profile: stow_types::node_profile::NodeProfile::Dev,
                    }],
                    dependency_subgraph: stow_types::api::TaskSubgraph::default(),
                    explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
                    profile: stow_types::node_profile::NodeProfile::Dev,
                },
                ResolvedDependencyGraphEntry {
                    crate_name: libm_key.crate_name.clone(),
                    version: libm_key.version.clone(),
                    features: Vec::new(),
                    host_side: false,
                    dependencies: Vec::new(),
                    dependency_subgraph: stow_types::api::TaskSubgraph::default(),
                    explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
                    profile: stow_types::node_profile::NodeProfile::Dev,
                },
            ],
            TARGET,
            RUSTC,
            &BTreeSet::new(),
        )
        .unwrap();

        assert!(exact_graph.requests.contains_key(&(humansize_key, false)));
        assert!(
            !exact_graph
                .requests
                .contains_key(&(unexpected_libm_key, false))
        );
        assert_eq!(
            exact_graph.requests[&(libm_key, false)].features.raw(),
            "[]"
        );
    }

    #[test]
    fn reachable_rows_follow_compile_key_dependency_identities() {
        let same_file_key = key("same-file", "1.0.6");
        let walkdir_key = key("walkdir", "2.5.0");
        let key_pairs = BTreeSet::from([
            (same_file_key, "[]".to_owned()),
            (walkdir_key, "[]".to_owned()),
        ]);
        let rows = vec![
            row("same-file", "1.0.6", "72e2ded9fa67e0a1", &[], &[]),
            row(
                "walkdir",
                "2.5.0",
                "1c0d7420b566b7a2",
                &[],
                &[("same_file", "72e2ded9fa67e0a1")],
            ),
        ];

        let reachable =
            resolve_reachable_cached_rows(&leaf_requests(&key_pairs), &rows, &[]).unwrap();

        assert_eq!(reachable.candidates.len(), 2);
        assert_eq!(reachable.candidates[0].row.crate_name.as_str(), "same-file");
        assert_eq!(reachable.candidates[1].row.crate_name.as_str(), "walkdir");
        assert!(reachable.chain_rows.is_empty());
    }

    /// polyval 0.6.2's shape (stow#1470): the slice serves cpufeatures
    /// 0.2.17 from a published set whose recorded chain holds libc
    /// 0.2.191 at `default, extra_traits, std`, while the build asks for
    /// libc at `default, std` — published itself. Taking that chain
    /// would give the build two libc sets, so cpufeatures stays a miss.
    #[test]
    fn a_superset_chain_that_disagrees_with_the_build_is_not_served() {
        let key_pairs = BTreeSet::from([
            (key("cpufeatures", "0.2.17"), "[]".to_owned()),
            (key("libc", "0.2.191"), r#"["default","std"]"#.to_owned()),
        ]);
        let rows = vec![
            row(
                "libc",
                "0.2.191",
                "1111111111111111",
                &["default", "std"],
                &[],
            ),
            row(
                "libc",
                "0.2.191",
                "2222222222222222",
                &["default", "extra_traits", "std"],
                &[],
            ),
            row(
                "cpufeatures",
                "0.2.17",
                "3333333333333333",
                &["std"],
                &[("libc", "2222222222222222")],
            ),
        ];
        let reachable =
            resolve_reachable_cached_rows(&leaf_requests(&key_pairs), &rows, &[]).unwrap();
        let served = reachable
            .candidates
            .iter()
            .map(|candidate| candidate.row.crate_name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(served, ["libc"], "cpufeatures must not be served");
    }

    /// gix-attributes' shape (stow#1487): the slice serves
    /// gix-attributes from a published set whose recorded chain holds
    /// smallvec 1.16.5, while the build pins smallvec 1.16.4 — published
    /// itself. Taking that chain would give the build two versions cargo
    /// unifies, so gix-attributes stays a miss.
    #[test]
    fn a_superset_must_preserve_the_dependency_profile() {
        let mut leaf = row("leaf", "1.0.0", "aaaaaaaaaaaaaaaa", &[], &[]);
        leaf.node_profile = stow_types::node_profile::NodeProfile::Release;
        let rows = [
            row(
                "parent",
                "1.0.0",
                "bbbbbbbbbbbbbbbb",
                &["extra"],
                &[("leaf", "aaaaaaaaaaaaaaaa")],
            ),
            leaf,
        ];
        let requests = leaf_requests(&BTreeSet::from([
            (key("parent", "1.0.0"), "[]".to_owned()),
            (key("leaf", "1.0.0"), "[]".to_owned()),
        ]));
        let reachable = resolve_reachable_cached_rows(&requests, &rows, &[]).unwrap();
        assert!(reachable.candidates.is_empty());
    }

    #[test]
    fn a_superset_chain_with_a_compatible_version_is_not_served() {
        let key_pairs = BTreeSet::from([
            (key("gix-attributes", "0.34.0"), "[]".to_owned()),
            (key("smallvec", "1.16.4"), "[]".to_owned()),
        ]);
        let rows = vec![
            row("smallvec", "1.16.4", "1111111111111111", &[], &[]),
            row("smallvec", "1.16.5", "2222222222222222", &[], &[]),
            row(
                "gix-attributes",
                "0.34.0",
                "3333333333333333",
                &["serde"],
                &[("smallvec", "2222222222222222")],
            ),
        ];
        let reachable =
            resolve_reachable_cached_rows(&leaf_requests(&key_pairs), &rows, &[]).unwrap();
        let served = reachable
            .candidates
            .iter()
            .map(|candidate| candidate.row.crate_name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(served, ["smallvec"], "gix-attributes must not be served");
    }

    /// The same slice, with the serving chain holding the libc set the
    /// build asks for: the node moves.
    #[test]
    fn a_superset_chain_that_agrees_with_the_build_is_served() {
        let key_pairs = BTreeSet::from([
            (key("cpufeatures", "0.2.17"), "[]".to_owned()),
            (key("libc", "0.2.191"), r#"["default","std"]"#.to_owned()),
        ]);
        let rows = vec![
            row(
                "libc",
                "0.2.191",
                "1111111111111111",
                &["default", "std"],
                &[],
            ),
            row(
                "cpufeatures",
                "0.2.17",
                "3333333333333333",
                &["std"],
                &[("libc", "1111111111111111")],
            ),
        ];
        let reachable =
            resolve_reachable_cached_rows(&leaf_requests(&key_pairs), &rows, &[]).unwrap();
        let served = reachable
            .candidates
            .iter()
            .map(|candidate| (candidate.row.crate_name.as_str(), candidate.superset))
            .collect::<BTreeSet<_>>();
        assert_eq!(
            served,
            BTreeSet::from([("cpufeatures", true), ("libc", false)])
        );
    }

    #[test]
    fn local_proc_macro_traverses_dependencies_without_a_download() {
        let macro_row = row(
            "derive",
            "1.0.0",
            "01f363aa41893bdd",
            &[],
            &[("leaf", "72e2ded9fa67e0a1")],
        );
        let program = stow_types::records::LocalProcMacro {
            node: stow_types::task_graph::TaskNodeIdentity {
                crate_name: macro_row.crate_name.clone(),
                version: macro_row.version.clone(),
                features_json: macro_row.features_json.clone(),
                target: TARGET.parse().unwrap(),
                rustc_version: RUSTC.parse().unwrap(),
                host_side: true,
                profile: stow_types::node_profile::NodeProfile::Dev,
            },
            dependency_task_ids: Vec::new(),
            dependency_c_metadata_json: macro_row.dependency_c_metadata_json.clone(),
            compile_key: macro_row.compile_key.clone(),
            c_metadata: macro_row.c_metadata.clone(),
            unit_shape: stow_types::public_cache::UnitShape {
                side: stow_types::public_cache::UnitSide::Host,
                kind: stow_types::public_cache::UnitKind::Linked,
                ..macro_row.unit_shape
            },
        };
        let programs = [program];
        let keys = BTreeSet::from([(key("consumer", "1.0.0"), "[]".to_owned())]);
        let requests = leaf_requests(&keys);
        let mut rows = vec![row(
            "consumer",
            "1.0.0",
            "1c0d7420b566b7a2",
            &[],
            &[("derive", "01f363aa41893bdd")],
        )];
        let missing = resolve_reachable_cached_rows(&requests, &rows, &programs).unwrap();
        assert!(
            missing.candidates.is_empty(),
            "the local macro's missing library still blocks the chain"
        );
        rows.push(row("leaf", "1.0.0", "72e2ded9fa67e0a1", &[], &[]));
        let reachable = resolve_reachable_cached_rows(&requests, &rows, &programs).unwrap();
        assert_eq!(reachable.candidates.len(), 1);
        let plan = reachable.closure_artifacts(&BTreeSet::from([0]));
        assert_eq!(plan.verified_units, 1);
        let downloads = plan.artifacts;
        let names = downloads
            .iter()
            .map(|row| row.crate_name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, ["consumer", "leaf"]);
    }

    #[test]
    fn rows_with_uncached_dependency_identities_are_not_reachable() {
        let walkdir_key = key("walkdir", "2.5.0");
        let key_pairs = BTreeSet::from([(walkdir_key, "[]".to_owned())]);
        let rows = vec![row(
            "walkdir",
            "2.5.0",
            "1c0d7420b566b7a2",
            &[],
            &[("same_file", "72e2ded9fa67e0a1")],
        )];

        let reachable =
            resolve_reachable_cached_rows(&leaf_requests(&key_pairs), &rows, &[]).unwrap();

        assert!(reachable.candidates.is_empty());
    }

    #[test]
    fn reachable_rows_follow_edges_to_renamed_lib_packages() {
        // stow#578: a dependency edge records the `--extern` alias — the
        // lib target name (`debug_unreachable`) — while the row is keyed
        // by package (`new_debug_unreachable`). `c_metadata` is still the
        // edge's unique identity, so the dep row must stay reachable and
        // ride along in the prefetch closure.
        let consumer_key = key("consumer", "1.0.0");
        let renamed_key = key("new_debug_unreachable", "1.0.6");
        let key_pairs = BTreeSet::from([
            (consumer_key, "[]".to_owned()),
            (renamed_key, "[]".to_owned()),
        ]);
        let rows = vec![
            row(
                "new_debug_unreachable",
                "1.0.6",
                "01f363aa41893bdd",
                &[],
                &[],
            ),
            row(
                "consumer",
                "1.0.0",
                "1c0d7420b566b7a2",
                &[],
                &[("debug_unreachable", "01f363aa41893bdd")],
            ),
        ];

        let reachable =
            resolve_reachable_cached_rows(&leaf_requests(&key_pairs), &rows, &[]).unwrap();

        assert_eq!(reachable.candidates.len(), 2);
        let consumer_index = reachable
            .candidates
            .iter()
            .position(|candidate| candidate.row.crate_name.as_str() == "consumer")
            .expect("consumer candidate");
        let closure = reachable
            .closure_artifacts(&BTreeSet::from([consumer_index]))
            .artifacts;
        let names = closure
            .iter()
            .map(|row| (row.crate_name.as_str(), row.c_metadata.as_str()))
            .collect::<BTreeSet<_>>();
        assert!(names.contains(&("consumer", "1c0d7420b566b7a2")));
        assert!(names.contains(&("new_debug_unreachable", "01f363aa41893bdd")));
    }

    /// Two rows may carry one `c_metadata` (linked and unlinked unit
    /// shapes of the same artifact): the dep edge that names it is
    /// satisfied by either, and the closure fetches both.
    #[test]
    fn an_edge_reaches_every_row_sharing_its_c_metadata() {
        let consumer_key = key("consumer", "1.0.0");
        let key_pairs = BTreeSet::from([(consumer_key, "[]".to_owned())]);
        let shape = |kind| stow_types::public_cache::UnitShape {
            side: stow_types::public_cache::UnitSide::Target,
            invocation: stow_types::public_cache::UnitInvocation::Target,
            kind,
        };
        let mut linked = row("dep-linked", "1.0.0", "72e2ded9fa67e0a1", &[], &[]);
        linked.unit_shape = shape(stow_types::public_cache::UnitKind::Linked);
        let mut unlinked = row("dep-unlinked", "1.0.0", "72e2ded9fa67e0a1", &[], &[]);
        unlinked.unit_shape = shape(stow_types::public_cache::UnitKind::Unlinked);
        let rows = vec![
            row(
                "consumer",
                "1.0.0",
                "1c0d7420b566b7a2",
                &[],
                &[("dep", "72e2ded9fa67e0a1")],
            ),
            linked,
            unlinked,
        ];

        let reachable =
            resolve_reachable_cached_rows(&leaf_requests(&key_pairs), &rows, &[]).unwrap();

        assert_eq!(reachable.candidates.len(), 1);
        assert_eq!(reachable.chain_rows.len(), 2);
        let closure = reachable.closure_artifacts(&BTreeSet::from([0])).artifacts;
        assert_eq!(
            closure
                .iter()
                .map(|row| row.crate_name.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["consumer", "dep-linked", "dep-unlinked"]),
            "every row carrying the edge's c_metadata joins the closure"
        );
    }

    #[test]
    fn chain_only_rows_satisfy_reachability_and_join_the_prefetch_closure() {
        // walkdir semantically matches the request; its chain references a
        // same-file artifact whose features do NOT match this request's
        // semantic keys (another preheat's unification). The candidate must
        // stay reachable and the chain row must ride along in the closure.
        let walkdir_key = key("walkdir", "2.5.0");
        let key_pairs = BTreeSet::from([(walkdir_key, "[]".to_owned())]);
        let rows = vec![
            row(
                "walkdir",
                "2.5.0",
                "1c0d7420b566b7a2",
                &[],
                &[("same_file", "72e2ded9fa67e0a1")],
            ),
            row("same-file", "1.0.6", "72e2ded9fa67e0a1", &["unstable"], &[]),
        ];

        let reachable =
            resolve_reachable_cached_rows(&leaf_requests(&key_pairs), &rows, &[]).unwrap();

        assert_eq!(reachable.candidates.len(), 1);
        assert_eq!(reachable.candidates[0].row.crate_name.as_str(), "walkdir");
        assert_eq!(reachable.chain_rows.len(), 1);
        assert_eq!(
            reachable.chain_rows[0]
                .row
                .expect("artifact chain row")
                .crate_name
                .as_str(),
            "same-file"
        );

        let closure = reachable.closure_artifacts(&BTreeSet::from([0])).artifacts;
        let names = closure
            .iter()
            .map(|row| (row.crate_name.as_str(), row.c_metadata.as_str()))
            .collect::<BTreeSet<_>>();
        assert!(names.contains(&("walkdir", "1c0d7420b566b7a2")));
        assert!(names.contains(&("same-file", "72e2ded9fa67e0a1")));
        assert!(
            closure
                .iter()
                .all(|row| row.bundle_digest.starts_with("sha256:"))
        );
    }

    #[test]
    fn duplicate_compile_key_rows_with_same_semantics_are_deduplicated() {
        let ignore_key = key("ignore", "0.4.25");
        let walkdir_key = key("walkdir", "2.5.0");
        let key_pairs = BTreeSet::from([
            (ignore_key, "[]".to_owned()),
            (walkdir_key, "[]".to_owned()),
        ]);
        let canonical_ignore_row = || {
            row(
                "ignore",
                "0.4.25",
                "aaaaaaaaaaaaaaaa",
                &[],
                &[("walkdir", "9999999999999999")],
            )
        };
        let rows = vec![
            // Row whose c_metadata does not match its compile_key's
            // stable prefix: filtered by the canonical-metadata check.
            ArtifactIndexRow {
                c_metadata: CMetadata::parse("bbbbbbbbbbbbbbbb").expect("c_metadata"),
                ..canonical_ignore_row()
            },
            canonical_ignore_row(),
            // Exact duplicate of the canonical row: deduplicated.
            canonical_ignore_row(),
            row("walkdir", "2.5.0", "9999999999999999", &[], &[]),
        ];

        let reachable =
            resolve_reachable_cached_rows(&leaf_requests(&key_pairs), &rows, &[]).unwrap();

        assert_eq!(reachable.candidates.len(), 2);
        assert_eq!(reachable.candidates[0].row.crate_name.as_str(), "ignore");
        assert_eq!(
            reachable.candidates[0].row.c_metadata.as_str(),
            "aaaaaaaaaaaaaaaa"
        );
        assert_eq!(reachable.candidates[1].row.crate_name.as_str(), "walkdir");
    }

    #[test]
    fn dependency_graph_catalogs_ignore_noncanonical_duplicate_rows() {
        let rows = [
            row_with_compile_key(
                "proc-macro2",
                "1.0.106",
                "ffffffffffffffff",
                "1234567890abcdef1234567890abcdef",
                &["proc-macro"],
                &[],
            ),
            row_with_compile_key(
                "proc-macro2",
                "1.0.106",
                "1234567890abcdef",
                "1234567890abcdef1234567890abcdef",
                &["proc-macro"],
                &[],
            ),
        ];
        let catalog_rows = rows.iter().collect::<Vec<_>>();

        let mut canonical_cache = std::collections::HashMap::new();
        let catalog = upgrade_catalog(&catalog_rows, &mut canonical_cache).unwrap();
        let versions = catalog.versions.values().next().unwrap();
        let artifacts = &versions[&Version::parse("1.0.106").unwrap()];
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts.first().unwrap().as_str(), "1234567890abcdef");
    }

    fn leaf_request(row: &ArtifactIndexRow) -> ResolvedDependencyGraphEntry {
        ResolvedDependencyGraphEntry {
            crate_name: row.crate_name.clone(),
            version: row.version.as_semver().clone(),
            features: row.features_json.features().to_vec(),
            host_side: row.unit_shape.side == UnitSide::Host,
            profile: row.node_profile.clone(),
            dependencies: Vec::new(),
            dependency_subgraph: stow_types::api::TaskSubgraph::default(),
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
        }
    }

    fn analyze_root(
        rows: &[ArtifactIndexRow],
        expanded: &[ResolvedDependencyGraphEntry],
    ) -> super::GraphAnalysis {
        let entries = expanded
            .iter()
            .map(|node| DirectUnit {
                host_side: node.host_side,
                crate_name: node.crate_name.clone(),
                version: node.version.clone(),
                features: node.features.clone(),
            })
            .collect::<BTreeSet<_>>();
        analyze_dependency_graph(
            rows,
            &entries.into_iter().collect::<Vec<_>>(),
            expanded,
            TARGET,
            RUSTC,
            None,
            &[],
        )
        .unwrap()
    }

    #[test]
    fn a_dependency_edge_must_name_the_childs_profile() {
        let mut parent = leaf_request(&row("parent", "1.0.0", "aaaaaaaaaaaaaaaa", &[], &[]));
        let child = leaf_request(&row("child", "1.0.0", "bbbbbbbbbbbbbbbb", &[], &[]));
        parent.dependencies.push(ResolvedDependencyGraphDependency {
            crate_name: child.crate_name.clone(),
            version: child.version.clone(),
            host_side: child.host_side,
            profile: stow_types::node_profile::NodeProfile::Release,
        });
        let error = super::validate_requests(&[], &[parent, child]).unwrap_err();
        assert!(error.to_string().contains("child 1.0.0"));
    }

    #[test]
    fn direct_and_expanded_units_accept_the_same_cargo_feature_names() {
        let published = row(
            "leaf",
            "1.0.0",
            "aaaaaaaaaaaaaaaa",
            &["c++", "élan", "中文", "日本語", "한글"],
            &[],
        );
        let mut requested = leaf_request(&published);
        requested.features.reverse();
        requested.features.push("c++".to_owned());
        let analysis = analyze_root(&[published], &[requested]);
        assert_eq!(analysis.expanded_cached, 1);
        assert_eq!(analysis.entries[0].current_artifact_count, 1);
        assert_eq!(analysis.prefetch_artifacts.len(), 1);
    }

    #[test]
    fn an_exact_host_twin_cannot_cover_or_upgrade_a_target_root() {
        let target = row("leaf", "1.0.0", "aaaaaaaaaaaaaaaa", &[], &[]);
        let mut host = target.clone();
        host.unit_shape.side = UnitSide::Host;
        let mut upgrade = row("leaf", "1.0.1", "bbbbbbbbbbbbbbbb", &[], &[]);
        upgrade.unit_shape.side = UnitSide::Host;
        let requests = [leaf_request(&target), leaf_request(&host)];
        let analysis = analyze_root(&[host.clone(), upgrade], &requests);
        assert_eq!(analysis.entries.len(), 2);
        assert_eq!(analysis.expanded_cached, 1);
        for entry in analysis.entries {
            assert!(entry.recommended.is_none());
            if entry.dependency.host_side {
                assert_eq!(entry.current_artifacts, [host.c_metadata.clone()]);
            } else {
                assert_eq!(
                    entry.current_artifacts,
                    [] as [stow_types::identity::CMetadata; 0]
                );
            }
        }
    }

    #[test]
    fn check_and_link_count_once_for_the_same_requested_unit() {
        let link = row("leaf", "1.0.0", "aaaaaaaaaaaaaaaa", &[], &[]);
        let mut check = row("leaf", "1.0.0", "bbbbbbbbbbbbbbbb", &[], &[]);
        check.unit_shape.kind = stow_types::public_cache::UnitKind::Unlinked;
        check.emit = vec!["metadata".to_owned()];
        check.bundle_digest = format!("sha256:{}", "b".repeat(64));
        let requested = leaf_request(&link);
        let analysis = analyze_root(&[check, link], &[requested]);
        assert_eq!(analysis.expanded_cached, 1);
        assert_eq!(analysis.prefetch_artifacts.len(), 2);
        assert_eq!(analysis.verified_units, 1);
    }

    #[test]
    fn leaf_coverage_uses_the_requested_side_and_profile() {
        let target = row("leaf", "1.0.0", "aaaaaaaaaaaaaaaa", &[], &[]);
        let mut foreign = row("leaf", "1.0.0", "bbbbbbbbbbbbbbbb", &[], &[]);
        foreign.node_profile = stow_types::node_profile::NodeProfile::Release;
        let mut host = row("leaf", "1.0.0", "cccccccccccccccc", &[], &[]);
        host.unit_shape.side = UnitSide::Host;
        let mut upgrade = row("leaf", "1.0.1", "dddddddddddddddd", &[], &[]);
        upgrade.node_profile = foreign.node_profile.clone();
        let mut rows = vec![foreign, host, upgrade];
        let requested = [leaf_request(&target)];
        let wrong = analyze_root(&rows, &requested);
        assert_eq!(wrong.expanded_cached, 0);
        assert_eq!(wrong.entries[0].current_artifact_count, 0);
        assert!(wrong.entries[0].recommended.is_none());
        assert!(wrong.prefetch_artifacts.is_empty());
        rows.push(target.clone());
        let right = analyze_root(&rows, &requested);
        assert_eq!(right.expanded_cached, 1);
        assert_eq!(
            right.entries[0].current_artifacts,
            std::slice::from_ref(&target.c_metadata)
        );
        assert_eq!(right.prefetch_artifacts.len(), 1);
        assert_eq!(right.prefetch_artifacts[0].c_metadata, target.c_metadata);
    }

    #[test]
    fn target_supersets_ignore_an_exact_row_for_another_profile_and_host_twins() {
        let mut other = row("leaf", "1.0.0", "aaaaaaaaaaaaaaaa", &[], &[]);
        let request = leaf_request(&other);
        other.node_profile = stow_types::node_profile::NodeProfile::Release;
        let mut host = row("leaf", "1.0.0", "bbbbbbbbbbbbbbbb", &[], &[]);
        host.unit_shape.side = UnitSide::Host;
        let mut small = row("leaf", "1.0.0", "cccccccccccccccc", &["small"], &[]);
        small.node_profile = other.node_profile.clone();
        let superset = row("leaf", "1.0.0", "dddddddddddddddd", &["small", "std"], &[]);
        let host_request = leaf_request(&host);
        let rows = [host, other, small, superset];
        let expanded = [host_request, request];
        let entries = [DirectUnit {
            host_side: expanded[0].host_side,
            crate_name: expanded[0].crate_name.clone(),
            version: expanded[0].version.clone(),
            features: Vec::new(),
        }];
        let feature_evidence = BTreeMap::from([(
            (expanded[0].crate_name.clone(), expanded[0].version.clone()),
            BTreeSet::new().into(),
        )]);
        let analyze = |expanded: &[ResolvedDependencyGraphEntry]| {
            super::analyze_dependency_graph_with_non_additive(
                &rows,
                &entries,
                expanded,
                TARGET,
                RUSTC,
                None,
                &[],
                &feature_evidence,
                &BTreeSet::new(),
            )
            .unwrap()
        };
        let host_only = analyze(&expanded[..1]);
        assert_eq!(host_only.expanded_cached, 1);
        assert!(host_only.inexact_keys.is_empty());
        assert_eq!(host_only.prefetch_artifacts.len(), 1);
        for expanded in [expanded.clone(), [expanded[1].clone(), expanded[0].clone()]] {
            let both = analyze(&expanded);
            assert_eq!((both.expanded_cached, both.expanded_total), (2, 2));
            assert_eq!(both.verified_units, 2);
            assert_eq!(both.inexact_keys.len(), 1);
            assert_eq!(
                both.prefetch_artifacts
                    .iter()
                    .map(|v| v.c_metadata.as_str())
                    .collect::<BTreeSet<_>>(),
                BTreeSet::from(["bbbbbbbbbbbbbbbb", "dddddddddddddddd"])
            );
        }
    }

    /// The full analyze path over an in-memory slice: the covered root
    /// reports its artifacts, the uncovered dep counts against expanded
    /// coverage — all without a server round trip.
    #[test]
    fn analyze_covers_hits_and_reports_misses() {
        let dep_a = key("dep-a", "1.0.0");
        let dep_b = key("dep-b", "1.0.0");
        let missing = key("dep-c", "2.0.0");
        let rows = vec![
            row(
                "dep-a",
                "1.0.0",
                "aaaaaaaaaaaaaaaa",
                &[],
                &[("dep-b", "bbbbbbbbbbbbbbbb")],
            ),
            row("dep-b", "1.0.0", "bbbbbbbbbbbbbbbb", &[], &[]),
        ];
        let entries = vec![
            DirectUnit {
                host_side: false,
                crate_name: dep_a.crate_name.clone(),
                version: dep_a.version.clone(),
                features: Vec::new(),
            },
            DirectUnit {
                host_side: false,
                crate_name: missing.crate_name.clone(),
                version: missing.version.clone(),
                features: Vec::new(),
            },
        ];
        let expanded_entries = vec![
            ResolvedDependencyGraphEntry {
                crate_name: dep_a.crate_name.clone(),
                version: dep_a.version,
                features: Vec::new(),
                host_side: false,
                dependencies: vec![ResolvedDependencyGraphDependency {
                    crate_name: dep_b.crate_name.clone(),
                    version: dep_b.version.clone(),
                    host_side: false,
                    profile: stow_types::node_profile::NodeProfile::Dev,
                }],
                dependency_subgraph: stow_types::api::TaskSubgraph::default(),
                explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
                profile: stow_types::node_profile::NodeProfile::Dev,
            },
            ResolvedDependencyGraphEntry {
                crate_name: dep_b.crate_name.clone(),
                version: dep_b.version,
                features: Vec::new(),
                host_side: false,
                dependencies: Vec::new(),
                dependency_subgraph: stow_types::api::TaskSubgraph::default(),
                explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
                profile: stow_types::node_profile::NodeProfile::Dev,
            },
            ResolvedDependencyGraphEntry {
                crate_name: missing.crate_name.clone(),
                version: missing.version,
                features: Vec::new(),
                host_side: false,
                dependencies: Vec::new(),
                dependency_subgraph: stow_types::api::TaskSubgraph::default(),
                explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
                profile: stow_types::node_profile::NodeProfile::Dev,
            },
        ];
        let analysis =
            analyze_dependency_graph(&rows, &entries, &expanded_entries, TARGET, RUSTC, None, &[])
                .expect("analyze");

        assert_eq!(analysis.expanded_total, 3);
        assert_eq!(analysis.expanded_cached, 2);
        assert_eq!(analysis.entries.len(), 2);
        assert_eq!(analysis.entries[0].current_artifact_count, 1);
        assert_eq!(analysis.entries[1].current_artifact_count, 0);
        let prefetch = analysis
            .prefetch_artifacts
            .iter()
            .map(|entry| (entry.crate_name.as_str(), entry.c_metadata.as_str()))
            .collect::<BTreeSet<_>>();
        assert_eq!(
            prefetch,
            BTreeSet::from([("dep-a", "aaaaaaaaaaaaaaaa"), ("dep-b", "bbbbbbbbbbbbbbbb"),])
        );
    }

    #[test]
    fn exact_and_semantic_twins_survive_changes_to_packaging() {
        use stow_types::public_cache::{UnitInvocation, UnitSide};
        let meta = "90305334d290b1eb";
        let mut target = row("foldhash", "0.1.5", meta, &[], &[]);
        target.output_instance = Some("3".repeat(64));
        let mut other = target.clone();
        other.output_instance = Some("1".repeat(64));
        let mut host = target.clone();
        host.unit_shape.side = UnitSide::Host;
        host.unit_shape.invocation = UnitInvocation::Target;
        host.output_instance = Some("7".repeat(64));
        let request = SemanticFetchRequest {
            crate_name: target.crate_name.to_string(),
            version: target.version.to_string(),
            features_json: target.features_json.raw(),
            dependency_c_metadata_json: target.dependency_c_metadata_json.raw(),
            target: TARGET.to_owned(),
            rustc_version: RUSTC.to_owned(),
            profile: target.profile.clone(),
            emit: target.emit.clone(),
            kind: target.artifact_kind.clone(),
            crate_types: target.crate_types.clone(),
            consumer: stow_types::upload_plan::ConsumerInputs::stock(),
            build_script: stow_types::upload_plan::BuildScriptInputs::default(),
            allowed_supersets: BTreeSet::new(),
            non_additive_features: BTreeSet::new().into(),
        };
        for (a, b, c) in [("0", "f", "e"), ("f", "0", "1")] {
            target.bundle_digest = format!("sha256:{}", a.repeat(64));
            other.bundle_digest = format!("sha256:{}", b.repeat(64));
            host.bundle_digest = format!("sha256:{}", c.repeat(64));
            let mut rows = [host.clone(), other.clone(), target.clone()];
            for _ in 0..2 {
                assert_eq!(find_exact_artifact(&rows, meta), Some(&target));
                assert_eq!(
                    find_semantic_artifact(&rows, &request, None, None).unwrap(),
                    Some(&target)
                );
                rows.reverse();
            }
        }
    }

    /// Semantic lookup matches only the exact requested version — never a
    /// newer semver-compatible patch release behind Cargo's back (stow#1656).
    #[test]
    fn semantic_lookup_matches_only_exact_version_and_covering_emit() {
        let rows = vec![
            row(
                "wasm-bindgen-shared",
                "0.2.130",
                "aaaaaaaaaaaaaaaa",
                &["default"],
                &[],
            ),
            row("serde", "1.4.3", "bbbbbbbbbbbbbbbb", &["default"], &[]),
        ];
        let request = SemanticFetchRequest {
            crate_name: "serde".to_owned(),
            version: "1.4.3".to_owned(),
            features_json: "[\"default\"]".to_owned(),
            dependency_c_metadata_json: "[]".to_owned(),
            target: TARGET.to_owned(),
            rustc_version: RUSTC.to_owned(),
            profile: rows[1].profile.clone(),
            emit: vec!["link".to_owned()],
            kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Rlib],
            consumer: stow_types::upload_plan::ConsumerInputs::stock(),
            build_script: stow_types::upload_plan::BuildScriptInputs::default(),
            allowed_supersets: std::collections::BTreeSet::new(),
            non_additive_features: BTreeSet::new().into(),
        };

        let found = find_semantic_artifact(&rows, &request, None, None)
            .expect("lookup")
            .expect("exact version candidate");
        assert_eq!(found.version.as_semver(), &Version::parse("1.4.3").unwrap());

        let mut older_pin = request;
        older_pin.crate_name = "wasm-bindgen-shared".to_owned();
        older_pin.version = "0.2.120".to_owned();
        assert!(
            find_semantic_artifact(&rows, &older_pin, None, None)
                .expect("lookup")
                .is_none(),
            "newer patch release 0.2.130 must never serve a 0.2.120 invocation"
        );
    }

    #[test]
    fn semantic_lookup_admits_only_graph_validated_superset_candidates() {
        let rows = vec![
            row(
                "once_cell",
                "1.21.4",
                "1111111111111111",
                &["alloc", "default", "race", "std"],
                &[],
            ),
            row(
                "once_cell",
                "1.21.4",
                "2222222222222222",
                &["alloc", "race", "std"],
                &[],
            ),
        ];
        let request = SemanticFetchRequest {
            crate_name: "once_cell".to_owned(),
            version: "1.21.4".to_owned(),
            features_json: "[\"alloc\",\"race\"]".to_owned(),
            dependency_c_metadata_json: "[]".to_owned(),
            target: TARGET.to_owned(),
            rustc_version: RUSTC.to_owned(),
            profile: rows[0].profile.clone(),
            emit: vec!["link".to_owned()],
            kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Rlib],
            consumer: stow_types::upload_plan::ConsumerInputs::stock(),
            build_script: stow_types::upload_plan::BuildScriptInputs::default(),
            allowed_supersets: std::collections::BTreeSet::new(),
            non_additive_features: BTreeSet::new().into(),
        };

        assert!(
            find_semantic_artifact(&rows, &request, None, None)
                .expect("unseeded lookup")
                .is_none(),
            "unseeded semantic lookup must not pick an unvalidated feature superset"
        );

        let allowed =
            BTreeSet::from(["1111111111111111".to_owned(), "2222222222222222".to_owned()]);
        let found = find_semantic_artifact(&rows, &request, Some(&allowed), None)
            .expect("seeded lookup")
            .expect("smallest validated superset");
        assert_eq!(found.c_metadata.as_str(), "2222222222222222");

        // stow#1668: non-additive features (`dlopen`) must not serve `[]`
        // either during graph reachability or during semantic lookup.
        let fontconfig_rows = vec![row(
            "yeslogic-fontconfig-sys",
            "6.0.1",
            "3333333333333333",
            &["dlopen"],
            &[],
        )];
        let fc_key = key("yeslogic-fontconfig-sys", "6.0.1");
        let fc_pairs = BTreeSet::from([(fc_key.clone(), "[]".to_owned())]);
        let fc_reachable = super::resolve_reachable_cached_rows_with_non_additive(
            &leaf_requests(&fc_pairs),
            &fontconfig_rows,
            &[],
            &BTreeMap::from([(fc_key, BTreeSet::from(["dlopen".to_owned()]).into())]),
        )
        .expect("reachability");
        assert!(
            fc_reachable.candidates.is_empty(),
            "yeslogic-fontconfig-sys [\"dlopen\"] must not serve []"
        );
    }

    #[test]
    fn a_version_alone_cannot_prove_that_a_library_contains_paths() {
        let mut old = row(
            "cranelift-assembler-x64",
            "0.117.0",
            "aaaaaaaaaaaaaaaa",
            &[],
            &[],
        );
        assert!(row_servable_on_host(&old, None));
        old.artifact_kind = stow_types::artifact::ArtifactKind::BuildScript;
        assert!(row_servable_on_host(&old, None));
        let current = row(
            "cranelift-assembler-x64",
            "0.120.0",
            "bbbbbbbbbbbbbbbb",
            &[],
            &[],
        );
        assert!(row_servable_on_host(&current, None));
    }

    /// A row whose floor the host glibc cannot reach is not servable:
    /// the exact lookup still finds it (resolution decides, before any
    /// download), `row_servable_on_host` says no, and the semantic
    /// lookup filters it out of candidacy — while a servable older row
    /// is still allowed to win over it.
    #[test]
    fn glibc_floor_refuses_unservable_rows() {
        let mut unservable = row("serde", "1.4.9", "aaaaaaaaaaaaaaaa", &["default"], &[]);
        unservable.min_glibc = Some(GlibcVersion {
            major: 2,
            minor: 39,
            patch: 0,
        });
        let mut servable = row("serde", "1.4.3", "bbbbbbbbbbbbbbbb", &["default"], &[]);
        servable.min_glibc = Some(GlibcVersion {
            major: 2,
            minor: 28,
            patch: 0,
        });
        let rows = vec![unservable, servable];
        let host = Some(GlibcVersion {
            major: 2,
            minor: 35,
            patch: 0,
        });

        assert!(!row_servable_on_host(&rows[0], host));
        assert!(row_servable_on_host(&rows[1], host));
        // `None` on either side is always servable: no floor, or a host
        // the field does not apply to.
        assert!(row_servable_on_host(&rows[0], None));
        let mut floorless = row("serde", "1.4.3", "cccccccccccccccc", &["default"], &[]);
        floorless.min_glibc = None;
        assert!(row_servable_on_host(&floorless, host));

        // The exact lookup is a raw index view — the caller applies
        // `row_servable_on_host`, the function itself does not gate.
        let exact = find_exact_artifact(&rows, "aaaaaaaaaaaaaaaa").expect("row");
        assert!(!row_servable_on_host(exact, host));

        // The semantic lookup ranks among servable candidates only: the
        // newest 1.4.9 is refused on this host, so 1.4.3 wins.
        let request = SemanticFetchRequest {
            crate_name: "serde".to_owned(),
            version: "1.4.3".to_owned(),
            features_json: "[\"default\"]".to_owned(),
            dependency_c_metadata_json: "[]".to_owned(),
            target: TARGET.to_owned(),
            rustc_version: RUSTC.to_owned(),
            profile: rows[0].profile.clone(),
            emit: vec!["link".to_owned()],
            kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Rlib],
            consumer: stow_types::upload_plan::ConsumerInputs::stock(),
            build_script: stow_types::upload_plan::BuildScriptInputs::default(),
            allowed_supersets: std::collections::BTreeSet::new(),
            non_additive_features: BTreeSet::new().into(),
        };
        let found = find_semantic_artifact(&rows, &request, None, host)
            .expect("lookup")
            .expect("a servable candidate remains");
        assert_eq!(found.version.as_semver(), &Version::parse("1.4.3").unwrap());

        // With every candidate unservable the lookup yields None; the
        // serve path then counts a refusal rather than a miss.
        let strict_host = Some(GlibcVersion {
            major: 2,
            minor: 20,
            patch: 0,
        });
        assert!(
            find_semantic_artifact(&rows, &request, None, strict_host)
                .expect("lookup")
                .is_none()
        );
        assert!(rows.iter().any(|row| {
            semantic_identity_match(row, &request, None) && !row_servable_on_host(row, strict_host)
        }));
    }

    /// Graph analysis: an unservable row still counts toward coverage —
    /// rebuilding cannot lower its floor — but it never joins the
    /// prefetch set, because serving it would download a bundle rustc
    /// cannot load.
    #[test]
    fn analyze_keeps_unservable_rows_covered_but_out_of_prefetch() {
        let dep_a = key("dep-a", "1.0.0");
        let dep_b = key("dep-b", "1.0.0");
        let mut unservable_dep = row("dep-b", "1.0.0", "bbbbbbbbbbbbbbbb", &[], &[]);
        unservable_dep.min_glibc = Some(GlibcVersion {
            major: 2,
            minor: 39,
            patch: 0,
        });
        let rows = vec![
            row(
                "dep-a",
                "1.0.0",
                "aaaaaaaaaaaaaaaa",
                &[],
                &[("dep-b", "bbbbbbbbbbbbbbbb")],
            ),
            unservable_dep,
        ];
        let entries = vec![DirectUnit {
            host_side: false,
            crate_name: dep_a.crate_name.clone(),
            version: dep_a.version.clone(),
            features: Vec::new(),
        }];
        let expanded_entries = vec![
            ResolvedDependencyGraphEntry {
                crate_name: dep_a.crate_name.clone(),
                version: dep_a.version,
                features: Vec::new(),
                host_side: false,
                dependencies: vec![ResolvedDependencyGraphDependency {
                    crate_name: dep_b.crate_name.clone(),
                    version: dep_b.version.clone(),
                    host_side: false,
                    profile: stow_types::node_profile::NodeProfile::Dev,
                }],
                dependency_subgraph: stow_types::api::TaskSubgraph::default(),
                explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
                profile: stow_types::node_profile::NodeProfile::Dev,
            },
            ResolvedDependencyGraphEntry {
                crate_name: dep_b.crate_name.clone(),
                version: dep_b.version,
                features: Vec::new(),
                host_side: false,
                dependencies: Vec::new(),
                dependency_subgraph: stow_types::api::TaskSubgraph::default(),
                explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
                profile: stow_types::node_profile::NodeProfile::Dev,
            },
        ];
        let host = Some(GlibcVersion {
            major: 2,
            minor: 35,
            patch: 0,
        });

        let analysis =
            analyze_dependency_graph(&rows, &entries, &expanded_entries, TARGET, RUSTC, host, &[])
                .expect("analyze");

        // Both nodes stay covered — dep-b's row exists, it simply cannot
        // be served here — so nothing turns into an enqueue miss.
        assert_eq!(analysis.expanded_cached, 2);
        assert_eq!(analysis.expanded_total, 2);
        // Prefetch skips the refused dep and anything whose closure
        // needed it: dep-b is never fetched, and dep-a — which cannot be
        // injected without its dep chain — goes unfetched too.
        assert_eq!(analysis.verified_units, 0);
        assert!(analysis.prefetch_artifacts.is_empty());
    }

    /// stow#790: two contexts of one `(package, features)` where only one
    /// is published. `dep-a` sits over `dep-child` — a non-leaf context —
    /// while the slice carries `dep-a`'s tuple published under another
    /// context's digest (reachable, chain closed). The wrong-context
    /// publication must count neither as coverage nor as a prefetch
    /// candidate; the same-context one must do both.
    #[test]
    fn coverage_requires_the_nodes_own_dependency_context() {
        let dep_a = key("dep-a", "1.0.0");
        let dep_b = key("dep-b", "1.0.0");
        let leaf_entry = |package: &PackageKey| ResolvedDependencyGraphEntry {
            crate_name: package.crate_name.clone(),
            version: package.version.clone(),
            features: Vec::new(),
            host_side: false,
            dependencies: Vec::new(),
            dependency_subgraph: stow_types::api::TaskSubgraph::default(),
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
            profile: stow_types::node_profile::NodeProfile::Dev,
        };
        let dep_subgraph = stow_types::api::TaskSubgraph {
            root_deps: vec![0],
            nodes: vec![stow_types::api::SubgraphNode {
                crate_name: dep_b.crate_name.clone(),
                version: CrateVersion::new(dep_b.version.clone()),
                features_json: FeaturesJson::canonicalize(Vec::new()).expect("features"),
                host_side: false,
                keys_apart: false,
                deps: Vec::new(),
                profile: stow_types::node_profile::NodeProfile::Dev,
            }],
        };
        let entries = vec![DirectUnit {
            host_side: false,
            crate_name: dep_a.crate_name.clone(),
            version: dep_a.version.clone(),
            features: Vec::new(),
        }];
        let mut dep_a_entry = leaf_entry(&dep_a);
        dep_a_entry.dependencies = vec![ResolvedDependencyGraphDependency {
            crate_name: dep_b.crate_name.clone(),
            version: dep_b.version.clone(),
            host_side: false,
            profile: stow_types::node_profile::NodeProfile::Dev,
        }];
        dep_a_entry.dependency_subgraph = dep_subgraph.clone();
        let expanded_entries = vec![dep_a_entry, leaf_entry(&dep_b)];
        // dep-a's own child task ids — the preimage the published row
        // carries under this dependency context (stow#919).
        let dep_task_ids = dep_subgraph
            .resolve(
                &stow_types::task_graph::TaskNodeIdentity {
                    crate_name: dep_a.crate_name.clone(),
                    version: CrateVersion::new(dep_a.version),
                    features_json: FeaturesJson::canonicalize(Vec::new()).expect("features"),
                    target: stow_types::identity::TargetTriple::parse(TARGET).expect("target"),
                    rustc_version: stow_types::identity::WireRustcVersion::parse(RUSTC)
                        .expect("rustc"),
                    host_side: false,
                    profile: stow_types::node_profile::NodeProfile::Dev,
                },
                stow_types::public_cache::ExplicitSpelling::KeysAsNative,
            )
            .expect("subgraph resolves")
            .dependency_task_ids(0)
            .expect("root children");

        let mut dep_a_row = row(
            "dep-a",
            "1.0.0",
            "aaaaaaaaaaaaaaaa",
            &[],
            &[("dep-b", "bbbbbbbbbbbbbbbb")],
        );
        dep_a_row.dependency_task_ids = vec!["foreign-dep-1.0.0-x".to_owned()];
        let rows = vec![
            dep_a_row.clone(),
            row("dep-b", "1.0.0", "bbbbbbbbbbbbbbbb", &[], &[]),
        ];

        let analysis =
            analyze_dependency_graph(&rows, &entries, &expanded_entries, TARGET, RUSTC, None, &[])
                .expect("analyze");
        assert_eq!(analysis.expanded_total, 2);
        assert_eq!(analysis.entries[0].current_artifact_count, 0);
        assert_eq!(
            analysis.expanded_cached, 1,
            "a tuple published under another dependency context covers nothing"
        );
        assert!(
            analysis.prefetch_artifacts.is_empty(),
            "the wrong-context row never joins the prefetch set"
        );

        dep_a_row.dependency_task_ids = dep_task_ids;
        let rows = vec![
            dep_a_row,
            row("dep-b", "1.0.0", "bbbbbbbbbbbbbbbb", &[], &[]),
        ];
        let analysis =
            analyze_dependency_graph(&rows, &entries, &expanded_entries, TARGET, RUSTC, None, &[])
                .expect("analyze");
        assert_eq!(
            analysis.expanded_cached, 2,
            "the same-context publication covers the node"
        );
        assert!(
            analysis
                .prefetch_artifacts
                .iter()
                .any(|artifact| artifact.c_metadata.as_str() == "aaaaaaaaaaaaaaaa"),
            "the own-context root row is prefetched"
        );
    }

    #[test]
    fn parse_getconf_glibc_version_reads_glibc_and_rejects_musl() {
        use super::parse_getconf_glibc_version;

        assert_eq!(
            parse_getconf_glibc_version("glibc 2.28\n"),
            Some(GlibcVersion {
                major: 2,
                minor: 28,
                patch: 0,
            })
        );
        assert_eq!(
            parse_getconf_glibc_version("glibc 2.39\n"),
            Some(GlibcVersion {
                major: 2,
                minor: 39,
                patch: 0,
            })
        );
        assert_eq!(
            parse_getconf_glibc_version("glibc 2.2.5\n"),
            Some(GlibcVersion {
                major: 2,
                minor: 2,
                patch: 5,
            })
        );
        assert_eq!(parse_getconf_glibc_version("musl 1.2.5\n"), None);
        assert_eq!(parse_getconf_glibc_version(""), None);
    }
}
