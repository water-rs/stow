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
use stow_types::api::{DependencyGraphEntry, ResolvedDependencyGraphEntry, runner_family};
use stow_types::feature_sets::{ClosureAgreement, ClosureHeld, ClosureKey, closure_members};
use stow_types::glibc::GlibcVersion;
use stow_types::identity::{
    CMetadata, CrateName, CrateVersion, DependencyIdentity, FeaturesJson, TargetTriple,
    WireRustcVersion,
};
use stow_types::index::ArtifactIndexRow;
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

/// Per-entry analysis row — the local equivalent of the edge's
/// `DependencyGraphAnalysisEntry`.
#[derive(Debug, Clone)]
pub struct AnalysisEntry {
    /// The requested dependency this row describes.
    pub dependency: DependencyGraphEntry,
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
    /// Per-entry analysis rows, one per requested [`DependencyGraphEntry`].
    pub entries: Vec<AnalysisEntry>,
    /// Packages in the transitive expansion that have full cache coverage.
    pub expanded_cached: usize,
    /// Total packages the transitive expansion resolved.
    pub expanded_total: usize,
    /// Exact artifacts the driver should fetch to satisfy the graph.
    pub prefetch_artifacts: Vec<PrefetchArtifactRow>,
    /// Semantic keys the build serves inexactly — covered only
    /// through a superset candidate (stow#882). Each is a node whose
    /// exact chain the inexact report asks the scheduler to build.
    pub inexact_keys: BTreeSet<(PackageKey, String)>,
}

/// A library must be reusable even on hosts with no glibc requirement.
#[must_use]
pub fn row_servable_on_host(
    row: &ArtifactIndexRow,
    target: &str,
    host_glibc: Option<GlibcVersion>,
) -> bool {
    row_refusal(row, target, host_glibc).is_none()
}

pub fn row_refusal(
    row: &ArtifactIndexRow,
    target: &str,
    host_glibc: Option<GlibcVersion>,
) -> Option<&'static str> {
    if row.artifact_kind != stow_types::artifact::ArtifactKind::BuildScript
        && let Some(reason) = stow_types::rustc::library_cache_exclusion(
            row.crate_name.as_str(),
            row.version.as_semver(),
            row.features_json.features(),
            target,
        )
    {
        return Some(reason);
    }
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
    entries: &[DependencyGraphEntry],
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
        &BTreeMap::new(),
        &BTreeSet::new(),
    )
}

/// [`analyze_dependency_graph`] excluding per-package `non_additive` features
/// from superset selection (stow#1668).
#[allow(clippy::too_many_arguments)]
pub fn analyze_dependency_graph_with_non_additive(
    rows: &[ArtifactIndexRow],
    entries: &[DependencyGraphEntry],
    expanded_entries: &[ResolvedDependencyGraphEntry],
    target: &str,
    rustc_version: &str,
    host_glibc: Option<GlibcVersion>,
    local_programs: &[stow_types::records::LocalProcMacro],
    non_additive: &BTreeMap<(CrateName, Version), BTreeSet<String>>,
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

    // The analysis entries' feature key is cargo's recorded feature
    // set — the same identity the expanded entries carry — while
    // coverage and enqueue identity come from the expanded graph.
    let mut crate_names = HashSet::<&str>::with_capacity(entries.len());
    let mut exact_entries = Vec::<ExactDependencyEntry>::with_capacity(entries.len());
    for entry in entries {
        let resolved = normalize_feature_set(entry.features.clone())?;
        crate_names.insert(entry.crate_name.as_str());
        exact_entries.push(ExactDependencyEntry {
            dependency: entry.clone(),
            features_json: serialize_feature_set(&resolved)?,
        });
    }

    // Index only rows belonging to crates in this project's direct or
    // expanded graph once, eliminating repeated O(N) scans across catalog
    // construction and superset candidate selection (stow#705).
    let mut needed_crates = crate_names.clone();
    for key in exact_graph.feature_json_by_key.keys() {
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
    let (semantic_catalog, exact_artifacts) = build_catalogs(&catalog_rows, &mut canonical_cache)?;
    let response_entries = exact_entries
        .iter()
        .map(|entry| {
            let semantic_key = semantic_key(
                entry.dependency.crate_name.as_str(),
                &entry.dependency.version,
                &entry.features_json,
            );
            let current_artifact_count = semantic_catalog
                .artifact_counts
                .get(&semantic_key)
                .copied()
                .unwrap_or(0);
            let current_artifacts = exact_artifacts
                .get(&semantic_key)
                .cloned()
                .unwrap_or_default();
            let recommended = best_upgrade_for(entry, &semantic_catalog);
            AnalysisEntry {
                dependency: entry.dependency.clone(),
                current_artifact_count,
                current_artifacts,
                recommended,
            }
        })
        .collect::<Vec<_>>();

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
        |row| row_servable_on_host(row, target, host_glibc),
        local_programs,
        &non_additive_by_key,
    )?;

    Ok(GraphAnalysis {
        local_units: exact_graph.local_units,
        entries: response_entries,
        expanded_cached: plan.expanded_cached,
        expanded_total: plan.expanded_total,
        prefetch_artifacts: plan.prefetch_artifacts,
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
    non_additive: &BTreeMap<PackageKey, BTreeSet<String>>,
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
    let expanded_total = exact_graph.feature_json_by_key.len();
    let expanded_cached = exact_graph
        .feature_json_by_key
        .iter()
        .filter(|(node_key, features_json)| {
            cached
                .semantic_keys
                .contains(&((*node_key).clone(), (*features_json).clone()))
        })
        .count();

    Ok(ExpandedSchedulerPlan {
        expanded_cached,
        expanded_total,
        prefetch_artifacts: cached.prefetch_artifacts,
        inexact_keys: cached.inexact_keys,
    })
}

struct ExpandedSchedulerPlan {
    expanded_cached: usize,
    expanded_total: usize,
    prefetch_artifacts: Vec<PrefetchArtifactRow>,
    inexact_keys: BTreeSet<(PackageKey, String)>,
}

struct ExactExpandedGraph {
    local_units: crate::unit_node::LocalUnits,
    feature_json_by_key: BTreeMap<PackageKey, String>,
    root_keys: BTreeSet<PackageKey>,
    /// Each node's own Merkle dependency digest, resolved out of the
    /// entry's carried subgraph — the context an artifact must have
    /// been published under to cover the node (stow#790). Empty on a
    /// consumer target with no runner family: no CI slice can serve
    /// such a build anyway, so coverage stays vacuous rather than
    /// failing on the family's missing host triple.
    dependency_identity_by_key: BTreeMap<PackageKey, DependencyIdentity>,
}

fn graph_with_evidence(
    entries: &[DependencyGraphEntry],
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

fn exact_graph_from_request(
    roots: &[DependencyGraphEntry],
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

    let mut feature_json_by_key = BTreeMap::<PackageKey, String>::new();
    let mut dependency_keys_by_key = BTreeMap::<PackageKey, BTreeSet<PackageKey>>::new();
    let host_triple = runner_family(target).map(stow_types::api::RunnerFamily::host_triple);
    let rustc_version_typed = WireRustcVersion::parse(rustc_version)
        .map_err(|error| stow_types::stow_error!("parse rustc version {rustc_version}: {error}"))?;

    for entry in expanded_entries {
        let key = PackageKey {
            crate_name: entry.crate_name.clone(),
            version: entry.version.clone(),
        };
        let features = normalize_feature_set(entry.features.clone())?;
        let features_json = serialize_feature_set(&features)?;
        let dependency_keys = entry
            .dependencies
            .iter()
            .map(|dependency| PackageKey {
                crate_name: dependency.crate_name.clone(),
                version: dependency.version.clone(),
            })
            .collect::<BTreeSet<_>>();
        // A package the build needs on both sides posts one entry per
        // side; the local analysis keys on (name, version) alone — a
        // host unit's artifact lives in the host slice, which this
        // catalog never consulted either way — so the entries merge
        // into one node whose dependency edges are the union.
        if feature_json_by_key.contains_key(&key) {
            dependency_keys_by_key
                .get_mut(&key)
                .expect("feature and dependency maps are built together")
                .extend(dependency_keys);
        } else {
            feature_json_by_key.insert(key.clone(), features_json);
            dependency_keys_by_key.insert(key.clone(), dependency_keys);
        }
    }

    // Every node's own Merkle dependency digest resolves in one shared
    // bottom-up pass over the carried subgraphs' union — a node's
    // digest derives from its own identity and its dependencies'
    // digests, so each distinct node is computed once (stow#790). The
    // merged node's coverage probe is its target-side context — the
    // only side this slice can serve — so a target-side entry's digest
    // wins over a host-side one; a host-only node keeps its host
    // context, which no consumer-slice row can match anyway. Digests
    // are derived only when the target maps to a runner family: a
    // non-CI target has no slice that could serve the build, so
    // coverage stays vacuous rather than failing on the family's
    // missing host triple.
    let mut local_units = BTreeSet::new();
    let dependency_identity_by_key = expanded_dependency_identities(
        expanded_entries,
        target,
        host_triple,
        &rustc_version_typed,
        local_tasks,
        &mut local_units,
    )?;

    for (package_key, dependency_keys) in &dependency_keys_by_key {
        for dependency_key in dependency_keys {
            if feature_json_by_key.contains_key(dependency_key) {
                continue;
            }
            return Err(stow_types::stow_error!(
                "expanded dependency graph is missing {} {} required by {} {}",
                dependency_key.crate_name,
                dependency_key.version,
                package_key.crate_name,
                package_key.version
            ));
        }
    }

    let root_keys = roots
        .iter()
        .map(|root| PackageKey {
            crate_name: root.crate_name.clone(),
            version: root.version.clone(),
        })
        .collect::<BTreeSet<_>>();
    for root_key in &root_keys {
        if feature_json_by_key.contains_key(root_key) {
            continue;
        }
        return Err(stow_types::stow_error!(
            "expanded dependency graph is missing root {} {}",
            root_key.crate_name,
            root_key.version
        ));
    }

    Ok(ExactExpandedGraph {
        local_units,
        feature_json_by_key,
        root_keys,
        dependency_identity_by_key,
    })
}

/// Every entry's own Merkle dependency digest, derived in one shared
/// bottom-up pass over the carried subgraphs — a node's digest derives
/// from its own identity and its dependencies' digests, so each
/// distinct node is computed once (stow#790). The merged node's
/// coverage probe is its target-side context — the only side this
/// slice can serve — so a target-side entry's digest wins over a
/// host-side one; a host-only node keeps its host context, which no
/// consumer-slice row can match anyway. Empty when `target` maps to no
/// runner family: a non-CI target has no slice that could serve the
/// build, so coverage stays vacuous rather than failing on the
/// family's missing host triple.
fn expanded_dependency_identities(
    expanded_entries: &[ResolvedDependencyGraphEntry],
    target: &str,
    host_triple: Option<&str>,
    rustc_version_typed: &WireRustcVersion,
    local_tasks: &BTreeSet<&str>,
    local_units: &mut crate::unit_node::LocalUnits,
) -> stow_types::error::Result<BTreeMap<PackageKey, DependencyIdentity>> {
    let mut dependency_identity_by_key = BTreeMap::<PackageKey, DependencyIdentity>::new();
    let Some(host_triple) = host_triple else {
        return Ok(dependency_identity_by_key);
    };
    let identities = expanded_entries
        .iter()
        .map(|entry| {
            Ok(TaskNodeIdentity {
                crate_name: entry.crate_name.clone(),
                version: CrateVersion::new(entry.version.clone()),
                features_json: FeaturesJson::from_sorted(
                    normalize_feature_set(entry.features.clone())?
                        .into_iter()
                        .collect(),
                )?,
                target: TargetTriple::parse(if entry.host_side { host_triple } else { target })?,
                rustc_version: rustc_version_typed.clone(),
                host_side: entry.host_side,
                profile: entry.profile,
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
    let graph = shared_task_graph(&digest_entries)
        .map_err(|error| stow_types::stow_error!("dependency subgraphs do not resolve: {error}"))?;
    for i in graph.local_roots(local_tasks) {
        let entry = &expanded_entries[i];
        local_units.insert((
            PackageKey {
                crate_name: entry.crate_name.clone(),
                version: entry.version.clone(),
            },
            entry.host_side,
        ));
    }
    for (entry, digest) in expanded_entries.iter().zip(graph.root_digests()?) {
        let key = PackageKey {
            crate_name: entry.crate_name.clone(),
            version: entry.version.clone(),
        };
        if !entry.host_side || !dependency_identity_by_key.contains_key(&key) {
            dependency_identity_by_key.insert(key, digest);
        }
    }
    Ok(dependency_identity_by_key)
}

struct CachedArtifacts {
    semantic_keys: BTreeSet<(PackageKey, String)>,
    /// Semantic keys whose only reachable coverage is a superset
    /// candidate (stow#882) — the nodes this build serves inexactly.
    inexact_keys: BTreeSet<(PackageKey, String)>,
    prefetch_artifacts: Vec<PrefetchArtifactRow>,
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
    non_additive: &BTreeMap<PackageKey, BTreeSet<String>>,
) -> stow_types::error::Result<CachedArtifacts> {
    let ExactExpandedGraph {
        feature_json_by_key,
        dependency_identity_by_key,
        root_keys,
        local_units,
    } = graph;
    let local_targets = local_units
        .iter()
        .filter_map(|(key, host)| (!host).then_some(key))
        .collect::<BTreeSet<_>>();
    let key_pairs = feature_json_by_key
        .iter()
        .filter(|(key, _)| !local_targets.contains(*key))
        .map(|(key, features_json)| (key.clone(), features_json.clone()))
        .collect::<BTreeSet<_>>();
    if key_pairs.is_empty() {
        return Ok(CachedArtifacts {
            semantic_keys: BTreeSet::new(),
            inexact_keys: BTreeSet::new(),
            prefetch_artifacts: Vec::new(),
        });
    }

    let row_refs: Vec<&'a ArtifactIndexRow> = rows.iter().collect();
    let reachable = resolve_reachable_cached_row_refs(
        &key_pairs,
        dependency_identity_by_key,
        &row_refs,
        Some(rows_by_crate),
        canonical_cache,
        local_programs,
        non_additive,
    )?;
    let mut semantic_keys = reachable
        .candidates
        .iter()
        .map(|candidate| candidate.semantic_key.clone())
        .collect::<BTreeSet<_>>();
    for program in local_programs {
        let key = PackageKey {
            crate_name: program.node.crate_name.clone(),
            version: program.node.version.as_semver().clone(),
        };
        let semantic = (key.clone(), program.node.features_json.raw());
        if key_pairs.contains(&semantic)
            && dependency_identity_by_key.get(&key) == Some(&program.dependency_identity()?)
            && reachable
                .chain_by_c_metadata
                .contains_key(program.c_metadata.as_str())
        {
            semantic_keys.insert(semantic);
        }
    }
    // stow#882: a key covered only through a `superset` candidate is a
    // node served inexactly — its exact chain is the chain the inexact
    // report asks the scheduler to build.
    let inexact_keys = reachable
        .candidates
        .iter()
        .filter(|candidate| candidate.superset)
        .map(|candidate| candidate.semantic_key.clone())
        .collect::<BTreeSet<_>>();
    // Coverage counts the catalog as it stands: a row this host's glibc
    // cannot load is still covered — rebuilding it would mint the same
    // floor, so it must not become an enqueue miss. Prefetch, though, is
    // real download: rerun the same reachability over only the rows this
    // host can `dlopen` when any row is excluded by `host_glibc`, so an
    // unservable candidate or chain member never joins the fetch set.
    let all_rows_servable = rows.iter().all(&servable);
    let prefetch_artifacts = if all_rows_servable {
        let selected_prefetch_rows =
            select_prefetch_candidates(feature_json_by_key, root_keys, &reachable)?;
        reachable.closure_artifacts(&selected_prefetch_rows)
    } else {
        let servable_rows: Vec<&ArtifactIndexRow> =
            rows.iter().filter(|row| servable(row)).collect();
        let servable_reachable = resolve_reachable_cached_row_refs(
            &key_pairs,
            dependency_identity_by_key,
            &servable_rows,
            None,
            canonical_cache,
            local_programs,
            non_additive,
        )?;
        let selected_prefetch_rows =
            select_prefetch_candidates(feature_json_by_key, root_keys, &servable_reachable)?;
        // Prefetch the full closure of every selected candidate: the CLI's
        // injection walk loads chain dependencies locally and pays a
        // per-artifact network round trip for each one not prefetched.
        servable_reachable.closure_artifacts(&selected_prefetch_rows)
    };
    Ok(CachedArtifacts {
        semantic_keys,
        inexact_keys,
        prefetch_artifacts,
    })
}

#[cfg(test)]
fn resolve_reachable_cached_rows<'a>(
    key_pairs: &BTreeSet<(PackageKey, String)>,
    dependency_identity_by_key: &BTreeMap<PackageKey, DependencyIdentity>,
    rows: &'a [ArtifactIndexRow],
    local_programs: &[stow_types::records::LocalProcMacro],
) -> stow_types::error::Result<ReachableRows<'a>> {
    resolve_reachable_cached_rows_with_non_additive(
        key_pairs,
        dependency_identity_by_key,
        rows,
        local_programs,
        &BTreeMap::new(),
    )
}

#[cfg(test)]
fn resolve_reachable_cached_rows_with_non_additive<'a>(
    key_pairs: &BTreeSet<(PackageKey, String)>,
    dependency_identity_by_key: &BTreeMap<PackageKey, DependencyIdentity>,
    rows: &'a [ArtifactIndexRow],
    local_programs: &[stow_types::records::LocalProcMacro],
    non_additive: &BTreeMap<PackageKey, BTreeSet<String>>,
) -> stow_types::error::Result<ReachableRows<'a>> {
    let row_refs: Vec<&'a ArtifactIndexRow> = rows.iter().collect();
    let mut canonical_cache = HashMap::new();
    resolve_reachable_cached_row_refs(
        key_pairs,
        dependency_identity_by_key,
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
    candidate_index: HashMap<(String, &'a str), usize>,
    candidate_by_c_metadata: HashMap<&'a str, Vec<usize>>,
    rows_by_c_metadata: HashMap<&'a str, Vec<&'a ArtifactIndexRow>>,
    local_programs: Vec<ChainRow<'a>>,
    local_programs_by_c_metadata: HashMap<String, Vec<usize>>,
    canonical_cache: HashMap<*const ArtifactIndexRow, bool>,
    c_metadata_state: HashMap<String, ReachState>,
    reachable_candidates: BTreeSet<usize>,
    reachable_chain_keys: HashSet<(String, &'a str)>,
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
        key_pairs: &BTreeSet<(PackageKey, String)>,
        dependency_identity_by_key: &BTreeMap<PackageKey, DependencyIdentity>,
        rows: &[&'a ArtifactIndexRow],
        canonical_cache: &mut HashMap<*const ArtifactIndexRow, bool>,
        local_programs: &[stow_types::records::LocalProcMacro],
    ) -> stow_types::error::Result<Self> {
        // Fast lookup of requested (crate_name, version) pairs so non-project rows
        // never allocate `PackageKey` or `DepChainIdentity` during partitioning.
        let requested_packages: HashSet<(&str, &Version)> = key_pairs
            .iter()
            .map(|(pkg, _)| (pkg.crate_name.as_str(), &pkg.version))
            .collect();

        let mut candidates = Vec::<ReachableCandidateRow<'a>>::new();
        let mut candidate_index = HashMap::<(String, &'a str), usize>::new();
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
            let semantic_key = (package_key, row.features_json.raw());
            let context_matches = if key_pairs.contains(&semantic_key) {
                let digest = row.dependency_identity()?;
                dependency_identity_by_key
                    .get(&semantic_key.0)
                    .is_some_and(|expected| *expected == digest)
            } else {
                false
            };
            if !context_matches {
                continue;
            }
            let dependency_identities = dep_identities_for_row(row);
            let identity_key = (
                canonical_crate_name(row.crate_name.as_str()),
                row.c_metadata.as_str(),
            );
            if let Some(existing_index) = candidate_index.get(&identity_key).copied() {
                if !deduplicate_cached_candidate(
                    &candidates[existing_index],
                    &semantic_key,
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
                semantic_key,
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
        key_pairs: &BTreeSet<(PackageKey, String)>,
        local_programs: &[stow_types::records::LocalProcMacro],
    ) -> stow_types::error::Result<()> {
        for idx in 0..self.candidates.len() {
            self.candidate_reachable(idx)?;
        }
        // Local proc macros matching `key_pairs` are probed via `chain_by_c_metadata`
        // in `cached_artifacts` even when no candidate references them directly.
        for (idx, program) in local_programs.iter().enumerate() {
            let key = PackageKey {
                crate_name: program.node.crate_name.clone(),
                version: program.node.version.as_semver().clone(),
            };
            let semantic = (key, program.node.features_json.raw());
            if key_pairs.contains(&semantic) {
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
    key_pairs: &BTreeSet<(PackageKey, String)>,
    dependency_identity_by_key: &BTreeMap<PackageKey, DependencyIdentity>,
    rows: &[&'a ArtifactIndexRow],
    rows_by_crate: Option<&HashMap<&'a str, Vec<&'a ArtifactIndexRow>>>,
    canonical_cache: &mut HashMap<*const ArtifactIndexRow, bool>,
    local_programs: &[stow_types::records::LocalProcMacro],
    non_additive: &BTreeMap<PackageKey, BTreeSet<String>>,
) -> stow_types::error::Result<ReachableRows<'a>> {
    let mut solver = ReachabilityIndex::build(
        key_pairs,
        dependency_identity_by_key,
        rows,
        canonical_cache,
        local_programs,
    )?;
    solver.run_initial_reachability(key_pairs, local_programs)?;

    // stow#881: a node whose exact chain is not published may still be
    // served — by the smallest published set containing its requested
    // one, when that set's whole chain is published. Skip the superset pass
    // outright when every requested node is already covered by exact rows.
    let covered = solver
        .reachable_candidates
        .iter()
        .map(|&index| solver.candidates[index].semantic_key.clone())
        .collect::<BTreeSet<_>>();
    if covered.len() < key_pairs.len() {
        let before = solver.candidates.len();
        add_superset_candidates(
            &mut solver.candidates,
            key_pairs,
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
    semantic_key: &SemanticKey,
    row: &ArtifactIndexRow,
    dependency_identities: &[DepChainIdentity],
) -> bool {
    if existing.semantic_key != *semantic_key
        || existing.dependency_identities != dependency_identities
    {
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
    uncovered_packages: &HashSet<(&str, &Version)>,
    rows: &[&'a ArtifactIndexRow],
    rows_by_crate: Option<&HashMap<&'a str, Vec<&'a ArtifactIndexRow>>>,
    canonical_cache: &mut HashMap<*const ArtifactIndexRow, bool>,
) -> stow_types::error::Result<HashMap<(&'a str, &'a Version), Vec<&'a ArtifactIndexRow>>> {
    let mut published = HashMap::<(&'a str, &'a Version), Vec<&'a ArtifactIndexRow>>::new();
    let mut consider_row = |row: &'a ArtifactIndexRow| -> stow_types::error::Result<()> {
        if row.unit_shape.side != UnitSide::Target
            || !uncovered_packages.contains(&(row.crate_name.as_str(), row.version.as_semver()))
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
            uncovered_packages.iter().map(|(name, _)| *name).collect();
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
    key_pairs: &BTreeSet<(PackageKey, String)>,
    covered: &BTreeSet<SemanticKey>,
    rows: &[&'a ArtifactIndexRow],
    rows_by_crate: Option<&HashMap<&'a str, Vec<&'a ArtifactIndexRow>>>,
    rows_by_c_metadata: &HashMap<&'a str, Vec<&'a ArtifactIndexRow>>,
    canonical_cache: &mut HashMap<*const ArtifactIndexRow, bool>,
    non_additive: &BTreeMap<PackageKey, BTreeSet<String>>,
) -> stow_types::error::Result<()> {
    let uncovered_packages: HashSet<(&str, &Version)> = key_pairs
        .iter()
        .filter(|pair| !covered.contains(*pair))
        .map(|(pkg, _)| (pkg.crate_name.as_str(), &pkg.version))
        .collect();
    if uncovered_packages.is_empty() {
        return Ok(());
    }

    let published = collect_uncovered_published_rows(
        &uncovered_packages,
        rows,
        rows_by_crate,
        canonical_cache,
    )?;

    // What the build asks of each package and each compatibility range,
    // and what the chains accepted so far hold (stow#1470, stow#1487).
    // Pre-parse each requested feature list once and reuse it below (stow#705).
    let parsed_requested = requested_features(key_pairs);
    let requested_by_key: HashMap<(&PackageKey, &str), &[String]> = parsed_requested
        .iter()
        .map(|(key, raw, features)| ((*key, *raw), features.as_slice()))
        .collect();
    let requested_sets = requested_agreement(&parsed_requested);
    let mut pinned = ClosureAgreement::default();
    let mut added = BTreeSet::<(String, SemanticKey)>::new();
    for key_pair in key_pairs {
        if covered.contains(key_pair) {
            continue;
        }
        let Some(pkg_rows) = published.get(&(key_pair.0.crate_name.as_str(), &key_pair.0.version))
        else {
            continue;
        };
        let Some(&requested) = requested_by_key.get(&(&key_pair.0, key_pair.1.as_str())) else {
            continue;
        };
        let empty = BTreeSet::new();
        let forbidden = non_additive.get(&key_pair.0).unwrap_or(&empty);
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
            if added.insert((row.c_metadata.as_str().to_owned(), key_pair.clone())) {
                pinned.hold(chain.iter().map(|(key, held)| (key, held)));
                candidates.push(ReachableCandidateRow {
                    semantic_key: key_pair.clone(),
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
type PackageClosureHeld<'a> = ClosureHeld<&'a Version, &'a [String]>;

/// Each requested package with its raw JSON and decoded feature set.
fn requested_features(
    key_pairs: &BTreeSet<(PackageKey, String)>,
) -> Vec<(&PackageKey, &str, Vec<String>)> {
    key_pairs
        .iter()
        .filter_map(|(key, features_json)| {
            serde_json::from_str::<Vec<String>>(features_json)
                .ok()
                .map(|features| (key, features_json.as_str(), features))
        })
        .collect()
}

/// What the build asks of each package and each compatibility range.
fn requested_agreement<'a>(
    requested: &'a [(&'a PackageKey, &'a str, Vec<String>)],
) -> ClosureAgreement<PackageClosureKey<'a>, PackageClosureHeld<'a>> {
    let mut agreement = ClosureAgreement::default();
    for (key, _, features) in requested {
        for (closure_key, held) in package_members(&key.crate_name, &key.version, features) {
            agreement.replace(closure_key, held);
        }
    }
    agreement
}

/// The closure members of `(crate_name, version)` with `features`: its version
/// under its crate's compatibility range and its feature set under the package.
fn package_members<'a>(
    crate_name: &'a CrateName,
    version: &'a Version,
    features: &'a [String],
) -> [(PackageClosureKey<'a>, PackageClosureHeld<'a>); 2] {
    closure_members(&crate_name, version, &version, (), false, features)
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
            row.features_json.features(),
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
    semantic_key: (PackageKey, String),
    row: &'a ArtifactIndexRow,
    dependency_identities: Vec<DepChainIdentity>,
    /// `true` when the row serves `semantic_key`'s node from a published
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

impl ReachableRows<'_> {
    /// Every artifact row in the transitive closure of the selected
    /// candidate indices — the exact set the driver must fetch to inject
    /// those candidates without per-artifact index lookups.
    fn closure_artifacts(&self, selected: &BTreeSet<usize>) -> Vec<PrefetchArtifactRow> {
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
        artifacts
            .into_values()
            .map(|row| PrefetchArtifactRow {
                crate_name: row.crate_name.clone(),
                c_metadata: row.c_metadata.clone(),
                bundle_digest: row.bundle_digest.clone(),
            })
            .collect()
    }
}

fn select_prefetch_candidates(
    feature_json_by_key: &BTreeMap<PackageKey, String>,
    root_keys: &BTreeSet<PackageKey>,
    reachable: &ReachableRows<'_>,
) -> stow_types::error::Result<BTreeSet<usize>> {
    let mut candidates_by_semantic_key = BTreeMap::<SemanticKey, Vec<usize>>::new();
    for (index, candidate) in reachable.candidates.iter().enumerate() {
        candidates_by_semantic_key
            .entry(candidate.semantic_key.clone())
            .or_default()
            .push(index);
    }
    for indices in candidates_by_semantic_key.values_mut() {
        indices.sort_by(|left, right| {
            reachable.candidates[*left]
                .row
                .c_metadata
                .as_str()
                .cmp(reachable.candidates[*right].row.c_metadata.as_str())
        });
    }

    // Roots are selected independently: every reachable candidate proves its
    // own closure by construction, and one uncoverable root must not zero
    // out the prefetch for everything else. Dependencies are pulled in by
    // chain identity via `ReachableRows::closure_artifacts`, so no cross-root
    // assignment consistency is required for correctness — the CLI validates
    // each injected artifact against its recorded identity chain anyway.
    let mut selected = BTreeSet::<usize>::new();
    for root_key in root_keys {
        let features_json = feature_json_by_key.get(root_key).cloned().ok_or_else(|| {
            stow_types::stow_error!(
                "missing root feature json for {} {}",
                root_key.crate_name,
                root_key.version
            )
        })?;
        let semantic_key = (root_key.clone(), features_json);
        let Some(indices) = candidates_by_semantic_key.get(&semantic_key) else {
            continue;
        };
        // All emit/kind variants of the root are useful: `check` injects the
        // rmeta-only artifact while `build` injects the linkable one.
        selected.extend(indices.iter().copied());
    }
    // A superset-served node's row was built under the serving set's
    // context, so no selected candidate's recorded closure is
    // guaranteed to name it — select every reachable superset candidate
    // outright; `closure_artifacts` then pulls in the chain it was
    // proven against (stow#881).
    for (index, candidate) in reachable.candidates.iter().enumerate() {
        if candidate.superset {
            selected.insert(index);
        }
    }
    Ok(selected)
}

/// Semantic identity `(package, features_json)` used during prefetch selection.
type SemanticKey = (PackageKey, String);

fn canonical_crate_name(crate_name: impl AsRef<str>) -> String {
    crate_name.as_ref().replace('-', "_")
}

/// Validate and deduplicate a requested feature list.
fn normalize_feature_set(features: Vec<String>) -> stow_types::error::Result<BTreeSet<String>> {
    let mut set = BTreeSet::<String>::new();
    for feature in features {
        validate_feature_name(feature.as_str())?;
        set.insert(feature);
    }
    Ok(set)
}

/// Canonical `features_json` for a resolved feature set: the sorted list
/// JSON-encoded — the same string [`stow_types::identity::FeaturesJson::raw`]
/// produces and the identity every task id hashes.
fn serialize_feature_set(features: &BTreeSet<String>) -> stow_types::error::Result<String> {
    serde_json::to_string(&features.iter().cloned().collect::<Vec<_>>())
        .map_err(|error| stow_types::stow_error!("serialize feature set: {error}"))
}

fn validate_feature_name(feature: &str) -> stow_types::error::Result<()> {
    if feature.is_empty()
        || feature.len() > 128
        || !feature
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
    {
        return Err(stow_types::stow_error!("invalid feature name: {feature}"));
    }
    Ok(())
}

/// Exact identity `(crate_name, version, features_json)` used as a catalog key.
type CatalogKey = (String, Version, String);
/// Exact artifacts grouped by semantic identity.
type ExactArtifactCatalog = BTreeMap<CatalogKey, Vec<CMetadata>>;

#[derive(Debug, Clone)]
struct ExactDependencyEntry {
    dependency: DependencyGraphEntry,
    features_json: String,
}

#[derive(Debug, Clone)]
struct CachedVersion {
    version: Version,
    artifact_count: u32,
}

#[derive(Debug, Clone)]
struct SemanticCatalog {
    artifact_counts: BTreeMap<(String, Version, String), u32>,
    feature_versions: BTreeMap<(String, String), Vec<CachedVersion>>,
}

fn semantic_key(crate_name: &str, version: &Version, features_json: &str) -> CatalogKey {
    (
        crate_name.to_owned(),
        version.clone(),
        features_json.to_owned(),
    )
}

/// Build both the semantic catalog and exact-artifact catalog in one pass over
/// pre-sorted catalog rows, precomputing string sort keys once and sharing
/// `canonical_cache` with reachability (stow#705).
fn build_catalogs<'a>(
    rows: &[&'a ArtifactIndexRow],
    canonical_cache: &mut HashMap<*const ArtifactIndexRow, bool>,
) -> stow_types::error::Result<(SemanticCatalog, ExactArtifactCatalog)> {
    let mut keyed = Vec::<(String, String, &'a ArtifactIndexRow)>::with_capacity(rows.len());
    for &row in rows {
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
        keyed.push((row.version.to_string(), row.features_json.raw(), row));
    }
    keyed.sort_by(|left, right| {
        left.2
            .crate_name
            .as_str()
            .cmp(right.2.crate_name.as_str())
            .then_with(|| left.0.cmp(&right.0))
            .then_with(|| left.1.cmp(&right.1))
            .then_with(|| left.2.compile_key.cmp(&right.2.compile_key))
            .then_with(|| left.2.c_metadata.as_str().cmp(right.2.c_metadata.as_str()))
    });

    let mut artifact_counts = BTreeMap::<(String, Version, String), u32>::new();
    let mut feature_versions = BTreeMap::<(String, String), Vec<CachedVersion>>::new();
    let mut artifacts = ExactArtifactCatalog::new();
    let mut seen_c_metadatas = BTreeSet::<(CatalogKey, &str)>::new();

    for (_, features_json_raw, row) in keyed {
        let artifact_key = semantic_key(
            row.crate_name.as_str(),
            row.version.as_semver(),
            &features_json_raw,
        );
        // One physical unit can publish a row per unit shape under the same
        // `c_metadata`; coverage and exact artifacts keep one entry per
        // physical unit identity regardless of row order.
        if !seen_c_metadatas.insert((artifact_key.clone(), row.c_metadata.as_str())) {
            continue;
        }
        let artifact_count = artifact_counts.entry(artifact_key.clone()).or_insert(0);
        *artifact_count = artifact_count.saturating_add(1);
        artifacts
            .entry(artifact_key)
            .or_default()
            .push(row.c_metadata.clone());
    }

    for ((crate_name, cached_version, features_json), artifact_count) in &artifact_counts {
        feature_versions
            .entry((crate_name.clone(), features_json.clone()))
            .or_default()
            .push(CachedVersion {
                version: cached_version.clone(),
                artifact_count: *artifact_count,
            });
    }

    for cached_versions in feature_versions.values_mut() {
        cached_versions.sort_by(|left, right| {
            right
                .artifact_count
                .cmp(&left.artifact_count)
                .then(right.version.cmp(&left.version))
        });
    }

    Ok((
        SemanticCatalog {
            artifact_counts,
            feature_versions,
        },
        artifacts,
    ))
}

fn best_upgrade_for(
    entry: &ExactDependencyEntry,
    catalog: &SemanticCatalog,
) -> Option<RecommendedVersion> {
    let current_key = semantic_key(
        entry.dependency.crate_name.as_str(),
        &entry.dependency.version,
        &entry.features_json,
    );
    let current_artifact_count = catalog
        .artifact_counts
        .get(&current_key)
        .copied()
        .unwrap_or(0);
    let candidates = catalog.feature_versions.get(&(
        entry.dependency.crate_name.as_str().to_owned(),
        entry.features_json.clone(),
    ));
    let candidates = candidates?;

    for candidate in candidates {
        if !is_semver_compatible_upgrade(&entry.dependency.version, &candidate.version) {
            continue;
        }
        if candidate.artifact_count <= current_artifact_count {
            continue;
        }
        return Some(RecommendedVersion {
            version: candidate.version.clone(),
            artifact_count: candidate.artifact_count,
        });
    }

    None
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
            ) && row_servable_on_host(row, &request.target, host_glibc)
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
    use stow_types::api::{
        DependencyGraphEntry, ResolvedDependencyGraphDependency, ResolvedDependencyGraphEntry,
    };
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::glibc::GlibcVersion;
    use stow_types::identity::{
        CMetadata, CrateName, CrateVersion, DependencyCMetadataIdentity, DependencyCMetadataJson,
        FeaturesJson,
    };
    use stow_types::index::ArtifactIndexRow;
    use stow_types::platform::{PanicStrategy, Profile, StripLevel};

    use super::{
        PackageKey, analyze_dependency_graph, build_catalogs, exact_graph_from_request,
        find_exact_artifact, find_semantic_artifact, resolve_reachable_cached_rows,
        row_servable_on_host, semantic_identity_match,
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

    /// Every key pair at the leaf dependency digest — the digest a
    /// `TaskSubgraph::default()` entry resolves to, which is what the
    /// `row()` helper's `dependency_identity` field carries.
    fn leaf_digests(
        key_pairs: &BTreeSet<(PackageKey, String)>,
    ) -> BTreeMap<PackageKey, stow_types::identity::DependencyIdentity> {
        key_pairs
            .iter()
            .map(|(package, _)| {
                (
                    package.clone(),
                    stow_types::identity::DependencyIdentity::leaf().expect("leaf identity"),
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
            &[DependencyGraphEntry {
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

        assert!(exact_graph.feature_json_by_key.contains_key(&humansize_key));
        assert!(exact_graph.feature_json_by_key.contains_key(&libm_key));
        assert!(
            !exact_graph
                .feature_json_by_key
                .contains_key(&unexpected_libm_key)
        );
        assert_eq!(
            exact_graph.feature_json_by_key.get(&libm_key),
            Some(&"[]".to_owned()),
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
            resolve_reachable_cached_rows(&key_pairs, &leaf_digests(&key_pairs), &rows, &[])
                .unwrap();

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
            resolve_reachable_cached_rows(&key_pairs, &leaf_digests(&key_pairs), &rows, &[])
                .unwrap();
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
            resolve_reachable_cached_rows(&key_pairs, &leaf_digests(&key_pairs), &rows, &[])
                .unwrap();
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
            resolve_reachable_cached_rows(&key_pairs, &leaf_digests(&key_pairs), &rows, &[])
                .unwrap();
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
        let digests = leaf_digests(&keys);
        let mut rows = vec![row(
            "consumer",
            "1.0.0",
            "1c0d7420b566b7a2",
            &[],
            &[("derive", "01f363aa41893bdd")],
        )];
        let missing = resolve_reachable_cached_rows(&keys, &digests, &rows, &programs).unwrap();
        assert!(
            missing.candidates.is_empty(),
            "the local macro's missing library still blocks the chain"
        );
        rows.push(row("leaf", "1.0.0", "72e2ded9fa67e0a1", &[], &[]));
        let reachable = resolve_reachable_cached_rows(&keys, &digests, &rows, &programs).unwrap();
        assert_eq!(reachable.candidates.len(), 1);
        let downloads = reachable.closure_artifacts(&BTreeSet::from([0]));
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
            resolve_reachable_cached_rows(&key_pairs, &leaf_digests(&key_pairs), &rows, &[])
                .unwrap();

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
            resolve_reachable_cached_rows(&key_pairs, &leaf_digests(&key_pairs), &rows, &[])
                .unwrap();

        assert_eq!(reachable.candidates.len(), 2);
        let consumer_index = reachable
            .candidates
            .iter()
            .position(|candidate| candidate.row.crate_name.as_str() == "consumer")
            .expect("consumer candidate");
        let closure = reachable.closure_artifacts(&BTreeSet::from([consumer_index]));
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
            resolve_reachable_cached_rows(&key_pairs, &leaf_digests(&key_pairs), &rows, &[])
                .unwrap();

        assert_eq!(reachable.candidates.len(), 1);
        assert_eq!(reachable.chain_rows.len(), 2);
        let closure = reachable.closure_artifacts(&BTreeSet::from([0]));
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
            resolve_reachable_cached_rows(&key_pairs, &leaf_digests(&key_pairs), &rows, &[])
                .unwrap();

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

        let closure = reachable.closure_artifacts(&BTreeSet::from([0]));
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
            resolve_reachable_cached_rows(&key_pairs, &leaf_digests(&key_pairs), &rows, &[])
                .unwrap();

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
        let (semantic_catalog, exact_catalog) =
            build_catalogs(&catalog_rows, &mut canonical_cache).unwrap();
        let semantic_key = (
            "proc-macro2".to_owned(),
            Version::parse("1.0.106").unwrap(),
            "[\"proc-macro\"]".to_owned(),
        );
        assert_eq!(
            semantic_catalog.artifact_counts.get(&semantic_key),
            Some(&1)
        );

        let artifacts = exact_catalog.get(&semantic_key).unwrap();
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].as_str(), "1234567890abcdef");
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
            DependencyGraphEntry {
                crate_name: dep_a.crate_name.clone(),
                version: dep_a.version.clone(),
                features: Vec::new(),
            },
            DependencyGraphEntry {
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
            non_additive_features: BTreeSet::new(),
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
            non_additive_features: BTreeSet::new(),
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
            non_additive_features: BTreeSet::new(),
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
            &fc_pairs,
            &leaf_digests(&fc_pairs),
            &fontconfig_rows,
            &[],
            &BTreeMap::from([(fc_key, BTreeSet::from(["dlopen".to_owned()]))]),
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
        assert!(row_servable_on_host(&old, TARGET, None));
        old.artifact_kind = stow_types::artifact::ArtifactKind::BuildScript;
        assert!(row_servable_on_host(&old, TARGET, None));
        let current = row(
            "cranelift-assembler-x64",
            "0.120.0",
            "bbbbbbbbbbbbbbbb",
            &[],
            &[],
        );
        assert!(row_servable_on_host(&current, TARGET, None));
    }

    #[test]
    fn compile_time_randomness_excludes_old_rows_on_every_host() {
        let mut random = row(
            "ahash",
            "0.8.15",
            "aaaaaaaaaaaaaaaa",
            &["compile-time-rng"],
            &[],
        );
        assert!(!row_servable_on_host(&random, TARGET, None));
        random.artifact_kind = stow_types::artifact::ArtifactKind::BuildScript;
        assert!(row_servable_on_host(&random, TARGET, None));
        let runtime = row(
            "ahash",
            "0.8.15",
            "bbbbbbbbbbbbbbbb",
            &["compile-time-rng", "runtime-rng"],
            &[],
        );
        assert!(row_servable_on_host(&runtime, TARGET, None));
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

        assert!(!row_servable_on_host(&rows[0], TARGET, host));
        assert!(row_servable_on_host(&rows[1], TARGET, host));
        // `None` on either side is always servable: no floor, or a host
        // the field does not apply to.
        assert!(row_servable_on_host(&rows[0], TARGET, None));
        let mut floorless = row("serde", "1.4.3", "cccccccccccccccc", &["default"], &[]);
        floorless.min_glibc = None;
        assert!(row_servable_on_host(&floorless, TARGET, host));

        // The exact lookup is a raw index view — the caller applies
        // `row_servable_on_host`, the function itself does not gate.
        let exact = find_exact_artifact(&rows, "aaaaaaaaaaaaaaaa").expect("row");
        assert!(!row_servable_on_host(exact, TARGET, host));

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
            non_additive_features: BTreeSet::new(),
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
            semantic_identity_match(row, &request, None)
                && !row_servable_on_host(row, TARGET, strict_host)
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
        let entries = vec![DependencyGraphEntry {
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
        let entries = vec![DependencyGraphEntry {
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
