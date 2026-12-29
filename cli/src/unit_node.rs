//! Which node of the build's unit graph a compiled unit is (stow#615).
//!
//! Two different feature sets used to be read from one place. The `--cfg
//! feature="…"` scan of a rustc command line is cargo's resolved set for
//! the unit *plus* whatever its build script printed as
//! `cargo:rustc-cfg=feature="…"` (`target-lexicon`'s `rust_1_40`,
//! `winapi`'s closure of its own enabled features) — a fact about the
//! command line, which only the compile key consumes. The unit's cargo
//! feature set is the resolver's answer, and only the build's own unit
//! graph knows it: the semantic request, the local row's label, and the
//! miss graph all resolve a compiled unit to its node here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use semver::Version;
use stow_types::api::ResolvedDependencyGraphEntry;
use stow_types::identity::CrateName;
use stow_types::platform::Profile;

use crate::rustc_args::ParsedRustcArgs;

/// Each node's compile profile as cargo's unit graph states it, keyed
/// by node identity — crate, version, side. A host node minted by
/// re-splitting a unit cargo merged into one compile carries no
/// profile: the shared compile is the target node's, and the host node
/// has no compile of its own in this build to state a profile for
/// (stow#596).
pub type NodeProfiles = BTreeMap<(CrateName, Version, bool), Profile>;

/// One lib node's coordinates in the build's unit graph: which side of
/// the host/target split it sits on, and the feature set cargo's
/// resolver computed for it.
///
/// `features` is the unit graph's `unit.features` verbatim — never the
/// argv `--cfg feature="…"` scan, which also carries a build script's
/// `cargo:rustc-cfg=feature="…"` output (stow#615). `profile` is the
/// unit's own compile profile as cargo states it (`unit.profile`), or
/// `None` for the host node of a twin cargo merged into a single
/// target-side compile (stow#596).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UnitNode {
    /// Signed evidence covers this node or one of its dependencies.
    pub requires_local: bool,
    /// The crates.io package name.
    pub crate_name: CrateName,
    /// The resolved version.
    pub version: Version,
    /// The side of the unit graph the node is on.
    pub host_side: bool,
    /// Cargo's resolved feature set for this side's unit.
    pub features: Vec<String>,
    /// The compile profile cargo states for this node's own unit —
    /// `None` when the node was re-split from a unit whose compile is
    /// the other side's (a merged native twin — stow#596).
    pub profile: Option<Profile>,
    /// The exact public identity, absent for a local-only unit. This
    /// includes options that Cargo's basic profile fields omit.
    pub node_profile: Option<stow_types::node_profile::NodeProfile>,
}

impl UnitNode {
    /// The node's coordinates as [`resolve_unit_node`] reads them.
    pub fn coordinates(&self) -> NodeCoordinates<'_> {
        NodeCoordinates {
            crate_name: self.crate_name.as_str(),
            version: &self.version,
            host_side: self.host_side,
            features: &self.features,
            profile: self.profile.as_ref(),
            named: self.node_profile.is_some(),
        }
    }
}

/// Only valid inside the graph whose complete task IDs matched signed evidence.
pub type LocalUnits = BTreeSet<(crate::resolve::PackageKey, bool)>;

/// The per-side node table of one build's unit graph — what the
/// wrapper's decision path and the miss graph's minter resolve a
/// compiled unit against. A build's `AnalysisFacts` cell holds it
/// directly (stow#615).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UnitNodeTable {
    /// Whether the graph's cargo invocation was given a target —
    /// `--target`, `CARGO_BUILD_TARGET`, or `build.target`. Under it
    /// cargo hands the flag to every target unit and to no host unit, so
    /// a flagless invocation resolves host-side outright; a native build
    /// spells neither, and side arbitration falls to the scan and the
    /// profile signal.
    pub consumer_spelled_target: bool,
    /// The graph's lib nodes, sorted by name — one per `(crate, version, side)`.
    #[serde(deserialize_with = "ordered_nodes")]
    pub nodes: Vec<UnitNode>,
}

fn ordered_nodes<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<UnitNode>, D::Error> {
    use serde::Deserialize;
    let nodes = Vec::<UnitNode>::deserialize(deserializer)?;
    if !nodes.is_sorted_by(|a, b| a.crate_name.as_str() <= b.crate_name.as_str()) {
        return Err(serde::de::Error::custom(
            "unit table is not sorted by package",
        ));
    }
    Ok(nodes)
}

impl UnitNodeTable {
    /// All versions and both sides for this package, without rescanning the
    /// entire dependency graph for each compiler lookup.
    pub fn package(&self, name: &str) -> &[UnitNode] {
        let first = self.nodes.partition_point(|n| n.crate_name.as_str() < name);
        let rest = &self.nodes[first..];
        &rest[..rest.partition_point(|n| n.crate_name.as_str() == name)]
    }

    /// Project once, before serializing the table into the build session.
    pub fn apply_evidence(&mut self, local: &LocalUnits) {
        if local.is_empty() {
            return;
        }
        let selected = local
            .iter()
            .map(|(package, host)| (&package.crate_name, &package.version, *host))
            .collect::<BTreeSet<_>>();
        for node in &mut self.nodes {
            node.requires_local = node.node_profile.is_some()
                && selected.contains(&(&node.crate_name, &node.version, node.host_side));
        }
    }

    /// The table an expanded dependency graph's per-side entries carry.
    /// `profiles` is the same unit graph's per-node compile profiles —
    /// [`crate::workspace_deps::ExpandedDependencyGraph::node_profiles`].
    pub fn from_expanded(
        entries: &[ResolvedDependencyGraphEntry],
        profiles: &NodeProfiles,
        consumer_spelled_target: bool,
    ) -> Self {
        Self::from_expanded_with_unnamed_features(
            entries,
            profiles,
            &BTreeMap::new(),
            consumer_spelled_target,
        )
    }

    /// Like [`Self::from_expanded`], also attaching cargo's resolved feature
    /// sets to unnamed-profile units so local-cache (`local-crates-io`)
    /// storage and serving carry exact cargo feature labels instead of empty
    /// placeholders.
    pub fn from_expanded_with_unnamed_features(
        entries: &[ResolvedDependencyGraphEntry],
        profiles: &NodeProfiles,
        unnamed_features: &BTreeMap<(CrateName, Version, bool), Vec<String>>,
        consumer_spelled_target: bool,
    ) -> Self {
        let named = entries
            .iter()
            .map(|entry| UnitNode {
                requires_local: false,
                crate_name: entry.crate_name.clone(),
                version: entry.version.clone(),
                host_side: entry.host_side,
                features: entry.features.clone(),
                profile: profiles
                    .get(&(
                        entry.crate_name.clone(),
                        entry.version.clone(),
                        entry.host_side,
                    ))
                    .cloned(),
                node_profile: Some(entry.profile.clone()),
            })
            .collect::<Vec<_>>();
        let held = named
            .iter()
            .map(|node| {
                (
                    node.crate_name.clone(),
                    node.version.clone(),
                    node.host_side,
                )
            })
            .collect::<BTreeSet<_>>();
        let unnamed = profiles
            .iter()
            .filter(|(key, _)| !held.contains(*key))
            .map(|(key, profile)| UnitNode {
                requires_local: false,
                crate_name: key.0.clone(),
                version: key.1.clone(),
                host_side: key.2,
                features: unnamed_features.get(key).cloned().unwrap_or_default(),
                profile: Some(profile.clone()),
                node_profile: None,
            })
            .collect::<Vec<_>>();
        let mut nodes: Vec<_> = named.into_iter().chain(unnamed).collect();
        nodes.sort_by(|a, b| a.crate_name.as_str().cmp(b.crate_name.as_str()));
        Self {
            consumer_spelled_target,
            nodes,
        }
    }

    /// The nodes as borrowed coordinates, for [`resolve_unit_node`] and
    /// [`resolve_unit_features`].
    #[cfg(test)]
    pub fn coordinates(&self) -> impl Iterator<Item = NodeCoordinates<'_>> {
        self.nodes.iter().map(UnitNode::coordinates)
    }

    /// Resolve `unit`'s Cargo feature set and named-profile status for cache
    /// serving or storage, verifying the selected node's feature set against
    /// `unit.feature_scan` and `build_script_features`.
    ///
    /// Unlike [`resolve_unit_node`], a native build's host/target twin whose
    /// profiles both match `unit.profile` resolves cleanly without needing to
    /// tell the two sides apart whenever both sides agree on `features` and
    /// `named` and pass feature-scan verification.
    ///
    /// # Errors
    ///
    /// Absent unit, invalid semver, conflicting feature sets on one side,
    /// unverified or mismatched feature scan, or a native twin whose sides
    /// disagree on `features` or `named` and cannot be split.
    pub fn resolve_unit_features(
        &self,
        unit: &UnitEvidence<'_>,
        build_script_features: &BuildScriptFeatures,
    ) -> stow_types::error::Result<ResolvedUnitFeatures<'_>> {
        resolve_unit_features(
            self.package(unit.crate_name)
                .iter()
                .map(UnitNode::coordinates),
            self.consumer_spelled_target,
            unit,
            build_script_features,
        )
    }
}

/// A graph node's coordinates, borrowed from whichever store the caller
/// holds — the wrapper's [`UnitNodeTable`], or the resolved task graph
/// the miss drain projects.
#[derive(Debug, Clone, Copy)]
pub struct NodeCoordinates<'a> {
    /// The crates.io package name.
    pub crate_name: &'a str,
    /// The resolved version.
    pub version: &'a Version,
    /// The side of the unit graph the node is on.
    pub host_side: bool,
    /// Cargo's resolved feature set for this side's unit.
    pub features: &'a [String],
    /// The compile profile cargo states for this node's own unit —
    /// `None` for the host node of a native twin cargo merged into one
    /// target-side compile: it has no compile of its own in this build,
    /// so nothing on the invocation could prove it (stow#596).
    pub profile: Option<&'a Profile>,
    /// Whether the unit is a node (see [`UnitNode::node_profile`]).
    pub named: bool,
}

impl<'a> NodeCoordinates<'a> {
    /// The coordinates of a unit under no named profile.
    pub fn unnamed(key: &'a (CrateName, Version, bool), profile: &'a Profile) -> Self {
        Self {
            crate_name: key.0.as_str(),
            version: &key.1,
            host_side: key.2,
            features: &[],
            profile: Some(profile),
            named: false,
        }
    }

    /// A task graph node's coordinates, with its compile profile looked
    /// up in `profiles` — the same unit graph's [`NodeProfiles`].
    pub fn from_task_node(
        node: &'a stow_types::task_graph::ResolvedTaskNode,
        profiles: &'a NodeProfiles,
    ) -> Self {
        Self {
            crate_name: node.identity.crate_name.as_str(),
            version: node.identity.version.as_semver(),
            host_side: node.identity.host_side,
            features: node.identity.features_json.features(),
            profile: profiles.get(&(
                node.identity.crate_name.clone(),
                node.identity.version.as_semver().clone(),
                node.identity.host_side,
            )),
            named: true,
        }
    }
}

/// The command-line evidence a compiled unit's node resolution reads —
/// everything about the invocation that is a fact about the command
/// line, not the graph.
#[derive(Debug)]
pub struct UnitEvidence<'a> {
    /// The crates.io package name the invocation compiles.
    pub crate_name: &'a str,
    /// The resolved version the invocation compiles.
    pub version: &'a str,
    /// Whether the rustc invocation spells `--target`.
    pub spelled_target: bool,
    /// The argv `--cfg feature="…"` scan — cargo's resolved set plus any
    /// `cargo:rustc-cfg=feature="…"` lines the unit's build script
    /// printed. Evidence only; the resolved set is the graph's (stow#615).
    pub feature_scan: &'a BTreeSet<String>,
    /// The profile the invocation compiles with — rustc's real flag
    /// defaults applied, the way the unit graph states `unit.profile`,
    /// so the two compare like for like (stow#596).
    pub profile: Profile,
}

impl<'a> UnitEvidence<'a> {
    /// The evidence one parsed rustc invocation carries about the
    /// registry unit `(crate_name, version)` it compiles.
    ///
    /// # Errors
    /// As [`ParsedRustcArgs::profile`] — a codegen flag value outside the
    /// set rustc documents.
    pub fn from_invocation(
        crate_name: &'a str,
        version: &'a str,
        parsed: &'a ParsedRustcArgs,
    ) -> Result<Self, String> {
        Ok(Self {
            crate_name,
            version,
            spelled_target: parsed.target.is_some(),
            feature_scan: &parsed.features,
            profile: parsed.profile()?,
        })
    }
}

/// Which node of `nodes` the compiled unit `unit` is — the side it
/// compiled on and cargo's resolved feature set for it.
///
/// Rule, in order:
///
/// 1. No node for `(crate, version)` — an error naming both.
/// 2. Nodes on one side only — that node.
/// 3. Nodes on both sides: a spelled `--target` invocation is the
///    target node; under a graph resolved with a given target a flagless
///    invocation is the host node; under a native build the node whose
///    stated profile equals the invocation's wins when exactly one
///    matches, then the node whose resolved feature set equals the
///    scan's, and anything left is an error — the side is never
///    guessed (stow#596).
///
/// A node that is not `named` (a unit under no named profile) resolves
/// like any other, then is refused: its compile has no node.
///
/// The profile comparison is general: it compares full normalized
/// profiles, so it holds whatever profile either side compiles at —
/// dev, release, or a `build-override` of either (stow#596). A node
/// carrying no profile — the host half of a unit cargo merged into one
/// compile — can never match, so a merged unit resolves to the target
/// node whose compile it actually was.
///
/// The scan only ever arbitrates a native build's twin whose stated
/// profiles tie, and by equality: cargo spells `--cfg feature="…"`
/// from `unit.features` verbatim, so the compile's scan is its
/// resolved set. A build script's `cargo:rustc-cfg=feature="…"` output
/// can inflate the scan past that set (stow#615) — an inflated scan
/// then matches neither node and the compile errors rather than
/// guessing.
///
/// # Errors
///
/// A `(crate, version)` no node covers, a version that is not semver, or
/// one side carrying two different feature sets — the projection
/// enforces the same invariant [`crate::workspace_deps`] builds under.
/// Outcome of resolving a compiled unit against the build's unit graph.
///
/// Distinguishes named-profile nodes (eligible for the public remote cache
/// and miss reporting) from unnamed-profile units such as
/// `[profile.dev.package."*"] opt-level = 3`, which are excluded from the
/// public remote cache only and remain fully eligible for local-cache
/// (`local-crates-io`) storage and serving.
#[derive(Debug, Clone, Copy)]
pub enum ResolvedUnitNode<'a> {
    /// A unit under a named profile: eligible for public remote lookup,
    /// miss reporting, and local caching.
    Named(NodeCoordinates<'a>),
    /// A unit under no named profile: built and served locally only
    /// (`local-crates-io`), never queried against or reported to the public
    /// remote cache.
    LocalOnly(
        // Payload is matched by `workspace_deps` unit tests while non-test
        // `resolve_unit_node` callers only inspect `Named` nodes.
        #[allow(dead_code)] NodeCoordinates<'a>,
    ),
}

/// Feature cfgs (`cargo:rustc-cfg=feature="…"`) emitted by the compiled unit's
/// build script (`OUT_DIR/../output`), used to verify a [`UnitNode`]'s
/// Cargo-resolved feature set against the actual rustc argv `--cfg feature="…"`
/// scan without regressing build-script feature cfgs (`stow#615`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildScriptFeatures {
    /// No build-script `OUT_DIR` is present for this invocation, so no build
    /// script could have injected `--cfg feature="…"` flags: `node.features`
    /// must match `unit.feature_scan` exactly.
    None,
    /// A build-script `OUT_DIR` is present and its `output` directives were
    /// parsed cleanly; the set lists every `feature="…"` cfg the build script
    /// emitted. Every feature in `node.features` must appear in
    /// `unit.feature_scan`, and every feature in `unit.feature_scan` absent
    /// from `node.features` must appear in this set.
    Emitted(BTreeSet<String>),
    /// A build-script `OUT_DIR` is present, but `OUT_DIR` could not be decoded
    /// or its `output` file was missing or unreadable. Feature verification
    /// fails closed so stale or unverified feature sets are never served.
    Unverified,
}

impl BuildScriptFeatures {
    /// Extract all `cargo:rustc-cfg=feature="…"` / `cargo::rustc-cfg=feature="…"`
    /// feature names from captured build-script directives.
    #[must_use]
    pub fn from_directives(directives: &[String]) -> Self {
        let emitted = directives
            .iter()
            .filter_map(|directive| {
                let body = directive
                    .strip_prefix("cargo::")
                    .or_else(|| directive.strip_prefix("cargo:"))?;
                let ("rustc-cfg", cfg) = body.split_once('=')? else {
                    return None;
                };
                stow_types::rustc::parse_feature_cfg(cfg)
            })
            .collect();
        Self::Emitted(emitted)
    }

    /// Read build-script feature directives from `out_dir`'s sibling `output`
    /// file. Returns [`Self::None`] when `out_dir` is `None`, and
    /// [`Self::Unverified`] (failing closed) when `out_dir` is `Some` but its
    /// build-script output cannot be read.
    #[must_use]
    pub fn from_out_dir(crate_name: &str, out_dir: Option<&Path>) -> Self {
        let Some(out_dir) = out_dir else {
            return Self::None;
        };
        match stow_types::native_capture::read_build_script_directives(crate_name, out_dir) {
            Ok(directives) => Self::from_directives(&directives),
            Err(error) => {
                tracing::debug!(
                    error = %error,
                    crate_name,
                    out_dir = %out_dir.display(),
                    "failed to read build-script directives for feature-set verification"
                );
                Self::Unverified
            }
        }
    }

    /// Whether `node_features` (Cargo's resolved feature set for a unit) is
    /// sound against `feature_scan` (the invocation's actual `--cfg feature="…"`
    /// argv scan) given these build-script emissions.
    #[must_use]
    pub fn matches_node_features(
        &self,
        node_features: &[String],
        feature_scan: &BTreeSet<String>,
    ) -> bool {
        let emitted = match self {
            Self::None => None,
            Self::Emitted(emitted) => Some(emitted),
            Self::Unverified => return false,
        };
        if !node_features
            .iter()
            .all(|feature| feature_scan.contains(feature))
        {
            return false;
        }
        feature_scan.iter().all(|feature| {
            node_features
                .iter()
                .any(|node_feature| node_feature == feature)
                || emitted.is_some_and(|set| set.contains(feature))
        })
    }
}

/// Outcome of resolving a compiled unit's Cargo feature set and named-profile
/// status for cache serving or storage, verified against the invocation's
/// actual argv `--cfg feature="…"` scan and build-script feature emissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedUnitFeatures<'a> {
    /// Cargo's resolved feature set for this unit.
    pub features: &'a [String],
    /// Whether the unit is under a named profile (`true` => eligible for the
    /// public remote cache; `false` => `local-crates-io` only).
    pub named: bool,
}

/// Resolve `unit` against `nodes`, distinguishing named-profile nodes from
/// local-only unnamed-profile units without turning unnamed profiles into a
/// graph resolution failure.
///
/// # Errors
///
/// Absent unit, invalid semver, conflicting feature sets on one side, or an
/// unsplittable native twin.
pub fn resolve_unit_node<'a>(
    nodes: impl IntoIterator<Item = NodeCoordinates<'a>>,
    consumer_spelled_target: bool,
    unit: &UnitEvidence<'_>,
) -> stow_types::error::Result<ResolvedUnitNode<'a>> {
    let node = pick_unit_node(nodes, consumer_spelled_target, unit)?;
    if node.named {
        Ok(ResolvedUnitNode::Named(node))
    } else {
        Ok(ResolvedUnitNode::LocalOnly(node))
    }
}

/// Resolve `unit`'s Cargo feature set and named-profile status against `nodes`,
/// verifying the selected feature set against `unit.feature_scan` and
/// `build_script_features`.
///
/// Unlike [`resolve_unit_node`] (which must determine `host_side`), a native
/// build's host/target twin whose stated profiles both match `unit.profile`
/// resolves cleanly whenever both sides carry identical `features` and `named`
/// and satisfy `build_script_features.matches_node_features`. Distinct-feature
/// twins also split cleanly even when a build script inflated `unit.feature_scan`
/// with verified `cargo:rustc-cfg=feature="…"` directives.
///
/// # Errors
///
/// Absent unit, invalid semver, conflicting feature sets on one side,
/// unverified or mismatched feature scan, or a native twin whose sides
/// disagree on `features` or `named` and cannot be split.
pub fn resolve_unit_features<'a>(
    nodes: impl IntoIterator<Item = NodeCoordinates<'a>>,
    consumer_spelled_target: bool,
    unit: &UnitEvidence<'_>,
    build_script_features: &BuildScriptFeatures,
) -> stow_types::error::Result<ResolvedUnitFeatures<'a>> {
    let (target_node, host_node) = collect_unit_sides(nodes, unit)?;
    match (target_node, host_node) {
        (None, None) => Err(stow_types::stow_error!(
            "the build's unit graph holds no node for {} {}",
            unit.crate_name,
            unit.version
        )),
        (Some(node), None) | (None, Some(node)) => {
            verify_node_features(unit, node.features, build_script_features)?;
            Ok(ResolvedUnitFeatures {
                features: node.features,
                named: node.named,
            })
        }
        (Some(target), Some(host)) => {
            if unit.spelled_target {
                verify_node_features(unit, target.features, build_script_features)?;
                return Ok(ResolvedUnitFeatures {
                    features: target.features,
                    named: target.named,
                });
            }
            if consumer_spelled_target {
                verify_node_features(unit, host.features, build_script_features)?;
                return Ok(ResolvedUnitFeatures {
                    features: host.features,
                    named: host.named,
                });
            }
            let matches_profile = |node: &NodeCoordinates<'_>| {
                node.profile.is_some_and(|profile| *profile == unit.profile)
            };
            match (matches_profile(&target), matches_profile(&host)) {
                (true, false) => {
                    verify_node_features(unit, target.features, build_script_features)?;
                    Ok(ResolvedUnitFeatures {
                        features: target.features,
                        named: target.named,
                    })
                }
                (false, true) => {
                    verify_node_features(unit, host.features, build_script_features)?;
                    Ok(ResolvedUnitFeatures {
                        features: host.features,
                        named: host.named,
                    })
                }
                (false, false) => Err(stow_types::stow_error!(
                    "the build's unit graph holds no node at the {} {} compile's profile {:?}",
                    unit.crate_name,
                    unit.version,
                    unit.profile,
                )),
                (true, true) => {
                    let target_ok = build_script_features
                        .matches_node_features(target.features, unit.feature_scan);
                    let host_ok = build_script_features
                        .matches_node_features(host.features, unit.feature_scan);
                    match (target_ok, host_ok) {
                        (true, false) => Ok(ResolvedUnitFeatures {
                            features: target.features,
                            named: target.named,
                        }),
                        (false, true) => Ok(ResolvedUnitFeatures {
                            features: host.features,
                            named: host.named,
                        }),
                        (true, true) => {
                            if target.features == host.features && target.named == host.named {
                                Ok(ResolvedUnitFeatures {
                                    features: target.features,
                                    named: target.named,
                                })
                            } else {
                                Err(stow_types::stow_error!(
                                    "the build's unit graph holds a {} {} twin its profile and feature set cannot split — cannot tell which side the compile was",
                                    unit.crate_name,
                                    unit.version,
                                ))
                            }
                        }
                        (false, false) => Err(feature_mismatch_error(
                            unit,
                            target.features,
                            build_script_features,
                        )),
                    }
                }
            }
        }
    }
}

fn verify_node_features(
    unit: &UnitEvidence<'_>,
    node_features: &[String],
    build_script_features: &BuildScriptFeatures,
) -> stow_types::error::Result<()> {
    if build_script_features.matches_node_features(node_features, unit.feature_scan) {
        return Ok(());
    }
    Err(feature_mismatch_error(
        unit,
        node_features,
        build_script_features,
    ))
}

fn feature_mismatch_error(
    unit: &UnitEvidence<'_>,
    node_features: &[String],
    build_script_features: &BuildScriptFeatures,
) -> stow_types::error::Error {
    match build_script_features {
        BuildScriptFeatures::Unverified => stow_types::stow_error!(
            "cannot verify {} {} unit-graph features {:?} against rustc feature scan {:?}: build-script output directives are unreadable",
            unit.crate_name,
            unit.version,
            node_features,
            unit.feature_scan,
        ),
        BuildScriptFeatures::None | BuildScriptFeatures::Emitted(_) => stow_types::stow_error!(
            "unit-graph features {:?} for {} {} do not match rustc feature scan {:?} (build-script features: {:?})",
            node_features,
            unit.crate_name,
            unit.version,
            unit.feature_scan,
            build_script_features,
        ),
    }
}

fn collect_unit_sides<'a>(
    nodes: impl IntoIterator<Item = NodeCoordinates<'a>>,
    unit: &UnitEvidence<'_>,
) -> stow_types::error::Result<(Option<NodeCoordinates<'a>>, Option<NodeCoordinates<'a>>)> {
    let version = Version::parse(unit.version).map_err(|error| {
        stow_types::stow_error!("compiled unit version `{}`: {error}", unit.version)
    })?;
    let mut target_node = None;
    let mut host_node = None;
    for node in nodes {
        if node.crate_name != unit.crate_name || *node.version != version {
            continue;
        }
        let slot = if node.host_side {
            &mut host_node
        } else {
            &mut target_node
        };
        match slot {
            None => *slot = Some(node),
            Some(existing) if existing.features == node.features => {}
            Some(existing) => {
                return Err(stow_types::stow_error!(
                    "the build's unit graph holds two feature sets for the {} node of {} {}: {:?} and {:?}",
                    if node.host_side { "host" } else { "target" },
                    unit.crate_name,
                    unit.version,
                    existing.features,
                    node.features,
                ));
            }
        }
    }
    Ok((target_node, host_node))
}

fn pick_unit_node<'a>(
    nodes: impl IntoIterator<Item = NodeCoordinates<'a>>,
    consumer_spelled_target: bool,
    unit: &UnitEvidence<'_>,
) -> stow_types::error::Result<NodeCoordinates<'a>> {
    let (target_node, host_node) = collect_unit_sides(nodes, unit)?;
    match (target_node, host_node) {
        (None, None) => Err(stow_types::stow_error!(
            "the build's unit graph holds no node for {} {}",
            unit.crate_name,
            unit.version
        )),
        (Some(node), None) | (None, Some(node)) => Ok(node),
        (Some(target), Some(host)) => {
            if unit.spelled_target {
                return Ok(target);
            }
            if consumer_spelled_target {
                return Ok(host);
            }
            let matches = |node: &NodeCoordinates<'_>| {
                node.profile.is_some_and(|profile| *profile == unit.profile)
            };
            match (matches(&target), matches(&host)) {
                (true, false) => Ok(target),
                (false, true) => Ok(host),
                (false, false) => Err(stow_types::stow_error!(
                    "the build's unit graph holds no node at the {} {} compile's profile {:?}",
                    unit.crate_name,
                    unit.version,
                    unit.profile,
                )),
                (true, true) => {
                    let equals = |node: &NodeCoordinates<'_>| {
                        node.features.len() == unit.feature_scan.len()
                            && node
                                .features
                                .iter()
                                .all(|feature| unit.feature_scan.contains(feature))
                    };
                    match (equals(&target), equals(&host)) {
                        (true, false) => Ok(target),
                        (false, true) => Ok(host),
                        _ => Err(stow_types::stow_error!(
                            "the build's unit graph holds a {} {} twin its profile and feature set cannot split — cannot tell which side the compile was",
                            unit.crate_name,
                            unit.version,
                        )),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stow_types::platform::{PanicStrategy, StripLevel};

    /// A profile as cargo's unit graph states it — the invocation side
    /// normalizes to the same fields.
    fn profile(
        opt_level: &str,
        debuginfo: u32,
        debug_assertions: bool,
        overflow_checks: bool,
    ) -> Profile {
        Profile {
            opt_level: opt_level.to_owned(),
            debuginfo,
            debug_assertions,
            overflow_checks,
            panic: PanicStrategy::Unwind,
            strip: StripLevel::None,
        }
    }

    /// Dev's target-side profile.
    fn dev() -> Profile {
        profile("0", 2, true, true)
    }

    /// The build-override profile under dev — what a host unit compiles
    /// with when it shares no target compile.
    fn host() -> Profile {
        profile("0", 0, true, true)
    }

    /// A release build-override — the host profile stow#978's
    /// host-release work states.
    fn release_host() -> Profile {
        profile("0", 0, false, false)
    }

    /// Release on the target side.
    fn release() -> Profile {
        profile("3", 0, false, false)
    }

    fn node<'a>(
        crate_name: &'a str,
        version: &'a Version,
        host_side: bool,
        features: &'a [String],
        profile: Option<&'a Profile>,
    ) -> NodeCoordinates<'a> {
        NodeCoordinates {
            crate_name,
            version,
            host_side,
            features,
            profile,
            named: true,
        }
    }

    fn evidence<'a>(
        crate_name: &'a str,
        version: &'a str,
        spelled_target: bool,
        feature_scan: &'a BTreeSet<String>,
        profile: Profile,
    ) -> UnitEvidence<'a> {
        UnitEvidence {
            crate_name,
            version,
            spelled_target,
            feature_scan,
            profile,
        }
    }

    fn scan(features: &[&str]) -> BTreeSet<String> {
        features
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect()
    }

    fn strings(features: &[&str]) -> Vec<String> {
        features
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect()
    }

    fn resolve_named<'a>(
        nodes: impl IntoIterator<Item = NodeCoordinates<'a>>,
        consumer_spelled_target: bool,
        unit: &UnitEvidence<'_>,
    ) -> stow_types::error::Result<NodeCoordinates<'a>> {
        match resolve_unit_node(nodes, consumer_spelled_target, unit)? {
            ResolvedUnitNode::Named(node) => Ok(node),
            ResolvedUnitNode::LocalOnly(_) => Err(stow_types::stow_error!(
                "expected named node, got local-only"
            )),
        }
    }

    /// A crate the graph does not carry is an error naming it — never a
    /// guessed node.
    #[test]
    fn a_unit_absent_from_the_graph_is_an_error() {
        let version = Version::parse("1.0.0").unwrap();
        let dev = dev();
        let nodes = [node("other", &version, false, &[], Some(&dev))];
        let error = resolve_named(
            nodes,
            false,
            &evidence("missing", "1.0.0", false, &scan(&[]), dev.clone()),
        )
        .expect_err("absent unit errors");
        assert!(
            error.to_string().contains("missing 1.0.0"),
            "the error names the unit: {error}"
        );
    }

    /// One node on one side resolves to it whatever the scan carries —
    /// a build-script crate's scan is its resolved set plus the names its
    /// `cargo:rustc-cfg=feature="…"` lines printed (stow#615).
    #[test]
    fn a_single_side_build_script_crate_resolves_to_that_node() {
        let version = Version::parse("1.0.0").unwrap();
        let dev = dev();
        let resolved = strings(&["default", "std"]);
        let nodes = [node("lexicon", &version, false, &resolved, Some(&dev))];
        // `target-lexicon`'s shape: the scan adds `rust_1_40` on top of
        // the resolved set.
        let resolved_node = resolve_named(
            nodes,
            false,
            &evidence(
                "lexicon",
                "1.0.0",
                false,
                &scan(&["default", "std", "rust_1_40"]),
                dev.clone(),
            ),
        )
        .expect("one side resolves unconditionally");
        assert!(!resolved_node.host_side);
        assert_eq!(resolved_node.features, resolved.as_slice());
    }

    /// A spelled `--target` invocation resolves to the target side's
    /// node even when the two sides carry different feature sets.
    #[test]
    fn a_spelled_target_invocation_takes_the_target_node() {
        let version = Version::parse("1.0.0").unwrap();
        let dev = dev();
        let host = host();
        let host_features = strings(&["default", "f1"]);
        let target_features = strings(&[]);
        let nodes = [
            node("feat-a", &version, true, &host_features, Some(&host)),
            node("feat-a", &version, false, &target_features, Some(&dev)),
        ];
        let resolved_node = resolve_named(
            nodes,
            true,
            &evidence("feat-a", "1.0.0", true, &scan(&[]), dev.clone()),
        )
        .expect("spelled target resolves");
        assert!(!resolved_node.host_side);
        assert_eq!(resolved_node.features, target_features.as_slice());
    }

    /// Under a graph resolved with a spelled `--target`, a flagless
    /// invocation is the host-side node — including when its set is a
    /// strict subset of the target side's.
    #[test]
    fn a_flagless_invocation_under_a_target_graph_takes_the_host_node() {
        let version = Version::parse("1.0.0").unwrap();
        let dev = dev();
        let host = host();
        let host_features = strings(&["default"]);
        let target_features = strings(&["default", "f1", "f2"]);
        let nodes = [
            node("both", &version, true, &host_features, Some(&host)),
            node("both", &version, false, &target_features, Some(&dev)),
        ];
        let resolved_node = resolve_named(
            nodes,
            true,
            &evidence("both", "1.0.0", false, &scan(&["default"]), host.clone()),
        )
        .expect("flagless invocation under a target graph is host");
        assert!(resolved_node.host_side);
        assert_eq!(resolved_node.features, host_features.as_slice());
    }

    /// A native build's twin under dev: the two halves state different
    /// profiles — the target side's `debuginfo=2` against the host
    /// side's build-override `0` — so each compile resolves to its own
    /// node however the scan reads.
    #[test]
    fn a_native_build_twin_resolves_by_its_stated_profile() {
        let version = Version::parse("1.0.0").unwrap();
        let dev = dev();
        let host = host();
        let features = strings(&["default"]);
        let nodes = [
            node("both", &version, true, &features, Some(&host)),
            node("both", &version, false, &features, Some(&dev)),
        ];
        let resolved_node = resolve_named(
            nodes,
            false,
            &evidence("both", "1.0.0", false, &scan(&["default"]), host.clone()),
        )
        .expect("the build-override compile resolves host");
        assert!(resolved_node.host_side);
        let resolved_node = resolve_named(
            nodes,
            false,
            &evidence("both", "1.0.0", false, &scan(&["default"]), dev.clone()),
        )
        .expect("the dev compile resolves target");
        assert!(!resolved_node.host_side);
    }

    /// A twin pair under `CARGO_PROFILE_DEV_DEBUG=0`: both halves
    /// state the same `debuginfo=0` profile, so the profile cannot
    /// split them — the resolved feature sets still can, by equality:
    /// the compile's `--cfg feature="…"` list IS the set cargo spelled
    /// from `unit.features` (stow#596).
    #[test]
    fn a_twin_under_a_debugless_dev_profile_resolves_by_equality() {
        let version = Version::parse("1.0.0").unwrap();
        let host_features = strings(&["default"]);
        let target_features = strings(&["default", "f1"]);
        let stripped = profile("0", 0, true, true);
        let nodes = [
            node("both", &version, true, &host_features, Some(&stripped)),
            node("both", &version, false, &target_features, Some(&stripped)),
        ];
        // The common shape: the host set is a strict subset of the
        // target set, but each compile's scan IS its own set, so the
        // host compile equals the host set and the target compile
        // equals the target set.
        let resolved_node = resolve_named(
            nodes,
            false,
            &evidence(
                "both",
                "1.0.0",
                false,
                &scan(&["default"]),
                stripped.clone(),
            ),
        )
        .expect("the host compile's scan equals the host set");
        assert!(resolved_node.host_side);
        let resolved_node = resolve_named(
            nodes,
            false,
            &evidence(
                "both",
                "1.0.0",
                false,
                &scan(&["default", "f1"]),
                stripped.clone(),
            ),
        )
        .expect("the target compile's scan equals the target set");
        assert!(!resolved_node.host_side);
    }

    /// Disjoint feature sets split by equality the same way.
    #[test]
    fn a_twin_with_disjoint_feature_sets_resolves_by_equality() {
        let version = Version::parse("1.0.0").unwrap();
        let host_features = strings(&["host-only"]);
        let target_features = strings(&["target-only"]);
        let stripped = profile("0", 0, true, true);
        let nodes = [
            node("both", &version, true, &host_features, Some(&stripped)),
            node("both", &version, false, &target_features, Some(&stripped)),
        ];
        let resolved_node = resolve_named(
            nodes,
            false,
            &evidence(
                "both",
                "1.0.0",
                false,
                &scan(&["host-only"]),
                stripped.clone(),
            ),
        )
        .expect("the host scan resolves host");
        assert!(resolved_node.host_side);
        let resolved_node = resolve_named(
            nodes,
            false,
            &evidence(
                "both",
                "1.0.0",
                false,
                &scan(&["target-only"]),
                stripped.clone(),
            ),
        )
        .expect("the target scan resolves target");
        assert!(!resolved_node.host_side);
    }

    /// A twin pair under a release build-override on host units: the
    /// host half states `opt-level=0` against the target's `3`, so the
    /// profiles alone split them — the comparison is over full profiles,
    /// not a dev assumption (stow#596).
    #[test]
    fn a_twin_under_a_release_host_override_resolves_by_profile() {
        let version = Version::parse("1.0.0").unwrap();
        let release = release();
        let release_host = release_host();
        let features = strings(&["default"]);
        let nodes = [
            node("both", &version, true, &features, Some(&release_host)),
            node("both", &version, false, &features, Some(&release)),
        ];
        let resolved_node = resolve_named(
            nodes,
            false,
            &evidence(
                "both",
                "1.0.0",
                false,
                &scan(&["default"]),
                release_host.clone(),
            ),
        )
        .expect("the release host profile resolves host");
        assert!(resolved_node.host_side);
        let resolved_node = resolve_named(
            nodes,
            false,
            &evidence("both", "1.0.0", false, &scan(&["default"]), release.clone()),
        )
        .expect("the release profile resolves target");
        assert!(!resolved_node.host_side);
    }

    /// A `--release` consumer whose host/target pair cargo merged into
    /// one unit: the resolver mints two nodes but cargo ran a single
    /// compile — the target node's — so the host node states no profile
    /// and the merged compile resolves to the target node (stow#596).
    #[test]
    fn a_merged_twin_resolves_to_the_target_node() {
        let version = Version::parse("1.0.0").unwrap();
        let features = strings(&["default", "std"]);
        let merged = release();
        let nodes = [
            node("libc", &version, true, &features, None),
            node("libc", &version, false, &features, Some(&merged)),
        ];
        let resolved_node = resolve_named(
            nodes,
            false,
            &evidence(
                "libc",
                "1.0.0",
                false,
                &scan(&["default", "std"]),
                merged.clone(),
            ),
        )
        .expect("the merged compile is the target node's");
        assert!(!resolved_node.host_side);
        assert_eq!(resolved_node.features, features.as_slice());
    }

    /// An invocation whose profile no node's stated profile matches is
    /// an error naming the crate — never a guessed side (stow#596).
    #[test]
    fn a_compile_matching_no_nodes_profile_is_an_error() {
        let version = Version::parse("1.0.0").unwrap();
        let dev = dev();
        let host = host();
        let features = strings(&["default"]);
        let nodes = [
            node("both", &version, true, &features, Some(&host)),
            node("both", &version, false, &features, Some(&dev)),
        ];
        let error = resolve_named(
            nodes,
            false,
            &evidence("both", "1.0.0", false, &scan(&["default"]), release()),
        )
        .expect_err("no matching profile errors");
        assert!(
            error.to_string().contains("both 1.0.0"),
            "the error names the unit: {error}"
        );
    }

    /// A twin whose stated profiles tie and whose scan equals neither
    /// node's set — a kept-apart same-feature pair under a debugless
    /// profile, or a build-script-inflated scan — is an error, not a
    /// guess (stow#596).
    #[test]
    fn a_twin_nothing_distinguishes_is_an_error() {
        let version = Version::parse("1.0.0").unwrap();
        let features = strings(&["default"]);
        let stripped = profile("0", 0, true, true);
        let nodes = [
            node("both", &version, true, &features, Some(&stripped)),
            node("both", &version, false, &features, Some(&stripped)),
        ];
        let error = resolve_named(
            nodes,
            false,
            &evidence(
                "both",
                "1.0.0",
                false,
                &scan(&["default", "extra"]),
                stripped.clone(),
            ),
        )
        .expect_err("an unsplittable twin errors");
        assert!(
            error.to_string().contains("both 1.0.0"),
            "the error names the unit: {error}"
        );
    }

    /// A native build's twin where the scan covers both resolved sets:
    /// under dev the profiles still differ, so the invocation's own
    /// profile picks its side — the build-script `cargo:rustc-cfg`
    /// inflation cannot hide it (stow#615, stow#596).
    #[test]
    fn a_scan_covering_both_sides_falls_to_the_profiles() {
        let version = Version::parse("1.0.0").unwrap();
        let dev = dev();
        let host = host();
        let host_features = strings(&["winapi-x", "default"]);
        let target_features = strings(&["winapi-x", "default", "winapi-y"]);
        let nodes = [
            node("winapi", &version, true, &host_features, Some(&host)),
            node("winapi", &version, false, &target_features, Some(&dev)),
        ];
        // The build script's `cargo:rustc-cfg` output inflates the scan
        // past both resolved sets.
        let inflated = scan(&["winapi-x", "default", "winapi-y", "winapi-z"]);
        let resolved_node = resolve_named(
            nodes,
            false,
            &evidence("winapi", "1.0.0", false, &inflated, host.clone()),
        )
        .expect("the profile arbitrates");
        assert!(resolved_node.host_side);
        let nodes = [
            node("winapi", &version, true, &host_features, Some(&host)),
            node("winapi", &version, false, &target_features, Some(&dev)),
        ];
        let resolved_node = resolve_named(
            nodes,
            false,
            &evidence("winapi", "1.0.0", false, &inflated, dev.clone()),
        )
        .expect("the profile arbitrates");
        assert!(!resolved_node.host_side);
    }

    /// A unit under `[profile.dev.package."*"] opt-level = 3` (no named
    /// profile) resolves cleanly to `ResolvedUnitNode::LocalOnly` with its
    /// cargo-resolved features rather than failing graph resolution.
    #[test]
    fn an_unnamed_profile_unit_resolves_as_local_only() {
        let version = Version::parse("1.0.0").unwrap();
        let dev_opt3 = profile("3", 2, true, true);
        let host = host();
        let target_features = strings(&["default", "std"]);
        let host_features = strings(&["default"]);
        let nodes = [
            node("dep", &version, true, &host_features, Some(&host)),
            NodeCoordinates {
                crate_name: "dep",
                version: &version,
                host_side: false,
                features: &target_features,
                profile: Some(&dev_opt3),
                named: false,
            },
        ];
        match resolve_unit_node(
            nodes,
            false,
            &evidence(
                "dep",
                "1.0.0",
                false,
                &scan(&["default", "std"]),
                dev_opt3.clone(),
            ),
        )
        .expect("unnamed profile resolves as LocalOnly")
        {
            ResolvedUnitNode::LocalOnly(resolved) => {
                assert!(!resolved.host_side);
                assert_eq!(resolved.features, target_features.as_slice());
            }
            ResolvedUnitNode::Named(_) => panic!("unnamed profile must not resolve as Named"),
        }
        match resolve_unit_node(
            nodes,
            false,
            &evidence("dep", "1.0.0", false, &scan(&["default"]), host.clone()),
        )
        .expect("host side remains Named")
        {
            ResolvedUnitNode::Named(resolved) => {
                assert!(resolved.host_side);
                assert_eq!(resolved.features, host_features.as_slice());
            }
            ResolvedUnitNode::LocalOnly(_) => panic!("host side must remain Named"),
        }
    }

    /// A non-build-script crate (`syn 3.0.10`) whose actual rustc argv carries
    /// `--cfg feature="extra-traits"` must be rejected when a stale
    /// `UnitNodeTable` lacks `"extra-traits"`.
    #[test]
    fn non_build_script_crate_rejects_stale_feature_mismatch() {
        let version = Version::parse("3.0.10").unwrap();
        let dev = dev();
        let stale_features = strings(&["default", "derive", "parsing", "printing", "proc-macro"]);
        let nodes = [node("syn", &version, false, &stale_features, Some(&dev))];
        let actual_scan = scan(&[
            "default",
            "derive",
            "extra-traits",
            "parsing",
            "printing",
            "proc-macro",
        ]);
        let error = resolve_unit_features(
            nodes,
            false,
            &evidence("syn", "3.0.10", false, &actual_scan, dev.clone()),
            &BuildScriptFeatures::None,
        )
        .expect_err("stale UnitNodeTable lacking extra-traits must be rejected");
        assert!(
            error.to_string().contains("syn 3.0.10"),
            "error names crate and version: {error}"
        );
    }

    /// A build-script crate (`target-lexicon`) emitting
    /// `cargo:rustc-cfg=feature="rust_1_40"` (and `cargo::rustc-cfg=...`) in
    /// `OUT_DIR/../output` resolves cleanly to Cargo's feature set (`stow#615`).
    #[test]
    fn build_script_crate_emitted_feature_from_out_dir_resolves_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let build_run = dir
            .path()
            .join("debug/build/target-lexicon-0123456789abcdef");
        let out_dir = build_run.join("out");
        std::fs::create_dir_all(&out_dir).expect("create out_dir");
        std::fs::write(
            build_run.join("output"),
            "cargo:rustc-cfg=feature=\"rust_1_40\"\ncargo::rustc-cfg=feature=\"rust_1_50\"\ncargo:rustc-cfg=unix_like\n",
        )
        .expect("write build-script output");

        let emitted = BuildScriptFeatures::from_out_dir("target-lexicon", Some(&out_dir));
        assert_eq!(
            emitted,
            BuildScriptFeatures::Emitted(scan(&["rust_1_40", "rust_1_50"]))
        );

        let version = Version::parse("0.12.16").unwrap();
        let dev = dev();
        let cargo_features = strings(&["default", "std"]);
        let nodes = [node(
            "target-lexicon",
            &version,
            false,
            &cargo_features,
            Some(&dev),
        )];
        let resolved = resolve_unit_features(
            nodes,
            false,
            &evidence(
                "target-lexicon",
                "0.12.16",
                false,
                &scan(&["default", "std", "rust_1_40"]),
                dev.clone(),
            ),
            &emitted,
        )
        .expect("verified build-script feature cfg must resolve cleanly");
        assert!(resolved.named);
        assert_eq!(resolved.features, cargo_features.as_slice());
    }

    /// A build-script crate whose `feature_scan` carries an extra feature
    /// (`extra-traits`) absent from BOTH `node.features` and `OUT_DIR/../output`
    /// is rejected, and a missing/unreadable `OUT_DIR/../output` fails closed.
    #[test]
    fn build_script_crate_rejects_unemitted_or_unverified_features() {
        let dir = tempfile::tempdir().expect("tempdir");
        let build_run = dir
            .path()
            .join("debug/build/target-lexicon-0123456789abcdef");
        let out_dir = build_run.join("out");
        std::fs::create_dir_all(&out_dir).expect("create out_dir");
        std::fs::write(
            build_run.join("output"),
            "cargo:rustc-cfg=feature=\"rust_1_40\"\n",
        )
        .expect("write build-script output");

        let emitted = BuildScriptFeatures::from_out_dir("target-lexicon", Some(&out_dir));
        let version = Version::parse("0.12.16").unwrap();
        let dev = dev();
        let cargo_features = strings(&["default", "std"]);
        let nodes = [node(
            "target-lexicon",
            &version,
            false,
            &cargo_features,
            Some(&dev),
        )];
        resolve_unit_features(
            nodes,
            false,
            &evidence(
                "target-lexicon",
                "0.12.16",
                false,
                &scan(&["default", "std", "rust_1_40", "extra-traits"]),
                dev.clone(),
            ),
            &emitted,
        )
        .expect_err("feature absent from node.features and OUT_DIR/../output must be rejected");

        // Missing `output` file beside `OUT_DIR` -> `Unverified` -> fails closed.
        std::fs::remove_file(build_run.join("output")).expect("remove output");
        let unverified = BuildScriptFeatures::from_out_dir("target-lexicon", Some(&out_dir));
        assert_eq!(unverified, BuildScriptFeatures::Unverified);
        resolve_unit_features(
            nodes,
            false,
            &evidence(
                "target-lexicon",
                "0.12.16",
                false,
                &scan(&["default", "std"]),
                dev.clone(),
            ),
            &unverified,
        )
        .expect_err("unreadable OUT_DIR/../output must fail closed");
    }

    /// Any crate whose `UnitNode` claims a feature missing from `feature_scan`
    /// is rejected (stale superset in `UnitNodeTable`).
    #[test]
    fn node_feature_missing_from_scan_is_rejected() {
        let version = Version::parse("1.0.0").unwrap();
        let dev = dev();
        let node_features = strings(&["default", "extra-traits"]);
        let nodes = [node("syn", &version, false, &node_features, Some(&dev))];
        resolve_unit_features(
            nodes,
            false,
            &evidence("syn", "1.0.0", false, &scan(&["default"]), dev.clone()),
            &BuildScriptFeatures::None,
        )
        .expect_err("node feature missing from argv scan must be rejected");
        resolve_unit_features(
            nodes,
            false,
            &evidence("syn", "1.0.0", false, &scan(&["default"]), dev.clone()),
            &BuildScriptFeatures::Emitted(scan(&["extra-traits"])),
        )
        .expect_err("node feature missing from argv scan must be rejected even with build script");
    }

    /// Native twin with identical profile, identical features, and identical
    /// `named` resolves cleanly for serving via `resolve_unit_features` while
    /// `resolve_unit_node` remains strict for callers needing `host_side`.
    #[test]
    fn identical_native_twin_resolves_for_serving() {
        let version = Version::parse("0.4.0").unwrap();
        let stripped = profile("0", 0, true, true);
        let features = strings(&["default", "std"]);
        let nodes = [
            node("terminal_size", &version, true, &features, Some(&stripped)),
            node("terminal_size", &version, false, &features, Some(&stripped)),
        ];
        let unit_scan = scan(&["default", "std"]);
        let unit = evidence(
            "terminal_size",
            "0.4.0",
            false,
            &unit_scan,
            stripped.clone(),
        );
        // `resolve_unit_node` still refuses because `host_side` is ambiguous.
        resolve_unit_node(nodes, false, &unit)
            .expect_err("resolve_unit_node stays strict when host_side cannot be determined");
        // Serving resolution succeeds cleanly because both sides agree on
        // `features` and `named` and match the argv scan.
        let resolved = resolve_unit_features(nodes, false, &unit, &BuildScriptFeatures::None)
            .expect("identical native twin resolves cleanly for serving");
        assert!(resolved.named);
        assert_eq!(resolved.features, features.as_slice());
    }

    /// Native twin with identical profile and features but conflicting `named`
    /// flags still errors: a local-only unnamed unit must never be conflated
    /// with a public named node.
    #[test]
    fn conflicting_named_native_twin_still_errors() {
        let version = Version::parse("1.0.0").unwrap();
        let stripped = profile("0", 0, true, true);
        let features = strings(&["default"]);
        let nodes = [
            NodeCoordinates {
                crate_name: "serde",
                version: &version,
                host_side: true,
                features: &features,
                profile: Some(&stripped),
                named: true,
            },
            NodeCoordinates {
                crate_name: "serde",
                version: &version,
                host_side: false,
                features: &features,
                profile: Some(&stripped),
                named: false,
            },
        ];
        let unit_scan = scan(&["default"]);
        let unit = evidence("serde", "1.0.0", false, &unit_scan, stripped.clone());
        resolve_unit_features(nodes, false, &unit, &BuildScriptFeatures::None)
            .expect_err("twin disagreeing on named must error");
    }

    /// Build-script-inflated native twin with identical profiles and distinct
    /// Cargo features splits cleanly once verified build-script feature cfgs
    /// are accounted for, while remaining an error if the emitted feature
    /// overlaps the differing Cargo feature.
    #[test]
    fn build_script_inflated_distinct_feature_twin_splits_cleanly() {
        let version = Version::parse("1.0.0").unwrap();
        let stripped = profile("0", 0, true, true);
        let host_features = strings(&["default"]);
        let target_features = strings(&["default", "std"]);
        let nodes = [
            node("winapi", &version, true, &host_features, Some(&stripped)),
            node("winapi", &version, false, &target_features, Some(&stripped)),
        ];
        let emitted = BuildScriptFeatures::Emitted(scan(&["rust_1_40"]));

        let host_resolved = resolve_unit_features(
            nodes,
            false,
            &evidence(
                "winapi",
                "1.0.0",
                false,
                &scan(&["default", "rust_1_40"]),
                stripped.clone(),
            ),
            &emitted,
        )
        .expect("host side splits cleanly despite build-script cfg");
        assert_eq!(host_resolved.features, host_features.as_slice());

        let target_resolved = resolve_unit_features(
            nodes,
            false,
            &evidence(
                "winapi",
                "1.0.0",
                false,
                &scan(&["default", "std", "rust_1_40"]),
                stripped.clone(),
            ),
            &emitted,
        )
        .expect("target side splits cleanly despite build-script cfg");
        assert_eq!(target_resolved.features, target_features.as_slice());

        // When the build script itself emitted the differing feature `"std"`,
        // both sides are consistent with `{"default", "std"}` — fail rather
        // than guessing.
        resolve_unit_features(
            nodes,
            false,
            &evidence(
                "winapi",
                "1.0.0",
                false,
                &scan(&["default", "std"]),
                stripped.clone(),
            ),
            &BuildScriptFeatures::Emitted(scan(&["std"])),
        )
        .expect_err("ambiguous build-script feature overlapping twin diff must error");
    }
}
