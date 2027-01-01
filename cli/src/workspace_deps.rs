use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use async_process::Command;
use cargo_lock::{Lockfile, package::SourceId};
use glob::glob;
use semver::Version;
use serde::Deserialize;
use stow_types::api::{ResolvedDependencyGraphDependency, ResolvedDependencyGraphEntry};
use stow_types::env_name;
use stow_types::error::Context;
use stow_types::node_profile::{CargoUnitProfile, CompilerFlag, DeploymentTargets, NodeProfile};
use stow_types::public_cache::{UnitKind, UnitSide};

use crate::cargo_cmd::MetadataArgs;
use crate::session_env::SessionEnv;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct SelectedRegistryDependency {
    /// Every extern name this node is a direct dependency under —
    /// renamed deps across roots spell their own (`once_cell` beside
    /// `oc = { package = "once_cell" }`), and rustc needs each.
    pub extern_names: BTreeSet<String>,
    pub crate_name: String,
    pub version: Version,
    /// Cargo's recorded features for this side — never unioned across
    /// sides; a crate that is direct on both lands as two entries.
    pub features: Vec<String>,
    /// Which half of the unit graph the dependency edge lands on.
    pub host_side: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct PackageKey {
    pub(crate) crate_name: String,
    pub(crate) version: Version,
    pub(crate) source: Option<String>,
}

/// Non-additive features detected in one unpacked crates.io package
/// referenced by an [`ExpandedDependencyGraph`] (stow#1668).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PackageNonAdditiveFeatures {
    pub crate_name: stow_types::identity::CrateName,
    pub version: Version,
    pub features: stow_types::non_additive::FeatureEvidence,
}

/// The units cargo compiles for the wrapped command — one
/// `cargo <subcommand> --unit-graph` run — projected onto the facts
/// the local index resolver needs.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ExpandedDependencyGraph {
    /// The normalized expanded graph the resolver and the admissions
    /// request both consume.
    pub entries: Vec<ResolvedDependencyGraphEntry>,
    /// The roots' direct registry externs, from the same unit graph.
    pub direct_dependencies: Vec<SelectedRegistryDependency>,
    /// Every local (path-source) package manifest cargo read for this
    /// answer, with its content hash — path deps outside the workspace
    /// root are inputs too, so the persisted copy verifies these on
    /// load instead of trying to name them in the cache key.
    pub local_manifests: Vec<LocalManifestHash>,
    /// The raw `cargo --unit-graph` stdout this graph was expanded
    /// from — the build stage's dependency-context check projects this
    /// onto the shared [`stow_types::unit_graph::TaskUnit`] model
    /// (stow#588).
    pub raw_unit_graph: Vec<u8>,
    /// Additional inputs in effect when Cargo resolved the graph.
    /// None means the arguments cannot be reproduced in a public build.
    pub compiler_inputs: Option<ProjectInputs>,
    /// Per-package non-additive features detected from unpacked registry
    /// package directories when this graph was expanded (stow#1668).
    /// Stored directly so warm builds reading this graph never re-walk
    /// registry source trees.
    pub non_additive_features: Vec<PackageNonAdditiveFeatures>,
}

impl ExpandedDependencyGraph {
    /// Per-package non-additive features detected from unpacked registry
    /// package directories referenced by `raw_unit_graph` (stow#1668).
    #[must_use]
    pub fn non_additive_features(
        &self,
    ) -> BTreeMap<
        (stow_types::identity::CrateName, semver::Version),
        stow_types::non_additive::FeatureEvidence,
    > {
        let mut observations = BTreeMap::new();
        for entry in &self.non_additive_features {
            let key = (entry.crate_name.clone(), entry.version.clone());
            entry.features.clone().record(observations.entry(key));
        }
        observations
    }

    /// The units cargo's unit graph compiled, in the shared task-unit
    /// model — the identity lens `resolved_task_graph` projects (stow#588).
    ///
    /// `target` is the triple cargo was given (`None` for the native
    /// spelling), `host_triple` the runner family's host triple the
    /// `platform: null` units compile for.
    ///
    /// # Errors
    /// Re-parse failures and the conversion's consistency checks — see
    /// [`unit_graph_task_units`].
    pub fn task_units(
        &self,
        target: Option<&str>,
        host_triple: &str,
    ) -> stow_types::error::Result<Vec<stow_types::unit_graph::TaskUnit>> {
        Ok(self
            .task_units_with_origins(target, host_triple)?
            .into_iter()
            .map(|(unit, _)| unit)
            .collect())
    }

    /// [`task_units`] annotated with the index of the cargo unit that
    /// emitted each task unit — a both-reachable lib's re-split host
    /// and target twins carry the same index, which is cargo's
    /// host/target sharing verdict made visible (stow#723).
    ///
    /// # Errors
    /// As [`ExpandedDependencyGraph::task_units`].
    pub fn task_units_with_origins(
        &self,
        target: Option<&str>,
        host_triple: &str,
    ) -> stow_types::error::Result<Vec<(stow_types::unit_graph::TaskUnit, u32)>> {
        unit_graph_task_units(
            &self.unit_graph()?,
            target,
            host_triple,
            self.compiler_inputs.as_ref(),
        )
    }

    fn unit_graph(&self) -> stow_types::error::Result<UnitGraph<'_>> {
        let graph: UnitGraph<'_> = serde_json::from_slice(&self.raw_unit_graph)
            .wrap_err("parse cargo --unit-graph JSON")?;
        if graph.version != 1 {
            return Err(stow_types::stow_error!(
                "cargo --unit-graph reported version {}; only version 1 is understood",
                graph.version
            ));
        }
        Ok(graph)
    }

    /// The compile profile cargo states for each node of this graph,
    /// keyed by node identity `(crate, version, host_side)` — the
    /// [`crate::unit_node::NodeProfiles`] a compiled unit's side resolves
    /// against (stow#596).
    ///
    /// A lib unit reachable on both sides under the native spelling is
    /// the twin cargo merged into one compile — the target node's —
    /// so its profile lands on the target node only: the re-split host
    /// node has no compile of its own in this build to state a profile
    /// for, and nothing on an invocation could prove it.
    ///
    /// `target` is the triple cargo was given (`None` native).
    ///
    /// # Errors
    /// As [`ExpandedDependencyGraph::task_units`], or a profile field
    /// spelling cargo documents but this parser does not cover.
    pub fn node_profiles(
        &self,
        target: Option<&str>,
    ) -> stow_types::error::Result<crate::unit_node::NodeProfiles> {
        unit_node_profiles(&self.unit_graph()?, target, |_, _, _| {})
    }

    /// Build the [`crate::unit_node::UnitNodeTable`] for this graph in one
    /// pass over `raw_unit_graph`, populating cargo's resolved features for
    /// unnamed-profile units (e.g. `[profile.dev.package."*"] opt-level = 3`)
    /// so local-cache (`local-crates-io`) storage and serving work cleanly.
    ///
    /// # Errors
    /// As [`ExpandedDependencyGraph::node_profiles`].
    pub fn unit_node_table(
        &self,
        target: Option<&str>,
    ) -> stow_types::error::Result<crate::unit_node::UnitNodeTable> {
        Ok(self.unit_node_plan(target)?.0)
    }

    /// Capture what Cargo actually compiles alongside the node table.
    /// A check still links host dependencies and procedural macros.
    pub(crate) fn unit_node_plan(
        &self,
        target: Option<&str>,
    ) -> stow_types::error::Result<(crate::unit_node::UnitNodeTable, UnitOutputs)> {
        let mut features = BTreeMap::new();
        let mut outputs = UnitOutputs::new();
        let profiles = unit_node_profiles(&self.unit_graph()?, target, |key, unit, kind| {
            let mut enabled = unit
                .features
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>();
            enabled.sort();
            enabled.dedup();
            features.insert(key.clone(), enabled);
            let (crate_name, version, host) = key;
            let package = crate::resolve::PackageKey {
                crate_name: crate_name.clone(),
                version: version.clone(),
            };
            outputs.entry((package, *host)).or_default().insert(kind);
        })?;
        let nodes = crate::unit_node::UnitNodeTable::from_expanded_with_unnamed_features(
            &self.entries,
            &profiles,
            &features,
            target.is_some(),
        );
        Ok((nodes, outputs))
    }
}

pub type UnitOutputs = BTreeMap<crate::resolve::UnitKey, BTreeSet<UnitKind>>;

/// A manifest cargo read, recorded with its blake3 so a later cache
/// load can check it has not changed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LocalManifestHash {
    pub path: PathBuf,
    pub blake3: String,
}

impl LocalManifestHash {
    /// Whether the file still hashes to the recorded value — a missing
    /// or unreadable manifest is a mismatch, not an error.
    pub fn verify(&self) -> bool {
        manifest_fingerprint(&self.path).is_ok_and(|hash| hash == self.blake3)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceLayout {
    pub(crate) workspace_root: PathBuf,
    pub(crate) manifest_path: PathBuf,
}

pub fn resolve_workspace_layout(
    invocation_dir: &Path,
    manifest_override: Option<&Path>,
) -> stow_types::error::Result<WorkspaceLayout> {
    let selected_manifest = match manifest_override {
        Some(path) => canonicalize_or_original(path),
        None => find_nearest_manifest(invocation_dir)?,
    };
    let Some(selected_dir) = selected_manifest.parent() else {
        return Err(stow_types::stow_error!(
            "manifest path {} has no parent directory",
            selected_manifest.display()
        ));
    };

    if let Some(workspace_root) = find_workspace_root(&selected_manifest)? {
        return Ok(WorkspaceLayout {
            manifest_path: selected_manifest,
            workspace_root,
        });
    }

    Ok(WorkspaceLayout {
        workspace_root: selected_dir.to_path_buf(),
        manifest_path: selected_manifest,
    })
}

/// The registry `(name, version)` pairs `<workspace_root>/Cargo.lock`
/// pins — the units this build compiles as far as the lockfile knows
/// (stow#617). The serve map's local half is this read's only consumer,
/// and it asks for the lockfile and nothing else: no manifest, no
/// member walk, no feature resolution.
///
/// `Ok(None)` when the lockfile does not exist: cargo writes it during
/// this very build, so absence is a defined state — the build carries
/// no local half — not an error and not a warning (stow#608).
#[tracing::instrument(name = "stow.workspace.lockfile_registry_packages", skip_all)]
pub fn lockfile_registry_packages(
    workspace_root: &Path,
) -> stow_types::error::Result<Option<BTreeSet<(String, Version)>>> {
    let lockfile_path = workspace_root.join("Cargo.lock");
    if !lockfile_path.exists() {
        return Ok(None);
    }
    let lockfile = Lockfile::load(&lockfile_path).map_err(|error| {
        stow_types::stow_error!("load lockfile {}: {error}", lockfile_path.display())
    })?;
    Ok(Some(
        lockfile
            .packages
            .iter()
            .filter(|package| package.source.as_ref().is_some_and(SourceId::is_registry))
            .map(|package| (package.name.to_string(), package.version.clone()))
            .collect(),
    ))
}

/// Re-run the wrapped cargo subcommand as `cargo <subcommand>
/// --unit-graph` with the user's own arguments (stow#551).
///
/// `target` is the triple cargo was given — by `--target`, by
/// `CARGO_BUILD_TARGET`, or by `build.target` — and `None` when the
/// build is native. Several given targets resolve side-by-side in
/// cargo's graph; units for a target other than `target` are never
/// nodes (stow serves one target's units), so they are filtered by
/// `platform` rather than merged.
///
/// # Errors
///
/// Fails when cargo rejects the invocation or reports a unit-graph
/// format version this code does not understand, and when the graph's
/// own consistency checks trip — see [`expanded_dependency_graph`].
#[tracing::instrument(name = "stow.workspace_deps.unit_graph", skip_all)]
#[allow(clippy::too_many_arguments)]
pub async fn resolve_exact_dependency_graph(
    manifest_path: &Path,
    action: &str,
    cargo_args: &[OsString],
    target: Option<&str>,
    current_dir: &Path,
    host_triple: &str,
    rustc_version: &stow_types::identity::WireRustcVersion,
    env: &SessionEnv,
) -> stow_types::error::Result<ExpandedDependencyGraph> {
    resolve_graph(
        manifest_path,
        action,
        cargo_args,
        target,
        current_dir,
        host_triple,
        rustc_version,
        env,
        FeatureMatching::Exact,
    )
    .await
}

/// Only consumer-side substitution needs to read the package sources.
/// A pinned build or miss report cannot choose a different feature set.
#[derive(Clone, Copy)]
pub enum FeatureMatching {
    Exact,
    Additive,
}

#[allow(clippy::too_many_arguments)]
pub async fn resolve_graph(
    manifest_path: &Path,
    action: &str,
    cargo_args: &[OsString],
    target: Option<&str>,
    current_dir: &Path,
    host_triple: &str,
    rustc_version: &stow_types::identity::WireRustcVersion,
    env: &SessionEnv,
    matching: FeatureMatching,
) -> stow_types::error::Result<ExpandedDependencyGraph> {
    let (mut unit_graph, subcommand) =
        unit_graph_command(manifest_path, action, cargo_args, current_dir, env).await?;
    let unit_graph_output = env
        .output_command(&mut unit_graph)
        .await
        .wrap_err("spawn cargo --unit-graph")?;
    expand_unit_graph_output(
        unit_graph_output,
        subcommand,
        target,
        host_triple,
        rustc_version,
        (current_dir, cargo_args, env),
        matching,
    )
    .await
}

/// The command half of [`resolve_exact_dependency_graph`]: the `cargo
/// <subcommand> --unit-graph` invocation, built but not yet spawned,
/// and the subcommand name the failure's error text uses (stow#667).
/// `cargo` resolves through `env`'s `PATH` and the child runs with
/// exactly `env`'s variables — its `CARGO_HOME` included, which the
/// `[unstable]` gate reads too — so the query answers for the build's
/// environment, not the process that runs it.
async fn unit_graph_command(
    manifest_path: &Path,
    action: &str,
    cargo_args: &[OsString],
    current_dir: &Path,
    env: &SessionEnv,
) -> stow_types::error::Result<(Command, &'static str)> {
    let subcommand = unit_graph_subcommand(action)?;
    let translated = unit_graph_args(action, cargo_args);
    let mut unit_graph = env.command("cargo")?;
    clear_stow_rustc_wrappers(&mut unit_graph, current_dir, env);
    unit_graph
        .arg(subcommand)
        // Before the user's args: never lands behind a `--` terminator.
        .arg("--unit-graph")
        .arg("-Z")
        .arg("unstable-options")
        .current_dir(current_dir)
        // A build aborts its in-flight analysis when cargo exits: dropping
        // this resolve kills the child rather than orphaning it to keep
        // probing rustc after stow has returned (stow#624).
        .kill_on_drop(true);
    // `-Z` needs nightly cargo or RUSTC_BOOTSTRAP. On a stable channel
    // with no user-set value, the child gets cargo's own channel
    // override instead: cargo treats itself as nightly and accepts
    // `-Z unstable-options`, while rustc — which never reads the
    // variable — keeps answering `--print cfg` as stable, so
    // `cfg(target_thread_local)`-class cfgs stay absent exactly as the
    // user's build sees them (stow#551). RUSTC_BOOTSTRAP would change
    // rustc's answer, so it is never injected; a user-set value passes
    // through untouched because the user's build sees the same cfgs.
    // If a future cargo drops the override, cargo rejects `-Z` and the
    // query fails loudly below — no fallback.
    if env.var_os("RUSTC_BOOTSTRAP").is_none() && cargo_channel_is_stable(current_dir, env).await? {
        unstable_feature_gate(current_dir, &translated, env)?;
        for (key, value) in unit_graph_channel_env() {
            unit_graph.env(key, value);
        }
    }
    // `--offline` is non-negotiable: dropping it makes cargo refresh the
    // crates.io index on each invocation — a multi-second blocking call
    // that turns small projects (clap ~1s vanilla) into 20-second stow
    // runs and explodes the no-slowdown budget.
    if !arg_spelled(&translated, "--offline") {
        unit_graph.arg("--offline");
    }
    if !arg_spelled(&translated, "--manifest-path") && !short_arg_spelled(&translated, b"-m") {
        unit_graph.arg("--manifest-path").arg(manifest_path);
    }
    unit_graph.args(&translated);
    Ok((unit_graph, subcommand))
}

/// Clear `RUSTC_WRAPPER` / `RUSTC_WORKSPACE_WRAPPER` on an internal `cargo
/// --unit-graph` child whenever the resolved cargo configuration points them
/// at stow's own shim.
///
/// The shim passes cargo's `--print` / `-vV` probes through unchanged, so the
/// unit graph is identical, while running probes through stow's wrapper would
/// connect back to the daemon — or respawn a fresh daemon from a detached
/// `__drain-misses` re-derivation right as `stow daemon stop` is waiting for
/// `daemon.lock` to release. A user-configured wrapper stays untouched because
/// it can legitimately change rustc's probe answers (same rule as
/// `mold::link_eval_config`).
fn clear_stow_rustc_wrappers(command: &mut Command, current_dir: &Path, env: &SessionEnv) {
    let (clear_wrapper, clear_workspace_wrapper) = stow_wrappers_to_clear(current_dir, env);
    if clear_wrapper {
        command
            .env("RUSTC_WRAPPER", "")
            .env_remove("CARGO_BUILD_RUSTC_WRAPPER");
    }
    if clear_workspace_wrapper {
        command
            .env("RUSTC_WORKSPACE_WRAPPER", "")
            .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER");
    }
}

/// Compiler inputs shared across one Cargo graph. Explicit target
/// invocations suppress target flags on the host but still pass the
/// deployment environment to every build script and rustc invocation.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProjectInputs {
    flags: Option<Vec<CompilerFlag>>,
    deployment: DeploymentTargets,
}

impl Default for ProjectInputs {
    fn default() -> Self {
        Self {
            flags: Some(Vec::new()),
            deployment: DeploymentTargets::EMPTY,
        }
    }
}

pub const CONFIG_PROBE: &str = "__project-inputs";

/// The first reader can be prediction, enrichment or the miss journal.
/// They can overlap on blocking threads, but must observe one answer.
#[derive(Debug)]
pub struct ConfigProbe {
    detached: bool,
    answer: std::sync::OnceLock<ProbeResult>,
}

#[derive(Debug)]
struct ProbeResult {
    directory: PathBuf,
    arguments: Vec<OsString>,
    target: String,
    inputs: Result<Option<ProjectInputs>, String>,
}

impl ConfigProbe {
    pub(crate) const fn new(detached: bool) -> Self {
        Self {
            detached,
            answer: std::sync::OnceLock::new(),
        }
    }
}

pub fn conditional_target(document: &toml_edit::DocumentMut) -> bool {
    document
        .get("target")
        .and_then(toml_edit::Item::as_table_like)
        .is_some_and(|table| table.iter().any(|(key, _)| key.starts_with("cfg(")))
}

/// cargo-config2 applies `ResolveOptions::env` to config values, but
/// rustc --print cfg inherits the process environment and directory.
/// Evaluate here, before starting a runtime or contacting the daemon.
pub fn write_project_inputs(
    target: &std::ffi::OsStr,
    args: &[OsString],
) -> stow_types::error::Result<()> {
    let target = target
        .to_str()
        .ok_or_else(|| stow_types::stow_error!("non-UTF-8 Cargo target"))?;
    let env = SessionEnv::of_this_process()?;
    let inputs = project_inputs(env.cwd(), args, &env, target)?;
    serde_json::to_writer(std::io::stdout().lock(), &inputs).wrap_err("write Cargo compiler inputs")
}

pub fn project_inputs(
    current_dir: &Path,
    cargo_args: &[OsString],
    env: &SessionEnv,
    target: &str,
) -> stow_types::error::Result<Option<ProjectInputs>> {
    let Some(probe) = &env.config_probe else {
        return read_project_inputs(current_dir, cargo_args, env, target);
    };
    let answer = probe.answer.get_or_init(|| ProbeResult {
        directory: current_dir.to_owned(),
        arguments: cargo_args.to_vec(),
        target: target.to_owned(),
        inputs: read_project_inputs(current_dir, cargo_args, env, target)
            .map_err(|error| error.to_string()),
    });
    if answer.directory != current_dir || answer.arguments != cargo_args || answer.target != target
    {
        return Err(stow_types::stow_error!(
            "Cargo compiler inputs requested for a different invocation in the same session"
        ));
    }
    answer.inputs.clone().map_err(stow_types::error::Error::msg)
}

fn read_project_inputs(
    current_dir: &Path,
    cargo_args: &[OsString],
    env: &SessionEnv,
    target: &str,
) -> stow_types::error::Result<Option<ProjectInputs>> {
    if env
        .config_probe
        .as_ref()
        .is_some_and(|probe| probe.detached)
        && crate::mold::cargo_config_documents(current_dir, cargo_args, env.cargo_home())
            .iter()
            .any(|(_, document)| conditional_target(document))
    {
        let exe = std::env::current_exe().wrap_err("locate Cargo config probe")?;
        let mut command = std::process::Command::new(exe);
        command
            .env_clear()
            .envs(env.environ().iter().cloned())
            .current_dir(current_dir)
            .arg(CONFIG_PROBE)
            .arg(target)
            .args(cargo_args);
        let output = env
            .exec_write_gate()
            .output_command(&mut command)
            .wrap_err("run Cargo config probe")?;
        if !output.status.success() {
            return Err(stow_types::stow_error!(
                "Cargo config probe failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        return serde_json::from_slice(&output.stdout).wrap_err("read Cargo compiler inputs");
    }
    // Cargo's CLI config layer is not evaluated by cargo-config2. An
    // unmodelled override cannot silently turn into a stock compile.
    for (_, doc) in crate::mold::config_arg_documents(current_dir, cargo_args) {
        if doc.get("env").is_some_and(|env| {
            DeploymentTargets::NAMES
                .iter()
                .any(|name| env.get(name).is_some())
        }) {
            return Ok(None);
        }
        let build = doc.get("build").and_then(|item| item.get("rustflags"));
        let per_target = doc
            .get("target")
            .and_then(toml_edit::Item::as_table_like)
            .into_iter()
            .flat_map(|table| table.iter())
            .filter_map(|(_, entry)| entry.get("rustflags"));
        for value in build.into_iter().chain(per_target) {
            if !crate::mold::strip_stow_linker_flags(crate::mold::rustflags_value(value)).is_empty()
            {
                return Ok(None);
            }
        }
    }
    let mut cfg = env
        .cargo_config(current_dir)
        .wrap_err("load Cargo compiler flag configuration")?;
    // A cfg probe must not re-enter the daemon currently planning this unit.
    for wrapper in [
        &mut cfg.build.rustc_wrapper,
        &mut cfg.build.rustc_workspace_wrapper,
    ] {
        if wrapper
            .as_deref()
            .and_then(Path::to_str)
            .is_some_and(crate::commands::is_stow_owned_value)
        {
            *wrapper = None;
        }
    }
    let flags = cfg
        .rustflags(target)
        .wrap_err("resolve Cargo rustflags")?
        .map_or_default(|f| f.flags);
    let deployment = DeploymentTargets::read(|key| {
        let incoming = env.var_os(key);
        let effective = match cfg.env.get(key) {
            Some(value) if value.force || incoming.is_none() => Some(value.value.as_os_str()),
            _ => incoming,
        };
        effective.map(|value| value.to_str().map(str::to_owned))
    });
    let Ok(deployment) = deployment else {
        return Ok(None);
    };
    Ok(Some(ProjectInputs {
        flags: CompilerFlag::parse(&crate::mold::strip_stow_linker_flags(flags)),
        deployment,
    }))
}

fn stow_wrappers_to_clear(current_dir: &Path, env: &SessionEnv) -> (bool, bool) {
    match env.cargo_config(current_dir) {
        Ok(config) => (
            config
                .build
                .rustc_wrapper
                .as_deref()
                .and_then(Path::to_str)
                .is_some_and(crate::commands::is_stow_owned_value),
            config
                .build
                .rustc_workspace_wrapper
                .as_deref()
                .and_then(Path::to_str)
                .is_some_and(crate::commands::is_stow_owned_value),
        ),
        Err(_) => (
            ["RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER"]
                .into_iter()
                .any(|key| {
                    env.var_os(key)
                        .and_then(std::ffi::OsStr::to_str)
                        .is_some_and(crate::commands::is_stow_owned_value)
                }),
            [
                "RUSTC_WORKSPACE_WRAPPER",
                "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            ]
            .into_iter()
            .any(|key| {
                env.var_os(key)
                    .and_then(std::ffi::OsStr::to_str)
                    .is_some_and(crate::commands::is_stow_owned_value)
            }),
        ),
    }
}

/// The read half of [`resolve_exact_dependency_graph`]'s run: the
/// status check, then the parse and the expansion, which walk cargo's
/// whole unit table — input that grows with the workspace — on a
/// blocking thread (stow#624).
async fn expand_unit_graph_output(
    output: async_process::Output,
    subcommand: &str,
    target: Option<&str>,
    host_triple: &str,
    rustc_version: &stow_types::identity::WireRustcVersion,
    (current_dir, cargo_args, env): (&Path, &[OsString], &SessionEnv),
    matching: FeatureMatching,
) -> stow_types::error::Result<ExpandedDependencyGraph> {
    if !output.status.success() {
        return Err(stow_types::stow_error!(
            "cargo {subcommand} --unit-graph failed on toolchain {}: {}",
            rustc_version.as_str(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let stdout = output.stdout;
    let (current_dir, cargo_args, env) =
        (current_dir.to_path_buf(), cargo_args.to_vec(), env.clone());
    let target = target.map(str::to_owned);
    let host_triple = host_triple.to_owned();
    let rustc_version = rustc_version.clone();
    smol::unblock(move || {
        let inputs = project_inputs(
            &current_dir,
            &cargo_args,
            &env,
            target.as_deref().unwrap_or(&host_triple),
        )?;
        expand_with_flags(
            stdout,
            target.as_deref(),
            &host_triple,
            &rustc_version,
            inputs,
            matching,
        )
    })
    .await
}

/// [`resolve_exact_dependency_graph`] under the drain's derivation
/// gate: a stow command connecting to the slot's listener kills the
/// cargo child — killed and reaped before the requester's connection
/// closes, so a released command never queues behind a drain cargo
/// that still holds the package-cache lock (stow#667). `Ok(None)` is
/// the stopped run: the drain keeps the units journaled.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_exact_dependency_graph_stoppable(
    manifest_path: &Path,
    action: &str,
    cargo_args: &[OsString],
    target: Option<&str>,
    current_dir: &Path,
    host_triple: &str,
    rustc_version: &stow_types::identity::WireRustcVersion,
    env: &SessionEnv,
    slot: &mut crate::derive_gate::DerivationSlot,
    build_host: &str,
) -> stow_types::error::Result<Option<ExpandedDependencyGraph>> {
    let (mut unit_graph, subcommand) =
        unit_graph_command(manifest_path, action, cargo_args, current_dir, env).await?;
    // A local unit graph has already evaluated host cfg. Changing just
    // the node's platform would submit edges the builder cannot compile.
    let _probe = if host_triple == build_host {
        None
    } else {
        let host = host_triple.to_owned();
        let gate = env.exec_write_gate().clone();
        let (dir, path) = smol::unblock(move || {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join(format!(
                "{}{host}{}",
                stow_types::host_probe::STEM_PREFIX,
                std::env::consts::EXE_SUFFIX
            ));
            let exe = std::env::current_exe()?;
            gate.write_executable(|| crate::inject::clone_or_copy_new(&exe, &path))?;
            std::io::Result::Ok((dir, path))
        })
        .await
        .wrap_err("materialize Cargo host probe")?;
        // Cargo runs both host probes through the workspace chain. Keep
        // the user's other wrapper in that chain when stow occupies one slot.
        let config = env
            .cargo_config(current_dir)
            .wrap_err("resolve Cargo wrappers for the runner host probe")?;
        let available = |wrapper: Option<&Path>| {
            wrapper.is_none_or(|path| {
                path.as_os_str().is_empty()
                    || path
                        .to_str()
                        .is_some_and(crate::commands::is_stow_owned_value)
            })
        };
        let variable = if available(config.build.rustc_workspace_wrapper.as_deref()) {
            "RUSTC_WORKSPACE_WRAPPER"
        } else if available(config.build.rustc_wrapper.as_deref()) {
            "RUSTC_WRAPPER"
        } else {
            return Err(stow_types::stow_error!(
                "both Cargo wrappers are in use during runner host resolution"
            ));
        };
        unit_graph
            .env(variable, path)
            .env("CARGO_CACHE_RUSTC_INFO", "0");
        Some(dir)
    };
    unit_graph
        .stdout(async_process::Stdio::piped())
        .stderr(async_process::Stdio::piped());
    let mut child = env
        .exec_write_gate()
        .spawn_process_async(async { unit_graph.spawn() })
        .await
        .wrap_err("spawn cargo --unit-graph")?;
    match run_stoppable_child(&mut child, slot).await? {
        Some(output) => expand_unit_graph_output(
            output,
            subcommand,
            target,
            host_triple,
            rustc_version,
            (current_dir, cargo_args, env),
            FeatureMatching::Exact,
        )
        .await
        .map(Some),
        None => Ok(None),
    }
}

/// Drive `child` to its end — both pipes read concurrently so the
/// child never stalls on a full one — or kill it when a stow command
/// connects to the slot's listener (stow#667). The kill is explicit
/// and awaited, not `kill_on_drop`'s: the slot keeps the requester
/// parked on the connection until the child is reaped, so the
/// requester is released only once the child holds no package-cache
/// lock.
///
/// `Ok(None)` is the stopped run.
async fn run_stoppable_child(
    child: &mut async_process::Child,
    slot: &mut crate::derive_gate::DerivationSlot,
) -> stow_types::error::Result<Option<async_process::Output>> {
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| stow_types::stow_error!("the stoppable child's stdout pipe is missing"))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| stow_types::stow_error!("the stoppable child's stderr pipe is missing"))?;
    let pipes = async move {
        let mut out = Vec::new();
        let mut err = Vec::new();
        futures_lite::future::try_zip(
            futures_lite::AsyncReadExt::read_to_end(&mut stdout, &mut out),
            futures_lite::AsyncReadExt::read_to_end(&mut stderr, &mut err),
        )
        .await?;
        std::io::Result::Ok((out, err))
    };
    tokio::select! {
        output = pipes => {
            let (stdout, stderr) = output.wrap_err("read the stoppable child's pipes")?;
            let status = child.status().await.wrap_err("await the stoppable child's exit")?;
            Ok(Some(async_process::Output { status, stdout, stderr }))
        }
        () = slot.stop_requested() => {
            child.kill().wrap_err("kill the stoppable child")?;
            child.status().await.wrap_err("await the stopped child's exit")?;
            Ok(None)
        }
    }
}

/// The read half of [`resolve_exact_dependency_graph`].
///
/// Turns captured `cargo <subcommand> --unit-graph` stdout into the
/// entries, direct dependencies and local manifests.
/// `target` is the triple cargo was given, `None` when the build is
/// native. Exposed so the trusted builder's consumption set can be
/// exercised against a graph fixture without spawning cargo (stow#589).
///
/// # Errors
///
/// Fails when the JSON is not a unit-graph document, the graph's
/// `version` is not 1, a `dependencies`/`roots` index is out of bounds,
/// or a graph unit is unreachable from the roots — cargo reporting a
/// graph this code does not understand is an error, never a guess.
pub fn expanded_dependency_graph(
    unit_graph_json: &[u8],
    target: Option<&str>,
    host_triple: &str,
    rustc_version: &stow_types::identity::WireRustcVersion,
) -> stow_types::error::Result<ExpandedDependencyGraph> {
    expand_with_flags(
        unit_graph_json.to_vec(),
        target,
        host_triple,
        rustc_version,
        Some(ProjectInputs::default()),
        FeatureMatching::Additive,
    )
}

fn expand_with_flags(
    unit_graph_json: Vec<u8>,
    target: Option<&str>,
    host_triple: &str,
    rustc_version: &stow_types::identity::WireRustcVersion,
    compiler_inputs: Option<ProjectInputs>,
    matching: FeatureMatching,
) -> stow_types::error::Result<ExpandedDependencyGraph> {
    let graph: UnitGraph<'_> =
        serde_json::from_slice(&unit_graph_json).wrap_err("parse cargo --unit-graph JSON")?;
    if graph.version != 1 {
        return Err(stow_types::stow_error!(
            "cargo --unit-graph reported version {} (toolchain {}); only version 1 is understood",
            graph.version,
            rustc_version.as_str()
        ));
    }
    let (entries, direct_dependencies, local_manifests) = emit_expanded_graph(
        &graph,
        target,
        host_triple,
        rustc_version,
        compiler_inputs.as_ref(),
    )?;
    let non_additive_features = match matching {
        FeatureMatching::Exact => Vec::new(),
        FeatureMatching::Additive => collect_non_additive_features(&graph),
    };
    Ok(ExpandedDependencyGraph {
        entries,
        direct_dependencies,
        local_manifests,
        raw_unit_graph: unit_graph_json,
        compiler_inputs,
        non_additive_features,
    })
}

fn collect_non_additive_features(graph: &UnitGraph<'_>) -> Vec<PackageNonAdditiveFeatures> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for unit in &graph.units {
        let (name, version, crates_io) = parse_pkg_id(unit.pkg_id);
        if !crates_io {
            continue;
        }
        let (Ok(crate_name), Ok(semver_ver)) = (
            stow_types::identity::CrateName::parse(name),
            semver::Version::parse(version),
        ) else {
            continue;
        };
        // Host, target and build script units often share one tree.
        // A missing path is an observation too, in either order.
        let root = unit
            .target
            .src_path
            .as_deref()
            .and_then(stow_types::non_additive::enclosing_package_dir);
        if !seen.insert((unit.pkg_id, root.clone())) {
            continue;
        }
        let features = root
            .as_deref()
            .map_or_default(stow_types::non_additive::non_additive_features_in_package_dir);
        out.push(PackageNonAdditiveFeatures {
            crate_name,
            version: semver_ver,
            features,
        });
    }
    out
}

/// The cargo subcommand whose unit graph each wrapped action compiles:
/// `predict` answers what `check` compiles, `clippy` lints it, `run`
/// builds, `nextest` builds the units `test` compiles (stow#1456).
/// Only the actions stow wraps reach this mapping.
fn unit_graph_subcommand(action: &str) -> stow_types::error::Result<&'static str> {
    Ok(match action {
        "check" | "predict" | "clippy" => "check",
        "build" | "run" => "build",
        "test" | "nextest" => "test",
        "bench" => "bench",
        "doc" => "doc",
        other => {
            return Err(stow_types::stow_error!(
                "stow action `{other}` has no cargo unit-graph subcommand"
            ));
        }
    })
}

/// Cargo options that consume the following argument as their value when
/// spelled without an attached `=` or short-flag operand.
///
/// Shared by [`unit_graph_args`] and
/// [`crate::lockfile_graph_cache::normalized_args`] so every option walker
/// agrees on which tokens are option operands rather than positional filters
/// or tool-specific flags (stow#1846).
pub const CARGO_VALUED_OPTIONS: &[&[u8]] = &[
    b"-p",
    b"--package",
    b"--exclude",
    b"--bin",
    b"--example",
    b"--test",
    b"--bench",
    b"-F",
    b"--features",
    b"--target",
    b"--profile",
    b"-m",
    b"--manifest-path",
    b"--lockfile-path",
    b"--config",
    b"-C",
    b"-Z",
    b"--jobs",
    b"-j",
    b"--message-format",
    b"--color",
    b"--registry",
    b"--index",
    b"--artifact-dir",
    b"--out-dir",
    b"--target-dir",
    b"--output-format",
];

/// Two-byte short Cargo flags whose value may be attached directly without a
/// space or `=` (e.g. `-pfoo`, `-Fci`, `-j4`, `-Zfoo`, `-Cdir`, `-mCargo.toml`).
const CARGO_SHORT_VALUED_PREFIXES: &[&[u8]] = &[b"-p", b"-F", b"-m", b"-C", b"-Z", b"-j"];

/// The arguments the `cargo <subcommand> --unit-graph` re-run takes for
/// a wrapped action (stow#1456). `check`/`build`/`test`/`predict`
/// forward the user's own arguments verbatim; `clippy` drops the
/// clippy-driver tail and the options only cargo-clippy knows;
/// `nextest` drops its own subcommand word and keeps only the
/// cargo-selection flags `cargo nextest` forwards to the build it
/// runs; `bench` drops the libtest `--` tail and bare positional
/// benchmark-name filters while keeping every Cargo flag and its
/// operand (stow#1846). The lockfile-graph cache key normalizes
/// through the same function so a key names exactly what the re-run
/// reads.
pub fn unit_graph_args(action: &str, cargo_args: &[OsString]) -> Vec<OsString> {
    match action {
        "clippy" => clippy_unit_graph_args(cargo_args),
        "nextest" => nextest_unit_graph_args(cargo_args),
        "bench" => bench_unit_graph_args(cargo_args),
        // A `--` tail is program argv (`run`), never cargo's; neither
        // `run` nor `doc` takes positional filters.
        "run" | "doc" => cargo_args
            .iter()
            .take_while(|arg| arg.as_encoded_bytes() != b"--")
            .cloned()
            .collect(),
        _ => cargo_args.to_vec(),
    }
}

/// `cargo bench` takes an optional positional benchmark-name filter and a
/// `--` tail of libtest arguments; neither shapes the unit graph. Drop only
/// true bare positional tokens before `--` while preserving every Cargo
/// flag and the separate value token following any value-taking option
/// (stow#1846).
fn bench_unit_graph_args(cargo_args: &[OsString]) -> Vec<OsString> {
    let mut kept = Vec::with_capacity(cargo_args.len());
    let mut args = cargo_args
        .iter()
        .take_while(|arg| arg.as_encoded_bytes() != b"--");
    while let Some(arg) = args.next() {
        let bytes = arg.as_encoded_bytes();
        if !bytes.starts_with(b"-") {
            continue;
        }
        kept.push(arg.clone());
        if CARGO_VALUED_OPTIONS.contains(&bytes)
            && let Some(value) = args.next()
        {
            kept.push(value.clone());
        }
    }
    kept
}

/// Options `cargo clippy` parses itself rather than forwarding to
/// `cargo check`; `cargo check` would reject them. Everything after
/// `--` is clippy-driver input and stops the copy.
const CLIPPY_ONLY_FLAGS: &[&[u8]] = &[
    b"--no-deps",
    b"--fix",
    b"--allow-dirty",
    b"--allow-no-vcs",
    b"--allow-staged",
    b"--broken-code",
    b"--ignore-interpolated",
];

/// Clippy's own options that take a value, in either spelling.
const CLIPPY_ONLY_VALUED: &[&[u8]] = &[b"--explain", b"--edition"];

fn clippy_unit_graph_args(cargo_args: &[OsString]) -> Vec<OsString> {
    let mut kept = Vec::with_capacity(cargo_args.len());
    let mut args = cargo_args
        .iter()
        .take_while(|arg| arg.as_encoded_bytes() != b"--");
    'args: while let Some(arg) = args.next() {
        let bytes = arg.as_encoded_bytes();
        if CLIPPY_ONLY_FLAGS.contains(&bytes) {
            continue;
        }
        for flag in CLIPPY_ONLY_VALUED {
            if bytes == *flag {
                args.next();
                continue 'args;
            }
            if bytes
                .strip_prefix(*flag)
                .is_some_and(|rest| rest.starts_with(b"="))
            {
                continue 'args;
            }
        }
        kept.push(arg.clone());
        if CARGO_VALUED_OPTIONS.contains(&bytes)
            && let Some(value) = args.next()
        {
            kept.push(value.clone());
        }
    }
    kept
}

/// The cargo-selection flags `cargo nextest` forwards to the build it
/// runs — the only arguments the test unit-graph re-run may see. A
/// positional names the nextest subcommand or a test-name filter,
/// which the graph does not read, and an unlisted flag is nextest's
/// own, which `cargo test` would reject (stow#1456).
const NEXTEST_CARGO_FLAGS: &[&[u8]] = &[
    b"--lib",
    b"--bins",
    b"--examples",
    b"--tests",
    b"--benches",
    b"--all-targets",
    b"--workspace",
    b"--all",
    b"--all-features",
    b"--no-default-features",
    b"-r",
    b"--release",
    b"--ignore-rust-version",
    b"--locked",
    b"--offline",
    b"--frozen",
];

fn nextest_unit_graph_args(cargo_args: &[OsString]) -> Vec<OsString> {
    let mut kept = Vec::new();
    let mut args = cargo_args
        .iter()
        .take_while(|arg| arg.as_encoded_bytes() != b"--");
    while let Some(arg) = args.next() {
        let bytes = arg.as_encoded_bytes();
        if !bytes.starts_with(b"-") {
            continue;
        }
        // Nextest has its own execution profile. Only --cargo-profile
        // selects the Cargo profile used by its underlying test build.
        if matches!(bytes, b"--profile" | b"-P") {
            args.next();
            continue;
        }
        if bytes == b"--cargo-profile" {
            kept.push(OsString::from("--profile"));
            kept.extend(args.next().cloned());
            continue;
        }
        if let Some(value) = arg
            .to_str()
            .and_then(|s| s.strip_prefix("--cargo-profile="))
        {
            kept.push(OsString::from("--profile"));
            kept.push(OsString::from(value));
            continue;
        }
        if bytes.starts_with(b"--profile=") {
            continue;
        }
        if NEXTEST_CARGO_FLAGS.contains(&bytes) {
            kept.push(arg.clone());
            continue;
        }
        let eq = bytes.iter().position(|&b| b == b'=');
        let name = eq.map_or(bytes, |pos| &bytes[..pos]);
        let is_exact_valued = CARGO_VALUED_OPTIONS.contains(&name);
        let is_attached_short = bytes.len() > 2
            && CARGO_SHORT_VALUED_PREFIXES
                .iter()
                .any(|prefix| bytes.starts_with(prefix));
        if is_exact_valued || is_attached_short {
            kept.push(arg.clone());
            if is_exact_valued
                && eq.is_none()
                && let Some(value) = args.next()
            {
                kept.push(value.clone());
            }
        }
    }
    kept
}

/// `cargo -V`'s channel: `cargo X.Y.Z` is stable; `-nightly`/`-dev`
/// suffixes take `-Z` flags without `RUSTC_BOOTSTRAP`, so the query needs
/// no injection there (beta counts as stable-channel, the same answer
/// cargo's own feature gate gives for `RUSTC_BOOTSTRAP`).
async fn cargo_channel_is_stable(
    current_dir: &Path,
    env: &SessionEnv,
) -> stow_types::error::Result<bool> {
    let mut cmd = env.command("cargo")?;
    cmd.arg("-V")
        .current_dir(current_dir)
        // Dropped with the resolve it answers for (stow#624).
        .kill_on_drop(true);
    let output = env
        .output_command(&mut cmd)
        .await
        .wrap_err("spawn cargo -V")?;
    let version = String::from_utf8_lossy(&output.stdout);
    Ok(!(version.contains("nightly") || version.contains("-dev")))
}

/// cargo's own channel override variable: `nightly` makes cargo accept
/// `-Z` without `RUSTC_BOOTSTRAP`, and rustc never reads it — the
/// probe keeps answering stable cfgs (stow#551).
pub const CARGO_CHANNEL_OVERRIDE: &str = "__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS";

/// The extra environment the unit-graph child needs beyond the user's,
/// reached only when stable cargo must accept `-Z` and the user's own
/// environment does not already unlock it. `RUSTC_BOOTSTRAP` is never
/// set here — it changes rustc's `--print cfg` answer.
fn unit_graph_channel_env() -> Vec<(&'static str, &'static str)> {
    vec![(CARGO_CHANNEL_OVERRIDE, "nightly")]
}

/// Fail when cargo config enables unstable features: under the nightly
/// channel override cargo honors `[unstable]`/`CARGO_UNSTABLE_*`, while
/// the user's stable build ignores them — the query cannot represent
/// that build, so it must not answer.
fn unstable_feature_gate(
    current_dir: &Path,
    cargo_args: &[OsString],
    env: &SessionEnv,
) -> stow_types::error::Result<()> {
    let mut enabled = Vec::<String>::new();
    for (key, _value) in env.environ() {
        let Some(key) = key.to_str() else { continue };
        if let Some(name) = env_name::strip_prefix(key, "CARGO_UNSTABLE_") {
            enabled.push(format!("CARGO_UNSTABLE_{name}"));
        }
    }
    for (source, document) in
        crate::mold::cargo_config_documents(current_dir, cargo_args, env.cargo_home())
    {
        let Some(item) = document.get("unstable") else {
            continue;
        };
        match item.as_table_like() {
            Some(table) => enabled.extend(
                table
                    .iter()
                    .map(|(key, _)| format!("{source}: unstable.{key}")),
            ),
            None => enabled.push(format!("{source}: unstable")),
        }
    }
    if enabled.is_empty() {
        return Ok(());
    }
    enabled.sort();
    Err(stow_types::stow_error!(
        "cargo unstable feature{} enabled, but stable cargo would ignore it outside the unit-graph query: {}",
        if enabled.len() == 1 { " is" } else { "s are" },
        enabled.join(", ")
    ))
}

/// `--unit-graph` kinds that are library compilations.
const LIB_KINDS: &[&str] = &["lib", "rlib", "dylib", "proc-macro", "staticlib", "cdylib"];

/// Real-compilation modes — `cargo check` names its lib units `check`.
fn compile_mode(mode: &str) -> Option<UnitKind> {
    match mode {
        "build" => Some(UnitKind::Linked),
        "check" => Some(UnitKind::Unlinked),
        _ => None,
    }
}

/// The `pkg_id` prefix every crates.io unit carries — alternative-registry
/// packages must not become nodes.
const CRATES_IO_PREFIX: &str = "registry+https://github.com/rust-lang/crates.io-index#";

const HOST: u8 = 1;
const TARGET: u8 = 2;

/// `cargo <subcommand> --unit-graph` stdout, format version 1 (borrowed).
#[derive(Deserialize)]
struct UnitGraph<'a> {
    version: u32,
    #[serde(borrow)]
    units: Vec<Unit<'a>>,
    roots: Vec<u32>,
}

#[derive(Deserialize)]
struct Unit<'a> {
    #[serde(borrow)]
    pkg_id: &'a str,
    target: UnitTarget<'a>,
    /// `null` marks the host half when cargo was given a target; the
    /// triple otherwise. Several targets resolve side-by-side and each
    /// unit records the one it compiles for.
    platform: Option<&'a str>,
    #[serde(borrow)]
    mode: &'a str,
    #[serde(borrow)]
    profile: CargoUnitProfile<'a>,
    #[serde(borrow, default)]
    features: Vec<&'a str>,
    #[serde(borrow, default)]
    dependencies: Vec<UnitDependency<'a>>,
}

#[derive(Deserialize)]
struct UnitTarget<'a> {
    #[serde(borrow)]
    kind: Vec<&'a str>,
    #[serde(default)]
    src_path: Option<PathBuf>,
}

impl UnitTarget<'_> {
    fn task_kind(&self, mode: &str) -> Option<stow_types::unit_graph::TaskUnitKind> {
        use stow_types::unit_graph::TaskUnitKind;
        Some(if mode == "run-custom-build" {
            TaskUnitKind::RunBuildScript
        } else if self.kind == ["custom-build"] {
            TaskUnitKind::BuildScript
        } else if self.kind.iter().any(|kind| LIB_KINDS.contains(kind))
            && compile_mode(mode).is_some()
        {
            TaskUnitKind::Lib
        } else {
            return None;
        })
    }

    fn library_types(
        &self,
        kind: stow_types::unit_graph::TaskUnitKind,
    ) -> stow_types::error::Result<Vec<stow_types::artifact::RustCrateType>> {
        use stow_types::unit_graph::TaskUnitKind;
        // Cargo serializes TargetKind::Lib as its rustc crate types.
        // Script kinds name a Cargo action and have no library outputs.
        if kind == TaskUnitKind::Lib {
            self.kind.iter().map(|kind| kind.parse()).collect()
        } else {
            Ok(Vec::new())
        }
    }
}

#[derive(Deserialize)]
struct UnitDependency<'a> {
    index: u32,
    #[serde(borrow)]
    extern_crate_name: &'a str,
    /// `kind: "build"` marks a build-dependency edge; normal edges carry
    /// `kind: null` or no entry at all.
    #[serde(borrow, default)]
    dep_kinds: Vec<UnitDepKind<'a>>,
}

#[derive(Deserialize)]
struct UnitDepKind<'a> {
    #[serde(borrow)]
    kind: Option<&'a str>,
}

/// A build-dependency edge — its dep unit is always host-side.
fn is_build_dep_edge(dependency: &UnitDependency<'_>) -> bool {
    dependency
        .dep_kinds
        .iter()
        .any(|entry| entry.kind == Some("build"))
}

/// `flag` or `flag=…` appears as a cargo option (before `--` and outside
/// another option's operand) in `args`.
fn arg_spelled(args: &[OsString], flag: &str) -> bool {
    let flag = flag.as_bytes();
    let mut iter = args
        .iter()
        .take_while(|arg| arg.as_encoded_bytes() != b"--");
    while let Some(arg) = iter.next() {
        let bytes = arg.as_encoded_bytes();
        if bytes == flag
            || bytes
                .strip_prefix(flag)
                .is_some_and(|rest| rest.starts_with(b"="))
        {
            return true;
        }
        if CARGO_VALUED_OPTIONS.contains(&bytes) {
            iter.next();
        }
    }
    false
}

/// Short valued option `flag` (e.g. `b"-m"`) appears as `-m <val>`, `-m=<val>`,
/// or `-m<val>` before `--` and outside another option's operand.
fn short_arg_spelled(args: &[OsString], flag: &[u8]) -> bool {
    let mut iter = args
        .iter()
        .take_while(|arg| arg.as_encoded_bytes() != b"--");
    while let Some(arg) = iter.next() {
        let bytes = arg.as_encoded_bytes();
        if bytes == flag || (bytes.len() > flag.len() && bytes.starts_with(flag)) {
            return true;
        }
        if CARGO_VALUED_OPTIONS.contains(&bytes) {
            iter.next();
        }
    }
    false
}

/// The source `Cargo.lock` records for crates.io packages — the
/// `CRATES_IO_PREFIX` without the `#` pkg-id separator.
pub const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// `registry+…#name@version` → (name, version, is-crates-io).
fn parse_pkg_id(pkg_id: &str) -> (&str, &str, bool) {
    match pkg_id
        .rsplit('#')
        .next()
        .and_then(|frag| frag.split_once('@'))
    {
        Some((name, version)) => (name, version, pkg_id.starts_with(CRATES_IO_PREFIX)),
        None => (pkg_id, "", false),
    }
}

/// Per-unit facts the projection consults: `parsed` is `Some` exactly
/// when the unit is a node — non-registry pkg ids (`path+`, `git+`)
/// are not `name@version` and cannot be parsed.
struct UnitInfo<'a> {
    name: &'a str,
    version_str: &'a str,
    /// `Some` exactly when the unit is a node — a crates.io lib in a
    /// real-compilation mode compiled under a named profile
    /// (`unit_infos` computes the flag once). A unit under any other
    /// settings is no node: it is built and served from the local cache
    /// only.
    parsed: Option<(stow_types::identity::CrateName, Version)>,
    /// `Some` for every crates.io lib in a real-compilation mode, named
    /// profile or not — the units a compile can resolve to, and so the
    /// ones a node lookup must know the side of.
    library: Option<((stow_types::identity::CrateName, Version), UnitKind)>,
    /// The named profile of a node unit, `Some` exactly when `parsed` is.
    profile: Option<stow_types::node_profile::NodeProfile>,
}

impl UnitInfo<'_> {
    /// `(CrateName, Version)` of a node unit — the `unit_infos` gate.
    const fn parsed(&self) -> &(stow_types::identity::CrateName, Version) {
        self.parsed.as_ref().expect("node units are parsed")
    }

    /// The named profile of a node unit — the `unit_infos` gate.
    fn node_profile(&self) -> NodeProfile {
        self.profile.clone().expect("node units carry a profile")
    }
}

/// Clear the node flag of every crates.io lib that mints no task node
/// (stow#1566, [`stow_types::unit_graph::minting_libs`]): one linking a
/// path or git package, or a lib under a profile no node carries, is
/// compiled locally like a project member, so it has no entry, no edge
/// into it and no lookup. `task_units` carry the cargo unit each was
/// projected from.
fn demote_unminted(
    infos: &mut [UnitInfo<'_>],
    task_units: &[(stow_types::unit_graph::TaskUnit, u32)],
) -> stow_types::error::Result<()> {
    let lean: Vec<_> = task_units.iter().map(|(unit, _)| unit.clone()).collect();
    let mints = stow_types::unit_graph::minting_libs(&lean)?;
    for (unit, origin) in task_units {
        if unit.key.kind == stow_types::unit_graph::TaskUnitKind::Lib {
            let info = &mut infos[*origin as usize];
            if mints.contains(&unit.key) {
                info.profile = Some(unit.profile.clone());
                info.parsed = info.library.as_ref().map(|(package, _)| package.clone());
            } else {
                info.parsed = None;
                info.profile = None;
            }
        }
    }
    Ok(())
}

fn unit_infos<'a>(graph: &UnitGraph<'a>) -> stow_types::error::Result<Vec<UnitInfo<'a>>> {
    graph
        .units
        .iter()
        .map(|unit| {
            let (name, version, crates_io) = parse_pkg_id(unit.pkg_id);
            let library = compile_mode(unit.mode)
                .filter(|_| {
                    crates_io && unit.target.kind.iter().any(|kind| LIB_KINDS.contains(kind))
                })
                .map(|kind| {
                    let bad = |error: &dyn std::fmt::Display| {
                        stow_types::stow_error!(
                            "cargo --unit-graph pkg_id `{}`: {error}",
                            unit.pkg_id
                        )
                    };
                    let package = (
                        stow_types::identity::CrateName::parse(name)
                            .map_err(|error| bad(&error))?,
                        Version::parse(version).map_err(|error| bad(&error))?,
                    );
                    Ok::<_, stow_types::error::Error>((package, kind))
                })
                .transpose()?;
            Ok(UnitInfo {
                name,
                version_str: version,
                parsed: None,
                library,
                profile: None,
            })
        })
        .collect()
}

fn info_at<'a>(
    infos: &'a [UnitInfo<'a>],
    index: u32,
) -> stow_types::error::Result<&'a UnitInfo<'a>> {
    infos.get(index as usize).ok_or_else(|| {
        stow_types::stow_error!("cargo --unit-graph dependency index {index} is out of bounds")
    })
}

/// A proc-macro or build-script unit — cargo's `CompileKind::Host`.
fn host_kinded(unit: &Unit<'_>) -> bool {
    unit.target.kind == ["custom-build"] || unit.target.kind.contains(&"proc-macro")
}

/// Side per unit. When cargo was given a target, host units are
/// `platform: null` and target units carry their triple — a unit for a
/// different target than the one served gets side 0 (never a node).
/// Without a given target the side is cargo's `CompileKind` rule —
/// roots and normal deps target, anything under a
/// proc-macro/build-script/host unit host. Both sides reachable carries
/// both bits.
fn unit_sides(graph: &UnitGraph<'_>, target: Option<&str>) -> stow_types::error::Result<Vec<u8>> {
    if let Some(target) = target {
        return Ok(graph
            .units
            .iter()
            .map(|unit| match unit.platform {
                None => HOST,
                Some(platform) if platform == target => TARGET,
                // cargo compiles the other targets it was given too;
                // their units are never nodes for the served target.
                Some(_) => 0,
            })
            .collect());
    }
    let mut sides = vec![0u8; graph.units.len()];
    let mut queue = VecDeque::<(usize, u8)>::new();
    for &root in &graph.roots {
        let root = info_at_index(graph, root)?;
        let side = if host_kinded(&graph.units[root]) {
            HOST
        } else {
            TARGET
        };
        if sides[root] & side == 0 {
            sides[root] |= side;
            queue.push_back((root, side));
        }
    }
    while let Some((index, side)) = queue.pop_front() {
        for dependency in &graph.units[index].dependencies {
            let dep = info_at_index(graph, dependency.index)?;
            let dep_side = if host_kinded(&graph.units[dep]) || side == HOST {
                HOST
            } else {
                TARGET
            };
            if sides[dep] & dep_side == 0 {
                sides[dep] |= dep_side;
                queue.push_back((dep, dep_side));
            }
        }
    }
    Ok(sides)
}

/// Each node's compile profile as cargo states it, keyed by node
/// identity `(crate, version, host_side)` — see
/// [`ExpandedDependencyGraph::node_profiles`]. A both-reachable lib
/// unit's profile lands on the target side only (stow#596). A unit under
/// no named profile is listed too, though it mints no node: a compile of
/// its side must resolve to it, and so to nothing, rather than to the
/// node of the package's other side.
fn unit_node_profiles(
    graph: &UnitGraph<'_>,
    target: Option<&str>,
    mut visit: impl FnMut(&(stow_types::identity::CrateName, Version, bool), &Unit<'_>, UnitKind),
) -> stow_types::error::Result<crate::unit_node::NodeProfiles> {
    let infos = unit_infos(graph)?;
    let sides = unit_sides(graph, target)?;
    let mut profiles = crate::unit_node::NodeProfiles::new();
    for (index, (unit, info)) in graph.units.iter().zip(infos.iter()).enumerate() {
        let Some(((crate_name, version), kind)) = &info.library else {
            continue;
        };
        for side in [HOST, TARGET] {
            if sides[index] & side == 0 {
                continue;
            }
            // Cargo merged the twin into this one compile — the target
            // node's. The host node re-split from it states no profile.
            if side == HOST && sides[index] & TARGET != 0 {
                continue;
            }
            let key = (crate_name.clone(), version.clone(), side == HOST);
            let profile = unit.profile.normalized(unit.pkg_id)?;
            visit(&key, unit, *kind);
            profiles.insert(key, profile);
        }
    }
    Ok(profiles)
}

/// Cargo probes for a native target twin before hashing resolved dependencies
/// in `traverse_and_share`. A later split on dependencies does not undo the
/// host unit's promoted debug setting.
fn native_twin_key<'a>(unit: &'a Unit<'a>) -> (&'a str, &'a str, &'a [&'a str]) {
    (unit.pkg_id, unit.mode, &unit.features)
}

/// Cargo's run-custom-build profile describes the environment passed to
/// the script, not its compiler settings. Follow the run edge to the
/// executable that Cargo actually built for this library.
fn task_unit_profile(
    graph: &UnitGraph<'_>,
    unit: &Unit<'_>,
    host: bool,
    native: bool,
    target_twin: Option<&Unit<'_>>,
    host_triple: &str,
    inputs: Option<&ProjectInputs>,
) -> stow_types::error::Result<Option<NodeProfile>> {
    let Some(inputs) = inputs else {
        return Ok(None);
    };
    let settings = |u: &Unit<'_>| {
        let flags = if !native && u.platform.is_none() {
            Some([].as_slice())
        } else {
            inputs.flags.as_deref()
        };
        u.profile.settings(
            u.pkg_id,
            u.platform.unwrap_or(host_triple),
            flags,
            &inputs.deployment,
        )
    };
    let Some(library) = settings(unit)? else {
        return Ok(None);
    };
    let mut build_script = None;
    for dep in &unit.dependencies {
        let run = &graph.units[info_at_index(graph, dep.index)?];
        if run.mode != "run-custom-build" || run.pkg_id != unit.pkg_id {
            continue;
        }
        for edge in &run.dependencies {
            let script = &graph.units[info_at_index(graph, edge.index)?];
            if script.pkg_id == unit.pkg_id
                && script.target.task_kind(script.mode)
                    == Some(stow_types::unit_graph::TaskUnitKind::BuildScript)
            {
                let Some(compiled) = settings(script)? else {
                    return Ok(None);
                };
                if build_script.replace(compiled).is_some() {
                    return Err(stow_types::stow_error!(
                        "ambiguous build script for {}",
                        unit.pkg_id
                    ));
                }
            }
        }
        if build_script.is_none() {
            return Ok(None);
        }
    }
    let release = match unit.profile.name {
        Some("dev" | "test") => false,
        Some("release" | "bench") => true,
        _ => NodeProfile::of(&library.profile).is_some_and(|profile| profile.is_release()),
    };
    let host_only =
        host && target_twin.map(settings).transpose()?.flatten().as_ref() != Some(&library);
    NodeProfile::from_units(
        release,
        host_only,
        if native {
            stow_types::public_cache::UnitInvocation::Native
        } else {
            stow_types::public_cache::UnitInvocation::Target
        },
        library,
        build_script,
    )
    .map(Some)
}

/// One `(crate, version, side)` key is one node with one named profile: a
/// second unit stating another is a shape the projection cannot
/// represent.
fn ensure_one_profile(
    entry: &ResolvedDependencyGraphEntry,
    unit_profile: &NodeProfile,
    pkg_id: &str,
) -> stow_types::error::Result<()> {
    if &entry.profile == unit_profile {
        return Ok(());
    }
    Err(stow_types::stow_error!(
        "cargo --unit-graph holds two profiles for the {} node of `{pkg_id}`: {} and {unit_profile}",
        if entry.host_side { "host" } else { "target" },
        entry.profile,
    ))
}

/// model — the same shape `stow-resolver`'s `emit.rs` assigns, so the
/// build stage's dependency-context check resolves onto the same task
/// identities the resolver mints (stow#588).
///
/// `target` is the triple cargo was given (`None` native); `host_triple`
/// is the platform `platform: null` units compile for — the runner
/// family's host triple on the trusted builder. Side and platform
/// mirror `emit.rs`: compile-script units always key host-side at the
/// host triple, run units take their owning lib's side and platform,
/// and a lib reachable only from host-kinded units is host-side while a
/// both-reachable lib is target-side (the shadow-twin dedup shape).
/// The emitted units paired with the index of the cargo unit each was
/// projected from — twins re-split out of one both-reachable unit
/// share the index.
fn unit_graph_task_units(
    graph: &UnitGraph<'_>,
    target: Option<&str>,
    host_triple: &str,
    inputs: Option<&ProjectInputs>,
) -> stow_types::error::Result<Vec<(stow_types::unit_graph::TaskUnit, u32)>> {
    use stow_types::unit_graph::{TaskUnit, TaskUnitKey, TaskUnitKind, TaskUnitSide};
    let sides = unit_sides(graph, target)?;
    // Under the native spelling (`--target` not given) cargo dedups a
    // lib reachable at the same features from host-kinded and
    // target-kinded consumers into ONE unit — but the resolver mints
    // two, a host key and a target key, with `dedup_shadow_edges`
    // pointing host consumers at the target twin. Re-split every
    // both-reachable lib into the twin pair so this projection mints
    // the same identities the resolver did (stow#588). Only the Lib
    // kind splits: build-script compile units are always host, and run
    // units stay interior on the host side either way.
    let native = target.is_none();
    let targets: BTreeMap<_, _> = graph
        .units
        .iter()
        .zip(&sides)
        .filter(|(unit, side)| {
            native
                && **side & TARGET != 0
                && unit.target.task_kind(unit.mode) == Some(TaskUnitKind::Lib)
        })
        .map(|(unit, _)| (native_twin_key(unit), unit))
        .collect();
    let mut converted: Vec<Vec<TaskUnit>> = Vec::with_capacity(graph.units.len());
    for (index, unit) in graph.units.iter().enumerate() {
        let Some(kind) = unit.target.task_kind(unit.mode) else {
            // Bins, tests, benches, examples and doctest units compile
            // nothing the cache serves — the resolver drops them too.
            converted.push(Vec::new());
            continue;
        };
        if sides[index] == 0 {
            // A unit for a target other than the served one is never a
            // node — `unit_sides` marks it and the expanded entries skip
            // it; the lean model drops it the same way.
            converted.push(Vec::new());
            continue;
        }
        let (name, version, crates_io) = parse_pkg_id(unit.pkg_id);
        let platform = unit.platform.unwrap_or(host_triple).to_owned();
        let profile = if crates_io && kind == TaskUnitKind::Lib {
            task_unit_profile(
                graph,
                unit,
                sides[index] == HOST,
                native,
                targets.get(&native_twin_key(unit)).copied(),
                host_triple,
                inputs,
            )?
        } else {
            Some(NodeProfile::Dev)
        };
        let crate_types = unit.target.library_types(kind)?;
        let emit = |side: TaskUnitSide| TaskUnit {
            crate_types: crate_types.clone(),
            key: TaskUnitKey {
                // `pkg_id` is the full cargo package id — source
                // included — exactly what `PackageIdSpec` stringifies.
                pkg: unit.pkg_id.to_owned(),
                platform: platform.clone(),
                side,
                kind,
            },
            name: name.to_owned(),
            version: version.to_owned(),
            features: unit
                .features
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect(),
            is_crates_io: crates_io && profile.is_some(),
            profile: profile.clone().unwrap_or_default(),
            deps: Vec::new(),
        };
        // A build-script *compile* unit is host-side by construction;
        // a `run-custom-build` unit takes its owning lib's side, which
        // is exactly what its `platform` records under a spelled target
        // and what the host-kinded BFS marks under a native one. A
        // both-reachable lib is the deduped unit a host consumer's
        // shadow edge reaches — under the native spelling it becomes
        // the twin pair the resolver emitted.
        let emitted = if kind == TaskUnitKind::BuildScript || sides[index] == HOST {
            vec![emit(TaskUnitSide::Host)]
        } else if native && kind == TaskUnitKind::Lib && sides[index] & HOST != 0 {
            vec![emit(TaskUnitSide::Host), emit(TaskUnitSide::Target)]
        } else {
            vec![emit(TaskUnitSide::Target)]
        };
        converted.push(emitted);
    }
    wire_unit_dependencies(graph, &converted)
}

fn wire_unit_dependencies(
    graph: &UnitGraph<'_>,
    converted: &[Vec<stow_types::unit_graph::TaskUnit>],
) -> stow_types::error::Result<Vec<(stow_types::unit_graph::TaskUnit, u32)>> {
    use stow_types::unit_graph::{TaskUnit, TaskUnitDep, TaskUnitSide};
    let mut units = Vec::with_capacity(converted.iter().map(Vec::len).sum());
    for (index, unit) in graph.units.iter().enumerate() {
        if converted[index].is_empty() {
            continue;
        }
        for base in converted[index].iter().cloned() {
            let mut deps = Vec::with_capacity(unit.dependencies.len());
            for dependency in &unit.dependencies {
                let dep_index = info_at_index(graph, dependency.index)?;
                let dep_unit = &graph.units[dep_index];
                let dep_units = &converted[dep_index];
                // A build-dependency edge lands on the dep's host twin;
                // every other edge lands on the dep unit of the
                // consumer's own side. A dep that emitted exactly one
                // unit serves either edge kind — the reachability BFS
                // already guarantees the side it compiled on.
                let want = if is_build_dep_edge(dependency) {
                    TaskUnitSide::Host
                } else {
                    base.key.side
                };
                let dep_base = dep_units
                    .iter()
                    .find(|dep| dep.key.side == want)
                    .or_else(|| {
                        if dep_units.len() == 1 {
                            dep_units.first()
                        } else {
                            None
                        }
                    })
                    .ok_or_else(|| {
                        stow_types::stow_error!(
                            "cargo --unit-graph unit `{}` depends on unit {} — no task unit on the {:?} side",
                            unit.pkg_id,
                            dep_unit.pkg_id,
                            want,
                        )
                    })?;
                let (name, version, _) = parse_pkg_id(dep_unit.pkg_id);
                deps.push(TaskUnitDep {
                    key: dep_base.key.clone(),
                    name: name.to_owned(),
                    version: version.to_owned(),
                    // The dep edge puts a proc-macro in the parent's
                    // `--extern` exactly when the dep unit IS the
                    // proc-macro lib — the flag the shared projection
                    // derives `KeysApart` from (stow#736).
                    proc_macro: dep_unit.target.kind.contains(&"proc-macro"),
                });
            }
            units.push((
                TaskUnit { deps, ..base },
                u32::try_from(index).map_err(|error| stow_types::stow_error!("{error}"))?,
            ));
        }
    }
    Ok(units)
}

fn info_at_index(graph: &UnitGraph<'_>, index: u32) -> stow_types::error::Result<usize> {
    let index = index as usize;
    if index >= graph.units.len() {
        return Err(stow_types::stow_error!(
            "cargo --unit-graph index {index} is out of bounds"
        ));
    }
    Ok(index)
}

/// Each unit's registry lib-dep edges per consumer side — slot 0 host,
/// slot 1 target. A dep lands `HOST` when it is host-kinded or the
/// consumer is host-side, else `TARGET` — under spelled `--target` the
/// dep's own `platform` flag, under native the consumer's side (one
/// shared unit serves both).
fn unit_dep_edges(
    graph: &UnitGraph<'_>,
    infos: &[UnitInfo],
    sides: &[u8],
) -> stow_types::error::Result<Vec<[BTreeSet<ResolvedDependencyGraphDependency>; 2]>> {
    let mut edges = Vec::with_capacity(graph.units.len());
    for (index, unit) in graph.units.iter().enumerate() {
        let mut by_side: [BTreeSet<ResolvedDependencyGraphDependency>; 2] =
            [BTreeSet::new(), BTreeSet::new()];
        for dependency in &unit.dependencies {
            let dep_index = dependency.index as usize;
            let dep = info_at(infos, dependency.index)?;
            let Some(dep_profile) = &dep.profile else {
                continue;
            };
            for consumer_side in [HOST, TARGET] {
                if sides[index] & consumer_side == 0 {
                    continue;
                }
                let dep_side = if host_kinded(&graph.units[dep_index]) || consumer_side == HOST {
                    HOST
                } else {
                    TARGET
                };
                if sides[dep_index] & dep_side == 0 {
                    continue;
                }
                let (crate_name, version) = dep.parsed();
                by_side[usize::from(consumer_side == TARGET)].insert(
                    ResolvedDependencyGraphDependency {
                        crate_name: crate_name.clone(),
                        version: version.clone(),
                        host_side: dep_side == HOST,
                        profile: dep_profile.clone(),
                    },
                );
            }
        }
        edges.push(by_side);
    }
    Ok(edges)
}

/// Direct registry externs — the roots' lib deps in the same graph,
/// keyed by node identity `(crate, version, side)`. Two extern names
/// for one crate (a rename in one member's manifest) union into the
/// same node's `extern_names` instead of colliding; a crate that is a
/// direct dependency on both sides lands as two entries with each
/// side's own recorded features — features are never unioned across
/// sides.
fn direct_dependencies(
    graph: &UnitGraph<'_>,
    infos: &[UnitInfo],
    sides: &[u8],
) -> stow_types::error::Result<Vec<SelectedRegistryDependency>> {
    let mut direct =
        BTreeMap::<(String, Version, bool), (BTreeSet<String>, BTreeSet<String>)>::new();
    for &root in &graph.roots {
        let root_index = info_at_index(graph, root)?;
        for dependency in &graph.units[root_index].dependencies {
            let dep_index = info_at_index(graph, dependency.index)?;
            let dep = info_at(infos, dependency.index)?;
            if dep.parsed.is_none() || sides[dep_index] == 0 {
                continue;
            }
            for consumer_side in [HOST, TARGET] {
                if sides[root_index] & consumer_side == 0 {
                    continue;
                }
                let dep_side = if host_kinded(&graph.units[dep_index]) || consumer_side == HOST {
                    HOST
                } else {
                    TARGET
                };
                if sides[dep_index] & dep_side == 0 {
                    continue;
                }
                let entry = direct
                    .entry((
                        dep.name.to_owned(),
                        dep.parsed().1.clone(),
                        dep_side == HOST,
                    ))
                    .or_default();
                entry.0.insert(dependency.extern_crate_name.to_owned());
                entry.1.extend(
                    graph.units[dep_index]
                        .features
                        .iter()
                        .map(|feature| (*feature).to_owned()),
                );
            }
        }
    }
    Ok(direct
        .into_iter()
        .map(
            |((crate_name, version, host_side), (extern_names, features))| {
                SelectedRegistryDependency {
                    extern_names,
                    crate_name,
                    version,
                    features: features.into_iter().collect(),
                    host_side,
                }
            },
        )
        .collect())
}

/// The wire rustc the unit-graph projection fixtures mint under
/// (tests only).
#[cfg(test)]
fn rustc_test() -> &'static stow_types::identity::WireRustcVersion {
    static RUSTC: std::sync::OnceLock<stow_types::identity::WireRustcVersion> =
        std::sync::OnceLock::new();
    RUSTC.get_or_init(|| {
        stow_types::identity::WireRustcVersion::parse("1.91.1").expect("rustc parses")
    })
}

/// The unit graph as `ResolvedDependencyGraphEntry` rows + root direct
/// deps + the local manifests cargo read. `target` is cargo's given
/// target triple; `None` is a native build.
fn emit_expanded_graph(
    graph: &UnitGraph<'_>,
    target: Option<&str>,
    host_triple: &str,
    rustc_version: &stow_types::identity::WireRustcVersion,
    inputs: Option<&ProjectInputs>,
) -> stow_types::error::Result<(
    Vec<ResolvedDependencyGraphEntry>,
    Vec<SelectedRegistryDependency>,
    Vec<LocalManifestHash>,
)> {
    let mut infos = unit_infos(graph)?;
    let sides = unit_sides(graph, target)?;
    let task_units: Vec<_> = unit_graph_task_units(graph, target, host_triple, inputs)?;
    demote_unminted(&mut infos, &task_units)?;
    let unit_edges = unit_dep_edges(graph, &infos, &sides)?;

    // A package's build-dependencies hang under its build-script
    // compile unit (a host-side unit); merge its edges onto the
    // package's lib node(s).
    let mut extra_edges = BTreeMap::<usize, &BTreeSet<ResolvedDependencyGraphDependency>>::new();
    for (index, unit) in graph.units.iter().enumerate() {
        // A build-script *compile* unit's deps are the package's
        // `[build-dependencies]` lib units.
        if !(unit.target.kind == ["custom-build"] && unit.mode == "build") {
            continue;
        }
        for (lib_index, lib) in infos.iter().enumerate() {
            if lib.parsed.is_some()
                && lib.name == infos[index].name
                && lib.version_str == infos[index].version_str
            {
                extra_edges.insert(lib_index, &unit_edges[index][0]);
            }
        }
    }

    let mut entries = BTreeMap::<(String, Version, bool), ResolvedDependencyGraphEntry>::new();
    for (index, (unit, info)) in graph.units.iter().zip(infos.iter()).enumerate() {
        if info.parsed.is_none() {
            continue;
        }
        // A node unit for a different given target never compiles for
        // the served one — skip it; an eligible unit unreachable from
        // the roots has no side to compile on — surface it.
        if sides[index] == 0 {
            if target.is_none_or(|t| unit.platform == Some(t) || unit.platform.is_none()) {
                return Err(stow_types::stow_error!(
                    "cargo --unit-graph unit {} is unreachable from the roots",
                    unit.pkg_id
                ));
            }
            continue;
        }
        for side in [HOST, TARGET] {
            if sides[index] & side == 0 {
                continue;
            }
            let (crate_name, version) = info.parsed();
            let mut unit_features = unit
                .features
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect::<Vec<_>>();
            unit_features.sort();
            unit_features.dedup();
            let entry = entries
                .entry((info.name.to_owned(), version.clone(), side == HOST))
                .or_insert_with(|| ResolvedDependencyGraphEntry {
                    crate_name: crate_name.clone(),
                    version: version.clone(),
                    features: unit_features.clone(),
                    host_side: side == HOST,
                    profile: info.node_profile(),
                    dependencies: Vec::new(),
                    dependency_subgraph: stow_types::api::TaskSubgraph::default(),
                    explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
                });
            ensure_one_profile(entry, &info.node_profile(), unit.pkg_id)?;
            // One `(crate, version, side)` key is one node, and cargo's
            // resolver assigns it one feature set — a second, different
            // set landing on the same key is a unit-graph shape this
            // projection cannot represent, not something to union away
            // (the builder's `phase_feature_sets` holds the same rule,
            // stow#615).
            if entry.features != unit_features {
                return Err(stow_types::stow_error!(
                    "cargo --unit-graph holds two feature sets for the {} lib unit of {} {}: {:?} and {:?}",
                    if side == HOST { "host" } else { "target" },
                    info.name,
                    version,
                    entry.features,
                    unit_features,
                ));
            }
            entry.dependencies.extend(
                unit_edges[index][usize::from(side == TARGET)]
                    .iter()
                    .cloned(),
            );
            entry.dependencies.extend(
                extra_edges
                    .get(&index)
                    .into_iter()
                    .flat_map(|set| set.iter().cloned()),
            );
        }
    }
    for entry in entries.values_mut() {
        entry.features.sort();
        entry.features.dedup();
        entry.dependencies.sort();
        entry.dependencies.dedup();
    }
    // Each entry's dependency subgraph comes from the resolved task
    // graph over this same unit graph — a covered dep still has its
    // own real context there, so nothing is minted leaf-shaped
    // (stow#588). The node's explicit-spelling flag is derived on the
    // same pass — the shared projection computes it bottom-up from the
    // dep edges' proc-macro flags (stow#736).
    let task_units: Vec<_> = task_units.into_iter().map(|(unit, _)| unit).collect();
    let resolved = stow_types::unit_graph::resolved_task_graph(&task_units, rustc_version)?;
    for entry in entries.values_mut() {
        let (subgraph, spelling) = node_subgraph(&resolved, entry)?;
        entry.dependency_subgraph = subgraph;
        entry.explicit_spelling = spelling;
    }
    Ok((
        entries.into_values().collect(),
        direct_dependencies(graph, &infos, &sides)?,
        local_manifest_hashes(graph)?,
    ))
}

/// The wire subgraph for one expanded-graph entry: the entry's own
/// node inside the resolved task graph, located by its identity
/// `(name, version, feature set, side)` — exact package identity, not
/// a name association (stow#588). Two resolved nodes sharing the
/// entry's `(name, version, side)` but differing in features cannot
/// both back one merged entry, so any ambiguity or absence is an
/// error, never a guess.
fn node_subgraph(
    resolved: &stow_types::task_graph::ResolvedTaskGraph,
    entry: &ResolvedDependencyGraphEntry,
) -> stow_types::error::Result<(
    stow_types::api::TaskSubgraph,
    stow_types::public_cache::ExplicitSpelling,
)> {
    let mut matched = resolved.nodes().iter().enumerate().filter(|(_, node)| {
        node.identity.crate_name.as_str() == entry.crate_name.as_str()
            && node.identity.version.as_semver() == &entry.version
            && node.identity.host_side == entry.host_side
            && node.identity.features_json.features() == entry.features.as_slice()
    });
    let Some((index, node)) = matched.next() else {
        return Err(stow_types::stow_error!(
            "cargo --unit-graph has no task node for {} {} (host_side={}) at features {:?} — cannot mint its dependency subgraph",
            entry.crate_name,
            entry.version,
            entry.host_side,
            entry.features,
        ));
    };
    let spelling = node.explicit_spelling;
    let subgraph = stow_types::api::TaskSubgraph::from_resolved(resolved, index)
        .map_err(|e| stow_types::stow_error!("{e}"))?;
    Ok((subgraph, spelling))
}

/// Every local package manifest cargo read for this answer —
/// `path+file://` pkg ids (path deps anywhere on disk, not only
/// workspace members), hashed at resolve time for the persisted
/// graph's load-side verification.
pub fn manifest_fingerprint(path: &Path) -> stow_types::error::Result<String> {
    use std::io::ErrorKind;
    let mut hash = blake3::Hasher::new();
    let bytes = std::fs::read(path)?;
    hash.update(&(bytes.len() as u64).to_le_bytes());
    hash.update(&bytes);
    let root = path.parent().expect("manifest has a parent");
    // Cargo infers a target from a conventional file or a named
    // subdirectory containing main.rs. Source edits leave the graph alone.
    for name in ["build.rs", "src/lib.rs", "src/main.rs"] {
        hash.update(&[u8::from(root.join(name).try_exists()?)]);
    }
    for dir in ["src/bin", "tests", "examples", "benches"] {
        hash.update(&[0]);
        let entries = match std::fs::read_dir(root.join(dir)) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let mut names = std::collections::BTreeSet::new();
        for entry in entries {
            let entry = entry?;
            let target = entry.path();
            if (target.is_file() && target.extension().is_some_and(|ext| ext == "rs"))
                || (target.is_dir() && target.join("main.rs").try_exists()?)
            {
                names.insert(entry.file_name());
            }
        }
        for name in names {
            let bytes = name.as_encoded_bytes();
            hash.update(&[1]);
            hash.update(&(bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
    }
    Ok(hash.finalize().to_hex().to_string())
}

fn local_manifest_hashes(
    graph: &UnitGraph<'_>,
) -> stow_types::error::Result<Vec<LocalManifestHash>> {
    let mut paths = BTreeSet::<PathBuf>::new();
    for unit in &graph.units {
        if !unit.pkg_id.starts_with("path+") {
            continue;
        }
        paths.insert(path_pkg_root(unit.pkg_id)?.join("Cargo.toml"));
    }
    paths
        .into_iter()
        .map(|path| {
            let blake3 = manifest_fingerprint(&path)?;
            Ok(LocalManifestHash { path, blake3 })
        })
        .collect()
}

/// The local root a `path+file://` pkg id points at: the pkgid is a
/// URL, so `Url::to_file_path` converts it the way the host OS reads
/// it — Windows drive letters and percent escapes. String surgery on
/// the URL leaves a leading `/` (an unreadable path on Windows) and
/// keeps the escapes.
fn path_pkg_root(pkg_id: &str) -> stow_types::error::Result<PathBuf> {
    let not_file =
        || stow_types::stow_error!("cargo --unit-graph pkg_id `{pkg_id}` is not a path+file url");
    let url = url::Url::parse(pkg_id.strip_prefix("path+").ok_or_else(not_file)?)
        .map_err(|e| stow_types::stow_error!("cargo --unit-graph pkg_id `{pkg_id}`: {e}"))?;
    if url.scheme() != "file" {
        return Err(not_file());
    }
    url.to_file_path().map_err(|()| not_file())
}

/// The graph one build's compile observations mint misses from
/// (stow#317).
///
/// Every locally-compiled unit is a miss by definition and becomes a
/// node keyed `(crate, version, host_side)`, where `host_side` marks a
/// compile for the build's probed host — the host triple cargo never
/// passes `--target` for — rather than the consumer's target. The node
/// is still minted at the family host triple downstream; `build_host`
/// exists only to tell a host compile from a target one (stow#317).
/// On the same host a unit's dependencies are its invocation's externs
/// named at each dep's own recorded identity; a dep the build served
/// rather than compiled joins as a leaf node at the unit graph node's
/// feature set so every edge resolves to a node. A unit whose externs
/// do not all resolve to a recorded identity is not minted — a miss
/// whose deps cannot be named is a miss stow does not post.
pub struct ObservedMissGraph {
    /// The misses to enqueue: the observed (compiled-locally) units.
    pub roots: Vec<stow_types::api::DependencyGraphEntry>,
    /// The expanded graph their `depends_on` edges resolve against.
    pub expanded: Vec<ResolvedDependencyGraphEntry>,
}

/// One pass over the build's unit graph: `(name, version, side)` → the
/// node's cargo-resolved feature set — the answer every extern lookup and
/// leaf mint in [`observed_miss_graph`] shares. The graph holds one set
/// per key for one build (the `emit_expanded_graph` rule); a second,
/// different set is a shape this projection cannot represent — an error
/// naming both, never a pick (stow#615).
fn node_feature_index(
    resolved: &stow_types::task_graph::ResolvedTaskGraph,
) -> stow_types::error::Result<NodeFeatureIndex<'_>> {
    let mut node_features = NodeFeatureIndex::new();
    for node in resolved.nodes() {
        let key = (
            node.identity.crate_name.as_str(),
            node.identity.version.as_semver(),
            node.identity.host_side,
        );
        match node_features.entry(key) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert((
                    node.identity.features_json.features(),
                    node.identity.profile.clone(),
                ));
            }
            std::collections::btree_map::Entry::Occupied(slot)
                if *slot.get()
                    == (
                        node.identity.features_json.features(),
                        node.identity.profile.clone(),
                    ) => {}
            std::collections::btree_map::Entry::Occupied(slot) => {
                return Err(stow_types::stow_error!(
                    "the build's unit graph holds two feature sets for the {} node of {} {}: {:?} and {:?}",
                    if node.identity.host_side {
                        "host"
                    } else {
                        "target"
                    },
                    node.identity.crate_name,
                    node.identity.version,
                    slot.get().0,
                    node.identity.features_json.features(),
                ));
            }
        }
    }
    Ok(node_features)
}

/// Build the miss graph from the build's compile observations and the
/// dependency identities recorded in the artifact cache. `resolved` is
/// the shared projection of the build's own `cargo --unit-graph` —
/// every minted entry's dependency subgraph comes out of it, so an
/// entry whose node the unit graph does not hold fails the call rather
/// than carrying a synthesized context (stow#588).
pub fn observed_miss_graph(
    observations: &[crate::artifact_cache::ObservedUnit],
    dep_identities: &impl MissDependencies,
    consumer_spelled_target: bool,
    resolved: &stow_types::task_graph::ResolvedTaskGraph,
    profiles: &crate::unit_node::NodeProfiles,
) -> stow_types::error::Result<ObservedMissGraph> {
    let node_features = node_feature_index(resolved)?;
    // The units under no named profile: no node, but a compile of their
    // side must not resolve to the package's other side.
    let unnamed = profiles
        .iter()
        .filter(|(key, _)| !node_features.contains_key(&(key.0.as_str(), &key.1, key.2)))
        .map(|(key, profile)| crate::unit_node::NodeCoordinates::unnamed(key, profile))
        .collect::<Vec<_>>();

    let mut entries = BTreeMap::<(String, String, bool), ResolvedDependencyGraphEntry>::new();
    let mut roots = Vec::new();
    // `(dep key, side, features)` triples an observed edge needs a node
    // for — synthesized after the observed units so an observed node
    // always wins over a leaf.
    let mut referenced = BTreeSet::<DepNodeRef>::new();

    for observation in observations {
        let (Ok(crate_name), Ok(version)) = (
            stow_types::identity::CrateName::parse(&observation.crate_name),
            Version::parse(&observation.crate_version),
        ) else {
            tracing::warn!(
                crate_name = %observation.crate_name,
                crate_version = %observation.crate_version,
                "observed unit's identity does not parse; not minting it as a miss"
            );
            continue;
        };
        // The unit's node is the build's own unit graph's answer: the
        // node's side and the feature set cargo resolved it at. The
        // observation's `features` — the argv `--cfg feature="…"` scan —
        // is evidence for the resolution, never the node's set: a build
        // script's `cargo:rustc-cfg=feature="…"` lines ride it (stow#615).
        let Some(node) = resolve_observed_unit(
            observation,
            consumer_spelled_target,
            resolved,
            profiles,
            &unnamed,
        ) else {
            continue;
        };
        let features = node.features.to_vec();
        let host_side = node.host_side;
        let profile = node_features[&(node.crate_name, node.version, host_side)]
            .1
            .clone();
        let Some((mut dependencies, dep_nodes)) =
            observed_dep_edges(observation, dep_identities, &node, &node_features)
        else {
            continue;
        };
        // A skipped unit's deps must not mint orphan leaf nodes —
        // record the keys only once the unit's edges all resolved.
        referenced.extend(dep_nodes);
        dependencies.sort();
        dependencies.dedup();
        let key = (
            observation.crate_name.clone(),
            observation.crate_version.clone(),
            host_side,
        );
        roots.push(stow_types::api::DependencyGraphEntry {
            crate_name: crate_name.clone(),
            version: version.clone(),
            features: features.clone(),
        });
        entries.insert(
            key,
            ResolvedDependencyGraphEntry {
                crate_name,
                version,
                features,
                host_side,
                profile,
                dependencies,
                dependency_subgraph: stow_types::api::TaskSubgraph::default(),
                explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
            },
        );
    }

    roots.sort();
    roots.dedup();

    for (name, version, side, features, profile) in referenced {
        entries
            .entry((name.clone(), version.clone(), side))
            .or_insert_with(|| {
                // A served dep's leaf carries the graph node's feature
                // set — it rode along on the edge's node ref (stow#615).
                ResolvedDependencyGraphEntry {
                    crate_name: stow_types::identity::CrateName::parse(&name)
                        .expect("referenced dep name parses"),
                    version: Version::parse(&version).expect("referenced dep version parses"),
                    features,
                    host_side: side,
                    profile,
                    dependencies: Vec::new(),
                    dependency_subgraph: stow_types::api::TaskSubgraph::default(),
                    explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
                }
            });
    }

    for entry in entries.values_mut() {
        let (subgraph, spelling) = node_subgraph(resolved, entry)?;
        entry.dependency_subgraph = subgraph;
        entry.explicit_spelling = spelling;
    }

    Ok(ObservedMissGraph {
        roots,
        expanded: entries.into_values().collect(),
    })
}

/// The graph node one observed unit compiled as — `None` when the
/// build's unit graph does not carry it, skipped with a warning like an
/// unresolvable extern (stow#615).
fn resolve_observed_unit<'r>(
    observation: &crate::artifact_cache::ObservedUnit,
    consumer_spelled_target: bool,
    resolved: &'r stow_types::task_graph::ResolvedTaskGraph,
    profiles: &'r crate::unit_node::NodeProfiles,
    unnamed: &[crate::unit_node::NodeCoordinates<'r>],
) -> Option<crate::unit_node::NodeCoordinates<'r>> {
    let feature_scan = observation
        .features
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    match crate::unit_node::resolve_unit_node(
        resolved
            .nodes()
            .iter()
            .map(|node| crate::unit_node::NodeCoordinates::from_task_node(node, profiles))
            .chain(unnamed.iter().copied()),
        consumer_spelled_target,
        &crate::unit_node::UnitEvidence {
            crate_name: observation.crate_name.as_str(),
            version: observation.crate_version.as_str(),
            spelled_target: observation.explicit_target.is_some(),
            feature_scan: &feature_scan,
            profile: observation.profile.clone(),
        },
    ) {
        Ok(crate::unit_node::ResolvedUnitNode::Named(node)) => Some(node),
        Ok(crate::unit_node::ResolvedUnitNode::LocalOnly(_)) => {
            tracing::debug!(
                crate_name = %observation.crate_name,
                crate_version = %observation.crate_version,
                "observed unit is under no named profile; not minting it as a public miss"
            );
            None
        }
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %observation.crate_name,
                crate_version = %observation.crate_version,
                "observed unit does not resolve against the build's unit graph; not minting it as a miss"
            );
            None
        }
    }
}

/// A referenced dep's leaf slot: the `(name, version, host_side)` key
/// it mints under and the feature set the graph node carries (stow#615).
type DepNodeRef = (String, String, bool, Vec<String>, NodeProfile);

/// `(crate name, version, host_side)` → the node's cargo-resolved
/// feature set (stow#615) and named profile, borrowed from the build's
/// unit graph.
type NodeFeatureIndex<'r> = BTreeMap<(&'r str, &'r Version, bool), (&'r [String], NodeProfile)>;

type DependencyCoordinates = (stow_types::identity::CrateName, Version, bool);

/// The consumer supplies extern identities only when it shares the
/// runner's host. A foreign host must use its own cfg-selected edges.
pub trait MissDependencies {
    fn dependencies(
        &self,
        observation: &crate::artifact_cache::ObservedUnit,
        node: &crate::unit_node::NodeCoordinates<'_>,
    ) -> Option<Vec<DependencyCoordinates>>;
}

impl MissDependencies for stow_types::task_graph::ResolvedTaskGraph {
    fn dependencies(
        &self,
        _: &crate::artifact_cache::ObservedUnit,
        node: &crate::unit_node::NodeCoordinates<'_>,
    ) -> Option<Vec<DependencyCoordinates>> {
        let root = self
            .nodes()
            .iter()
            .find(|candidate| {
                let id = &candidate.identity;
                id.crate_name.as_str() == node.crate_name
                    && id.version.as_semver() == node.version
                    && id.host_side == node.host_side
                    && id.features_json.features() == node.features
            })
            .expect("the observation was resolved against this task graph");
        Some(
            root.dependencies
                .iter()
                .map(|&index| {
                    let dep = &self.nodes()[index].identity;
                    (
                        dep.crate_name.clone(),
                        dep.version.as_semver().clone(),
                        dep.host_side,
                    )
                })
                .collect(),
        )
    }
}

impl MissDependencies for BTreeMap<String, crate::artifact_cache::ObservedDepIdentity> {
    fn dependencies(
        &self,
        observation: &crate::artifact_cache::ObservedUnit,
        node: &crate::unit_node::NodeCoordinates<'_>,
    ) -> Option<Vec<DependencyCoordinates>> {
        let mut edges = Vec::with_capacity(observation.externs.len());
        for extern_dep in &observation.externs {
            let dep = self.get(&extern_dep.c_metadata).and_then(|dep| {
                Some((
                    stow_types::identity::CrateName::parse(&dep.crate_name).ok()?,
                    Version::parse(&dep.crate_version).ok()?,
                    dep.unit_shape,
                    dep.proc_macro,
                ))
            });
            let Some((dep_name, dep_version, dep_shape, dep_proc_macro)) = dep else {
                tracing::warn!(
                    crate_name = %observation.crate_name,
                    c_metadata = %extern_dep.c_metadata,
                    "observed unit's --extern dep has no recorded identity; not minting it as a miss"
                );
                return None;
            };
            // The dep's published shape says which side its node serves.
            // Without one — a dep no published row names — the edge's own
            // semantics decide: every extern of a host unit is host-side,
            // and a target unit's only host extern is a proc-macro.
            let dep_side = dep_shape.map_or(node.host_side || dep_proc_macro, |shape| {
                shape.side == UnitSide::Host
            });
            edges.push((dep_name, dep_version, dep_side));
        }
        Some(edges)
    }
}

/// Resolve each dependency to the runner node's feature set and profile.
fn observed_dep_edges(
    observation: &crate::artifact_cache::ObservedUnit,
    dep_identities: &impl MissDependencies,
    node: &crate::unit_node::NodeCoordinates<'_>,
    node_features: &NodeFeatureIndex<'_>,
) -> Option<(Vec<ResolvedDependencyGraphDependency>, Vec<DepNodeRef>)> {
    let mut dependencies = Vec::new();
    let mut dep_nodes = Vec::new();
    for (dep_name, dep_version, dep_side) in dep_identities.dependencies(observation, node)? {
        let Some((dep_features, dep_profile)) =
            node_features.get(&(dep_name.as_str(), &dep_version, dep_side))
        else {
            tracing::warn!(
                crate_name = %observation.crate_name,
                dep_name = %dep_name,
                dep_version = %dep_version,
                dep_side,
                "observed unit's --extern dep names no node in the build's unit graph; not minting it as a miss"
            );
            return None;
        };
        dep_nodes.push((
            dep_name.as_str().to_owned(),
            dep_version.to_string(),
            dep_side,
            dep_features.to_vec(),
            dep_profile.clone(),
        ));
        dependencies.push(ResolvedDependencyGraphDependency {
            profile: dep_profile.clone(),
            crate_name: dep_name,
            version: dep_version,
            host_side: dep_side,
        });
    }
    Some((dependencies, dep_nodes))
}

fn find_nearest_manifest(current_dir: &Path) -> stow_types::error::Result<PathBuf> {
    for ancestor in current_dir.ancestors() {
        let manifest_path = ancestor.join("Cargo.toml");
        if manifest_path.exists() {
            return Ok(canonicalize_or_original(&manifest_path));
        }
    }
    Err(stow_types::stow_error!(
        "could not find Cargo.toml by searching upward from {}",
        current_dir.display()
    ))
}

fn find_workspace_root(selected_manifest: &Path) -> stow_types::error::Result<Option<PathBuf>> {
    let Some(selected_dir) = selected_manifest.parent() else {
        return Err(stow_types::stow_error!(
            "manifest path {} has no parent directory",
            selected_manifest.display()
        ));
    };
    let selected_manifest = canonicalize_or_original(selected_manifest);
    for ancestor in selected_dir.ancestors() {
        let manifest_path = ancestor.join("Cargo.toml");
        if !manifest_path.exists() {
            continue;
        }
        let manifest = load_manifest(&manifest_path)?;
        if manifest.workspace.is_none() {
            continue;
        }
        if manifest_in_workspace(ancestor, &manifest, &selected_manifest)? {
            return Ok(Some(ancestor.to_path_buf()));
        }
    }
    Ok(None)
}

fn manifest_in_workspace(
    workspace_root: &Path,
    workspace_manifest: &Manifest,
    selected_manifest: &Path,
) -> stow_types::error::Result<bool> {
    let workspace_manifest_path = canonicalize_or_original(&workspace_root.join("Cargo.toml"));
    if workspace_manifest_path == selected_manifest {
        return Ok(true);
    }
    Ok(expand_workspace_members(workspace_root, workspace_manifest)?.contains(selected_manifest))
}

/// Reverse the expanded graph's dependency edges: for every entry,
/// the registry packages that depend on it. This is the unit-graph
/// substitute for the lockfile's `parents_by_package` — ranking reads
/// whether a dep still has parents among the compiled set (stow#551).
pub fn parents_by_package(
    entries: &[ResolvedDependencyGraphEntry],
) -> BTreeMap<PackageKey, Vec<PackageKey>> {
    let mut parents: BTreeMap<PackageKey, Vec<PackageKey>> = BTreeMap::new();
    for entry in entries {
        for dependency in &entry.dependencies {
            parents
                .entry(PackageKey {
                    crate_name: dependency.crate_name.to_string(),
                    version: dependency.version.clone(),
                    source: Some(CRATES_IO_SOURCE.to_owned()),
                })
                .or_default()
                .push(PackageKey {
                    crate_name: entry.crate_name.to_string(),
                    version: entry.version.clone(),
                    source: Some(CRATES_IO_SOURCE.to_owned()),
                });
        }
    }
    for parents in parents.values_mut() {
        parents.sort();
        parents.dedup();
    }
    parents
}

/// The manifests of every workspace member, following cargo's rules: the
/// root package when the root manifest has one, every `[workspace].members`
/// glob match, and every path dependency of a member that lives under the
/// workspace root — minus `[workspace].exclude`. A `[workspace]` table with
/// no `members` key is a single-package workspace, not an error.
pub fn expand_workspace_members(
    workspace_root: &Path,
    workspace_manifest: &Manifest,
) -> stow_types::error::Result<BTreeSet<PathBuf>> {
    let root_manifest = canonicalize_or_original(&workspace_root.join("Cargo.toml"));
    let Some(workspace) = workspace_manifest.workspace.as_ref() else {
        return Ok(BTreeSet::from([root_manifest]));
    };
    let excluded = workspace
        .exclude
        .iter()
        .flatten()
        .map(|dir| canonicalize_or_original(&workspace_root.join(dir)))
        .collect::<BTreeSet<_>>();
    let is_excluded = |manifest: &Path| {
        manifest
            .parent()
            .is_some_and(|dir| excluded.iter().any(|excluded| dir.starts_with(excluded)))
    };

    let mut pending = VecDeque::<PathBuf>::new();
    if workspace_manifest.package.is_some() {
        pending.push_back(root_manifest);
    }
    for member in workspace.members.iter().flatten() {
        let pattern = workspace_root.join(member).join("Cargo.toml");
        let pattern = pattern.to_str().ok_or_else(|| {
            stow_types::stow_error!(
                "workspace member pattern {} is not UTF-8",
                pattern.display()
            )
        })?;
        let mut matched = false;
        for entry in glob(pattern)
            .wrap_err_with(|| format!("expand workspace member pattern `{pattern}`"))?
        {
            let path =
                entry.wrap_err_with(|| format!("expand workspace member pattern `{pattern}`"))?;
            matched = true;
            pending.push_back(canonicalize_or_original(&path));
        }
        if !matched {
            return Err(stow_types::stow_error!(
                "workspace member pattern `{member}` matched no Cargo.toml files"
            ));
        }
    }

    // Path dependencies under the workspace root are members too, and their
    // own path dependencies in turn, so walk to a fixpoint.
    let workspace_root = canonicalize_or_original(workspace_root);
    let mut members = BTreeSet::<PathBuf>::new();
    while let Some(manifest_path) = pending.pop_front() {
        if is_excluded(&manifest_path) || !members.insert(manifest_path.clone()) {
            continue;
        }
        let manifest = load_manifest(&manifest_path)?;
        let member_dir = manifest_path.parent().ok_or_else(|| {
            stow_types::stow_error!(
                "workspace member manifest {} has no parent directory",
                manifest_path.display()
            )
        })?;
        for path in manifest.path_dependencies() {
            let dependency_manifest =
                canonicalize_or_original(&member_dir.join(path).join("Cargo.toml"));
            if dependency_manifest.starts_with(&workspace_root) {
                pending.push_back(dependency_manifest);
            }
        }
    }
    Ok(members)
}

/// Returns the names of optional dependencies that the manifest's feature
/// graph activates under the given metadata args (default features unless
/// `--no-default-features` is set, plus any explicit `--features`).
///
/// Optional dependencies and forwarded dependency features activated by a
/// manifest's feature graph under `args`.
#[derive(Debug, Default, Clone)]
pub struct ManifestActivatedDependencies {
    /// Dependency keys activated by `default`, `--features`, or `--all-features`.
    pub enabled_optional_deps: BTreeSet<String>,
    /// Extra features forwarded to dependencies via `dep/feat` or `dep?/feat`
    /// feature items (or `--features dep/feat`).
    pub dep_features: BTreeMap<String, BTreeSet<String>>,
}

/// Optional dependencies and forwarded dependency features activated by
/// `manifest_path`'s feature graph under `args`.
///
/// This mirrors what cargo's resolver does when populating `Cargo.lock`:
/// optional deps gated by an inactive feature get no lockfile pin; ones
/// transitively enabled by `default` (e.g., bat's `default → application
/// → bugreport`) DO get pinned. The CLI's user-direct collection uses
/// this to only ship enabled-optional deps to the resolver and to propagate
/// activated features across workspace path dependencies.
pub fn manifest_activated_dependencies(
    manifest_path: &Path,
    args: &crate::cargo_cmd::MetadataArgs,
) -> stow_types::error::Result<ManifestActivatedDependencies> {
    let manifest = load_manifest(manifest_path)?;
    let package_name = manifest
        .package
        .as_ref()
        .map_or_default(|package| package.name.clone());
    Ok(activated_manifest_dependencies(
        &manifest,
        &package_name,
        args,
    ))
}

pub fn load_manifest(path: &Path) -> stow_types::error::Result<Manifest> {
    let contents = std::fs::read_to_string(path)
        .wrap_err_with(|| format!("read Cargo.toml {}", path.display()))?;
    toml::from_str::<Manifest>(&contents)
        .wrap_err_with(|| format!("parse Cargo.toml {}", path.display()))
}

/// Canonical form for path comparisons: the deepest existing ancestor
/// resolves symlinks (macOS `/var -> /private/var`, Windows short
/// names) and any components below it rejoin verbatim, so a path that
/// does not exist yet still lands in the same canonical form as the
/// root it sits under. Every side of a `strip_prefix`/`starts_with`
/// must go through the same conversion — resolving one side but not
/// the other leaves a symlinked spelling that never matches.
pub fn canonicalize_or_original(path: &Path) -> PathBuf {
    for ancestor in path.ancestors() {
        if let Ok(mut resolved) = std::fs::canonicalize(ancestor) {
            resolved.extend(
                path.strip_prefix(ancestor)
                    .expect("Path::ancestors yields only prefixes"),
            );
            return resolved;
        }
    }
    path.to_path_buf()
}

/// The optional dependencies and forwarded dependency features a manifest's
/// feature graph activates under `args` — default features unless
/// `--no-default-features`, plus any spelled `--features` for this package.
fn activated_manifest_dependencies(
    manifest: &Manifest,
    package_name: &str,
    args: &MetadataArgs,
) -> ManifestActivatedDependencies {
    let empty_features = BTreeMap::new();
    let feature_map = manifest.features.as_ref().unwrap_or(&empty_features);
    let dependency_names = manifest
        .dependencies
        .iter()
        .chain(manifest.build_dependencies.iter())
        .chain(manifest.dev_dependencies.iter())
        .flat_map(|deps| deps.keys().cloned())
        .collect::<BTreeSet<_>>();
    let optional_dep_names = manifest
        .dependencies
        .iter()
        .chain(manifest.build_dependencies.iter())
        .chain(manifest.dev_dependencies.iter())
        .flat_map(|deps| {
            deps.iter()
                .filter(|&(_name, value)| {
                    value
                        .get("optional")
                        .and_then(toml::Value::as_bool)
                        .unwrap_or(false)
                })
                .map(|(name, _value)| name.clone())
        })
        .collect::<BTreeSet<_>>();
    let mut activation = FeatureActivation::new(feature_map, &dependency_names);
    activation.seed(package_name, args, &optional_dep_names);
    activation.expand();
    activation.finish(&optional_dep_names)
}

struct FeatureActivation<'a> {
    feature_map: &'a BTreeMap<String, Vec<String>>,
    dependency_names: &'a BTreeSet<String>,
    activated_features: BTreeSet<String>,
    queue: VecDeque<String>,
    enabled_optional_deps: BTreeSet<String>,
    dep_features: BTreeMap<String, BTreeSet<String>>,
    conditional_dep_features: Vec<(String, String)>,
}

impl<'a> FeatureActivation<'a> {
    const fn new(
        feature_map: &'a BTreeMap<String, Vec<String>>,
        dependency_names: &'a BTreeSet<String>,
    ) -> Self {
        Self {
            feature_map,
            dependency_names,
            activated_features: BTreeSet::new(),
            queue: VecDeque::new(),
            enabled_optional_deps: BTreeSet::new(),
            dep_features: BTreeMap::new(),
            conditional_dep_features: Vec::new(),
        }
    }

    fn activate_feature(&mut self, feature: &str) {
        if self.activated_features.insert(feature.to_owned()) {
            self.queue.push_back(feature.to_owned());
        }
    }

    fn seed(
        &mut self,
        package_name: &str,
        args: &MetadataArgs,
        optional_dep_names: &BTreeSet<String>,
    ) {
        if args.all_features {
            for feature in self.feature_map.keys() {
                self.activate_feature(feature);
            }
            for dep in optional_dep_names {
                self.enabled_optional_deps.insert(dep.clone());
            }
            return;
        }
        if !args.no_default_features
            && let Some(default_items) = self.feature_map.get("default")
        {
            for item in default_items {
                self.apply_item(item);
            }
        }
        for raw_feature in args.features.iter().map(String::as_str) {
            if let Some((feature_package, feature_name)) = raw_feature.split_once('/') {
                if feature_package == package_name {
                    self.activate_feature(feature_name);
                } else {
                    let dep_key = feature_package.trim_end_matches('?');
                    if self.dependency_names.contains(dep_key) {
                        self.apply_item(raw_feature);
                    }
                }
                continue;
            }
            self.activate_feature(raw_feature);
        }
    }

    fn expand(&mut self) {
        while let Some(feature) = self.queue.pop_front() {
            let Some(items) = self.feature_map.get(&feature) else {
                if self.dependency_names.contains(&feature) {
                    self.enabled_optional_deps.insert(feature);
                }
                continue;
            };
            for item in items {
                self.apply_item(item);
            }
        }
    }

    fn apply_item(&mut self, item: &str) {
        if let Some(dep_name) = item.strip_prefix("dep:") {
            self.enabled_optional_deps.insert(dep_name.to_owned());
            return;
        }
        if let Some((dependency_name, dep_feature)) = item.split_once('/') {
            let conditional = dependency_name.ends_with('?');
            let dependency_name = dependency_name.trim_end_matches('?');
            if conditional {
                self.conditional_dep_features
                    .push((dependency_name.to_owned(), dep_feature.to_owned()));
                return;
            }
            self.enabled_optional_deps
                .insert(dependency_name.to_owned());
            self.dep_features
                .entry(dependency_name.to_owned())
                .or_default()
                .insert(dep_feature.to_owned());
            return;
        }
        if self.feature_map.contains_key(item) {
            self.activate_feature(item);
            return;
        }
        if self.dependency_names.contains(item) {
            self.enabled_optional_deps.insert(item.to_owned());
        }
    }

    fn finish(mut self, optional_dep_names: &BTreeSet<String>) -> ManifestActivatedDependencies {
        for (dep, feat) in self.conditional_dep_features {
            if !optional_dep_names.contains(&dep) || self.enabled_optional_deps.contains(&dep) {
                self.dep_features.entry(dep).or_default().insert(feat);
            }
        }
        ManifestActivatedDependencies {
            enabled_optional_deps: self.enabled_optional_deps,
            dep_features: self.dep_features,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    package: Option<PackageSection>,
    workspace: Option<WorkspaceSection>,
    features: Option<BTreeMap<String, Vec<String>>>,
    dependencies: Option<BTreeMap<String, toml::Value>>,
    #[serde(rename = "build-dependencies")]
    build_dependencies: Option<BTreeMap<String, toml::Value>>,
    #[serde(rename = "dev-dependencies")]
    dev_dependencies: Option<BTreeMap<String, toml::Value>>,
}

#[derive(Debug, Clone, Deserialize)]
struct PackageSection {
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct WorkspaceSection {
    members: Option<Vec<String>>,
    exclude: Option<Vec<String>>,
}

impl Manifest {
    /// The `path` of every path dependency in this manifest's normal, build
    /// and dev dependency tables, relative to the manifest's directory.
    fn path_dependencies(&self) -> impl Iterator<Item = &str> {
        [
            self.dependencies.as_ref(),
            self.build_dependencies.as_ref(),
            self.dev_dependencies.as_ref(),
        ]
        .into_iter()
        .flatten()
        .flat_map(BTreeMap::values)
        .filter_map(|spec| spec.get("path").and_then(toml::Value::as_str))
    }
}

#[cfg(test)]
mod workspace_member_tests {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    use super::{Manifest, expand_workspace_members};

    fn write(root: &Path, relative: &str, contents: &str) {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().expect("manifest parent")).expect("create dir");
        std::fs::write(path, contents).expect("write manifest");
    }

    fn members(root: &Path) -> BTreeSet<PathBuf> {
        let manifest = toml::from_str::<Manifest>(
            &std::fs::read_to_string(root.join("Cargo.toml")).expect("read root manifest"),
        )
        .expect("parse root manifest");
        expand_workspace_members(root, &manifest)
            .expect("expand members")
            .into_iter()
            .map(|path| {
                path.strip_prefix(std::fs::canonicalize(root).expect("canonical root"))
                    .expect("member under root")
                    .to_path_buf()
            })
            .collect()
    }

    fn paths(parts: &[&str]) -> BTreeSet<PathBuf> {
        parts.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn a_workspace_table_without_members_is_the_root_package_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            dir.path(),
            "Cargo.toml",
            "[workspace]\nresolver = \"2\"\n\n[package]\nname = \"solo\"\nversion = \"0.1.0\"\n",
        );
        assert_eq!(members(dir.path()), paths(&["Cargo.toml"]));
    }

    #[test]
    fn the_root_package_joins_its_listed_members() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            dir.path(),
            "Cargo.toml",
            "[workspace]\nmembers = [\"tools/*\"]\n\n[package]\nname = \"root\"\nversion = \"0.1.0\"\n",
        );
        write(
            dir.path(),
            "tools/a/Cargo.toml",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n",
        );
        assert_eq!(
            members(dir.path()),
            paths(&["Cargo.toml", "tools/a/Cargo.toml"])
        );
    }

    #[test]
    fn path_dependencies_under_the_root_are_members_and_excludes_are_not() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            dir.path(),
            "Cargo.toml",
            "[workspace]\nmembers = [\"app\"]\nexclude = [\"vendored\"]\n",
        );
        write(
            dir.path(),
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nderive = { path = \"../derive\" }\nvendored = { path = \"../vendored\" }\n",
        );
        write(
            dir.path(),
            "derive/Cargo.toml",
            "[package]\nname = \"derive\"\nversion = \"0.1.0\"\n\n[build-dependencies]\nhelper = { path = \"../helper\" }\n",
        );
        write(
            dir.path(),
            "helper/Cargo.toml",
            "[package]\nname = \"helper\"\nversion = \"0.1.0\"\n",
        );
        write(
            dir.path(),
            "vendored/Cargo.toml",
            "[package]\nname = \"vendored\"\nversion = \"0.1.0\"\n",
        );
        assert_eq!(
            members(dir.path()),
            paths(&["app/Cargo.toml", "derive/Cargo.toml", "helper/Cargo.toml"])
        );
    }
}

#[cfg(test)]
mod lockfile_package_tests {
    use std::collections::BTreeSet;

    use super::lockfile_registry_packages;

    /// Registry pins alone come back: path and workspace-member entries
    /// carry no source, git entries carry a `git+` source, and neither
    /// is a unit this build compiles from a registry (stow#617).
    #[test]
    fn only_registry_packages_are_returned() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("Cargo.lock"),
            "version = 4\n\n\
             [[package]]\nname = \"probe\"\nversion = \"0.1.0\"\n\n\
             [[package]]\nname = \"cfg-if\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
             [[package]]\nname = \"serde\"\nversion = \"1.0.228\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
             [[package]]\nname = \"helper\"\nversion = \"0.2.0\"\n\
             source = \"git+https://github.com/water-rs/helper?rev=9f8e7d6c#9f8e7d6c5b4a32109f8e7d6c5b4a32109f8e7d6c\"\n\n\
             [[package]]\nname = \"sibling\"\nversion = \"0.3.0\"\n",
        )
        .expect("write lockfile");
        let packages = lockfile_registry_packages(dir.path())
            .expect("parse")
            .expect("lockfile present");
        assert_eq!(
            packages,
            BTreeSet::from([
                ("cfg-if".to_owned(), semver::Version::new(1, 0, 0)),
                ("serde".to_owned(), semver::Version::new(1, 0, 228)),
            ])
        );
    }

    /// A lockfile cargo has not written yet is a defined state, not an
    /// error (stow#608).
    #[test]
    fn a_missing_lockfile_is_none_not_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            lockfile_registry_packages(dir.path()).expect("an absent lockfile is not an error"),
            None
        );
    }
}

#[cfg(test)]
mod observed_miss_tests {
    use std::collections::BTreeMap;

    use super::{ObservedMissGraph, observed_miss_graph};
    use crate::artifact_cache::{DependencyCMetadataIdentity, ObservedDepIdentity, ObservedUnit};

    const HOST: &str = "x86_64-unknown-linux-gnu";

    fn observation(
        crate_name: &str,
        version: &str,
        target: &str,
        features: &[&str],
        externs: &[(&str, &str)],
    ) -> ObservedUnit {
        // `observed_miss_graph` reads the recorded compile triple, not
        // the flag; tests that exercise the drain set it themselves.
        ObservedUnit {
            crate_name: crate_name.to_owned(),
            crate_version: version.to_owned(),
            features: features
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect(),
            target: target.to_owned(),
            explicit_target: None,
            profile: target_profile(),
            externs: externs
                .iter()
                .map(|(name, c_metadata)| DependencyCMetadataIdentity {
                    crate_name: (*name).to_owned(),
                    c_metadata: (*c_metadata).to_owned(),
                })
                .collect(),
        }
    }

    /// `(c_metadata, name, version, features, published_host_side,
    /// proc_macro)` — the published side is the dep row's recorded
    /// `unit_shape` (`None` for a dep the published slices do not name),
    /// `proc_macro` the artifact's recorded kind.
    type DepIdentityFixture<'a> = (&'a str, &'a str, &'a str, &'a [&'a str], Option<bool>, bool);

    fn task_node(
        crate_name: &str,
        version: &str,
        features: &[&str],
        host_side: bool,
    ) -> stow_types::task_graph::ResolvedTaskNode {
        use stow_types::identity::{
            CrateName, CrateVersion, FeaturesJson, TargetTriple, WireRustcVersion,
        };
        use stow_types::task_graph::TaskNodeIdentity;
        stow_types::task_graph::ResolvedTaskNode {
            identity: TaskNodeIdentity {
                crate_name: CrateName::parse(crate_name).expect("crate name parses"),
                version: CrateVersion::new(
                    semver::Version::parse(version).expect("version parses"),
                ),
                features_json: FeaturesJson::canonicalize(
                    features
                        .iter()
                        .map(|feature| (*feature).to_owned())
                        .collect(),
                )
                .expect("features canonicalize"),
                target: TargetTriple::parse("x86_64-unknown-linux-gnu").expect("target parses"),
                rustc_version: WireRustcVersion::parse("1.91.1").expect("rustc parses"),
                host_side,
                profile: stow_types::node_profile::NodeProfile::Dev,
            },
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
            dependencies: Vec::new(),
        }
    }

    fn resolved_graph(
        nodes: Vec<stow_types::task_graph::ResolvedTaskNode>,
    ) -> stow_types::task_graph::ResolvedTaskGraph {
        stow_types::task_graph::ResolvedTaskGraph::resolve(nodes).expect("fixture resolves")
    }

    /// Canonical per-side profiles for a resolved fixture's nodes — the
    /// shape a graph cargo did not merge takes.
    fn profiles_for(
        graph: &stow_types::task_graph::ResolvedTaskGraph,
    ) -> crate::unit_node::NodeProfiles {
        graph
            .nodes()
            .iter()
            .map(|node| {
                (
                    (
                        node.identity.crate_name.clone(),
                        node.identity.version.as_semver().clone(),
                        node.identity.host_side,
                    ),
                    if node.identity.host_side {
                        host_profile()
                    } else {
                        target_profile()
                    },
                )
            })
            .collect()
    }

    /// A resolved task graph covering every node an observed miss
    /// graph could mint from these inputs — one leaf node per
    /// `(name, version, features, side)` an observation or dep identity
    /// names, on both sides for dep rows whose side the edge decides
    /// downstream (stow#588).
    fn resolved_fixture(
        observations: &[crate::artifact_cache::ObservedUnit],
        deps: &BTreeMap<String, ObservedDepIdentity>,
        consumer_spelled_target: bool,
    ) -> (
        stow_types::task_graph::ResolvedTaskGraph,
        crate::unit_node::NodeProfiles,
    ) {
        let mut nodes = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for observation in observations {
            let host_side = observation.explicit_target.is_none()
                && (consumer_spelled_target || observation.profile == host_profile());
            let mut features: Vec<&str> = observation.features.iter().map(String::as_str).collect();
            features.sort_unstable();
            features.dedup();
            if seen.insert((
                observation.crate_name.clone(),
                observation.crate_version.clone(),
                features.clone(),
                host_side,
            )) {
                nodes.push(task_node(
                    &observation.crate_name,
                    &observation.crate_version,
                    &features,
                    host_side,
                ));
            }
        }
        for dep in deps.values() {
            for side in [false, true] {
                let mut features: Vec<&str> = dep.features.iter().map(String::as_str).collect();
                features.sort_unstable();
                features.dedup();
                if seen.insert((
                    dep.crate_name.clone(),
                    dep.crate_version.clone(),
                    features.clone(),
                    side,
                )) {
                    nodes.push(task_node(
                        &dep.crate_name,
                        &dep.crate_version,
                        &features,
                        side,
                    ));
                }
            }
        }
        // Each fixture node states its side's canonical profile — the
        // shape a graph cargo did not merge takes.
        let mut profiles = crate::unit_node::NodeProfiles::new();
        for node in &nodes {
            let key = (
                node.identity.crate_name.clone(),
                node.identity.version.as_semver().clone(),
                node.identity.host_side,
            );
            let profile = if node.identity.host_side {
                host_profile()
            } else {
                target_profile()
            };
            profiles.insert(key, profile);
        }
        (resolved_graph(nodes), profiles)
    }

    /// The profile a target-side compile states under dev.
    fn target_profile() -> stow_types::platform::Profile {
        stow_types::platform::Profile {
            opt_level: "0".to_owned(),
            debuginfo: 2,
            debug_assertions: true,
            overflow_checks: true,
            panic: stow_types::platform::PanicStrategy::Unwind,
            strip: stow_types::platform::StripLevel::None,
        }
    }

    /// The build-override profile a host-side compile states under dev.
    fn host_profile() -> stow_types::platform::Profile {
        stow_types::platform::Profile {
            debuginfo: 0,
            ..target_profile()
        }
    }

    fn dep_identities(deps: &[DepIdentityFixture<'_>]) -> BTreeMap<String, ObservedDepIdentity> {
        deps.iter()
            .map(
                |(c_metadata, name, version, features, host_side, proc_macro)| {
                    (
                        (*c_metadata).to_owned(),
                        ObservedDepIdentity {
                            crate_name: (*name).to_owned(),
                            crate_version: (*version).to_owned(),
                            features: features
                                .iter()
                                .map(|feature| (*feature).to_owned())
                                .collect(),
                            unit_shape: host_side.map(|side| stow_types::public_cache::UnitShape {
                                side: if side {
                                    stow_types::public_cache::UnitSide::Host
                                } else {
                                    stow_types::public_cache::UnitSide::Target
                                },
                                invocation: stow_types::public_cache::UnitInvocation::Native,
                                kind: stow_types::public_cache::UnitKind::Linked,
                            }),
                            proc_macro: *proc_macro,
                        },
                    )
                },
            )
            .collect()
    }

    fn node<'a>(
        graph: &'a ObservedMissGraph,
        crate_name: &str,
        host_side: bool,
    ) -> &'a stow_types::api::ResolvedDependencyGraphEntry {
        graph
            .expanded
            .iter()
            .find(|entry| entry.crate_name.as_str() == crate_name && entry.host_side == host_side)
            .unwrap_or_else(|| panic!("node {crate_name} host_side={host_side} exists"))
    }

    /// A native build: the consumer's target IS the family host triple,
    /// so every observed unit is target-side, and each `depends_on` names
    /// the dep's own recorded identity.
    #[test]
    fn native_build_mints_target_side_nodes_with_dep_edges() {
        let observations = vec![
            observation(
                "app",
                "1.0.0",
                HOST,
                &["full"],
                &[("serde", "aaaa0000aaaa0000")],
            ),
            observation("serde", "1.0.228", HOST, &["derive"], &[]),
        ];
        let dep_identities = dep_identities(&[(
            "aaaa0000aaaa0000",
            "serde",
            "1.0.228",
            &["derive"],
            None,
            false,
        )]);
        let (resolved, profiles) = resolved_fixture(&observations, &dep_identities, false);

        let graph =
            observed_miss_graph(&observations, &dep_identities, false, &resolved, &profiles)
                .expect("miss graph mints");

        let app = node(&graph, "app", false);
        assert_eq!(app.features, vec!["full"]);
        assert_eq!(app.dependencies.len(), 1);
        assert_eq!(app.dependencies[0].crate_name.as_str(), "serde");
        assert!(!app.dependencies[0].host_side);
        assert_eq!(graph.roots.len(), 2);
    }

    /// A native build records every unit at the host triple, so the
    /// host/target split falls to the profile: a unit compiled under
    /// the build-override profile — the shape a proc-macro's deps
    /// compile at — is a host-side node, and the dependent's edge into
    /// it names the same side (stow#349).
    #[test]
    fn native_build_classifies_host_units_by_their_stated_profile() {
        let mut serde_derive = observation("serde_derive", "1.0.228", HOST, &[], &[]);
        serde_derive.profile = host_profile();
        let observations = vec![
            observation(
                "serde",
                "1.0.228",
                HOST,
                &["derive"],
                &[("serde_derive", "bbbb0000bbbb0000")],
            ),
            serde_derive,
        ];
        let dep_identities = dep_identities(&[(
            "bbbb0000bbbb0000",
            "serde_derive",
            "1.0.228",
            &[],
            None,
            true,
        )]);
        let (resolved, profiles) = resolved_fixture(&observations, &dep_identities, false);

        let graph =
            observed_miss_graph(&observations, &dep_identities, false, &resolved, &profiles)
                .expect("miss graph mints");

        let serde = node(&graph, "serde", false);
        assert_eq!(serde.dependencies[0].crate_name.as_str(), "serde_derive");
        assert!(
            serde.dependencies[0].host_side,
            "a native consumer's proc-macro dep edge is host-side"
        );
        node(&graph, "serde_derive", true);
        assert_eq!(graph.roots.len(), 2);
    }

    /// A one-node resolved graph at an explicitly chosen side — the
    /// projection's own answer, independent of the observation's argv.
    fn resolved_at(
        crate_name: &str,
        version: &str,
        features: &[&str],
        host_side: bool,
    ) -> stow_types::task_graph::ResolvedTaskGraph {
        use stow_types::identity::{
            CrateName, CrateVersion, FeaturesJson, TargetTriple, WireRustcVersion,
        };
        use stow_types::task_graph::{ResolvedTaskGraph, ResolvedTaskNode, TaskNodeIdentity};
        ResolvedTaskGraph::resolve(vec![ResolvedTaskNode {
            identity: TaskNodeIdentity {
                crate_name: CrateName::parse(crate_name).expect("crate name parses"),
                version: CrateVersion::new(
                    semver::Version::parse(version).expect("version parses"),
                ),
                features_json: FeaturesJson::canonicalize(
                    features
                        .iter()
                        .map(|feature| (*feature).to_owned())
                        .collect(),
                )
                .expect("features canonicalize"),
                target: TargetTriple::parse("x86_64-unknown-linux-gnu").expect("target parses"),
                rustc_version: WireRustcVersion::parse("1.91.1").expect("rustc parses"),
                host_side,
                profile: stow_types::node_profile::NodeProfile::Dev,
            },
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
            dependencies: Vec::new(),
        }])
        .expect("fixture resolves")
    }

    /// The `debug = 0` shape CI runs: cargo strips the codegen flags
    /// the build-override heuristic reads from EVERY unit's argv, so a
    /// plain dep's compile is indistinguishable from a host unit's
    /// (stow#588). The unit graph arbitrates — cfg-if is a normal dep,
    /// so the unit is target-side however its argv read.
    #[test]
    fn a_flagless_native_compile_takes_the_unit_graphs_side() {
        let mut cfg_if = observation("cfg-if", "1.0.5", HOST, &[], &[]);
        cfg_if.profile = host_profile();
        let observations = vec![cfg_if];
        let graph = observed_miss_graph(
            &observations,
            &BTreeMap::new(),
            false,
            &resolved_at("cfg-if", "1.0.5", &[], false),
            &crate::unit_node::NodeProfiles::new(),
        )
        .expect("miss graph mints");

        node(&graph, "cfg-if", false);
        assert_eq!(graph.roots.len(), 1);
    }

    /// The same flagless argv on a unit the graph carries host-side
    /// only: the arbitration keeps it host — a real build-override
    /// compile is not re-sided to target.
    #[test]
    fn a_flagless_native_compile_on_a_host_only_unit_stays_host() {
        let mut anyhow = observation("anyhow", "1.0.104", HOST, &["std"], &[]);
        anyhow.profile = host_profile();
        let observations = vec![anyhow];
        let graph = observed_miss_graph(
            &observations,
            &BTreeMap::new(),
            false,
            &resolved_at("anyhow", "1.0.104", &["std"], true),
            &crate::unit_node::NodeProfiles::new(),
        )
        .expect("miss graph mints");

        node(&graph, "anyhow", true);
        assert_eq!(graph.roots.len(), 1);
    }

    /// A `--target wasm32` cross build: a unit recorded at the build
    /// host's triple is a host-side node, and the dependent's edge into
    /// it names the same side. The build host is what classifies — a
    /// build running on a host outside the CI family (say aarch64-linux
    /// for an aarch64-darwin family host) still reads host compiles
    /// correctly.
    #[test]
    fn cross_build_classifies_against_the_probed_build_host() {
        // An aarch64-linux machine building wasm32: the proc-macro
        // compiled at aarch64-linux, which is not the x86_64-linux
        // family host the minted node will land at — classifying
        // against the family host would mint it consumer-side.
        let build_host = "aarch64-unknown-linux-gnu";
        let mut serde = observation(
            "serde",
            "1.0.228",
            "wasm32-unknown-unknown",
            &["derive"],
            &[("serde_derive", "bbbb0000bbbb0000")],
        );
        serde.explicit_target = Some("wasm32-unknown-unknown".to_owned());
        let observations = vec![
            serde,
            observation("serde_derive", "1.0.228", build_host, &[], &[]),
        ];
        let dep_identities = dep_identities(&[(
            "bbbb0000bbbb0000",
            "serde_derive",
            "1.0.228",
            &[],
            None,
            true,
        )]);
        let (resolved, profiles) = resolved_fixture(&observations, &dep_identities, false);

        let graph = observed_miss_graph(&observations, &dep_identities, true, &resolved, &profiles)
            .expect("miss graph mints");

        let serde = node(&graph, "serde", false);
        assert_eq!(serde.dependencies[0].crate_name.as_str(), "serde_derive");
        assert!(serde.dependencies[0].host_side);
        node(&graph, "serde_derive", true);
        assert_eq!(graph.roots.len(), 2);
    }

    /// A `--target wasm32` cross build: a unit recorded at the family
    /// host triple is a host-side node, and the dependent's edge into it
    /// names the same side.
    #[test]
    fn cross_build_mints_host_side_nodes() {
        let mut serde = observation(
            "serde",
            "1.0.228",
            "wasm32-unknown-unknown",
            &["derive"],
            &[("serde_derive", "bbbb0000bbbb0000")],
        );
        serde.explicit_target = Some("wasm32-unknown-unknown".to_owned());
        let observations = vec![
            serde,
            observation("serde_derive", "1.0.228", HOST, &[], &[]),
        ];
        let dep_identities = dep_identities(&[(
            "bbbb0000bbbb0000",
            "serde_derive",
            "1.0.228",
            &[],
            Some(true),
            false,
        )]);
        let (resolved, profiles) = resolved_fixture(&observations, &dep_identities, false);

        let graph = observed_miss_graph(&observations, &dep_identities, true, &resolved, &profiles)
            .expect("miss graph mints");

        let serde = node(&graph, "serde", false);
        assert_eq!(serde.dependencies[0].crate_name.as_str(), "serde_derive");
        assert!(serde.dependencies[0].host_side);
        node(&graph, "serde_derive", true);
        assert_eq!(graph.roots.len(), 2);
    }

    /// A served dep joins as a leaf node at its recorded identity so the
    /// observed unit's edge resolves to a node.
    #[test]
    fn served_dep_joins_as_a_leaf_node() {
        let observations = vec![observation(
            "app",
            "1.0.0",
            HOST,
            &[],
            &[("serde", "aaaa0000aaaa0000")],
        )];
        let dep_identities = dep_identities(&[(
            "aaaa0000aaaa0000",
            "serde",
            "1.0.228",
            &["std"],
            None,
            false,
        )]);
        let (resolved, profiles) = resolved_fixture(&observations, &dep_identities, false);

        let graph =
            observed_miss_graph(&observations, &dep_identities, false, &resolved, &profiles)
                .expect("miss graph mints");

        let serde = node(&graph, "serde", false);
        assert_eq!(serde.features, vec!["std"]);
        assert_eq!(
            serde.dependencies,
            [] as [stow_types::api::ResolvedDependencyGraphDependency; 0]
        );
        // The dep was served, not compiled — it is not a miss root.
        assert_eq!(graph.roots.len(), 1);
        assert_eq!(graph.roots[0].crate_name.as_str(), "app");
    }

    /// A unit skipped for an unresolvable `--extern` does not leave
    /// leaf nodes behind for the deps it did resolve.
    #[test]
    fn a_skipped_unit_mints_no_orphan_leaf_nodes() {
        let observations = vec![observation(
            "app",
            "1.0.0",
            HOST,
            &[],
            &[("serde", "aaaa0000aaaa0000"), ("lost", "ffff0000ffff0000")],
        )];
        // `serde` resolves; `lost` does not — the unit is skipped, and
        // the resolved dep joins nothing.
        let dep_identities = dep_identities(&[(
            "aaaa0000aaaa0000",
            "serde",
            "1.0.228",
            &["std"],
            None,
            false,
        )]);
        let (resolved, profiles) = resolved_fixture(&observations, &dep_identities, false);

        let graph =
            observed_miss_graph(&observations, &dep_identities, false, &resolved, &profiles)
                .expect("miss graph mints");

        assert_eq!(
            graph.roots,
            [] as [stow_types::api::DependencyGraphEntry; 0]
        );
        assert_eq!(
            graph.expanded,
            [] as [stow_types::api::ResolvedDependencyGraphEntry; 0]
        );
    }

    /// A unit whose `--extern` does not resolve to a recorded identity is
    /// not minted — no fabricated empty edge set.
    #[test]
    fn unresolvable_extern_skips_the_unit() {
        let observations = vec![
            observation("app", "1.0.0", HOST, &[], &[("serde", "ffff0000ffff0000")]),
            observation("serde", "1.0.228", HOST, &["derive"], &[]),
        ];
        let dep_identities = dep_identities(&[]);
        let (resolved, profiles) = resolved_fixture(&observations, &dep_identities, false);

        let graph =
            observed_miss_graph(&observations, &dep_identities, false, &resolved, &profiles)
                .expect("miss graph mints");

        assert_eq!(graph.expanded.len(), 1);
        assert_eq!(graph.expanded[0].crate_name.as_str(), "serde");
        assert_eq!(graph.roots.len(), 1);
        assert_eq!(graph.roots[0].crate_name.as_str(), "serde");
    }

    /// `cargo build --target <host-triple>` — an explicit target that is
    /// the build host's own triple — still splits the sides: cargo
    /// passes `--target` to the target units and maps the codegen flags
    /// onto the host units too, so neither `explicit_target` nor the
    /// build-override profile separates them; the consumer's spelled
    /// flag does. Without it, a `--target host` build's host misses
    /// mint on the target side and collide with the real target node
    /// on one task id (stow#367).
    #[test]
    fn explicit_host_target_build_classifies_units_by_the_spelled_flag() {
        let mut serde = observation(
            "serde",
            "1.0.228",
            HOST,
            &["derive"],
            &[("serde_derive", "bbbb0000bbbb0000")],
        );
        serde.explicit_target = Some(HOST.to_owned());
        // The host unit carries no `--target` and — under a spelled
        // build — the same debuginfo flag a target dep would, so
        // `profile` stays the target side's.
        let serde_derive = observation("serde_derive", "1.0.228", HOST, &[], &[]);
        let observations = vec![serde, serde_derive];
        let dep_identities = dep_identities(&[(
            "bbbb0000bbbb0000",
            "serde_derive",
            "1.0.228",
            &[],
            None,
            true,
        )]);
        let (resolved, profiles) = resolved_fixture(&observations, &dep_identities, false);

        let graph = observed_miss_graph(&observations, &dep_identities, true, &resolved, &profiles)
            .expect("miss graph mints");

        let serde = node(&graph, "serde", false);
        assert_eq!(serde.dependencies[0].crate_name.as_str(), "serde_derive");
        assert!(
            serde.dependencies[0].host_side,
            "a spelled-target consumer's proc-macro dep edge is host-side"
        );
        node(&graph, "serde_derive", true);
        assert_eq!(graph.roots.len(), 2);
    }

    /// stow#615: the observation's `features` are the argv scan — a
    /// build script's `cargo:rustc-cfg=feature="…"` output inflates it
    /// past cargo's resolved set. The minted node carries the unit
    /// graph node's set and resolves against the build's own task
    /// graph, so one such crate can no longer fail the whole call.
    #[test]
    fn a_build_script_inflated_scan_mints_at_the_resolved_set() {
        let observation = observation(
            "scripted",
            "1.0.0",
            HOST,
            &["declared", "probe_from_build_script"],
            &[],
        );
        let dep_identities = dep_identities(&[]);
        // The build's unit graph carries cargo's resolved set alone.
        let resolved = resolved_graph(vec![task_node("scripted", "1.0.0", &["declared"], false)]);
        let graph = observed_miss_graph(
            &[observation],
            &dep_identities,
            false,
            &resolved,
            &profiles_for(&resolved),
        )
        .expect("miss graph mints");

        let entry = node(&graph, "scripted", false);
        assert_eq!(entry.features, vec!["declared"]);
        assert_eq!(graph.roots.len(), 1);
        assert_eq!(graph.roots[0].features, vec!["declared"]);
        assert!(
            super::node_subgraph(&resolved, entry).is_ok(),
            "the minted node resolves inside the build's unit graph"
        );
    }

    /// stow#615: an observation the build's unit graph does not carry is
    /// skipped like an unresolvable extern — it costs that unit's mint,
    /// not the build's other misses.
    #[test]
    fn an_observation_absent_from_the_graph_is_skipped() {
        let observations = vec![
            observation("absent", "1.0.0", HOST, &["derive"], &[]),
            observation("present", "1.0.0", HOST, &[], &[]),
        ];
        let dep_identities = dep_identities(&[]);
        let resolved = resolved_graph(vec![task_node("present", "1.0.0", &[], false)]);
        let profiles = profiles_for(&resolved);

        let graph =
            observed_miss_graph(&observations, &dep_identities, false, &resolved, &profiles)
                .expect("miss graph mints");

        assert_eq!(graph.expanded.len(), 1);
        assert_eq!(graph.expanded[0].crate_name.as_str(), "present");
        assert_eq!(graph.roots.len(), 1);
        assert_eq!(graph.roots[0].crate_name.as_str(), "present");
    }

    #[test]
    fn foreign_misses_take_edges_and_subgraphs_from_the_same_runner() {
        let mut local = observation(
            "cpufeatures",
            "0.3.1",
            HOST,
            &[],
            &[("libc", "aaaa0000aaaa0000")],
        );
        local.profile = host_profile();
        for needs_libc in [false, true] {
            let mut root = task_node("cpufeatures", "0.3.1", &[], true);
            if needs_libc {
                root.dependencies.push(1);
                local.externs.clear();
            }
            let resolved = resolved_graph(vec![root, task_node("libc", "0.2.180", &[], true)]);
            let graph = observed_miss_graph(
                std::slice::from_ref(&local),
                &resolved,
                true,
                &resolved,
                &profiles_for(&resolved),
            )
            .unwrap();
            assert_eq!(graph.roots.len(), 1);
            assert_eq!(graph.expanded.len(), 1 + usize::from(needs_libc));
            let entry = node(&graph, "cpufeatures", true);
            assert_eq!(entry.dependencies.len(), usize::from(needs_libc));
            assert_eq!(
                entry.dependency_subgraph.root_deps.len(),
                usize::from(needs_libc)
            );
        }
    }

    /// stow#615: a served dep that joins as a leaf carries the graph
    /// node's feature set, not the published row's recorded label —
    /// the label is the row's own consumer's answer.
    #[test]
    fn a_served_dep_leaf_carries_the_graph_nodes_feature_set() {
        let observations = vec![observation(
            "app",
            "1.0.0",
            HOST,
            &[],
            &[("serde", "aaaa0000aaaa0000")],
        )];
        // The artifact row was labelled under another consumer's
        // resolution; this build's unit graph resolved the dep at a
        // different set.
        let dep_identities = dep_identities(&[(
            "aaaa0000aaaa0000",
            "serde",
            "1.0.228",
            &["row-label"],
            None,
            false,
        )]);
        let resolved = resolved_graph(vec![
            task_node("app", "1.0.0", &[], false),
            task_node("serde", "1.0.228", &["resolved"], false),
            task_node("serde", "1.0.228", &["resolved"], true),
        ]);
        let profiles = profiles_for(&resolved);

        let graph =
            observed_miss_graph(&observations, &dep_identities, false, &resolved, &profiles)
                .expect("miss graph mints");

        let leaf = node(&graph, "serde", false);
        assert_eq!(leaf.features, vec!["resolved"]);
    }

    /// stow#615: a served dep the build's unit graph does not carry
    /// cannot mint a leaf — the referencing unit is not minted either,
    /// like an extern the identity map lacks.
    #[test]
    fn a_served_dep_absent_from_the_graph_skips_its_unit() {
        let observations = vec![observation(
            "app",
            "1.0.0",
            HOST,
            &[],
            &[("serde", "aaaa0000aaaa0000")],
        )];
        let dep_identities = dep_identities(&[(
            "aaaa0000aaaa0000",
            "serde",
            "1.0.228",
            &["derive"],
            None,
            false,
        )]);
        // No serde node in this build's unit graph.
        let resolved = resolved_graph(vec![task_node("app", "1.0.0", &[], false)]);
        let profiles = profiles_for(&resolved);

        let graph =
            observed_miss_graph(&observations, &dep_identities, false, &resolved, &profiles)
                .expect("miss graph mints");

        assert_eq!(
            graph.roots,
            [] as [stow_types::api::DependencyGraphEntry; 0]
        );
        assert_eq!(
            graph.expanded,
            [] as [stow_types::api::ResolvedDependencyGraphEntry; 0]
        );
    }

    /// stow#615: the node index is one answer per `(name, version,
    /// side)` — two nodes on one side carrying different feature sets is
    /// a graph shape the miss graph cannot project: a hard error naming
    /// the crate, the side and both sets, never a pick.
    #[test]
    fn a_conflicting_node_set_fails_the_index() {
        let resolved = resolved_graph(vec![
            task_node("dep", "1.0.0", &["a"], false),
            task_node("dep", "1.0.0", &["a", "b"], false),
        ]);
        let profiles = profiles_for(&resolved);

        let error = observed_miss_graph(&[], &BTreeMap::new(), false, &resolved, &profiles)
            .err()
            .expect("conflicting feature sets fail the graph");
        let message = error.to_string();
        assert!(message.contains("dep"), "{message}");
        assert!(message.contains("1.0.0"), "{message}");
        assert!(message.contains("target"), "{message}");
        assert!(message.contains("[\"a\"]"), "{message}");
        assert!(message.contains("[\"a\", \"b\"]"), "{message}");
    }

    /// A dep's own published `unit_shape` decides its edge's side when
    /// the index carries one — a non-proc-macro host dep (a build
    /// script's ordinary dependency) resolves host-side without leaning
    /// on the proc-macro heuristic.
    #[test]
    fn dep_side_reads_the_deps_published_shape() {
        let mut serde = observation(
            "serde",
            "1.0.228",
            HOST,
            &["derive"],
            &[("serde_derive", "bbbb0000bbbb0000")],
        );
        serde.explicit_target = Some("wasm32-unknown-unknown".to_owned());
        let observations = vec![serde];
        let dep_identities = dep_identities(&[(
            "bbbb0000bbbb0000",
            "serde_derive",
            "1.0.228",
            &[],
            Some(true),
            false,
        )]);
        let (resolved, profiles) = resolved_fixture(&observations, &dep_identities, false);

        let graph = observed_miss_graph(&observations, &dep_identities, true, &resolved, &profiles)
            .expect("miss graph mints");

        let serde = node(&graph, "serde", false);
        assert!(serde.dependencies[0].host_side);
        node(&graph, "serde_derive", true);
    }
}

#[cfg(test)]
mod unit_graph_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    use super::{
        CARGO_CHANNEL_OVERRIDE, CargoUnitProfile, SelectedRegistryDependency, UnitGraph,
        emit_expanded_graph, parse_pkg_id, path_pkg_root, resolve_exact_dependency_graph,
        rustc_test, unit_graph_args, unit_graph_channel_env, unit_graph_subcommand,
        unstable_feature_gate,
    };
    use crate::session_env::SessionEnv;
    use stow_types::api::ResolvedDependencyGraphEntry;

    /// The query runs the `cargo` the given environment's `PATH` names,
    /// with exactly that environment, from the directory it is told: a
    /// stub found only through the given `PATH` records what it was
    /// started with, and none of the test process's own variables are in
    /// it.
    #[cfg(unix)]
    #[test]
    fn the_unit_graph_query_runs_in_the_given_environment() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let bin = dir.path().join("bin");
        let project = dir.path().join("project");
        std::fs::create_dir_all(&bin).expect("create the stub's directory");
        std::fs::create_dir_all(&project).expect("create the project directory");
        let record = dir.path().join("record");
        let stub = bin.join("cargo");
        // `cargo -V` answers a nightly, which takes the query's channel
        // gate out of the way; any other call records its directory and
        // environment.
        std::fs::write(
            &stub,
            format!(
                "#!/bin/sh\nif [ \"$1\" = -V ]; then echo 'cargo 1.0.0-nightly'; exit 0; fi\n{{ pwd; /usr/bin/env; }} > '{}'\n",
                record.display()
            ),
        )
        .expect("write the stub");
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
            .expect("make the stub executable");
        let env = SessionEnv::new(
            vec![
                (OsString::from("PATH"), bin.clone().into_os_string()),
                (OsString::from("STOW_TEST_MARKER"), OsString::from("given")),
            ],
            dir.path().to_path_buf(),
        );

        let (mut command, _) = smol::block_on(super::unit_graph_command(
            &project.join("Cargo.toml"),
            "build",
            &[],
            &project,
            &env,
        ))
        .expect("build the query");
        let output = smol::block_on(command.output()).expect("run the stub");
        assert!(output.status.success(), "the stub ran: {output:?}");

        let record = std::fs::read_to_string(&record).expect("the stub recorded its start");
        let mut lines = record.lines();
        assert_eq!(
            Path::new(lines.next().expect("the working directory")),
            project.canonicalize().expect("canonicalize the project"),
            "the query runs in the directory it was given"
        );
        let vars: Vec<&str> = lines.collect();
        assert!(vars.contains(&"STOW_TEST_MARKER=given"), "{vars:?}");
        assert!(
            vars.iter()
                .any(|var| *var == format!("PATH={}", bin.display())),
            "{vars:?}"
        );
        assert!(
            !vars.iter().any(|var| var.starts_with("HOME=")),
            "the process's own variables stay out: {vars:?}"
        );
    }

    #[cfg(unix)]
    const WINDOWS_TARGET: &str = "x86_64-pc-windows-msvc";

    fn write(root: &Path, relative: &str, contents: &str) {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().expect("parent dir")).expect("create dir");
        std::fs::write(path, contents).expect("write file");
    }

    fn vendored(root: &Path, name: &str, manifest: &str) {
        let base = format!("vendor/{name}");
        write(root, &format!("{base}/Cargo.toml"), manifest);
        write(
            root,
            &format!("{base}/src/lib.rs"),
            "pub fn vendored() {}\n",
        );
        write(
            root,
            &format!("{base}/.cargo-checksum.json"),
            "{\"files\":{}}",
        );
    }

    /// A one-member root-package workspace whose dependencies exercise
    /// every defect cargo's unit graph now answers for us: `feat-a`
    /// reaches both sides at different feature sets, `opt-dep` is pulled
    /// only through a weak feature edge (never compiled), `unix-host-dep`
    /// and `win-host-dep` gate on cfg either side of a cross build, and
    /// `dev-dep` exists only for dev-including subcommands.
    fn fixture() -> TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_path_buf();

        write(
            &root,
            ".cargo/config.toml",
            "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n\
             [source.vendored-sources]\ndirectory = \"vendor\"\n",
        );
        write(
            &root,
            "Cargo.toml",
            "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [workspace]\nresolver = \"2\"\n\n\
             [features]\nmember-feat = [\"opt-dep?/f1\"]\n\n\
             [dependencies]\nfeat-a = { version = \"1\", default-features = false }\n\
             opt-dep = { version = \"1\", optional = true }\n\n\
             [build-dependencies]\nhost-side = \"1\"\n\n\
             [target.'cfg(unix)'.build-dependencies]\nunix-host-dep = \"1\"\n\n\
             [target.'cfg(windows)'.build-dependencies]\nwin-host-dep = \"1\"\n\n\
             [dev-dependencies]\ndev-dep = \"1\"\n",
        );
        write(&root, "src/lib.rs", "pub fn member() {}\n");
        write(&root, "build.rs", "fn main() {}\n");

        vendored(
            &root,
            "feat-a",
            "[package]\nname = \"feat-a\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n\
             [features]\ndefault = [\"f1\"]\nf1 = []\nf2 = []\n\n\
             [dependencies]\nleaf = \"1\"\n\
             renamed = { version = \"1\", optional = true, package = \"opt-dep\" }\n",
        );
        vendored(
            &root,
            "leaf",
            "[package]\nname = \"leaf\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nprobe-dep = { version = \"1\", features = [\"declared\"] }\n",
        );
        vendored(
            &root,
            "host-side",
            "[package]\nname = \"host-side\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nfeat-a = \"1\"\n",
        );
        vendored(
            &root,
            "opt-dep",
            "[package]\nname = \"opt-dep\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n\
             [features]\ndefault = [\"f1\"]\nf1 = []\n",
        );
        vendored(
            &root,
            "unix-host-dep",
            "[package]\nname = \"unix-host-dep\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
        );
        vendored(
            &root,
            "win-host-dep",
            "[package]\nname = \"win-host-dep\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
        );
        vendored(
            &root,
            "dev-dep",
            "[package]\nname = \"dev-dep\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
        );
        vendored(
            &root,
            "probe-dep",
            "[package]\nname = \"probe-dep\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\
             build = \"build.rs\"\n\n\
             [features]\ndefault = [\"declared\"]\ndeclared = []\n",
        );
        // The build script adds a feature cfg cargo never resolved:
        // rustc sees it on the unit's argv; the unit graph does not
        // (stow#615).
        write(
            &root,
            "vendor/probe-dep/build.rs",
            "fn main() {\n    println!(\"cargo:rustc-cfg=feature=\\\"probe_from_build_script\\\"\");\n}\n",
        );

        dir
    }

    fn resolve(root: &Path, action: &str, cargo_args: &[&str]) -> super::ExpandedDependencyGraph {
        let cargo_args = cargo_args.iter().map(OsString::from).collect::<Vec<_>>();
        let spelled_target = cargo_args
            .iter()
            .skip_while(|arg| arg.as_os_str() != "--target")
            .nth(1)
            .map(|arg| arg.to_string_lossy().into_owned());
        let spelled_target = cargo_args
            .iter()
            .find_map(|arg| {
                arg.to_str()
                    .and_then(|arg| arg.strip_prefix("--target="))
                    .map(str::to_owned)
            })
            .or(spelled_target);
        // A cargo home of the fixture's own: the `--unit-graph` child
        // and the `[unstable]` gate's document walk would otherwise read
        // the developer's `$CARGO_HOME/config.toml` (stow#800).
        let cargo_home = root.join("cargo-home");
        std::fs::create_dir_all(&cargo_home).expect("create cargo home");
        smol::block_on(resolve_exact_dependency_graph(
            &root.join("Cargo.toml"),
            action,
            &cargo_args,
            spelled_target.as_deref(),
            root,
            &rustc_host_triple(),
            rustc_test(),
            &SessionEnv::of_this_process()
                .expect("the test process's environment")
                .with_var("CARGO_HOME", &cargo_home),
        ))
        .expect("resolve exact dependency graph")
    }

    fn index(
        entries: &[ResolvedDependencyGraphEntry],
    ) -> BTreeMap<(&str, bool), &ResolvedDependencyGraphEntry> {
        entries
            .iter()
            .map(|entry| ((entry.crate_name.as_str(), entry.host_side), entry))
            .collect()
    }

    fn dependencies(entry: &ResolvedDependencyGraphEntry) -> BTreeSet<(String, bool)> {
        entry
            .dependencies
            .iter()
            .map(|dep| (dep.crate_name.as_str().to_owned(), dep.host_side))
            .collect()
    }

    /// Defect 1: `node.features` was one set unified across both sides.
    #[test]
    fn check_links_the_host_library_and_checks_its_target_twin() {
        use stow_types::public_cache::UnitKind;
        let root = fixture();
        for (action, target_kind) in [("check", UnitKind::Unlinked), ("build", UnitKind::Linked)] {
            let graph = resolve(root.path(), action, &[]);
            let (_, outputs) = graph.unit_node_plan(None).expect("unit plan");
            let twins = outputs
                .into_iter()
                .filter(|((pkg, _), _)| pkg.crate_name.as_str() == "feat-a")
                .map(|((_, host), kinds)| (host, kinds))
                .collect::<BTreeMap<_, _>>();
            assert_eq!(
                twins,
                BTreeMap::from([
                    (false, BTreeSet::from([target_kind])),
                    (true, BTreeSet::from([UnitKind::Linked])),
                ])
            );
        }
    }

    /// `feat-a` is a target dependency with no features and a build-dep
    /// chain dependency with its defaults — cargo compiles the two sides
    /// separately, so the graph must carry both sets.
    #[test]
    fn each_side_carries_its_own_feature_set() {
        let root = fixture();
        let graph = resolve(root.path(), "build", &[]);
        let entries = index(&graph.entries);

        let target_side = entries[&("feat-a", false)];
        let host_side = entries[&("feat-a", true)];
        assert_eq!(target_side.features, [] as [String; 0]);
        assert_eq!(host_side.features, vec!["default", "f1"]);
    }

    /// stow#615: a build script's `cargo:rustc-cfg=feature="…"` prints
    /// into the unit's argv `--cfg` scan, never into cargo's resolved
    /// feature set — the unit graph's node carries the cargo set alone,
    /// and an observed unit whose scan additionally names the
    /// build-script cfg resolves back to that node.
    #[test]
    fn a_build_script_feature_cfg_stays_out_of_the_resolved_set() {
        let root = fixture();
        let graph = resolve(root.path(), "build", &[]);
        let entries = index(&graph.entries);

        // `probe-dep` reaches both sides through `leaf`; the two nodes
        // carry the same cargo-resolved set.
        let node = entries[&("probe-dep", false)];
        assert_eq!(node.features, vec!["declared", "default"]);
        assert_eq!(node.features, entries[&("probe-dep", true)].features,);

        // The scan the wrapper journals for that unit additionally
        // carries the cfg the build script printed.
        let scan = node
            .features
            .iter()
            .cloned()
            .chain(std::iter::once("probe_from_build_script".to_owned()))
            .collect::<BTreeSet<_>>();
        let profiles = graph.node_profiles(None).expect("node profiles");
        let table =
            crate::unit_node::UnitNodeTable::from_expanded(&graph.entries, &profiles, false);
        let resolved_node = match crate::unit_node::resolve_unit_node(
            table.coordinates(),
            table.consumer_spelled_target,
            &crate::unit_node::UnitEvidence {
                crate_name: "probe-dep",
                version: "1.0.0",
                spelled_target: false,
                feature_scan: &scan,
                profile: profiles
                    .iter()
                    .find(|((name, _, side), _)| name.as_str() == "probe-dep" && !*side)
                    .map(|(_, profile)| profile.clone())
                    .expect("probe-dep's target node has a profile"),
            },
        )
        .expect("the inflated scan resolves to the graph's node")
        {
            crate::unit_node::ResolvedUnitNode::Named(node) => node,
            crate::unit_node::ResolvedUnitNode::LocalOnly(_) => {
                panic!("probe-dep is under a named profile")
            }
        };
        assert_eq!(resolved_node.features, node.features.as_slice());
    }

    /// Defect 2: an optional dependency reachable only through a weak
    /// (`dep?/feat`) feature edge stayed in the hand-walked resolve even
    /// though cargo never compiles it.
    #[test]
    fn weak_only_optional_dependency_is_not_built() {
        let root = fixture();
        let graph = resolve(root.path(), "build", &["--features", "member-feat"]);
        assert!(
            !graph
                .entries
                .iter()
                .any(|entry| entry.crate_name.as_str() == "opt-dep")
        );
    }

    /// Defect 3: `--filter-platform <target>` evaluated build-dep edges
    /// with the target's cfg. On a unix host cross-compiling for
    /// windows, cargo still builds the unix-gated build dependency — and
    /// never builds the windows-gated one, since build deps compile for
    /// host.
    #[cfg(unix)]
    #[test]
    fn host_side_edges_use_the_host_cfg_when_cross_compiling() {
        let root = fixture();
        let graph = resolve(root.path(), "build", &["--target", WINDOWS_TARGET]);
        let entries = index(&graph.entries);

        assert!(entries.contains_key(&("unix-host-dep", true)));
        assert!(!entries.contains_key(&("win-host-dep", true)));
        assert!(!entries.contains_key(&("win-host-dep", false)));
    }

    /// Defect 4: dev edges were always followed. `dev-dep` is present
    /// only when the wrapped subcommand compiles dev-dependencies.
    #[test]
    fn dev_edges_follow_the_wrapped_subcommand() {
        let root = fixture();
        let build_graph = resolve(root.path(), "build", &[]);
        let test_graph = resolve(root.path(), "test", &[]);

        assert!(
            !build_graph
                .entries
                .iter()
                .any(|entry| entry.crate_name.as_str() == "dev-dep")
        );
        let test = index(&test_graph.entries);
        assert!(test.contains_key(&("dev-dep", false)));
    }

    /// The edges are the unit graph's own: a dep edge lands on the side
    /// the consumer needs it for. Cargo emits ONE `leaf` unit in dev
    /// (both `feat-a` units dep on it) and one per side in release —
    /// either way the target `feat-a` lists only the target `leaf` and
    /// the host `feat-a` only the host `leaf`.
    #[test]
    fn edges_are_the_unit_graphs_own() {
        let root = fixture();
        // Dev shares one `leaf` unit between feat-a's host and target
        // consumers; each consumer's edge lands on its own side — cargo
        // splits the unit per side under `--target`, and a target entry
        // never carries host-side dep edges.
        let dev = resolve(root.path(), "build", &[]);
        let dev_entries = index(&dev.entries);
        assert_eq!(
            dependencies(dev_entries[&("feat-a", false)]),
            BTreeSet::from([("leaf".to_owned(), false)])
        );
        assert_eq!(
            dependencies(dev_entries[&("feat-a", true)]),
            BTreeSet::from([("leaf".to_owned(), true)])
        );
        // Build-dependencies hang under the build-script compile unit;
        // they merge onto the package's host node.
        assert_eq!(
            dependencies(dev_entries[&("host-side", true)]),
            BTreeSet::from([("feat-a".to_owned(), true)])
        );

        let release = resolve(root.path(), "build", &["--release"]);
        let release_entries = index(&release.entries);
        assert_eq!(
            dependencies(release_entries[&("feat-a", false)]),
            BTreeSet::from([("leaf".to_owned(), false)])
        );
        assert_eq!(
            dependencies(release_entries[&("feat-a", true)]),
            BTreeSet::from([("leaf".to_owned(), true)])
        );
    }

    /// The native (unspelled `--target`) invocation's projection must
    /// equal the explicit `--target <host>` projection — the host-side
    /// derivation (`platform` is null for every native unit) must land
    /// the same units on each side.
    #[test]
    fn native_side_derivation_matches_spelled_target() {
        let root = fixture();
        let native = resolve(root.path(), "build", &[]);
        let host = rustc_host_triple();
        let spelled = resolve(root.path(), "build", &["--target", &host]);

        let shape = |graph: &super::ExpandedDependencyGraph| {
            graph
                .entries
                .iter()
                .map(|entry| {
                    (
                        entry.crate_name.as_str().to_owned(),
                        entry.version.to_string(),
                        entry.host_side,
                        entry.features.clone(),
                    )
                })
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(shape(&native), shape(&spelled));
    }

    /// The user's own args forward verbatim: `--release` resolves the
    /// same node set (cargo may emit a different unit layout — shared
    /// dep units split per side — but the packages and feature sets are
    /// the graph's).
    #[test]
    fn release_flag_resolves_the_same_nodes() {
        let root = fixture();
        let dev = resolve(root.path(), "build", &[]);
        let release = resolve(root.path(), "build", &["--release"]);
        let nodes = |graph: &super::ExpandedDependencyGraph| {
            graph
                .entries
                .iter()
                .map(|entry| {
                    (
                        entry.crate_name.as_str().to_owned(),
                        entry.version.to_string(),
                        entry.host_side,
                        entry.features.clone(),
                    )
                })
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(nodes(&dev), nodes(&release));
    }

    /// The fixture with `profiles` appended to its manifest.
    fn fixture_with_profiles(profiles: &str) -> TempDir {
        let root = fixture();
        let manifest = root.path().join("Cargo.toml");
        let mut contents = std::fs::read_to_string(&manifest).expect("read manifest");
        contents.push_str(profiles);
        std::fs::write(&manifest, contents).expect("write manifest");
        root
    }

    /// Every node's named profile, by `(crate, side)`.
    fn profiles_of(
        graph: &super::ExpandedDependencyGraph,
    ) -> BTreeMap<(String, bool), stow_types::node_profile::NodeProfile> {
        graph
            .entries
            .iter()
            .map(|entry| {
                (
                    (entry.crate_name.as_str().to_owned(), entry.host_side),
                    entry.profile.clone(),
                )
            })
            .collect()
    }

    /// A node's profile is what cargo compiled it with, read from the
    /// real unit graph: dev and release units of both sides map to their
    /// profile (a host unit under cargo's default build-override of it),
    /// and a custom profile that inherits dev with nothing changed is dev.
    #[test]
    fn nodes_carry_the_profile_their_units_compile_with() {
        use stow_types::node_profile::NodeProfile;
        let root = fixture_with_profiles("\n[profile.ci]\ninherits = \"dev\"\n");
        let dev = profiles_of(&resolve(root.path(), "build", &[]));
        assert!(dev.values().all(|profile| *profile == NodeProfile::Dev));
        assert!(dev.keys().any(|(_, host)| *host) && dev.keys().any(|(_, host)| !*host));
        let ci = profiles_of(&resolve(root.path(), "build", &["--profile", "ci"]));
        assert_eq!(ci, dev);
        let release = profiles_of(&resolve(root.path(), "build", &["--release"]));
        assert!(
            release
                .values()
                .all(|profile| *profile == NodeProfile::Release)
        );
        assert_eq!(
            release.keys().collect::<BTreeSet<_>>(),
            dev.keys().collect::<BTreeSet<_>>()
        );
    }

    #[test]
    fn a_custom_profile_carries_the_effective_target_settings() {
        let root = fixture_with_profiles("\n[profile.tuned]\ninherits = \"dev\"\nopt-level = 1\n");
        let graph = resolve(root.path(), "build", &["--profile", "tuned"]);
        let targets: Vec<_> = graph
            .entries
            .iter()
            .filter(|entry| !entry.host_side)
            .collect();
        assert_ne!(
            targets,
            [] as [&stow_types::api::ResolvedDependencyGraphEntry; 0]
        );
        for target in targets {
            assert_eq!(
                target
                    .profile
                    .effective()
                    .unwrap()
                    .library()
                    .profile
                    .opt_level,
                "1"
            );
        }
    }

    /// A line-only debug mode is not equivalent to limited debug info.
    /// Give the target a different opt-level so Cargo cannot merge its
    /// unrepresentable leaf into the host side's otherwise stock tree.
    #[test]
    fn a_compile_of_a_side_without_a_node_gets_none() {
        let root = fixture_with_profiles(
            "\n[profile.tuned]\ninherits = \"dev\"\nopt-level = 1\ndebug = \"line-tables-only\"\n",
        );
        let graph = resolve(root.path(), "build", &["--profile", "tuned"]);
        assert!(index(&graph.entries).contains_key(&("feat-a", true)));
        assert!(!index(&graph.entries).contains_key(&("feat-a", false)));
        let profiles = graph.node_profiles(None).expect("node profiles");
        let table =
            crate::unit_node::UnitNodeTable::from_expanded(&graph.entries, &profiles, false);
        let scan = BTreeSet::new();
        let compile = |host_side: bool| {
            crate::unit_node::resolve_unit_node(
                table.coordinates(),
                table.consumer_spelled_target,
                &crate::unit_node::UnitEvidence {
                    crate_name: "feat-a",
                    version: "1.0.0",
                    spelled_target: false,
                    feature_scan: &scan,
                    profile: profiles
                        .iter()
                        .find_map(|(key, profile)| {
                            (key.0.as_str() == "feat-a" && key.2 == host_side)
                                .then(|| profile.clone())
                        })
                        .expect("the unit graph states the unit's profile"),
                },
            )
        };
        assert!(
            matches!(
                compile(false).expect("unnamed profile resolves as local-only"),
                crate::unit_node::ResolvedUnitNode::LocalOnly(node) if !node.host_side
            ),
            "the target compile is local-only (no public node)"
        );
        assert!(
            matches!(
                compile(true).expect("the host compile's node"),
                crate::unit_node::ResolvedUnitNode::Named(node) if node.host_side
            ),
            "the host compile resolves to its named node"
        );
    }

    /// The wrapped action picks the cargo subcommand whose unit graph it
    /// compiles — clippy resolves the graph `check` compiles, predict
    /// answers against the same shape.
    #[test]
    fn action_maps_to_subcommand() {
        assert_eq!(unit_graph_subcommand("check").unwrap(), "check");
        assert_eq!(unit_graph_subcommand("build").unwrap(), "build");
        assert_eq!(unit_graph_subcommand("test").unwrap(), "test");
        assert_eq!(unit_graph_subcommand("predict").unwrap(), "check");
        assert_eq!(unit_graph_subcommand("clippy").unwrap(), "check");
        assert_eq!(unit_graph_subcommand("nextest").unwrap(), "test");
        assert_eq!(unit_graph_subcommand("run").unwrap(), "build");
        assert_eq!(unit_graph_subcommand("bench").unwrap(), "bench");
        assert_eq!(unit_graph_subcommand("doc").unwrap(), "doc");
        // Only the actions stow wraps reach the query — every other
        // action names itself rather than guessing a graph cargo would
        // not build (stow#551).
        for action in ["rustc", "publish", "fetch", "vendor"] {
            assert!(unit_graph_subcommand(action).is_err(), "{action}");
        }
    }

    /// `run`/`doc`/`bench` forward their cargo arguments, but what
    /// follows `--` — program argv, libtest filters — and `bench`'s
    /// positional name filter never reach `cargo` (stow#1456).
    #[test]
    fn program_args_stay_out_of_the_unit_graph_args() {
        let args = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            unit_graph_args("run", &args(&["--bin", "app", "--", "--port", "3000"])),
            args(&["--bin", "app"])
        );
        assert_eq!(
            unit_graph_args("bench", &args(&["my_filter", "--workspace", "--", "x"])),
            args(&["--workspace"])
        );
        assert_eq!(
            unit_graph_args("doc", &args(&["--no-deps", "--open"])),
            args(&["--no-deps", "--open"])
        );
        assert_eq!(
            unit_graph_args("doc", &args(&["--features", "foo"])),
            args(&["--features", "foo"])
        );
        assert_eq!(
            unit_graph_args(
                "run",
                &args(&["--features", "ci", "--bin", "app", "--", "arg1"])
            ),
            args(&["--features", "ci", "--bin", "app"])
        );
    }

    /// `cargo bench` strips only bare positional benchmark-name filters and
    /// `--` libtest args; every valued Cargo option retains its separate
    /// operand and attached short/long forms stay intact (stow#1846).
    #[test]
    fn bench_args_preserve_valued_options_and_drop_positional_filters() {
        let args = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            unit_graph_args("bench", &args(&["--features", "ci"])),
            args(&["--features", "ci"])
        );
        assert_eq!(
            unit_graph_args(
                "bench",
                &args(&[
                    "-F",
                    "ci",
                    "--bench",
                    "throughput",
                    "filter_name",
                    "--",
                    "--nocapture",
                ])
            ),
            args(&["-F", "ci", "--bench", "throughput"])
        );
        assert_eq!(
            unit_graph_args("bench", &args(&["--target-dir", "t2", "filter_name"])),
            args(&["--target-dir", "t2"])
        );
        assert_eq!(
            unit_graph_args(
                "bench",
                &args(&[
                    "--features=ci",
                    "-Fci",
                    "-pfoo",
                    "-j4",
                    "-Zunstable-options",
                    "-Cdir",
                    "filter_name",
                ])
            ),
            args(&[
                "--features=ci",
                "-Fci",
                "-pfoo",
                "-j4",
                "-Zunstable-options",
                "-Cdir",
            ])
        );
        assert_eq!(
            unit_graph_args("bench", &args(&["--bench", "--", "--nocapture"])),
            args(&["--bench"])
        );
    }

    /// Live `cargo bench --unit-graph` resolves cleanly with valued selectors
    /// (`--features`, `-F`, `--bench`) alongside a positional filter and `--`
    /// tail — previously `bench` stripped separate option values so Cargo
    /// rejected `--features` with a missing operand (stow#1846).
    #[test]
    fn bench_unit_graph_resolves_features_and_bench_selector_live() {
        let root = fixture();
        write(root.path(), "benches/throughput.rs", "fn main() {}\n");

        let baseline = resolve(root.path(), "bench", &["filter_name"]);
        assert!(
            baseline
                .entries
                .iter()
                .all(|entry| entry.crate_name.as_str() != "opt-dep"),
            "opt-dep is optional and absent without --features"
        );

        let with_long_features = resolve(
            root.path(),
            "bench",
            &[
                "--features",
                "opt-dep",
                "--bench",
                "throughput",
                "filter_name",
                "--",
                "--nocapture",
            ],
        );
        assert!(
            with_long_features
                .entries
                .iter()
                .any(|entry| entry.crate_name.as_str() == "opt-dep"),
            "bench --features opt-dep must pass its operand to cargo --unit-graph"
        );

        let with_short_features = resolve(root.path(), "bench", &["-F", "opt-dep", "filter_name"]);
        assert!(
            with_short_features
                .entries
                .iter()
                .any(|entry| entry.crate_name.as_str() == "opt-dep"),
            "bench -F opt-dep must pass its operand to cargo --unit-graph"
        );
    }

    /// `cargo clippy` keeps its own options and everything after `--` to
    /// itself; the check re-run sees only cargo-check arguments
    /// (stow#1456).
    #[test]
    fn clippy_args_drop_clipys_own_options() {
        let args = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            unit_graph_args(
                "clippy",
                &args(&[
                    "--workspace",
                    "--no-deps",
                    "--fix",
                    "--explain",
                    "E0001",
                    "--edition=2021",
                    "--",
                    "-D",
                    "warnings"
                ])
            ),
            args(&["--workspace"])
        );
        assert_eq!(
            unit_graph_args("clippy", &args(&["--all-targets", "--explain=pedantic"])),
            args(&["--all-targets"])
        );
        // Operands of Cargo valued options are consumed unconditionally rather
        // than tested against clippy-only flags (stow#1846).
        assert_eq!(
            unit_graph_args(
                "clippy",
                &args(&[
                    "--bin",
                    "--no-deps",
                    "--features",
                    "--fix",
                    "-F",
                    "--explain",
                    "-p",
                    "--edition",
                    "--config",
                    "--allow-dirty",
                    "-Z",
                    "unstable-options",
                    "--test",
                    "merkle",
                    "--target-dir",
                    "t2",
                    "--no-deps",
                ])
            ),
            args(&[
                "--bin",
                "--no-deps",
                "--features",
                "--fix",
                "-F",
                "--explain",
                "-p",
                "--edition",
                "--config",
                "--allow-dirty",
                "-Z",
                "unstable-options",
                "--test",
                "merkle",
                "--target-dir",
                "t2",
            ])
        );
        // A clippy-only valued flag right before `--` must not swallow `--`.
        assert_eq!(
            unit_graph_args("clippy", &args(&["--explain", "--", "-D", "warnings"])),
            args(&[])
        );
    }

    /// `cargo nextest`'s subcommand word, its run options and its
    /// test-name filters stay out of the test re-run — only
    /// cargo-selection flags cross, in every spelling (stow#1456).
    #[test]
    fn nextest_args_keep_only_cargo_selection() {
        let args = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            unit_graph_args(
                "nextest",
                &args(&[
                    "run",
                    "--workspace",
                    "-p",
                    "foo",
                    "-E",
                    "test(name)",
                    "--no-fail-fast",
                    "--release",
                    "my_test"
                ])
            ),
            args(&["--workspace", "-p", "foo", "--release"])
        );
        assert_eq!(
            unit_graph_args(
                "nextest",
                &args(&[
                    "list",
                    "--features=a,b",
                    "--manifest-path",
                    "m.toml",
                    "--",
                    "name"
                ])
            ),
            args(&["--features=a,b", "--manifest-path", "m.toml"])
        );
        assert_eq!(
            unit_graph_args("nextest", &args(&["run", "-pfoo"])),
            args(&["-pfoo"])
        );
    }

    #[test]
    fn nextest_keeps_the_cargo_profile_separate_from_the_test_runner_profile() {
        let args = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
        for raw in [
            &["run", "--profile", "ci", "--cargo-profile=tuned"][..],
            &["list", "--profile=ci", "--cargo-profile", "tuned"],
            &[
                "run",
                "-P",
                "ci",
                "--cargo-profile",
                "tuned",
                "--",
                "--release",
            ],
        ] {
            let a = args(raw);
            let expected = args(&["--profile", "tuned"]);
            assert_eq!(unit_graph_args("nextest", &a), expected);
            let norm = crate::lockfile_graph_cache::normalized_args;
            assert_eq!(norm("nextest", &a), norm("test", &expected));
            assert_ne!(
                norm("nextest", &a),
                norm("nextest", &args(&["run", "--profile", "tuned"]))
            );
        }
    }

    /// `nextest` forwards the complete set of Cargo valued options and attached
    /// short flags (`-pfoo`, `-Fci`, `-j4`, `-Zfoo`, `-Cother`) while dropping
    /// subcommands (`run`/`archive`), positional filters and nextest-only flags
    /// (stow#1846).
    #[test]
    fn nextest_args_preserve_complete_valued_and_attached_options() {
        let args = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            unit_graph_args(
                "nextest",
                &args(&[
                    "run",
                    "-F",
                    "ci",
                    "--test",
                    "merkle",
                    "-Z",
                    "unstable-options",
                    "-j",
                    "4",
                    "--jobs",
                    "8",
                    "--color",
                    "always",
                    "--message-format",
                    "json",
                    "--target-dir",
                    "t2",
                    "--lockfile-path",
                    "alt.lock",
                    "-C",
                    "subdir",
                    "-Fci",
                    "-j4",
                    "-Zfoo",
                    "-Cother",
                    "--target-dir=t3",
                    "filter_name",
                ])
            ),
            args(&[
                "-F",
                "ci",
                "--test",
                "merkle",
                "-Z",
                "unstable-options",
                "-j",
                "4",
                "--jobs",
                "8",
                "--color",
                "always",
                "--message-format",
                "json",
                "--target-dir",
                "t2",
                "--lockfile-path",
                "alt.lock",
                "-C",
                "subdir",
                "-Fci",
                "-j4",
                "-Zfoo",
                "-Cother",
                "--target-dir=t3",
            ])
        );
        assert_eq!(
            unit_graph_args(
                "nextest",
                &args(&[
                    "archive",
                    "--archive-file",
                    "out.tar.zst",
                    "--workspace",
                    "-F",
                    "ci",
                ])
            ),
            args(&["--workspace", "-F", "ci"])
        );
    }

    /// Non-UTF8 `OsString` operands survive `unit_graph_args` and `arg_spelled`
    /// without being dropped or misclassified (stow#1846).
    #[cfg(unix)]
    #[test]
    fn non_utf8_cargo_option_values_are_preserved() {
        use std::os::unix::ffi::OsStringExt as _;

        let raw_path = OsString::from_vec(b"/tmp/\xff/Cargo.toml".to_vec());
        let attached_manifest =
            OsString::from_vec(b"--manifest-path=/tmp/\xff/Cargo.toml".to_vec());
        let attached_short = OsString::from_vec(b"-C/tmp/\xff".to_vec());

        assert_eq!(
            unit_graph_args(
                "bench",
                &[
                    OsString::from("--manifest-path"),
                    raw_path.clone(),
                    OsString::from("bench_filter"),
                ]
            ),
            vec![OsString::from("--manifest-path"), raw_path.clone()]
        );
        assert_eq!(
            unit_graph_args(
                "clippy",
                &[
                    OsString::from("--manifest-path"),
                    raw_path.clone(),
                    OsString::from("--no-deps"),
                ]
            ),
            vec![OsString::from("--manifest-path"), raw_path.clone()]
        );
        assert_eq!(
            unit_graph_args(
                "nextest",
                &[
                    OsString::from("run"),
                    attached_manifest.clone(),
                    attached_short.clone(),
                    OsString::from("test_filter"),
                ]
            ),
            vec![attached_manifest.clone(), attached_short]
        );
        assert!(super::arg_spelled(&[attached_manifest], "--manifest-path"));
        assert!(!super::arg_spelled(
            &[OsString::from("--"), OsString::from("--offline")],
            "--offline"
        ));
        assert!(super::short_arg_spelled(
            &[OsString::from("-m"), raw_path],
            b"-m"
        ));
    }

    /// Direct registry dependencies are the roots' lib deps in the same
    /// unit graph, keyed by their extern name — here `feat-a` and
    /// nothing transitive.
    #[test]
    fn direct_dependencies_are_the_roots_lib_deps() {
        let root = fixture();
        let graph = resolve(root.path(), "build", &[]);
        assert_eq!(
            graph.direct_dependencies,
            vec![SelectedRegistryDependency {
                extern_names: std::iter::once("feat_a".to_owned()).collect(),
                crate_name: "feat-a".to_owned(),
                version: semver::Version::parse("1.0.0").unwrap(),
                features: vec![],
                host_side: false,
            }]
        );
    }

    fn rustc_host_triple() -> String {
        let output = std::process::Command::new("rustc")
            .args(["--print", "host-tuple"])
            .output()
            .expect("rustc host tuple");
        String::from_utf8(output.stdout)
            .expect("utf8 host tuple")
            .trim()
            .to_owned()
    }

    /// The projection answers only `pkg_id`s whose source is the
    /// crates.io index.
    #[test]
    fn parse_pkg_id_extracts_crates_io_packages() {
        let (name, version, crates_io) =
            parse_pkg_id("registry+https://github.com/rust-lang/crates.io-index#feat-a@1.0.0");
        assert_eq!((name, version, crates_io), ("feat-a", "1.0.0", true));

        let (_, _, crates_io) = parse_pkg_id("path+file:///tmp/member#0.1.0");
        assert!(!crates_io);
        let (_, _, crates_io) = parse_pkg_id("registry+https://other.registry/index#feat-a@1.0.0");
        assert!(!crates_io);
        let (_, _, crates_io) = parse_pkg_id("sparse+https://index.crates.io/#feat-a@1.0.0");
        assert!(!crates_io, "only the registry+ crates.io form qualifies");
    }

    /// A `path+file` pkg id is a URL, converted by `Url::to_file_path`
    /// the way the host OS reads it — Windows drive letters get no
    /// leading `/` and percent escapes decode. String surgery produced
    /// `/C:/...`, an unreadable path (os error 123) on Windows.
    #[test]
    fn path_pkg_root_converts_pkgid_urls() {
        #[cfg(windows)]
        let cases = [
            (
                "path+file:///C:/Users/runner/proj#0.1.0",
                r"C:\Users\runner\proj",
            ),
            (
                "path+file:///C:/tmp/spaced%20dir#0.1.0",
                r"C:\tmp\spaced dir",
            ),
        ];
        #[cfg(not(windows))]
        let cases = [
            (
                "path+file:///C:/Users/runner/proj#0.1.0",
                "/C:/Users/runner/proj",
            ),
            ("path+file:///tmp/spaced%20dir#0.1.0", "/tmp/spaced dir"),
        ];
        for (pkg_id, expected) in cases {
            assert_eq!(
                path_pkg_root(pkg_id).expect("pkgid path"),
                Path::new(expected),
                "{pkg_id}"
            );
        }
        assert!(path_pkg_root("path+https://host/x#0.1.0").is_err());
    }

    /// The hash path a `path+file` unit lands on really is the manifest
    /// — a percent-escaped directory must resolve to the real file.
    #[test]
    fn local_manifests_read_the_decoded_pkgid_path() {
        let root = TempDir::new().expect("tempdir");
        let project = root.path().join("spaced dir");
        write(
            &project,
            "Cargo.toml",
            "[package]\nname = \"x\"\nversion = \"0.1.0\"\n",
        );
        let url = url::Url::from_directory_path(&project).expect("dir url");
        let json = format!(
            r#"{{"version":1,"roots":[0],"units":[{{"pkg_id":"path+{url}#0.1.0","target":{{"kind":["lib"],"name":"x","crate_types":["lib"]}},"platform":null,"mode":"build","profile":{{"name":"dev","opt_level":"0","debuginfo":0,"debug_assertions":true,"overflow_checks":true,"panic":"unwind","strip":{{"deferred":"None"}}}},"features":[],"dependencies":[]}}]}}"#
        );
        let graph: UnitGraph<'_> = serde_json::from_str(&json).expect("parse");
        let hashes = super::local_manifest_hashes(&graph).expect("hashes");
        assert_eq!(hashes.len(), 1);
        assert_eq!(hashes[0].path, project.join("Cargo.toml"));
    }

    #[test]
    fn mixed_library_projection_filters_lookup_and_miss_entries() {
        let unit = |pkg_id: &str, kind: &[&str], deps: serde_json::Value| {
            serde_json::json!({
                "pkg_id": pkg_id, "target": {"kind": kind, "crate_types": kind},
                "platform": null, "mode":"build",
                "profile":{"name":"dev","opt_level":"0","debuginfo":2,"debug_assertions":true,
                    "overflow_checks":true,"panic":"unwind","strip":{"deferred":"None"}},
                "features":[], "dependencies":deps
            })
        };
        let data = serde_json::to_vec(&serde_json::json!({
            "version":1,"roots":[0],"units":[
                unit("registry+https://github.com/rust-lang/crates.io-index#parent@1.0.0", &["lib"],
                    serde_json::json!([{"index":1,"extern_crate_name":"mixed"}])),
                unit("registry+https://github.com/rust-lang/crates.io-index#mixed@1.0.0", &["rlib","cdylib"],
                    serde_json::json!([{"index":2,"extern_crate_name":"leaf"}])),
                unit("registry+https://github.com/rust-lang/crates.io-index#leaf@1.0.0", &["lib"], serde_json::json!([]))
            ]
        })).unwrap();
        let graph: UnitGraph<'_> = serde_json::from_slice(&data).unwrap();
        for (target, expected) in [
            ("aarch64-apple-darwin", vec!["leaf"]),
            ("x86_64-pc-windows-msvc", vec!["leaf"]),
            ("x86_64-unknown-linux-gnu", vec!["leaf", "mixed", "parent"]),
        ] {
            let (entries, _, _) = emit_expanded_graph(
                &graph,
                None,
                target,
                rustc_test(),
                Some(&super::ProjectInputs::default()),
            )
            .unwrap();
            let mut names = entries
                .iter()
                .map(|e| e.crate_name.as_str())
                .collect::<Vec<_>>();
            names.sort_unstable();
            assert_eq!(names, expected, "{target}");
        }
    }

    /// A `version` other than 1 fails fast — the projection can only be
    /// read while its wire shape is the one cargo documents. The emit
    /// side fails fast too: a dependency index outside `units` is an
    /// error, never a dropped edge.
    #[test]
    fn malformed_unit_graph_is_an_error() {
        let out_of_bounds = r#"{
            "version": 1,
            "roots": [0],
            "units": [{
                "pkg_id": "registry+https://github.com/rust-lang/crates.io-index#a@1.0.0",
                "target": {"kind": ["lib"]},
                "platform": null,
                "mode": "build",
                "profile": {"name": "dev", "opt_level": "0", "debuginfo": 0, "debug_assertions": true,
                            "overflow_checks": true, "panic": "unwind", "strip": {"deferred": "None"}},
                "features": [],
                "dependencies": [{"index": 9, "extern_crate_name": "b"}]
            }]
        }"#;
        let graph: UnitGraph<'_> = serde_json::from_str(out_of_bounds).expect("parse");
        assert!(
            emit_expanded_graph(
                &graph,
                None,
                "x86_64-unknown-linux-gnu",
                rustc_test(),
                Some(&super::ProjectInputs::default())
            )
            .is_err()
        );
    }

    /// Members `a` and `b` depending on one crate under two extern
    /// names — `oc = { package = "shared" }` — record one dependency
    /// entry carrying both names, not a duplicate the analysis index
    /// would reject (stow#551).
    #[test]
    fn renamed_extern_names_for_one_crate_fold() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(
            root,
            ".cargo/config.toml",
            "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = \"vendor\"\n",
        );
        write(
            root,
            "Cargo.toml",
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\"]\n",
        );
        write(
            root,
            "a/Cargo.toml",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nshared = \"1\"\n",
        );
        write(root, "a/src/lib.rs", "pub fn a() {}\n");
        write(
            root,
            "b/Cargo.toml",
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\noc = { package = \"shared\", version = \"1\" }\n",
        );
        write(root, "b/src/lib.rs", "pub fn b() {}\n");
        vendored(
            root,
            "shared",
            "[package]\nname = \"shared\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
        );
        // The fixture's own cargo home — the developer's
        // `$CARGO_HOME/config.toml` must not merge into this resolution
        // (stow#800).
        std::process::Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(root)
            .env("CARGO_HOME", root.join("cargo-home"))
            .output()
            .expect("generate lockfile");

        let graph = resolve(root, "build", &[]);
        let mut shared = graph
            .direct_dependencies
            .iter()
            .filter(|dependency| dependency.crate_name == "shared");
        let entry = shared.next().expect("shared is a direct dependency");
        assert!(
            shared.next().is_none(),
            "one crate version must not emit two analysis requests"
        );
        assert_eq!(
            entry.extern_names.iter().collect::<Vec<_>>(),
            vec!["oc", "shared"],
            "both extern names ride the one entry"
        );
    }

    /// A dep behind `cfg(target_thread_local)` must not appear: the
    /// query unlocks `-Z` through cargo's channel override, which rustc
    /// never reads — cargo evaluates the cfg exactly as the user's
    /// stable build does, where bootstrap would report the cfg and a
    /// phantom node would land (stow#551).
    #[test]
    fn channel_override_hides_bootstrap_cfgs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(
            root,
            ".cargo/config.toml",
            "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = \"vendor\"\n",
        );
        write(
            root,
            "Cargo.toml",
            "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\nresolver = \"2\"\n\n[target.'cfg(target_thread_local)'.dependencies]\nanyhow = \"1\"\n",
        );
        write(root, "src/lib.rs", "pub fn member() {}\n");
        vendored(
            root,
            "anyhow",
            "[package]\nname = \"anyhow\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
        );
        // The fixture's own cargo home — the developer's
        // `$CARGO_HOME/config.toml` must not merge into this resolution
        // (stow#800).
        std::process::Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(root)
            .env("CARGO_HOME", root.join("cargo-home"))
            .output()
            .expect("generate lockfile");

        let graph = resolve(root, "build", &[]);
        assert!(
            graph
                .entries
                .iter()
                .all(|entry| entry.crate_name.as_str() != "anyhow"),
            "cfg(target_thread_local) is a bootstrap cfg the stable build cannot satisfy"
        );
    }

    /// The query's extra environment is exactly the channel override:
    /// `RUSTC_BOOTSTRAP` must never appear in it — bootstrap changes
    /// rustc's `--print cfg` answer, so a user who did not set it must
    /// not have it injected (stow#551).
    #[test]
    fn query_env_never_injects_bootstrap() {
        let env = unit_graph_channel_env();
        assert_eq!(env, vec![(CARGO_CHANNEL_OVERRIDE, "nightly")]);
        assert!(
            env.iter().all(|(key, _)| *key != "RUSTC_BOOTSTRAP"),
            "RUSTC_BOOTSTRAP changes rustc's probe answer; only a user-set value may reach the query"
        );
    }

    /// An `[unstable]` config table is honored under the query's
    /// channel override while the user's stable cargo would ignore it —
    /// the query cannot represent their build, so the setting must
    /// name itself in the error (stow#551).
    #[test]
    fn unstable_config_is_an_error_on_stable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(
            root,
            ".cargo/config.toml",
            "[unstable]\nunit-graph = true\n",
        );
        // The gate's document walk pins the fixture's own cargo home —
        // a developer's `$CARGO_HOME/config.toml` must not merge in
        // (stow#800).
        let cargo_home = root.join("cargo-home");
        std::fs::create_dir_all(&cargo_home).expect("create cargo home");
        let env = SessionEnv::of_this_process()
            .expect("the test process's environment")
            .with_var("CARGO_HOME", &cargo_home);
        let error = unstable_feature_gate(root, &[], &env).expect_err("unstable gate errors");
        assert!(
            error.to_string().contains("unstable.unit-graph"),
            "the setting names itself: {error}"
        );
    }

    /// Several spelled `--target`s: only the units for the resolved
    /// target plus the host units survive — no merging, no other
    /// platform's packages (stow#551).
    #[test]
    fn multiple_spelled_targets_keep_only_the_resolved_one() {
        let json = r#"{
            "version": 1,
            "roots": [0, 1],
            "units": [
                {"pkg_id": "registry+https://github.com/rust-lang/crates.io-index#a@1.0.0",
                 "target": {"kind": ["lib"]}, "platform": "x86_64-pc-windows-msvc",
                 "mode": "build", "profile": {"name": "dev", "opt_level": "0", "debuginfo": 0,
                     "debug_assertions": true, "overflow_checks": true, "panic": "unwind",
                     "strip": {"deferred": "None"}},
                 "features": [], "dependencies": []},
                {"pkg_id": "registry+https://github.com/rust-lang/crates.io-index#a@1.0.0",
                 "target": {"kind": ["lib"]}, "platform": "x86_64-unknown-linux-gnu",
                 "mode": "build", "profile": {"name": "dev", "opt_level": "0", "debuginfo": 0,
                     "debug_assertions": true, "overflow_checks": true, "panic": "unwind",
                     "strip": {"deferred": "None"}},
                 "features": [], "dependencies": []},
                {"pkg_id": "registry+https://github.com/rust-lang/crates.io-index#h@1.0.0",
                 "target": {"kind": ["lib"]}, "platform": null,
                 "mode": "build", "profile": {"name": "dev", "opt_level": "0", "debuginfo": 0,
                     "debug_assertions": true, "overflow_checks": true, "panic": "unwind",
                     "strip": {"deferred": "None"}},
                 "features": [], "dependencies": []}
            ]
        }"#;
        let graph: UnitGraph<'_> = serde_json::from_str(json).expect("parse");
        let (entries, _, _) = emit_expanded_graph(
            &graph,
            Some("x86_64-unknown-linux-gnu"),
            "x86_64-unknown-linux-gnu",
            rustc_test(),
            Some(&super::ProjectInputs::default()),
        )
        .expect("resolved target is present");
        assert_eq!(
            entries
                .iter()
                .map(|entry| (entry.crate_name.as_str(), entry.host_side))
                .collect::<Vec<_>>(),
            vec![("a", false), ("h", true)],
            "the unselected platform's units are excluded, host units kept"
        );
    }

    /// stow#1566: a registry lib linking a path package — the consumer's
    /// `[patch.crates-io]` of `postgres-types` under `rust_decimal`, the
    /// shape run 44199081474 dispatched — has no entry and is no direct
    /// registry dependency: it mints no node, so the consumer compiles
    /// it locally. The registry libs around it keep theirs.
    #[test]
    fn a_registry_lib_over_a_patched_package_has_no_entry() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("root");
        let patched = root.join("postgres-types");
        std::fs::create_dir_all(&patched).expect("package dirs");
        std::fs::write(root.join("Cargo.toml"), "[package]\nname = \"root\"\n").expect("manifest");
        std::fs::write(
            patched.join("Cargo.toml"),
            "[package]\nname = \"postgres-types\"\n",
        )
        .expect("manifest");
        let json = r#"{
            "version": 1,
            "roots": [0],
            "units": [
                {"pkg_id": "path+file://ROOT#root@0.0.0",
                 "target": {"kind": ["lib"]}, "platform": null, "mode": "build",
                 "profile": {"name": "dev", "opt_level": "0", "debuginfo": 0,
                     "debug_assertions": true, "overflow_checks": true, "panic": "unwind",
                     "strip": {"deferred": "None"}},
                 "features": [],
                 "dependencies": [{"index": 1, "extern_crate_name": "rust_decimal"}]},
                {"pkg_id": "registry+https://github.com/rust-lang/crates.io-index#rust_decimal@1.43.0",
                 "target": {"kind": ["lib"]}, "platform": null, "mode": "build",
                 "profile": {"name": "dev", "opt_level": "0", "debuginfo": 0,
                     "debug_assertions": true, "overflow_checks": true, "panic": "unwind",
                     "strip": {"deferred": "None"}},
                 "features": [],
                 "dependencies": [{"index": 2, "extern_crate_name": "arrayvec"},
                                  {"index": 3, "extern_crate_name": "postgres_types"}]},
                {"pkg_id": "registry+https://github.com/rust-lang/crates.io-index#arrayvec@0.7.8",
                 "target": {"kind": ["lib"]}, "platform": null, "mode": "build",
                 "profile": {"name": "dev", "opt_level": "0", "debuginfo": 0,
                     "debug_assertions": true, "overflow_checks": true, "panic": "unwind",
                     "strip": {"deferred": "None"}},
                 "features": [], "dependencies": []},
                {"pkg_id": "path+file://ROOT/postgres-types#postgres-types@0.2.14",
                 "target": {"kind": ["lib"]}, "platform": null, "mode": "build",
                 "profile": {"name": "dev", "opt_level": "0", "debuginfo": 0,
                     "debug_assertions": true, "overflow_checks": true, "panic": "unwind",
                     "strip": {"deferred": "None"}},
                 "features": [],
                 "dependencies": [{"index": 4, "extern_crate_name": "base64"}]},
                {"pkg_id": "registry+https://github.com/rust-lang/crates.io-index#base64@0.23.1",
                 "target": {"kind": ["lib"]}, "platform": null, "mode": "build",
                 "profile": {"name": "dev", "opt_level": "0", "debuginfo": 0,
                     "debug_assertions": true, "overflow_checks": true, "panic": "unwind",
                     "strip": {"deferred": "None"}},
                 "features": [], "dependencies": []}
            ]
        }"#
        .replace(
            "file://ROOT",
            url::Url::from_file_path(&root).expect("root url").as_str(),
        );
        let graph: UnitGraph<'_> = serde_json::from_str(&json).expect("parse");
        let (entries, direct, _) = emit_expanded_graph(
            &graph,
            None,
            "x86_64-unknown-linux-gnu",
            rustc_test(),
            Some(&super::ProjectInputs::default()),
        )
        .expect("the graph projects");
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.crate_name.as_str())
                .collect::<Vec<_>>(),
            vec!["arrayvec", "base64"],
            "rust_decimal links the patched postgres-types and mints no node"
        );
        assert!(
            direct.is_empty(),
            "the root's one registry dep mints no node: {direct:?}"
        );
    }

    #[test]
    fn non_additive_features_are_precomputed_and_survive_json_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("app");
        std::fs::create_dir_all(root.join("src")).expect("app src");
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
        )
        .expect("app manifest");

        let pkg_dir = dir.path().join("registry").join("weird-1.0.0");
        std::fs::create_dir_all(pkg_dir.join("src")).expect("pkg src");
        std::fs::write(
            pkg_dir.join("Cargo.toml"),
            "[package]\nname = \"weird\"\nversion = \"1.0.0\"\n\n[features]\ndlopen = []\n",
        )
        .expect("pkg manifest");
        let pkg_lib = pkg_dir.join("src/lib.rs");
        std::fs::write(
            &pkg_lib,
            "#[cfg(not(feature = \"dlopen\"))]\npub fn static_link() {}\n",
        )
        .expect("pkg lib");

        let json = serde_json::json!({
            "version": 1,
            "roots": [0],
            "units": [
                {
                    "pkg_id": format!("path+{}#app@0.1.0", url::Url::from_file_path(&root).expect("root url")),
                    "target": { "kind": ["lib"], "crate_types": ["lib"], "name": "app", "src_path": root.join("src/lib.rs") },
                    "profile": { "name": "dev", "opt_level": "0", "debuginfo": 2, "debug_assertions": true, "overflow_checks": true, "panic": "unwind", "strip": { "deferred": "None" } },
                    "features": [],
                    "platform": null,
                    "mode": "build",
                    "dependencies": [{ "index": 1, "extern_crate_name": "weird" }]
                },
                {
                    "pkg_id": "registry+https://github.com/rust-lang/crates.io-index#weird@1.0.0",
                    "target": { "kind": ["lib"], "crate_types": ["lib"], "name": "weird", "src_path": pkg_lib },
                    "profile": { "name": "dev", "opt_level": "0", "debuginfo": 2, "debug_assertions": true, "overflow_checks": true, "panic": "unwind", "strip": { "deferred": "None" } },
                    "features": [],
                    "platform": null,
                    "mode": "build",
                    "dependencies": []
                }
            ]
        });
        let raw = serde_json::to_vec(&json).expect("serialize unit graph");
        let expanded =
            super::expanded_dependency_graph(&raw, None, "x86_64-unknown-linux-gnu", rustc_test())
                .expect("expand");
        assert_eq!(expanded.raw_unit_graph, raw);
        let mut incomplete = serde_json::to_value(&expanded).unwrap();
        incomplete.as_object_mut().unwrap().remove("raw_unit_graph");
        assert!(serde_json::from_value::<super::ExpandedDependencyGraph>(incomplete).is_err());

        // Remove the package directory so any filesystem re-walk would yield empty.
        std::fs::remove_dir_all(&pkg_dir).expect("remove pkg dir");

        let serialized = serde_json::to_string(&expanded).expect("serialize expanded");
        let decoded: super::ExpandedDependencyGraph =
            serde_json::from_str(&serialized).expect("deserialize expanded");
        let found = decoded.non_additive_features();
        let key = (
            stow_types::identity::CrateName::parse("weird").expect("crate name"),
            semver::Version::parse("1.0.0").expect("version"),
        );
        assert_eq!(
            found.get(&key),
            Some(&std::collections::BTreeSet::from(["dlopen".to_owned()]).into()),
            "precomputed non-additive features must survive JSON round-trip without re-walking disk"
        );
    }

    #[test]
    fn feature_evidence_survives_source_order_and_graph_reload() {
        use stow_types::non_additive::FeatureEvidence;
        let tmp = tempfile::tempdir().unwrap();
        let source = |name: &str| {
            let root = tmp.path().join(name);
            write(
                &root,
                "Cargo.toml",
                "[package]\nname = \"example\"\nversion = \"1.0.0\"\n[features]\none = []\ntwo = []\n",
            );
            write(
                &root,
                "src/lib.rs",
                &format!("#[cfg(not(feature = {name:?}))] pub fn f() {{}}"),
            );
            root.join("src/lib.rs")
        };
        let unit = |path: Option<PathBuf>| {
            serde_json::json!({
                "pkg_id": "registry+https://github.com/rust-lang/crates.io-index#example@1.0.0",
                "target": { "kind": ["lib"], "src_path": path },
                "profile": { "name": "dev", "opt_level": "0", "debuginfo": 2, "debug_assertions": true, "overflow_checks": true, "panic": "unwind", "strip": { "deferred": "None" } },
                "mode": "build",
                "platform": null,
            })
        };
        let a = unit(Some(source("one")));
        let b = unit(Some(source("two")));
        let missing = unit(None);
        let both = FeatureEvidence::from(std::collections::BTreeSet::from([
            "one".to_owned(),
            "two".to_owned(),
        ]));
        for (second, expected) in [(&b, both), (&missing, FeatureEvidence::default())] {
            for order in [[&a, second, &a], [second, &a, &a]] {
                let data = serde_json::to_vec(&serde_json::json!({
                    "version": 1, "roots": [0,1,2], "units": order,
                }))
                .unwrap();
                let graph = super::expanded_dependency_graph(
                    &data,
                    None,
                    "x86_64-unknown-linux-gnu",
                    rustc_test(),
                )
                .unwrap();
                assert_eq!(graph.non_additive_features.len(), 2);
                let decoded: super::ExpandedDependencyGraph =
                    serde_json::from_slice(&serde_json::to_vec(&graph).unwrap()).unwrap();
                let evidence = decoded.non_additive_features();
                assert_eq!(evidence.len(), 1);
                assert_eq!(evidence.values().next(), Some(&expected));
            }
        }
    }

    #[test]
    fn unit_graph_clears_stow_rustc_wrapper_and_preserves_user_wrapper() {
        let dir = tempfile::tempdir().expect("temp dir");
        let cargo_home = dir.path().join("cargo-home");
        std::fs::create_dir_all(&cargo_home).expect("create cargo home");
        std::fs::write(
            cargo_home.join("config.toml"),
            "[build]\nrustc-wrapper = \"/opt/stow/tools/stow-rustc-wrapper\"\n",
        )
        .expect("write config.toml");

        let stow_env = SessionEnv::new(
            vec![(
                OsString::from("CARGO_HOME"),
                cargo_home.as_os_str().to_os_string(),
            )],
            dir.path().to_path_buf(),
        );
        assert_eq!(
            super::stow_wrappers_to_clear(dir.path(), &stow_env),
            (true, false),
            "stow-owned build.rustc-wrapper in CARGO_HOME/config.toml must be cleared for --unit-graph"
        );

        let user_env = SessionEnv::new(
            vec![
                (
                    OsString::from("CARGO_HOME"),
                    cargo_home.as_os_str().to_os_string(),
                ),
                (
                    OsString::from("RUSTC_WRAPPER"),
                    OsString::from("/usr/local/bin/custom-wrapper"),
                ),
            ],
            dir.path().to_path_buf(),
        );
        assert_eq!(
            super::stow_wrappers_to_clear(dir.path(), &user_env),
            (false, false),
            "user-configured non-stow RUSTC_WRAPPER must stay intact for --unit-graph"
        );
    }

    #[test]
    fn profile_debuginfo_parses_all_cargo_levels_and_classifies_profiles() {
        use stow_types::node_profile::NodeProfile;

        let make_json = |opt_level: &str,
                         debuginfo_json: &str,
                         checks: bool,
                         panic: &str,
                         strip_json: &str| {
            format!(
                r#"{{"name":"dev","opt_level":"{opt_level}","debuginfo":{debuginfo_json},"debug_assertions":{checks},"overflow_checks":{checks},"panic":"{panic}","strip":{strip_json}}}"#
            )
        };

        let levels = [
            ("0", 0, Some(NodeProfile::Dev), Some(NodeProfile::Release)),
            (
                r#""none""#,
                0,
                Some(NodeProfile::Dev),
                Some(NodeProfile::Release),
            ),
            ("1", 1, None, None),
            (r#""limited""#, 1, None, None),
            (r#""line-tables-only""#, 1, None, None),
            (r#""line-directives-only""#, 1, None, None),
            ("2", 2, Some(NodeProfile::Dev), None),
            (r#""full""#, 2, Some(NodeProfile::Dev), None),
        ];
        for (raw, level, dev, release) in levels {
            for (opt, checks, strip, expected) in [
                ("0", true, r#"{"deferred":"None"}"#, dev),
                ("3", false, r#"{"resolved":{"Named":"debuginfo"}}"#, release),
            ] {
                let json = make_json(opt, raw, checks, "unwind", strip);
                let profile: CargoUnitProfile<'_> = serde_json::from_str(&json).unwrap();
                let normalized = profile.normalized("pkg@1.0.0").unwrap();
                assert_eq!(normalized.debuginfo, level, "opt={opt}, debuginfo={raw}");
                let settings = profile
                    .settings(
                        "pkg@1.0.0",
                        "x86_64-unknown-linux-gnu",
                        Some(&[]),
                        &super::DeploymentTargets::EMPTY,
                    )
                    .unwrap();
                assert_eq!(
                    settings.and_then(|s| NodeProfile::of(&s.profile)),
                    expected,
                    "opt={opt}, debuginfo={raw}"
                );
            }
        }

        // Line-only debuginfo must still validate other profile fields and fail fast.
        let bad_panic_json = make_json(
            "0",
            r#""line-tables-only""#,
            true,
            "bogus",
            r#"{"deferred":"None"}"#,
        );
        let bad_panic: CargoUnitProfile<'_> =
            serde_json::from_str(&bad_panic_json).expect("parse bad_panic");
        assert!(
            bad_panic
                .settings(
                    "pkg@1.0.0",
                    "x86_64-unknown-linux-gnu",
                    Some(&[]),
                    &super::DeploymentTargets::EMPTY
                )
                .is_err()
        );
        let bad_strip_json = make_json(
            "0",
            r#""line-directives-only""#,
            true,
            "unwind",
            r#"{"resolved":{"Named":"bogus"}}"#,
        );
        let bad_strip: CargoUnitProfile<'_> =
            serde_json::from_str(&bad_strip_json).expect("parse bad_strip");
        assert!(
            bad_strip
                .settings(
                    "pkg@1.0.0",
                    "x86_64-unknown-linux-gnu",
                    Some(&[]),
                    &super::DeploymentTargets::EMPTY
                )
                .is_err()
        );
    }

    #[test]
    fn profile_debuginfo_rejects_unknown_strings_and_out_of_range_values() {
        for bad_debuginfo in [r#""bogus""#, r#""1""#, "3", "-1", "null", "true", "false"] {
            let profile_json = format!(
                r#"{{"name":"dev","opt_level":"0","debuginfo":{bad_debuginfo},"debug_assertions":true,"overflow_checks":true,"panic":"unwind","strip":{{"deferred":"None"}}}}"#
            );
            let Err(err) = serde_json::from_str::<CargoUnitProfile<'_>>(&profile_json) else {
                panic!("debuginfo={bad_debuginfo} must fail fast");
            };
            assert!(
                err.to_string().contains("debuginfo level"),
                "expected clear debuginfo error for {bad_debuginfo}, got: {err}"
            );

            let graph_json = format!(
                r#"{{"version":1,"roots":[0],"units":[{{"pkg_id":"registry+https://github.com/rust-lang/crates.io-index#a@1.0.0","target":{{"kind":["lib"]}},"platform":null,"mode":"build","profile":{profile_json},"features":[],"dependencies":[]}}]}}"#
            );
            assert!(
                super::expanded_dependency_graph(
                    graph_json.as_bytes(),
                    None,
                    "x86_64-unknown-linux-gnu",
                    rustc_test(),
                )
                .is_err(),
                "expanded_dependency_graph must reject debuginfo={bad_debuginfo}"
            );
        }
    }

    fn dev_unit_profile(debuginfo: u32) -> stow_types::platform::Profile {
        stow_types::platform::Profile {
            opt_level: "0".to_owned(),
            debuginfo,
            debug_assertions: true,
            overflow_checks: true,
            panic: stow_types::platform::PanicStrategy::Unwind,
            strip: stow_types::platform::StripLevel::None,
        }
    }

    fn line_only_unit_graph_json(root: &Path, spelling: &str) -> Vec<u8> {
        let root_url = url::Url::from_directory_path(root).expect("root url");
        let target_profile = serde_json::json!({
            "name": "dev",
            "opt_level": "0",
            "debuginfo": spelling,
            "debug_assertions": true,
            "overflow_checks": true,
            "panic": "unwind",
            "strip": { "deferred": "None" }
        });
        let host_profile = serde_json::json!({
            "name": "dev",
            "opt_level": "0",
            "debuginfo": 0,
            "debug_assertions": true,
            "overflow_checks": true,
            "panic": "unwind",
            "strip": { "deferred": "None" }
        });
        let json = serde_json::json!({
            "version": 1,
            "roots": [0],
            "units": [
                {
                    "pkg_id": format!("path+{root_url}#app@0.1.0"),
                    "target": { "kind": ["lib"] },
                    "platform": null,
                    "mode": "build",
                    "profile": target_profile,
                    "features": [],
                    "dependencies": [
                        { "index": 1, "extern_crate_name": "target_dep" },
                        { "index": 2, "extern_crate_name": "host_macro" }
                    ]
                },
                {
                    "pkg_id": "registry+https://github.com/rust-lang/crates.io-index#target-dep@1.0.0",
                    "target": { "kind": ["lib"] },
                    "platform": null,
                    "mode": "build",
                    "profile": target_profile,
                    "features": ["std"],
                    "dependencies": []
                },
                {
                    "pkg_id": "registry+https://github.com/rust-lang/crates.io-index#host-macro@1.0.0",
                    "target": { "kind": ["proc-macro"] },
                    "platform": null,
                    "mode": "build",
                    "profile": host_profile,
                    "features": ["proc"],
                    "dependencies": []
                }
            ]
        });
        serde_json::to_vec(&json).expect("serialize unit graph")
    }

    #[test]
    fn line_only_debuginfo_keeps_host_units_named_and_target_units_local_only() {
        use stow_types::node_profile::NodeProfile;

        for spelling in ["line-tables-only", "line-directives-only"] {
            let dir = tempfile::tempdir().expect("tempdir");
            write(
                dir.path(),
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
            );
            let raw = line_only_unit_graph_json(dir.path(), spelling);
            let graph = super::expanded_dependency_graph(
                &raw,
                None,
                "x86_64-unknown-linux-gnu",
                rustc_test(),
            )
            .unwrap_or_else(|error| panic!("expand {spelling}: {error}"));
            assert_eq!(graph.raw_unit_graph, raw);

            let entries = index(&graph.entries);
            assert!(
                !entries.contains_key(&("target-dep", false)),
                "{spelling} target unit must not mint a public node"
            );
            assert_eq!(
                entries
                    .get(&("host-macro", true))
                    .map(|entry| entry.profile.clone()),
                Some(NodeProfile::Dev),
                "host unit with debuginfo=0 must remain a Named Dev node under {spelling}"
            );

            let table = graph.unit_node_table(None).expect("unit_node_table");
            let target_scan = BTreeSet::from(["std".to_owned()]);
            let host_scan = BTreeSet::from(["proc".to_owned()]);

            match crate::unit_node::resolve_unit_node(
                table.coordinates(),
                table.consumer_spelled_target,
                &crate::unit_node::UnitEvidence {
                    crate_name: "target-dep",
                    version: "1.0.0",
                    spelled_target: false,
                    feature_scan: &target_scan,
                    profile: dev_unit_profile(1),
                },
            )
            .unwrap_or_else(|error| panic!("resolve target-dep ({spelling}): {error}"))
            {
                crate::unit_node::ResolvedUnitNode::LocalOnly(node) => {
                    assert!(!node.host_side);
                    assert_eq!(node.features, ["std"]);
                    assert_eq!(node.profile.expect("target profile").debuginfo, 1);
                }
                crate::unit_node::ResolvedUnitNode::Named(_) => {
                    panic!("{spelling} target unit must resolve as LocalOnly, never Named")
                }
            }

            match crate::unit_node::resolve_unit_node(
                table.coordinates(),
                table.consumer_spelled_target,
                &crate::unit_node::UnitEvidence {
                    crate_name: "host-macro",
                    version: "1.0.0",
                    spelled_target: false,
                    feature_scan: &host_scan,
                    profile: dev_unit_profile(0),
                },
            )
            .unwrap_or_else(|error| panic!("resolve host-macro ({spelling}): {error}"))
            {
                crate::unit_node::ResolvedUnitNode::Named(node) => {
                    assert!(node.host_side);
                    assert_eq!(node.features, ["proc"]);
                    assert_eq!(node.profile.expect("host profile").debuginfo, 0);
                }
                crate::unit_node::ResolvedUnitNode::LocalOnly(_) => {
                    panic!("host unit (debuginfo=0) must remain Named under {spelling}")
                }
            }
        }
    }

    #[test]
    fn live_unit_graph_with_line_only_debuginfo_parses_and_splits_host_vs_target() {
        use stow_types::node_profile::NodeProfile;

        for spelling in ["line-tables-only", "line-directives-only"] {
            let root = fixture_with_profiles(&format!("\n[profile.dev]\ndebug = \"{spelling}\"\n"));
            // Both `build` and `check` (`stow predict`) must parse cleanly.
            for action in ["build", "check"] {
                let graph = resolve(root.path(), action, &[]);
                let entries = index(&graph.entries);
                assert!(
                    !entries.contains_key(&("feat-a", false)),
                    "{action} ({spelling}): target feat-a must not mint a public node"
                );
                #[cfg(unix)]
                assert_eq!(
                    entries
                        .get(&("unix-host-dep", true))
                        .map(|entry| entry.profile.clone()),
                    Some(NodeProfile::Dev),
                    "{action} ({spelling}): independent host dep must remain a Named Dev node"
                );

                let table = graph.unit_node_table(None).expect("unit_node_table");
                let target_scan = BTreeSet::new();
                match crate::unit_node::resolve_unit_node(
                    table.coordinates(),
                    table.consumer_spelled_target,
                    &crate::unit_node::UnitEvidence {
                        crate_name: "feat-a",
                        version: "1.0.0",
                        spelled_target: false,
                        feature_scan: &target_scan,
                        profile: dev_unit_profile(1),
                    },
                )
                .unwrap_or_else(|error| {
                    panic!("{action} ({spelling}) resolve target feat-a: {error}")
                }) {
                    crate::unit_node::ResolvedUnitNode::LocalOnly(node) => {
                        assert!(!node.host_side);
                        assert_eq!(node.profile.expect("target profile").debuginfo, 1);
                    }
                    crate::unit_node::ResolvedUnitNode::Named(_) => {
                        panic!("{action} ({spelling}): target feat-a must be LocalOnly")
                    }
                }

                #[cfg(unix)]
                {
                    let host_scan = BTreeSet::new();
                    match crate::unit_node::resolve_unit_node(
                        table.coordinates(),
                        table.consumer_spelled_target,
                        &crate::unit_node::UnitEvidence {
                            crate_name: "unix-host-dep",
                            version: "1.0.0",
                            spelled_target: false,
                            feature_scan: &host_scan,
                            profile: dev_unit_profile(0),
                        },
                    )
                    .unwrap_or_else(|error| {
                        panic!("{action} ({spelling}) resolve unix-host-dep: {error}")
                    }) {
                        crate::unit_node::ResolvedUnitNode::Named(node) => {
                            assert!(node.host_side);
                            assert_eq!(node.profile.expect("host profile").debuginfo, 0);
                        }
                        crate::unit_node::ResolvedUnitNode::LocalOnly(_) => {
                            panic!("{action} ({spelling}): unix-host-dep must remain Named")
                        }
                    }
                }
            }
        }
    }
    #[test]
    fn configured_deployment_follows_cargo_environment_precedence() {
        let root = tempfile::tempdir().unwrap();
        let cargo_home = tempfile::tempdir().unwrap();
        let dir = root.path().join(".cargo");
        std::fs::create_dir(&dir).unwrap();
        let target = "aarch64-apple-darwin";
        let key = "MACOSX_DEPLOYMENT_TARGET";
        let env = SessionEnv::new(
            vec![(OsString::from("CARGO_HOME"), cargo_home.path().into())],
            root.path().to_owned(),
        );
        let config = |force| {
            let text = toml::to_string(
                &serde_json::json!({"env": { (key): { "value": "12.0", "force":force } } }),
            )
            .unwrap();
            std::fs::write(dir.join("config.toml"), text).unwrap();
        };
        let effective = |env: &SessionEnv| {
            let inputs = super::project_inputs(root.path(), &[], env, target)
                .unwrap()
                .unwrap();
            inputs
                .deployment
                .iter()
                .find(|(k, _)| *k == key)
                .unwrap()
                .1
                .to_owned()
        };
        config(false);
        assert_eq!(effective(&env), "12.0");
        let user = env.with_var(key, "13.1");
        assert_eq!(effective(&user), "13.1");
        config(true);
        assert_eq!(effective(&user), "12.0");
        let args = [
            OsString::from("--config"),
            OsString::from("env.MACOSX_DEPLOYMENT_TARGET='14.0'"),
        ];
        assert!(
            super::project_inputs(root.path(), &args, &user, target)
                .unwrap()
                .is_none()
        );
    }
}
/// stow#667: the gated run's stop path — the drain's cargo child is
/// killed and reaped before the stopping command is released.
#[cfg(all(test, unix))]
mod stoppable_child_tests {
    use super::{Command, run_stoppable_child};
    use crate::derive_gate::{DerivationGate, ForegroundHold};

    /// The requester parks on the slot's connection until the child is
    /// dead *and* reaped: when the helper answers "stopped", the
    /// child's pid already names no live process.
    #[tokio::test]
    async fn a_stop_kills_the_child_before_the_requester_is_released() {
        let dir = tempfile::tempdir().expect("temp dir");
        let gate_dir = dir.path().join("gate");
        let mut gate = DerivationGate::unopened(gate_dir.clone());
        let enter = {
            let slot = gate
                .slot()
                .await
                .expect("the gate opens with no command present");
            let mut command = Command::new("sleep");
            command
                .arg("30")
                .stdout(async_process::Stdio::piped())
                .stderr(async_process::Stdio::piped());
            let mut child = command.spawn().expect("spawn sleep");
            let pid = child.id();
            let enter = tokio::spawn({
                let gate_dir = gate_dir.clone();
                async move { ForegroundHold::enter(&gate_dir).await }
            });
            let outcome = run_stoppable_child(&mut child, slot)
                .await
                .expect("run the gated child");
            assert!(outcome.is_none(), "the run reports stopped");
            // Reaped, not merely signaled: `ESRCH` is the answer a
            // dead pid gives.
            let pid = i32::try_from(pid).expect("pid fits i32");
            assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ESRCH),
                "the stopped child's pid is dead when the helper returns"
            );
            assert!(
                !enter.is_finished(),
                "the command still waits on the open stop connection"
            );
            enter
        };
        gate.shut().await;
        let hold = enter.await.expect("enter task").expect("enter");
        hold.release();
    }
}
