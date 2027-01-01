use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::time::Instant;

use async_process::{Command, ExitStatus};
use futures_util::future::{BoxFuture, FutureExt as _, Shared};
use stow_types::error::Context;
use stow_types::public_cache::UnitShape;
use tempfile::TempDir;
use zenwave::{Client, ResponseExt};

use crate::budget::CacheBudget;
use crate::cache_policy::{self, CachePolicyEntry};
use crate::cli_args::CargoCommandArgs;
use crate::config::StowConfig;
use crate::index;
use crate::lockfile_resolver;
use crate::log_nonfatal_result;
use crate::prefetch::{self, PrefetchArtifact};
use crate::resolve;
use crate::rustc_args;
use crate::session_env::SessionEnv;
use crate::state_db::StateDb;
use crate::stats;
use crate::workspace_deps::{self, ExpandedDependencyGraph, PackageKey};
use crate::{detect_wrapper_commands, write_stdout};
use stow_types::api::{
    AdmissionRequest, DependencyGraphEntry, EnqueueAdmission, ResolvedDependencyGraphEntry,
};
use stow_types::versioning::is_semver_compatible_upgrade;
use tracing::Instrument as _;

#[tracing::instrument(name = "stow.cargo_cmd.run", skip_all, fields(cargo_command = command))]
pub async fn run(
    command: &str,
    args: CargoCommandArgs,
    state_db: &StateDb,
) -> stow_types::error::Result<ExitStatus> {
    Box::pin(run_inner(command, args, state_db)).await
}

/// mold is mandatory on Linux — provisioning starts the moment the
/// project's target is known and its linker probes run alongside the
/// graph analysis in `run_inner` rather than in front of it (stow#347).
/// The selection resolves before any cargo invocation, whatever path
/// the build ends up taking through this driver. `check` is gated with
/// `build` and `test`: a check still compiles proc-macro dependencies
/// in full and compiles and runs build scripts, and both of those
/// link. When the cargo config does not already select a reachable
/// mold, the managed install is selected for this invocation only —
/// `stow setup` is not required.
fn mold_provision(
    pending: &PendingProjectContext,
    config: Option<&StowConfig>,
) -> impl std::future::Future<Output = stow_types::error::Result<Vec<String>>> + Send + 'static {
    let target = pending.target.clone();
    // The target cargo was given — `--target` or `CARGO_BUILD_TARGET`
    // or `build.target` — decides whether this build links for the
    // host at all (stow#551).
    let explicit_target = pending.resolved_target.clone();
    let dir = pending.current_dir.clone();
    let config = config.cloned();
    let rustc_vv = pending.rustc_vv.clone();
    let cargo_config = pending.cargo_config.clone();
    let build_rustc = pending.build_rustc.clone();
    async move {
        crate::mold::provision(
            target,
            explicit_target.as_deref(),
            &dir,
            config.as_ref(),
            &rustc_vv,
            cargo_config,
            &build_rustc,
        )
        .instrument(tracing::debug_span!("stow.precargo.mold_provision"))
        .await
    }
}

/// The selection a real build carries: provisioning runs beside the
/// rest of the pre-cargo work exactly as it always has (stow#653).
fn spawn_mold_provision(
    pending: &PendingProjectContext,
    config: Option<&StowConfig>,
) -> MoldSelection {
    MoldSelection::started(mold_provision(pending, config))
}

/// The selection a context that assembles no cargo build carries —
/// provisioning with no reader is work nothing consumes (stow#653).
fn defer_mold_provision(pending: &PendingProjectContext) -> MoldSelection {
    MoldSelection::deferred(mold_provision(pending, None))
}

/// The invocation's stow config, if one is configured — with the state
/// DB pool's open already started beside whatever runs next: the pool
/// opens lazily and its first query is the lite analysis's
/// expanded-graph read, so connecting now keeps it off the cargo spawn's
/// critical path (stow#517). The open goes through the process's handle,
/// so the close at the end of the command waits for it (stow#682).
fn load_stow_config(state_db: &StateDb) -> Option<StowConfig> {
    let config = match StowConfig::load(state_db.clone()) {
        Ok(config) => config,
        Err(error) => {
            tracing::debug!(%error, "stow config unavailable, skipping graph analysis");
            return None;
        }
    };
    let state_db = state_db.clone();
    let cache_dir = config.cache_dir.clone();
    tokio::spawn(async move {
        let _ = state_db.pool(&cache_dir).await;
    });
    Some(config)
}

/// The provisioning behind a [`MoldSelection`]: `Shared` so every clone
/// of the context awaits the one resolution (stow#653).
type MoldProvision =
    Shared<BoxFuture<'static, Result<std::sync::Arc<[String]>, std::sync::Arc<String>>>>;

/// The cargo `--config` values a build needs so its Linux units link
/// with mold, still being resolved: the only way to read them is to
/// await the provisioning, so no cargo build can be assembled before
/// it has finished (stow#653). `Shared`, so a cloned `ProjectContext`
/// — a mirror build — awaits the one resolution.
#[derive(Clone)]
pub struct MoldSelection(MoldProvision);

impl std::fmt::Debug for MoldSelection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MoldSelection")
    }
}

impl MoldSelection {
    /// Provisioning spawned beside the rest of the pre-cargo work, so
    /// the await in [`config_args`](Self::config_args) is a take rather
    /// than a wait. A join error and a provisioning error both surface
    /// as the `Err` every reader sees.
    fn started(
        provision: impl std::future::Future<Output = stow_types::error::Result<Vec<String>>>
        + Send
        + 'static,
    ) -> Self {
        let task = tokio::spawn(provision);
        Self(
            async move {
                match task.await {
                    Ok(args) => args
                        .map(std::sync::Arc::<[String]>::from)
                        .map_err(|error| std::sync::Arc::new(error.to_string())),
                    Err(error) => Err(std::sync::Arc::new(format!(
                        "join mold provisioning task: {error}"
                    ))),
                }
            }
            .boxed()
            .shared(),
        )
    }

    /// Provisioning that runs only when the selection is read — for a
    /// context that assembles no cargo build, where spawning it would
    /// be work nothing consumes.
    fn deferred(
        provision: impl std::future::Future<Output = stow_types::error::Result<Vec<String>>>
        + Send
        + 'static,
    ) -> Self {
        Self(
            provision
                .map(|args| {
                    args.map(std::sync::Arc::<[String]>::from)
                        .map_err(|error| std::sync::Arc::new(error.to_string()))
                })
                .boxed()
                .shared(),
        )
    }

    /// The resolved `--config` values — the await is the contract: a
    /// caller holding them has the provisioning behind it (stow#653).
    async fn config_args(&self) -> stow_types::error::Result<std::sync::Arc<[String]>> {
        self.0
            .clone()
            .await
            .map_err(|error| stow_types::stow_error!("provision mold for this build: {error}"))
    }

    /// An already-answered selection, for test fixtures — no
    /// provisioning ran and none is needed.
    #[cfg(test)]
    pub fn resolved(args: Vec<String>) -> Self {
        Self(
            futures_util::future::ready(Ok::<_, std::sync::Arc<String>>(
                std::sync::Arc::<[String]>::from(args),
            ))
            .boxed()
            .shared(),
        )
    }
}

/// The workspace layout, rustc probes and mold provisioning of a build,
/// started together so every independent probe runs beside the others
/// (stow#608). The finished context carries the mold selection — still
/// resolving — so no cargo build can be assembled before it answers
/// (stow#653).
async fn begin_project(
    config: Option<&StowConfig>,
    invocation: &CargoInvocation,
) -> stow_types::error::Result<ProjectContext> {
    let pending = tracing::debug_span!("stow.precargo.project_context")
        .in_scope(|| ProjectContext::begin(invocation))?;
    let mold = spawn_mold_provision(&pending, config);
    // Start the toolchain's probes beside mold's, so `run_cargo` finds
    // them answered.
    let toolchain = pending.toolchain.clone();
    tokio::spawn(async move {
        let _ = toolchain.await;
    });
    pending.finish(mold, enter_foreground_hold()).await
}

/// The command's claim on the package-cache lock's next holder: while
/// it is held, no miss drain starts a derivation cargo of its own, and
/// entering stops every derivation already running (stow#667). The
/// gate directory is the cargo home's, because the lock is.
async fn enter_foreground_hold() -> stow_types::error::Result<crate::derive_gate::ForegroundHold> {
    let gate_dir = crate::config::cargo_home()
        .ok_or_else(|| {
            stow_types::stow_error!(
                "resolve the cargo home — neither $CARGO_HOME nor a home directory is available"
            )
        })?
        .join("stow");
    crate::derive_gate::ForegroundHold::enter(&gate_dir).await
}

/// The run's flags settle the cache layers before anything reads them: the
/// config blob every wrapper decodes carries the result.
fn settle_cache_layers(
    config: Option<&mut StowConfig>,
    switches: crate::cli_args::CacheSwitchArgs,
) -> crate::config::CacheLayers {
    match config {
        Some(config) => {
            config.cache = switches.over(config.cache);
            config.cache
        }
        None => switches.over(crate::config::CacheLayers::default()),
    }
}

async fn run_inner(
    command: &str,
    args: CargoCommandArgs,
    state_db: &StateDb,
) -> stow_types::error::Result<ExitStatus> {
    // The level is settled before anything runs: a config that cannot be read,
    // or a level this platform cannot enforce, fails the command here and never
    // lets a build start at some other level (stow#1000).
    let isolation = crate::isolation::Isolation::resolve(
        args.isolation.isolation,
        crate::config::load_isolation_config(&SessionEnv::of_this_process()?)?,
    )?;
    let cache_switches = args.cache;
    let invocation = CargoInvocation::new(command, args, isolation);
    let mut config =
        tracing::debug_span!("stow.precargo.config_load").in_scope(|| load_stow_config(state_db));
    let cache_layers = settle_cache_layers(config.as_mut(), cache_switches);
    let project = begin_project(config.as_ref(), &invocation).await?;
    // The one slice memo of this build: the driver's analyses and the
    // in-build enrichment fetch through it, so a slice is verified once.
    let slices = index::SliceFetches::default();
    let mut public_cache_mode =
        PublicCacheMode::for_build(&project.facts.rustc_version, cache_layers);
    if let PublicCacheMode::Disabled {
        message: Some(message),
    } = &public_cache_mode
    {
        write_stdout(&format!("{message}\n"))?;
    }

    // Dev-profile LTO used to mean no cache could serve this build —
    // `-C linker-plugin-lto` had no identity. Now the flag keys into
    // extra-codegen, so the workspace keeps its *local* cache and loses
    // only the remote half: every unit is local-only by construction
    // (stow#1006).
    if public_cache_mode.is_enabled()
        && let Some(divergence) =
            crate::profile_guard::dev_profile_divergence(&project.facts).await?
    {
        let message = format!(
            "warning: stow public cache is disabled for this build because {divergence}; \
             the local cache still serves its own entries"
        );
        write_stdout(&format!("{message}\n"))?;
        public_cache_mode = PublicCacheMode::Disabled {
            message: Some(message),
        };
    }

    if let Some(status) = Box::pin(try_resolver_fast_path(
        config.as_ref(),
        &project,
        &invocation,
        &public_cache_mode,
        &slices,
    ))
    .instrument(tracing::debug_span!("stow.precargo.resolver_fast_path"))
    .await
    {
        return Ok(status);
    }

    let maybe_analysis = analyze_or_warn(config.as_ref(), &project, &public_cache_mode, &slices)
        .instrument(tracing::debug_span!("stow.precargo.lite_analysis"))
        .await;
    if let Some(status) = run_uncovered_passthrough(
        config.as_ref(),
        &project,
        &invocation,
        maybe_analysis.as_ref(),
    )
    .instrument(tracing::debug_span!("stow.precargo.uncovered_check"))
    .await?
    {
        return Ok(status);
    }

    let selected = select_upgrades(
        maybe_analysis.as_ref(),
        invocation.silent_compatible_upgrades,
    )
    .instrument(tracing::debug_span!("stow.precargo.select_upgrades"))
    .await?;
    if selected.is_empty() {
        run_original_workspace_build(
            config.as_ref(),
            &project,
            &invocation,
            &public_cache_mode,
            maybe_analysis,
        )
        .await
    } else {
        Box::pin(run_mirrored_upgrade_build(
            config.as_ref(),
            &project,
            &invocation,
            &public_cache_mode,
            maybe_analysis,
            &selected,
            &slices,
        ))
        .await
    }
}

/// Phase 0: stow-resolver fast path. When `--no-stow-resolver` is NOT set
/// and the edge can synthesize a cache-optimized `Cargo.lock` that cargo
/// itself accepts under `--locked`, skip cargo's resolver entirely. The
/// dry-run inside `try_stow_resolver` is the correctness gate — cargo
/// rejects anything semver/features-incompatible, and we fall back to the
/// conservative "suggest `Cargo.toml` upgrades, let cargo resolve" flow.
/// Returns `Some` with cargo's exit status when the resolver path ran
/// cargo and `run` is done — `Some` even when that status is a failure.
async fn try_resolver_fast_path(
    config: Option<&StowConfig>,
    project: &ProjectContext,
    invocation: &CargoInvocation,
    public_cache_mode: &PublicCacheMode,
    slices: &index::SliceFetches,
) -> Option<ExitStatus> {
    // The resolver path exists only where a `StowConfig` gives it a
    // cached slice to pin against, and only while the user has not opted
    // out with `--no-stow-resolver` (stow#608).
    if !public_cache_mode.is_enabled() || !invocation.use_stow_resolver {
        return None;
    }
    let config = config?;
    match Box::pin(try_stow_resolver(config, project, invocation, slices)).await {
        Ok(served) => {
            if served.is_none() {
                tracing::info!(
                    "stow resolver could not produce a cargo-accepted lockfile; \
                     falling back to graph analysis of the workspace's own lockfile"
                );
            }
            served
        }
        Err(error) => {
            tracing::warn!(
                %error,
                "stow resolver path errored; falling back to cargo's own resolver"
            );
            None
        }
    }
}

/// Run the edge dependency-graph analysis when the public cache can serve
/// this workspace, downgrading failures to a warning because plain cargo
/// still works without it.
async fn analyze_or_warn(
    config: Option<&StowConfig>,
    project: &ProjectContext,
    public_cache_mode: &PublicCacheMode,
    slices: &index::SliceFetches,
) -> Option<WorkspacePrediction> {
    if !public_cache_mode.is_enabled() {
        return None;
    }
    let config = config?;
    match analyze_workspace_prediction_lite(&project.facts, &project.env, config, slices).await {
        Ok(analysis) => Some(analysis),
        Err(error) => {
            tracing::warn!(
                error = %error,
                "compatible upgrade analysis failed, running original cargo command"
            );
            warn_when_no_index_covers_the_toolchain(config, &project.facts, slices).await;
            None
        }
    }
}

/// Say so when the cache holds no index for this toolchain at all.
///
/// The index is published per target and rustc version, and a toolchain
/// one release behind the current stable has none — so the resolver finds
/// nothing, every lookup misses, and the build pays stow's overhead for no
/// possible benefit. That was silent: it looked exactly like a cache that
/// had simply covered nothing, and the only way to tell the two apart was
/// `RUST_LOG=stow_cli=debug`. A benchmark ran twice against a toolchain
/// with no index before anyone noticed.
async fn warn_when_no_index_covers_the_toolchain(
    config: &StowConfig,
    project: &ProjectFacts,
    slices: &index::SliceFetches,
) {
    let cached = slices
        .cached(config, &project.target, &project.rustc_version)
        .await;
    if let Ok(Some(slice)) = cached
        && crate::index_slice_matches_toolchain(&slice.index.header, &project.rustc_full_version)
    {
        return;
    }
    log_nonfatal_result(
        "failed to report the missing index slice",
        write_stdout(&format!(
            "stow: no public cache index for rustc {} on {}; nothing can be served for this build\n",
            project.rustc_version, project.target
        )),
    );
}

/// No-slowdown floor, part 2: with no cached coverage for this graph,
/// every per-rustc wrapper call would look up the same crates and miss,
/// so behave exactly like cargo — no wrapper, no per-invocation latency.
/// The exception is a configured build: the session's compile
/// observations are the build's miss list, minted after cargo finishes
/// (stow#317), so the wrapper rides even when nothing is servable.
///
/// This decision belongs here and not one phase earlier. The resolver
/// answers a different question: "is there a *different*, more-cached
/// lockfile cargo would also accept?". A workspace whose own lockfile is
/// already fully covered is precisely the case where the resolver has
/// nothing to improve, so treating its empty answer as "nothing is cached"
/// turned the best case into a plain cargo run. Returns `Some` with
/// cargo's exit status when the passthrough ran.
async fn run_uncovered_passthrough(
    config: Option<&StowConfig>,
    project: &ProjectContext,
    invocation: &CargoInvocation,
    analysis: Option<&WorkspacePrediction>,
) -> stow_types::error::Result<Option<ExitStatus>> {
    if invocation.silent_compatible_upgrades
        || analysis.is_some_and(|analysis| !analysis.prefetch_artifacts.is_empty())
        || config.is_some()
    {
        // With a config the build runs as a session even when
        // nothing is servable: the session's compile observations are
        // the build's miss list, posted once cargo finishes (stow#317).
        return Ok(None);
    }
    tracing::info!("no cached artifacts cover this dependency graph; running plain cargo");
    run_cargo_passthrough(
        project,
        &invocation.action,
        &invocation.cargo_args,
        project.facts.current_dir(),
        &invocation.isolation,
    )
    .await
    .map(Some)
}

/// The no-upgrades path: cargo runs in the real workspace with the cache
/// plan the analysis produced. Returns cargo's own exit status.
async fn run_original_workspace_build(
    config: Option<&StowConfig>,
    project: &ProjectContext,
    invocation: &CargoInvocation,
    public_cache_mode: &PublicCacheMode,
    analysis: Option<WorkspacePrediction>,
) -> stow_types::error::Result<ExitStatus> {
    let unit_nodes = analysis
        .as_ref()
        .and_then(|analysis| analysis.unit_nodes.clone());
    let prefetch_artifacts = analysis
        .as_ref()
        .map(|analysis| analysis.prefetch_artifacts.clone());
    let semantic_fallback_enabled = unit_nodes
        .as_ref()
        .is_some_and(|table| !table.nodes.is_empty());
    let servable_units = analysis
        .as_ref()
        .and_then(|analysis| analysis.servable_units.clone());
    let deferred_analysis = public_cache_mode.defer_analysis(config);
    let cache_policy_entries = deferred_cache_policy(deferred_analysis, analysis.as_ref());
    let prefetch_artifacts = prefetch_artifacts.as_deref();
    let covered_units = analysis.as_ref().map_or(0, verified_covered_units);
    run_cargo(&CargoRunPlan {
        project,
        analysis_facts: None,
        config,
        action: &invocation.action,
        cargo_args: &invocation.cargo_args,
        source_root: &project.facts.workspace_root,
        current_dir: project.facts.current_dir(),
        cache_policy_entries: cache_policy_entries.as_deref(),
        public_cache_mode,
        unit_nodes: unit_nodes.as_ref(),
        prefetch_artifacts,
        servable_units: servable_units.as_ref(),
        inexact_entries: analysis
            .as_ref()
            .map(|analysis| analysis.inexact_entries.as_slice()),
        deferred_analysis,
        semantic_fallback_enabled,
        covered_units,
        isolation: &invocation.isolation,
    })
    .await
}

/// Outcome of evaluating a mirrored workspace's unit graph (used by
/// `try_stow_resolver`, `stow predict`, and `run_mirrored_upgrade_build`).
enum MirrorGraphOutcome {
    Graph(ExpandedDependencyGraph),
    /// An online mirror needed `.crate` sources downloaded for a newly pinned
    /// version and `cargo fetch` could not reach the network; fall back without
    /// writing a permanent rejection stamp.
    TransientFetchFailed,
    Failed(stow_types::error::Error),
}

fn user_invoked_offline(project: &ProjectFacts, env: &SessionEnv) -> bool {
    let arg_offline = project
        .cargo_args
        .iter()
        .take_while(|arg| arg.as_encoded_bytes() != b"--")
        .any(|arg| matches!(arg.as_encoded_bytes(), b"--offline" | b"--frozen"));
    if arg_offline {
        return true;
    }
    env.var_os("CARGO_NET_OFFLINE").is_some_and(|value| {
        let lower = value.to_string_lossy().to_ascii_lowercase();
        matches!(lower.as_str(), "true" | "1")
    })
}

fn error_is_offline_download_miss(error: &stow_types::error::Error) -> bool {
    let rendered = format!("{error:#}");
    rendered.contains("attempting to make an HTTP request, but --offline was specified")
        || rendered.contains("note: offline mode (via `--offline`)")
        || ((rendered.contains("failed to download")
            || rendered.contains("no matching package named")
            || rendered.contains("failed to select a version"))
            && rendered.contains("--offline"))
}

/// Whether `lockfile_toml` pins at least one registry package `(name, version)`
/// not already present in `original_versions`. Used to pre-hydrate newly
/// synthesized pins before an unlocked `--offline` unit-graph query so Cargo
/// cannot silently downgrade them back to previously cached versions.
fn lockfile_has_new_versions(
    lockfile_toml: &str,
    original_versions: &BTreeMap<String, BTreeSet<semver::Version>>,
) -> bool {
    let Ok(lockfile) = lockfile_toml.parse::<cargo_lock::Lockfile>() else {
        return true;
    };
    lockfile.packages.iter().any(|pkg| {
        pkg.source.is_some()
            && !original_versions
                .get(pkg.name.as_str())
                .is_some_and(|versions| versions.contains(&pkg.version))
    })
}

async fn hydrate_synthesized_mirror_if_needed(
    config: &StowConfig,
    original_project: &ProjectFacts,
    mirror_project: &ProjectFacts,
    env: &SessionEnv,
    synthesized_lockfile_toml: &str,
    original_versions: &BTreeMap<String, BTreeSet<semver::Version>>,
) -> bool {
    if !config.cache.reaches_network()
        || user_invoked_offline(original_project, env)
        || !lockfile_has_new_versions(synthesized_lockfile_toml, original_versions)
    {
        return true;
    }
    tracing::debug!(
        manifest = %mirror_project.manifest_path.display(),
        "synthesized mirror introduces uncached crate versions; pre-hydrating with cargo fetch"
    );
    hydrate_mirror_crate_sources(mirror_project, env, false).await
}

/// Fetch missing `.crate` tarballs pinned in a mirror workspace's rewritten
/// `Cargo.lock` so `cargo --unit-graph --offline` can resolve the mirror graph
/// without refreshing the crates.io index on normal builds.
async fn hydrate_mirror_crate_sources(
    mirror_project: &ProjectFacts,
    env: &SessionEnv,
    locked: bool,
) -> bool {
    let mut command = async_process::Command::new("cargo");
    command
        .env_clear()
        .envs(env.environ().iter().map(|(key, value)| (key, value)))
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
        .arg("fetch");
    if locked {
        command.arg("--locked");
    }
    command
        .arg("--manifest-path")
        .arg(&mirror_project.manifest_path)
        .arg("--target")
        .arg(&mirror_project.target);
    if mirror_project.target_given && mirror_project.host_target != mirror_project.target {
        command.arg("--target").arg(&mirror_project.host_target);
    }
    command
        .current_dir(mirror_project.current_dir())
        .stdin(async_process::Stdio::null())
        .stdout(async_process::Stdio::null())
        .stderr(async_process::Stdio::piped())
        .kill_on_drop(true);
    let spawned = env
        .exec_write_gate()
        .spawn_process_async(async { command.spawn() })
        .await;
    let result = match spawned {
        Ok(child) => child.output().await,
        Err(error) => Err(error),
    };
    match result {
        Ok(output) if output.status.success() => true,
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            tracing::debug!(
                status = %output.status,
                locked,
                stderr,
                "mirror cargo fetch failed; skipping mirror evaluation"
            );
            false
        }
        Err(error) => {
            tracing::debug!(%error, locked, "spawn cargo fetch for mirror failed");
            false
        }
    }
}

async fn expanded_graph_for_mirror(
    config: &StowConfig,
    project: &ProjectFacts,
    mirror_project: &ProjectFacts,
    env: &SessionEnv,
    locked: bool,
    use_graph_cache: bool,
) -> MirrorGraphOutcome {
    let first = expanded_graph(
        config,
        mirror_project,
        env,
        &mirror_project.manifest_path,
        None,
        use_graph_cache,
    )
    .await;
    match first {
        Ok(graph) => MirrorGraphOutcome::Graph(graph),
        Err(error) => {
            if !error_is_offline_download_miss(&error) {
                return MirrorGraphOutcome::Failed(error);
            }
            if !config.cache.reaches_network() || user_invoked_offline(project, env) {
                return MirrorGraphOutcome::Failed(error);
            }
            tracing::debug!(
                locked,
                manifest = %mirror_project.manifest_path.display(),
                "unit-graph missed uncached crate sources offline; hydrating with cargo fetch"
            );
            if !hydrate_mirror_crate_sources(mirror_project, env, locked).await {
                return MirrorGraphOutcome::TransientFetchFailed;
            }
            match expanded_graph(
                config,
                mirror_project,
                env,
                &mirror_project.manifest_path,
                None,
                false,
            )
            .await
            {
                Ok(graph) => MirrorGraphOutcome::Graph(graph),
                Err(retry_error) => MirrorGraphOutcome::Failed(retry_error),
            }
        }
    }
}

async fn analyze_upgraded_mirror(
    config: Option<&StowConfig>,
    project: &ProjectFacts,
    mirror_project: &ProjectFacts,
    env: &SessionEnv,
    slices: &index::SliceFetches,
) -> MirrorSliceAnalysis {
    let Some(config) = config else {
        return MirrorSliceAnalysis::Failed;
    };
    // Resolve the mirror's unit graph BEFORE decoding the multi-hundred-MiB
    // index slice so a failing mirror never pays slice decompression only to
    // discard it.
    let expanded = match expanded_graph_for_mirror(
        config,
        project,
        mirror_project,
        env,
        true,
        false,
    )
    .await
    {
        MirrorGraphOutcome::Graph(expanded) => expanded,
        MirrorGraphOutcome::TransientFetchFailed => {
            tracing::info!(
                "post-upgrade mirror crate source fetch failed; falling back to original workspace"
            );
            return MirrorSliceAnalysis::TransientFetchFailed;
        }
        MirrorGraphOutcome::Failed(error) => {
            tracing::warn!(
                %error,
                "post-upgrade mirror graph analysis failed; falling back to original workspace"
            );
            return MirrorSliceAnalysis::Failed;
        }
    };
    let (slice, host_slice) = match Box::pin(ensure_consumer_slices(config, mirror_project, slices))
        .await
    {
        Ok(slices) => slices,
        Err(error) => {
            tracing::warn!(
                %error,
                "post-upgrade mirror index slice load failed; falling back to original workspace"
            );
            return MirrorSliceAnalysis::TransientFetchFailed;
        }
    };
    match analyze_workspace_prediction_from(
        mirror_project,
        config,
        AnalysisInputs {
            slice: Some(slice),
            host_slice,
            expanded: Some(expanded),
            slice_pending: false,
        },
    )
    .await
    {
        Ok(analysis) => MirrorSliceAnalysis::Analyzed(Box::new(analysis)),
        Err(error) => {
            tracing::warn!(
                %error,
                "post-upgrade mirror prediction failed; falling back to original workspace"
            );
            MirrorSliceAnalysis::Failed
        }
    }
}

async fn run_cached_upgrade_stamp(
    config: &StowConfig,
    project: &ProjectContext,
    invocation: &CargoInvocation,
    public_cache_mode: &PublicCacheMode,
    original_analysis: Option<WorkspacePrediction>,
    mirror_dir: &Path,
    outcome: CachedResolverOutcome,
) -> stow_types::error::Result<ExitStatus> {
    match outcome {
        CachedResolverOutcome::Rejected => {
            run_original_workspace_build(
                Some(config),
                project,
                invocation,
                public_cache_mode,
                original_analysis,
            )
            .await
        }
        CachedResolverOutcome::Accepted {
            lockfile_toml,
            seed,
            covered_units,
        } => {
            let pinned =
                reuse_pinned_mirror(&project.facts, invocation, mirror_dir, &lockfile_toml).await?;
            run_pinned_mirror_seed_build(
                config,
                project,
                invocation,
                &pinned,
                public_cache_mode,
                &seed,
                covered_units,
            )
            .await
        }
    }
}

async fn evaluate_upgraded_mirror(
    config: &StowConfig,
    project: &ProjectContext,
    invocation: &CargoInvocation,
    mirror_dir: &Path,
    original_analysis: Option<&WorkspacePrediction>,
    selected: &[CompatibleUpgrade],
    slices: &index::SliceFetches,
) -> stow_types::error::Result<ResolverDecision> {
    let original_lockfile_path = project.facts.workspace_root.join("Cargo.lock");
    let mirror = if let Ok(orig_lockfile) = async_fs::read_to_string(&original_lockfile_path).await
    {
        sync_persistent_workspace_mirror(
            &project.facts,
            &project.facts.workspace_root,
            mirror_dir,
            &orig_lockfile,
        )
        .await?
    } else {
        create_workspace_mirror(&project.facts, &project.facts.workspace_root).await?
    };

    let allow_online =
        config.cache.reaches_network() && !user_invoked_offline(&project.facts, &project.env);
    let applied = apply_selected_upgrades(
        &project.facts,
        &project.env,
        &mirror,
        selected,
        allow_online,
    )
    .await?;
    if applied == 0 {
        tracing::info!("no compatible upgrades were applied; falling back to original workspace");
        return Ok(ResolverDecision::Reject);
    }
    let mirror_args = rewrite_args_for_mirror(&invocation.cargo_args, &project.facts, &mirror)?;
    let mirror_project = build_mirror_project_facts(&project.facts, &mirror)?;
    let mirror_analysis = match analyze_upgraded_mirror(
        Some(config),
        &project.facts,
        &mirror_project,
        &project.env,
        slices,
    )
    .await
    {
        MirrorSliceAnalysis::Analyzed(analysis) => Some(*analysis),
        MirrorSliceAnalysis::TransientFetchFailed => {
            // Do not write a permanent rejection stamp on a transient fetch failure.
            return Ok(ResolverDecision::Skip);
        }
        MirrorSliceAnalysis::Failed => None,
    };
    if !mirrored_upgrade_improves_coverage(original_analysis, mirror_analysis.as_ref()) {
        tracing::info!(
            original_verified = original_analysis.map(verified_covered_units),
            original_cached = original_analysis.map(|a| a.expanded_cached),
            original_total = original_analysis.map(|a| a.expanded_total),
            mirror_verified = mirror_analysis.as_ref().map(verified_covered_units),
            mirror_cached = mirror_analysis.as_ref().map(|a| a.expanded_cached),
            mirror_total = mirror_analysis.as_ref().map(|a| a.expanded_total),
            "compatible upgrades did not improve verified cache coverage; falling back to original workspace"
        );
        return Ok(ResolverDecision::Reject);
    }
    let Some(mirror_analysis) = mirror_analysis else {
        unreachable!("mirrored_upgrade_improves_coverage returns false for None")
    };
    let finalized_lockfile_path = mirror.root().join("Cargo.lock");
    let lockfile_toml = async_fs::read_to_string(&finalized_lockfile_path)
        .await
        .wrap_err_with(|| {
            format!(
                "read finalized upgrade mirror lockfile {}",
                finalized_lockfile_path.display()
            )
        })?;
    Ok(ResolverDecision::Accept(Box::new(AcceptedPinnedMirror {
        pinned: PinnedMirror {
            mirror,
            args: mirror_args,
            project: mirror_project,
        },
        lockfile_toml,
        mirror_analysis,
    })))
}

/// The upgrades path: apply the selected upgrades inside a persistent mirror
/// workspace, re-analyze the upgraded graph (hydrating missing `.crate`
/// tarballs when online), persist the decision in a per-digest stamp so warm
/// rebuilds never re-decompress the index slice or re-run `cargo update`, and
/// run cargo there only when closure-verified coverage strictly improves over
/// the original workspace; otherwise fall back to the original workspace build.
/// Returns cargo's own exit status.
async fn run_mirrored_upgrade_build(
    config: Option<&StowConfig>,
    project: &ProjectContext,
    invocation: &CargoInvocation,
    public_cache_mode: &PublicCacheMode,
    original_analysis: Option<WorkspacePrediction>,
    selected: &[CompatibleUpgrade],
    slices: &index::SliceFetches,
) -> stow_types::error::Result<ExitStatus> {
    let Some(config) = config else {
        return run_original_workspace_build(
            None,
            project,
            invocation,
            public_cache_mode,
            original_analysis,
        )
        .await;
    };
    let (consumer_digest, host_digest) =
        consumer_slice_pointer_digests(config, &project.facts).await?;
    let (mirror_base, input_digest) = upgrade_cache_slot(
        config,
        project,
        invocation,
        consumer_digest.as_deref(),
        host_digest.as_deref(),
        selected,
    )
    .await?;
    let mirror_dir = mirror_base.join("upgrade-mirror");
    let stamp_path = mirror_base
        .join("upgrade-stamps")
        .join(format!("{input_digest}.json"));
    if let Some(stamp) = read_pinned_resolver_stamp(&stamp_path, &input_digest).await {
        return run_cached_upgrade_stamp(
            config,
            project,
            invocation,
            public_cache_mode,
            original_analysis,
            &mirror_dir,
            stamp.outcome,
        )
        .await;
    }

    let decision = evaluate_upgraded_mirror(
        config,
        project,
        invocation,
        &mirror_dir,
        original_analysis.as_ref(),
        selected,
        slices,
    )
    .await?;
    if let ResolverDecision::Accept(accepted) = decision {
        let AcceptedPinnedMirror {
            pinned,
            lockfile_toml,
            mirror_analysis,
        } = *accepted;
        let (seed, covered_units) = seed_from_mirror_analysis(mirror_analysis);
        write_pinned_resolver_stamp(
            &stamp_path,
            &input_digest,
            CachedResolverOutcome::Accepted {
                lockfile_toml,
                seed: seed.clone(),
                covered_units,
            },
        )
        .await;
        return run_pinned_mirror_seed_build(
            config,
            project,
            invocation,
            &pinned,
            public_cache_mode,
            &seed,
            covered_units,
        )
        .await;
    }
    if matches!(decision, ResolverDecision::Reject) {
        write_pinned_resolver_stamp(&stamp_path, &input_digest, CachedResolverOutcome::Rejected)
            .await;
    }
    run_original_workspace_build(
        Some(config),
        project,
        invocation,
        public_cache_mode,
        original_analysis,
    )
    .await
}

fn build_mirror_project_facts(
    project: &ProjectFacts,
    mirror: &WorkspaceMirror,
) -> stow_types::error::Result<ProjectFacts> {
    let workspace_root = mirror.root().to_path_buf();
    let current_dir = mirror.current_dir();
    let manifest_path = mirror_manifest_path(project, mirror)?;
    let current_dir_relative =
        pathdiff::diff_paths(&current_dir, &workspace_root).unwrap_or_default();
    // The mirror queries the mirror's own manifest: spelled
    // `--manifest-path` (either form) rewrites to the mirror path —
    // forwarding the user's absolute path would resolve the user's
    // lockfile graph under the mirror's key (stow#551).
    let mut metadata_args = project.metadata_args.clone();
    metadata_args.manifest_path = Some(manifest_path.clone());
    Ok(ProjectFacts {
        action: project.action.clone(),
        cargo_args: rewrite_args_for_mirror(&project.cargo_args, project, mirror)?,
        workspace_root,
        current_dir,
        current_dir_relative,
        manifest_path,
        metadata_args,
        target: project.target.clone(),
        target_given: project.target_given,
        host_target: project.host_target.clone(),
        rustc_version: project.rustc_version.clone(),
        rustc_full_version: project.rustc_full_version.clone(),
    })
}

#[tracing::instrument(name = "stow.cargo_cmd.predict", skip_all)]
/// `stow predict`: report this workspace's cache coverage.
///
/// Read-only, and that is the whole contract: the dependency graph never
/// leaves the machine, nothing is posted, and nothing is enqueued.
pub async fn predict(args: CargoCommandArgs, state_db: &StateDb) -> stow_types::error::Result<()> {
    let Some(analysis) = Box::pin(analyze_for_prediction(args, state_db)).await? else {
        return Ok(());
    };
    write_stdout(&render_prediction_summary(&analysis))
}

/// The coverage analysis behind `predict`. `Ok(None)` means the public
/// cache cannot serve this toolchain at all and the reason has been
/// printed.
async fn analyze_for_prediction(
    args: CargoCommandArgs,
    state_db: &StateDb,
) -> stow_types::error::Result<Option<WorkspacePrediction>> {
    // `predict` reads cargo's metadata and unit graph and compiles nothing, so
    // there is no build script or proc macro to isolate.
    let cache_switches = args.cache;
    let invocation = CargoInvocation::new("predict", args, crate::isolation::Isolation::off());
    let project = ProjectContext::load(&invocation).await?;
    // Unlike `check`/`build`, `predict` has no cargo run to protect: an
    // analysis it cannot compute is the command failing, and callers rely
    // on the exit status saying so.
    let mut config = StowConfig::load(state_db.clone()).map_err(|error| {
        stow_types::stow_error!(
            "stow predict is unavailable because stow is not configured.\nreason: {error}"
        )
    })?;
    config.cache = cache_switches.over(config.cache);
    config.require_network("stow predict")?;
    if let PublicCacheMode::Disabled {
        message: Some(message),
    } = PublicCacheMode::for_build(&project.facts.rustc_version, config.cache)
    {
        write_stdout(&format!("{message}\n"))?;
        return Ok(None);
    }
    let slices = index::SliceFetches::default();
    let lockfile_path = project.facts.workspace_root.join("Cargo.lock");
    if lockfile_path.exists() {
        let original = analyze_workspace_prediction(
            AnalysisScope::of(&project, &slices),
            project.facts.current_dir(),
            &project.facts.manifest_path,
            &config,
            None,
        )
        .await
        .map_err(|error| {
            stow_types::stow_error!("{}", render_prediction_failure(&config, &error).trim_end())
        })?;
        if invocation.use_stow_resolver && !workspace_already_fully_covered(&original) {
            let original_versions = load_current_lockfile_versions(&lockfile_path).await?;
            let locked_floors =
                lockfile_resolver::LockedVersionFloors::from_locked_versions(&original_versions);
            if let Some(mirror) = predict_with_stow_resolver(
                &config,
                &project,
                &invocation,
                &slices,
                &locked_floors,
                &original_versions,
            )
            .await?
                && pinned_mirror_improves_coverage(&original, &mirror)
            {
                return Ok(Some(mirror));
            }
        }
        return Ok(Some(original));
    }
    if invocation.use_stow_resolver
        && let Some(analysis) = predict_with_stow_resolver(
            &config,
            &project,
            &invocation,
            &slices,
            &lockfile_resolver::LockedVersionFloors::default(),
            &BTreeMap::new(),
        )
        .await?
        && verified_covered_units(&analysis) > 0
    {
        return Ok(Some(analysis));
    }
    analyze_workspace_prediction(
        AnalysisScope::of(&project, &slices),
        project.facts.current_dir(),
        &project.facts.manifest_path,
        &config,
        None,
    )
    .await
    .map(Some)
    .map_err(|error| {
        stow_types::stow_error!("{}", render_prediction_failure(&config, &error).trim_end())
    })
}

/// Evaluate `stow predict` against the same `stow-resolver` lockfile takeover
/// `stow check`/`stow build` apply by default, inside an ephemeral read-only
/// workspace mirror so neither the workspace nor `$STOW_CACHE_DIR/pinned-mirrors`
/// is mutated (stow#1630).
async fn predict_with_stow_resolver(
    config: &StowConfig,
    project: &ProjectContext,
    invocation: &CargoInvocation,
    slices: &index::SliceFetches,
    locked_floors: &lockfile_resolver::LockedVersionFloors,
    original_versions: &BTreeMap<String, BTreeSet<semver::Version>>,
) -> stow_types::error::Result<Option<WorkspacePrediction>> {
    let (slice, host_slice) = ensure_consumer_slices(config, &project.facts, slices)
        .await
        .map_err(|error| {
            let error = stow_types::error::Error::from(error);
            stow_types::stow_error!("{}", render_prediction_failure(config, &error).trim_end())
        })?;
    let Some(stow_lockfile_toml) = synthesize_lockfile_from_slices(
        &project.facts,
        slice.clone(),
        host_slice.clone(),
        locked_floors.clone(),
    )
    .await?
    else {
        return Ok(None);
    };
    let mirror = create_workspace_mirror(&project.facts, &project.facts.workspace_root).await?;
    async_fs::write(mirror.root().join("Cargo.lock"), &stow_lockfile_toml)
        .await
        .wrap_err("write synthesized lockfile into prediction mirror")?;
    let mirror_project = build_mirror_project_facts(&project.facts, &mirror)?;
    if !validate_pinned_lockfile(&mirror_project, &project.env).await? {
        return Ok(None);
    }
    if !hydrate_synthesized_mirror_if_needed(
        config,
        &project.facts,
        &mirror_project,
        &project.env,
        &stow_lockfile_toml,
        original_versions,
    )
    .await
    {
        return Ok(None);
    }
    let _ = invocation;
    Ok(analyze_mirror_from_slices(
        config,
        &project.facts,
        &mirror_project,
        &project.env,
        slice,
        host_slice,
        false,
    )
    .await
    .into_prediction())
}

#[derive(Debug, Clone)]
struct CargoInvocation {
    action: String,
    cargo_args: Vec<OsString>,
    silent_compatible_upgrades: bool,
    use_stow_resolver: bool,
    /// The level this run's cargo, build scripts and proc macros run at,
    /// resolved from `--isolation` and the config (stow#1000).
    isolation: crate::isolation::Isolation,
}

impl CargoInvocation {
    fn new(action: &str, args: CargoCommandArgs, isolation: crate::isolation::Isolation) -> Self {
        Self {
            action: action.to_owned(),
            cargo_args: args.cargo_args,
            silent_compatible_upgrades: args.silent_compatible_upgrades,
            // Default ON. cargo's own `--locked` dry-run inside
            // `try_stow_resolver` is the semver/features correctness gate.
            // Users opt out with `--no-stow-resolver` when they specifically
            // want cargo's own resolver to pick versions.
            use_stow_resolver: !args.no_stow_resolver,
            isolation,
        }
    }
}

/// What one build's analyses read besides the config: the project, the
/// environment it runs in and the build's slice memo. They travel
/// together, so every analysis of a build draws on the same three.
#[derive(Debug, Clone, Copy)]
struct AnalysisScope<'a> {
    project: &'a ProjectFacts,
    env: &'a SessionEnv,
    slices: &'a index::SliceFetches,
}

impl<'a> AnalysisScope<'a> {
    const fn of(project: &'a ProjectContext, slices: &'a index::SliceFetches) -> Self {
        Self {
            project: &project.facts,
            env: &project.env,
            slices,
        }
    }
}

/// What the analysis of a build reads about its project: plain data, no
/// handle on the driver's process. Together with a [`SessionEnv`] it is
/// everything the unit-graph query, the cache key and the serve-map
/// prediction need, so a process other than the driver's can run them.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProjectFacts {
    /// The wrapped action (`check`, `build`, `test`, `predict`, …) —
    /// picks the cargo subcommand the unit-graph query re-runs.
    pub action: String,
    /// The user's own cargo arguments, forwarded verbatim to the
    /// `--unit-graph` re-run so cargo computes selection, features and
    /// platform cfg exactly as it does for the real build.
    pub cargo_args: Vec<OsString>,
    pub workspace_root: PathBuf,
    pub current_dir: PathBuf,
    pub(crate) current_dir_relative: PathBuf,
    pub manifest_path: PathBuf,
    pub(crate) metadata_args: MetadataArgs,
    pub target: String,
    /// Cargo was given a target — `--target`, `CARGO_BUILD_TARGET`, or
    /// `build.target` — so its unit graph splits host and target units.
    pub target_given: bool,
    /// The compiling rustc's real `host:` triple — where build scripts
    /// and proc macros compile, which is not the consumer target under
    /// a `--target` build (stow#317) and not a target-to-runner mapping.
    pub host_target: String,
    pub rustc_version: String,
    /// Full first line of `rustc -vV` (`rustc <release> (<commit> <date>)`),
    /// compared against `ArtifactIndexHeader.rustc_full_version` before serving
    /// public GHCR slices (`stow#1878`).
    pub rustc_full_version: String,
}

impl ProjectFacts {
    /// Only this builder's host slice can close the target graph, and only
    /// the actual compiler host can consume the libraries it owns.
    fn cache_host(&self) -> Option<&str> {
        stow_types::api::runner_family(&self.target)
            .map(stow_types::api::RunnerFamily::host_triple)
            .filter(|host| *host == self.host_target)
    }

    fn separate_cache_host(&self) -> Option<&str> {
        self.cache_host().filter(|host| *host != self.target)
    }

    pub(crate) fn prefetch_scope(&self) -> prefetch::Scope {
        prefetch::Scope {
            target: self.target.clone(),
            host: self.separate_cache_host().map(str::to_owned),
            rustc_version: self.rustc_version.clone(),
            compiler: self.rustc_full_version.clone(),
        }
    }

    fn current_dir(&self) -> &Path {
        &self.current_dir
    }
}

/// The driver's view of a build's project: the [`ProjectFacts`] the
/// analysis reads, the environment the build runs in, and the handles
/// only the driver holds.
#[derive(Debug, Clone)]
pub struct ProjectContext {
    pub facts: ProjectFacts,
    /// The environment and working directory the command was started in.
    pub env: SessionEnv,
    /// The cargo `--config` values this build needs so its Linux units
    /// link with mold — empty on non-Linux, and empty when the cargo
    /// configuration already selects a reachable mold (the setup path).
    /// Resolved once by [`crate::mold::provision`] and read by every
    /// cargo build invocation through [`MoldSelection::config_args`],
    /// so the effective selection — and therefore the compile keys — is
    /// identical whether it came from `--config` or from a written
    /// config file.
    pub(crate) mold: MoldSelection,
    /// The build's rustc — the configured `RUSTC`/`build.rustc` when
    /// set, else the toolchain's — the executable every driver-side
    /// probe names (stow#608).
    pub(crate) build_rustc: rustc_args::BuildRustc,
    /// The toolchain of that rustc, resolved once for the build: the
    /// session takes every rustc fact from it.
    pub(crate) toolchain: SharedToolchain,
    /// The hold keeping miss drains' derivation cargo off the
    /// package-cache lock while this command's cargo may need it —
    /// taken where the context is begun, released once cargo's
    /// resolution is over (stow#667).
    pub(crate) foreground: crate::derive_gate::ForegroundHold,
}

/// The build's target triple while rustc is still answering: `Shared` so
/// the project context and the mold provisioning task can both await the
/// one probe (stow#517).
type SharedTargetProbe = Shared<BoxFuture<'static, Result<String, String>>>;

/// The build's toolchain while its probes are still answering: `Shared`
/// so every `run_cargo` the context reaches awaits the one resolution. A
/// failed probe is an `Err`: the build fails with the probe's own error,
/// as plain cargo fails there.
type SharedToolchain = Shared<
    BoxFuture<
        'static,
        Result<std::sync::Arc<crate::toolchain::BuildToolchain>, std::sync::Arc<String>>,
    >,
>;

/// The build's toolchain, resolved lazily from the shared `rustc -vV`,
/// the configured workspace wrapper and the build's rustc spelling.
fn shared_toolchain(
    build_rustc: &rustc_args::BuildRustc,
    workspace_wrapper: Option<PathBuf>,
    shared_vv: crate::rustc_args::SharedRustcVv,
    env: SessionEnv,
) -> SharedToolchain {
    let build_rustc = build_rustc.clone();
    async move {
        crate::toolchain::BuildToolchain::for_build(
            &build_rustc,
            workspace_wrapper,
            &shared_vv,
            &env,
        )
        .await
        .map(std::sync::Arc::new)
        .map_err(std::sync::Arc::new)
    }
    .boxed()
    .shared()
}

/// A toolchain that never resolves — for a test context no session
/// is opened from, so nothing awaits it.
#[cfg(test)]
pub fn pending_toolchain() -> SharedToolchain {
    futures_util::future::pending().boxed().shared()
}

/// The build's toolchain, joined: a failed probe is the build's own
/// error.
async fn join_toolchain(
    shared: &SharedToolchain,
) -> stow_types::error::Result<std::sync::Arc<crate::toolchain::BuildToolchain>> {
    shared
        .clone()
        .await
        .map_err(|error| stow_types::stow_error!("resolve the build's rustc toolchain: {error}"))
}

/// The half of a [`ProjectContext`] that never waits on rustc: the
/// invocation's workspace layout, and the rustc probes themselves,
/// already spawned. `run_inner` hands the pending context to
/// [`spawn_mold_provision`] so mold's probes run beside rustc's rather
/// than after them, then `finish` joins what the probes answered
/// (stow#517).
struct PendingProjectContext {
    env: SessionEnv,
    action: String,
    cargo_args: Vec<OsString>,
    workspace_root: PathBuf,
    current_dir: PathBuf,
    current_dir_relative: PathBuf,
    manifest_path: PathBuf,
    metadata_args: MetadataArgs,
    target: SharedTargetProbe,
    /// The first of the targets cargo was given, whatever the source —
    /// `None` for a native (host-triple) build.
    resolved_target: Option<String>,
    /// The one `rustc -vV` every rustc-facts consumer shares — the
    /// host-triple answer, the release version, the session
    /// base's facts and the link-resolution key — so pre-cargo rustc
    /// spawns about rustc itself are exactly `-vV` and `--print
    /// sysroot`, and they probe the build's rustc (stow#608).
    rustc_vv: crate::rustc_args::SharedRustcVv,
    rustc_version: Shared<BoxFuture<'static, Result<String, String>>>,
    /// The cargo config chain, loaded once here: the link resolution,
    /// the target chain and the session base all read this one
    /// answer rather than re-parsing the same documents (stow#608).
    cargo_config: cargo_config2::Config,
    /// The build's rustc as cargo resolves it — `RUSTC`/`build.rustc`
    /// when configured, else the toolchain's `rustc`: the executable
    /// the shared `-vV`, the sysroot probe and the link key all name.
    build_rustc: rustc_args::BuildRustc,
    /// The build's toolchain over that rustc, resolved by whoever awaits
    /// it first.
    toolchain: SharedToolchain,
}

impl ProjectContext {
    /// Everything `load` resolves without waiting on rustc: the workspace
    /// layout, and both probes already running beside it.
    fn begin(invocation: &CargoInvocation) -> stow_types::error::Result<PendingProjectContext> {
        let env = SessionEnv::of_this_process()?.for_project(false);
        let invocation_dir = env.cwd().to_path_buf();
        let metadata_args = MetadataArgs::parse(&invocation_dir, &invocation.cargo_args)?;
        // Cargo's target chain: spelled `--target`(s), then
        // `--config build.target` — the one config input
        // `cargo-config2` does not model, which cargo gives precedence
        // over environment variables and files — then
        // `CARGO_BUILD_TARGET` and `build.target` in the config chain,
        // both resolved by `build_target_for_cli`, then the host
        // triple (stow#551). stow serves the first resolved target;
        // `given` records that cargo was told one at all — the
        // difference between split and shared units.
        let cargo_config = crate::mold::cargo_config(&invocation_dir, None)
            .map_err(|error| stow_types::stow_error!("load cargo config: {error}"))?;
        // The one rustc every driver-side probe names: the configured
        // `RUSTC`/`build.rustc` when set — cargo hands that spelling to
        // its wrapper — else the toolchain's `rustc` (stow#608).
        let build_rustc = rustc_args::BuildRustc::from_cargo_config(&cargo_config);
        let resolved_targets = cargo_config
            .build_target_for_cli(
                metadata_args.targets.iter().chain(
                    crate::mold::config_arg_build_target(&invocation_dir, &invocation.cargo_args)
                        .iter()
                        .flatten(),
                ),
            )
            .map_err(|error| stow_types::stow_error!("resolve cargo build target: {error}"))?;
        let resolved_target = resolved_targets.first().cloned();
        // One `rustc -vV`, shared by every consumer of rustc facts —
        // the host triple below, the release version, the session
        // base and the link-resolution key (stow#608).
        let rustc_vv = crate::rustc_args::shared_rustc_vv(
            build_rustc.executable().to_os_string(),
            env.clone(),
        );
        let target: SharedTargetProbe = resolved_targets.into_iter().next().map_or_else(
            || {
                if let Some(target) = crate::rustc_args::configured_public_cache_target(&env) {
                    return futures_util::future::ready(Ok(target)).boxed().shared();
                }
                let vv = rustc_vv.clone();
                async move { vv.await.and_then(|vv| crate::rustc_args::vv_host(&vv)) }
                    .boxed()
                    .shared()
            },
            |target| futures_util::future::ready(Ok(target)).boxed().shared(),
        );
        let rustc_version: Shared<BoxFuture<'static, Result<String, String>>> =
            crate::rustc_args::configured_public_cache_rustc_version(&env).map_or_else(
                || {
                    let vv = rustc_vv.clone();
                    async move { vv.await.and_then(|vv| crate::rustc_args::vv_release(&vv)) }
                        .boxed()
                        .shared()
                },
                |version| futures_util::future::ready(Ok(version)).boxed().shared(),
            );
        let layout = tracing::debug_span!("stow.precargo.workspace_layout").in_scope(|| {
            workspace_deps::resolve_workspace_layout(
                &invocation_dir,
                metadata_args.manifest_path.as_deref(),
            )
        })?;
        let workspace_root = layout.workspace_root;
        let current_dir = if invocation_dir.starts_with(&workspace_root) {
            invocation_dir
        } else {
            workspace_root.clone()
        };
        let manifest_path = layout.manifest_path;
        let current_dir_relative =
            pathdiff::diff_paths(&current_dir, &workspace_root).unwrap_or_else(PathBuf::new);
        // The configured `RUSTC_WORKSPACE_WRAPPER` — the one program other
        // than the rustc a facade may be handed — comes from the same
        // config chain cargo reads it from.
        let toolchain = shared_toolchain(
            &build_rustc,
            cargo_config.build.rustc_workspace_wrapper.clone(),
            rustc_vv.clone(),
            env.clone(),
        );
        Ok(PendingProjectContext {
            env,
            action: invocation.action.clone(),
            cargo_args: invocation.cargo_args.clone(),
            workspace_root,
            current_dir,
            current_dir_relative,
            manifest_path,
            metadata_args,
            target,
            resolved_target,
            rustc_vv,
            rustc_version,
            cargo_config,
            build_rustc,
            toolchain,
        })
    }

    #[tracing::instrument(name = "stow.project.context", skip_all)]
    async fn load(invocation: &CargoInvocation) -> stow_types::error::Result<Self> {
        let pending = Self::begin(invocation)?;
        // `predict` assembles no cargo build, so a started provisioning
        // would be work nothing reads — the deferred selection runs
        // only if something awaits it (stow#653).
        let mold = defer_mold_provision(&pending);
        pending.finish(mold, enter_foreground_hold()).await
    }
}

impl PendingProjectContext {
    /// Join the probes `begin` spawned and the foreground hold being
    /// taken beside them; `mold` is the selection the caller chose —
    /// started for a build, deferred for a context that assembles no
    /// cargo build (stow#653).
    async fn finish(
        self,
        mold: MoldSelection,
        foreground: impl std::future::Future<
            Output = stow_types::error::Result<crate::derive_gate::ForegroundHold>,
        >,
    ) -> stow_types::error::Result<ProjectContext> {
        let (target, rustc_version, host_vv, foreground) =
            tokio::join!(self.target, self.rustc_version, self.rustc_vv, foreground);
        let target =
            target.map_err(|error| stow_types::stow_error!("detect rustc host target: {error}"))?;
        let rustc_version = rustc_version
            .map_err(|error| stow_types::stow_error!("detect rustc version: {error}"))?;
        // The compiling rustc's own `host:` — build scripts and proc
        // macros compile for it — out of the shared `-vV` the build's
        // other facts already came from (stow#317).
        let vv = host_vv.map_err(|error| stow_types::stow_error!("detect rustc -vV: {error}"))?;
        let host_target = crate::rustc_args::vv_host(&vv)
            .map_err(|error| stow_types::stow_error!("detect rustc host target: {error}"))?;
        let rustc_full_version = crate::rustc_args::vv_full_version(&vv)
            .map_err(|error| stow_types::stow_error!("detect rustc full version: {error}"))?;
        let foreground = foreground?;
        Ok(ProjectContext {
            facts: ProjectFacts {
                action: self.action,
                cargo_args: self.cargo_args,
                workspace_root: self.workspace_root,
                current_dir: self.current_dir,
                current_dir_relative: self.current_dir_relative,
                manifest_path: self.manifest_path,
                metadata_args: self.metadata_args,
                target,
                target_given: self.resolved_target.is_some(),
                host_target,
                rustc_version,
                rustc_full_version,
            },
            env: self.env,
            mold,
            build_rustc: self.build_rustc,
            toolchain: self.toolchain,
            foreground,
        })
    }
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct MetadataArgs {
    pub(crate) manifest_path: Option<PathBuf>,
    /// Every spelled `--target` in order — cargo compiles all of them.
    pub(crate) targets: Vec<String>,
    pub(crate) features: Vec<String>,
    pub(crate) all_features: bool,
    pub(crate) no_default_features: bool,
}

impl MetadataArgs {
    fn parse(current_dir: &Path, cargo_args: &[OsString]) -> stow_types::error::Result<Self> {
        let mut parsed = Self::default();
        let mut iter = cargo_args.iter();

        while let Some(arg) = iter.next() {
            let Some(arg) = arg.to_str() else {
                continue;
            };

            if let Some(value) = arg.strip_prefix("--manifest-path=") {
                parsed.manifest_path = Some(resolve_user_path(current_dir, value));
                continue;
            }
            if let Some(value) = arg.strip_prefix("--target=") {
                parsed.targets.push(value.to_owned());
                continue;
            }
            if let Some(value) = arg.strip_prefix("--features=") {
                parsed.features.extend(split_features(value));
                continue;
            }
            if let Some(value) = arg.strip_prefix("-F")
                && !value.is_empty()
            {
                parsed.features.extend(split_features(value));
                continue;
            }

            match arg {
                "--manifest-path" => {
                    let value = iter
                        .next()
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| {
                            stow_types::stow_error!("missing value after --manifest-path")
                        })?;
                    parsed.manifest_path = Some(resolve_user_path(current_dir, value));
                }
                "--target" => {
                    let value = iter
                        .next()
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| stow_types::stow_error!("missing value after --target"))?;
                    parsed.targets.push(value.to_owned());
                }
                "--features" | "-F" => {
                    let value = iter
                        .next()
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| stow_types::stow_error!("missing value after {arg}"))?;
                    parsed.features.extend(split_features(value));
                }
                "--all-features" => parsed.all_features = true,
                "--no-default-features" => parsed.no_default_features = true,
                _ => {}
            }
        }
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
struct ResolvedDependency {
    host_side: bool,
    package_key: PackageKey,
    crate_name: String,
    version: semver::Version,
    features: Vec<String>,
    depth: usize,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct WorkspacePrediction {
    current_cached: usize,
    current_total: usize,
    expanded_cached: usize,
    expanded_total: usize,
    verified_units: usize,
    /// The build's unit graph as a per-side node table — what the
    /// wrapper's decision path resolves each compiled unit's cargo
    /// feature set and side from (stow#615). `None` when the lite pass
    /// ran with no expanded graph.
    unit_nodes: Option<crate::unit_node::UnitNodeTable>,
    candidates: Vec<CompatibleUpgrade>,
    missing_current: Vec<ResolvedDependency>,
    prefetch_artifacts: Vec<PrefetchArtifact>,
    cache_policy_entries: Vec<CachePolicyEntry>,
    /// Direct-dep entries above an inexactly-served node (stow#882) —
    /// the exact chain the inexact-hit admission asks the scheduler to
    /// build. Empty when nothing is served by a superset.
    inexact_entries: Vec<DependencyGraphEntry>,
    /// The serve map this build's facades answer from — `None` when it
    /// could not be built and every invocation takes the plan path.
    servable_units: Option<crate::facade::ServeMap>,
}

impl WorkspacePrediction {
    /// The lite pass's answer when no expanded graph is cached: the
    /// serve map alone, with nothing counted and nothing ranked.
    /// Counting is the full pass's work, and on this build nothing
    /// reads counts the lite pass could fill — `select_upgrades`
    /// returns on the empty `candidates`, the build reads only the map,
    /// and every counter's consumer lives on the `predict` path
    /// (stow#608).
    const fn serve_map_only(servable_units: crate::facade::ServeMap) -> Self {
        Self {
            current_cached: 0,
            current_total: 0,
            expanded_cached: 0,
            expanded_total: 0,
            verified_units: 0,
            unit_nodes: None,
            candidates: Vec::new(),
            missing_current: Vec::new(),
            prefetch_artifacts: Vec::new(),
            inexact_entries: Vec::new(),
            cache_policy_entries: Vec::new(),
            servable_units: Some(servable_units),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CompatibleUpgrade {
    package_key: PackageKey,
    crate_name: String,
    from_version: semver::Version,
    to_version: semver::Version,
    depth: usize,
    current_artifact_count: u32,
    upgraded_artifact_count: u32,
    is_root_candidate: bool,
}

async fn analyze_workspace_prediction(
    scope: AnalysisScope<'_>,
    _current_dir: &Path,
    manifest_path: &Path,
    config: &StowConfig,
    resolution_done: Option<&crate::ResolutionDone>,
) -> stow_types::error::Result<WorkspacePrediction> {
    let AnalysisScope {
        project,
        env,
        slices,
    } = scope;
    // Resolution never leaves the machine: the verified index slice is
    // the only catalog consulted, and the graph walk runs in-process.
    // The resolve and the slice fetch are independent — the slice
    // fetch's registry round trip does not wait on cargo's resolution
    // gate (stow#608).
    let graph_future = async {
        let first =
            expanded_graph(config, project, env, manifest_path, resolution_done, true).await;
        match first {
            Ok(graph) => Ok(graph),
            Err(error)
                if resolution_done.is_none()
                    && project.workspace_root.join("Cargo.lock").exists()
                    && error_is_offline_download_miss(&error)
                    && config.cache.reaches_network()
                    && !user_invoked_offline(project, env) =>
            {
                if !hydrate_mirror_crate_sources(project, env, true).await {
                    return Err(error);
                }
                expanded_graph(config, project, env, manifest_path, None, false).await
            }
            Err(error) => Err(error),
        }
    };
    let (expanded, (slice, host_slice)) = tokio::try_join!(graph_future, async {
        Box::pin(ensure_consumer_slices(config, project, slices))
            .await
            .map_err(stow_types::error::Error::from)
    },)?;
    let slice_digest = slice.manifest_digest.clone();
    let host_slice_digest = host_slice.as_ref().and_then(|s| s.manifest_digest.clone());
    let local_manifests = expanded.local_manifests.clone();
    let local_units = locally_covered_units_or_warn(config, &project.rustc_version)
        .await
        .unwrap_or_default();
    let mut prediction = analyze_workspace_prediction_from_units(
        project,
        AnalysisInputs {
            slice: Some(slice),
            host_slice,
            expanded: Some(expanded),
            slice_pending: false,
        },
        &[],
    )
    .await?;
    if let Ok(expanded_cache_key) = expanded_graph_cache_key(project, env).await
        && let Ok(Some(graph_inserted_at)) =
            crate::lockfile_graph_cache::inserted_at(config, &expanded_cache_key).await
    {
        let key = prediction_cache_key(
            &expanded_cache_key,
            graph_inserted_at,
            slice_digest.as_deref(),
            host_slice_digest.as_deref(),
            project,
        );
        store_prediction_cache(config, &key, &local_manifests, &prediction).await;
    }
    overlay_local_units_on_serve_map(&mut prediction, project, &local_units);
    Ok(prediction)
}

/// The filesystem-only workspace prediction: the serve map the full
/// pass would compute, read only from what is already verified on disk —
/// the expanded-graph cache, the cached index slices and the local
/// artifact listing. No registry fetch and no `cargo metadata` stands
/// between the driver and cargo: what this pass cannot prove servable
/// compiles locally and gets journaled, and the in-build enrichment
/// rewrites the serve map with the full pass's answer (stow#347). With
/// no cached graph the answer is the serve map alone — nothing is
/// counted and nothing is ranked — and the lockfile's registry packages
/// are read, once on a blocking thread, only when the map has units a
/// missing graph cannot name: the local listing's units or a slice's
/// index rows (stow#608, stow#617, stow#805).
///
/// Warm incremental builds short-circuit via an on-disk prediction cache
/// scoped to the CLI release and keyed by `(expanded_cache_key, graph_inserted_at, slice_digest,
/// host_slice_digest, target, rustc_version)` and overlay current
/// `local_units` onto the cached `ServeMap` so unchanged inputs skip slice
/// decompression and graph analysis even as local cache entries grow (stow#705).
struct LitePredictionProbe {
    expanded_cache_key: String,
    pred_key: Option<String>,
    slice_pending: bool,
    local_units: Vec<(String, String, String)>,
}

async fn probe_lite_prediction_inputs(
    project: &ProjectFacts,
    env: &SessionEnv,
    config: &StowConfig,
) -> stow_types::error::Result<LitePredictionProbe> {
    let host_target = project.separate_cache_host();
    let host_digest_fut = async {
        match host_target {
            Some(target) => {
                index::cached_slice_pointer_digest(config, target, &project.rustc_version)
                    .await
                    .ok()
                    .flatten()
            }
            None => None,
        }
    };
    let host_pending_fut = async {
        match host_target {
            Some(target) => index::slice_fetch_pending(config, target, &project.rustc_version)
                .await
                .unwrap_or(false),
            None => false,
        }
    };
    let (
        expanded_cache_key,
        slice_digest,
        host_slice_digest,
        target_pending,
        host_pending,
        local_units,
    ) = tokio::join!(
        expanded_graph_cache_key(project, env),
        index::cached_slice_pointer_digest(config, &project.target, &project.rustc_version),
        host_digest_fut,
        index::slice_fetch_pending(config, &project.target, &project.rustc_version),
        host_pending_fut,
        locally_covered_units_or_warn(config, &project.rustc_version),
    );
    let expanded_cache_key = expanded_cache_key?;
    let slice_digest = slice_digest.ok().flatten();
    let slice_pending = target_pending.unwrap_or(false) || host_pending;
    let local_units = local_units.unwrap_or_default();
    let graph_inserted_at = crate::lockfile_graph_cache::inserted_at(config, &expanded_cache_key)
        .await
        .ok()
        .flatten();
    let pred_key = graph_inserted_at.map(|ts| {
        prediction_cache_key(
            &expanded_cache_key,
            ts,
            slice_digest.as_deref(),
            host_slice_digest.as_deref(),
            project,
        )
    });
    Ok(LitePredictionProbe {
        expanded_cache_key,
        pred_key,
        slice_pending,
        local_units,
    })
}

async fn analyze_workspace_prediction_lite(
    project: &ProjectFacts,
    env: &SessionEnv,
    config: &StowConfig,
    slices: &index::SliceFetches,
) -> stow_types::error::Result<WorkspacePrediction> {
    let probe = probe_lite_prediction_inputs(project, env, config).await?;
    if let Some(pred_key) = probe.pred_key.as_deref()
        && let Some(mut cached) = load_prediction_cache(config, pred_key).await
    {
        overlay_local_units_on_serve_map(&mut cached, project, &probe.local_units);
        if let Some(map) = cached.servable_units.as_mut() {
            map.pending = probe.slice_pending;
        }
        return Ok(cached);
    }

    let (expanded, cached_slices) = tokio::join!(
        async {
            match crate::lockfile_graph_cache::load(config, &probe.expanded_cache_key).await {
                Ok(graph) => Ok::<_, stow_types::error::Error>(graph),
                Err(error) => {
                    tracing::warn!(%error, "lockfile_graph_cache load failed; treating as no cached graph");
                    Ok(None)
                }
            }
        }
        .instrument(tracing::debug_span!("stow.precargo.expanded_graph_load")),
        cached_consumer_slices(config, project, slices)
            .instrument(tracing::debug_span!("stow.precargo.cached_slices")),
    );
    let expanded = expanded?;
    let has_expanded = expanded.is_some();
    let local_manifests = expanded
        .as_ref()
        .map_or_default(|graph| graph.local_manifests.clone());
    let (slice, host_slice, slice_pending) = cached_slices?;
    if !has_expanded {
        return analyze_workspace_prediction_from_units(
            project,
            AnalysisInputs {
                slice,
                host_slice,
                expanded: None,
                slice_pending,
            },
            &probe.local_units,
        )
        .await;
    }
    let mut prediction = analyze_workspace_prediction_from_units(
        project,
        AnalysisInputs {
            slice,
            host_slice,
            expanded,
            slice_pending,
        },
        &[],
    )
    .await?;
    if let Some(pred_key) = probe.pred_key.as_deref() {
        store_prediction_cache(config, pred_key, &local_manifests, &prediction).await;
    }
    overlay_local_units_on_serve_map(&mut prediction, project, &probe.local_units);
    Ok(prediction)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CachedPredictionEntry {
    local_manifests: Vec<workspace_deps::LocalManifestHash>,
    prediction: WorkspacePrediction,
}

const PREDICTION_CACHE_DIR: &str = "prediction-cache";
const PREDICTION_CACHE_MAX_ENTRIES: usize = 64;

fn prediction_cache_key(
    expanded_cache_key: &str,
    graph_inserted_at: i64,
    slice_digest: Option<&str>,
    host_slice_digest: Option<&str>,
    project: &ProjectFacts,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"stow-prediction-cache-v6:");
    hasher.update(expanded_cache_key.as_bytes());
    hasher.update(&[0]);
    hasher.update(&graph_inserted_at.to_le_bytes());
    for digest in [slice_digest, host_slice_digest] {
        match digest {
            Some(value) => {
                hasher.update(&[1]);
                hasher.update(value.as_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&[0]);
    }
    hasher.update(project.target.as_bytes());
    hasher.update(&[u8::from(project.target_given)]);
    hasher.update(project.host_target.as_bytes());
    hasher.update(&[0]);
    hasher.update(project.rustc_version.as_bytes());
    hasher.update(&[0]);
    if let Some(glibc) = resolve::host_glibc() {
        hasher.update(&[1]);
        hasher.update(glibc.to_string().as_bytes());
    } else {
        hasher.update(&[0]);
    }
    hasher.finalize().to_hex().to_string()
}

fn prediction_cache_file(key: &str) -> String {
    format!("{}.json", crate::lockfile_graph_cache::analysis_key(key))
}

async fn load_prediction_cache(config: &StowConfig, key: &str) -> Option<WorkspacePrediction> {
    let path = config
        .cache_dir
        .join(PREDICTION_CACHE_DIR)
        .join(prediction_cache_file(key));
    smol::unblock(move || {
        let bytes = std::fs::read(&path).ok()?;
        let entry: CachedPredictionEntry = serde_json::from_slice(&bytes).ok()?;
        entry
            .local_manifests
            .iter()
            .all(workspace_deps::LocalManifestHash::verify)
            .then_some(entry.prediction)
    })
    .await
}

async fn store_prediction_cache(
    config: &StowConfig,
    key: &str,
    local_manifests: &[workspace_deps::LocalManifestHash],
    prediction: &WorkspacePrediction,
) {
    let dir = config.cache_dir.join(PREDICTION_CACHE_DIR);
    let path = dir.join(prediction_cache_file(key));
    let entry = CachedPredictionEntry {
        local_manifests: local_manifests.to_vec(),
        prediction: prediction.clone(),
    };
    smol::unblock(move || {
        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }
        let Ok(bytes) = serde_json::to_vec(&entry) else {
            return;
        };
        let Ok(mut temp) = tempfile::NamedTempFile::new_in(&dir) else {
            return;
        };
        if std::io::Write::write_all(&mut temp, &bytes).is_ok() {
            let _ = temp.persist(&path);
            prune_prediction_cache_dir(&dir);
        }
    })
    .await;
}

fn prune_prediction_cache_dir(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
        .filter_map(|entry| {
            let modified = entry.metadata().ok()?.modified().ok()?;
            Some((modified, entry.path()))
        })
        .collect::<Vec<_>>();
    if files.len() <= PREDICTION_CACHE_MAX_ENTRIES {
        return;
    }
    files.sort_by_key(|(modified, _)| *modified);
    let to_remove = files.len() - PREDICTION_CACHE_MAX_ENTRIES;
    for (_, path) in files.into_iter().take(to_remove) {
        let _ = std::fs::remove_file(path);
    }
}

/// The artifact cache's own listing of covered units. A broken local
/// listing loses the local pairs only — the index answer still stands,
/// and the facades whose units nothing covers still skip the plan path
/// (stow#347) — so the failure warns and yields `None`.
async fn locally_covered_units_or_warn(
    config: &StowConfig,
    rustc_version: &str,
) -> Option<Vec<(String, String, String)>> {
    match crate::artifact_cache::locally_covered_units(config, rustc_version)
        .instrument(tracing::debug_span!("stow.precargo.local_units"))
        .await
    {
        Ok(units) => Some(units),
        Err(error) => {
            tracing::warn!(
                error = %error,
                "could not enumerate local coverage; the serve map carries index units only"
            );
            None
        }
    }
}

/// What the lite and full prediction passes each already read before the
/// shared analysis runs: the verified index slices and the expanded
/// graph when one is available. See [`analyze_workspace_prediction_lite`]
/// for what `slice_pending` marks (stow#347).
struct AnalysisInputs {
    slice: Option<index::IndexSlice>,
    host_slice: Option<index::IndexSlice>,
    expanded: Option<ExpandedDependencyGraph>,
    slice_pending: bool,
}

async fn analyze_workspace_prediction_from(
    project: &ProjectFacts,
    config: &StowConfig,
    inputs: AnalysisInputs,
) -> stow_types::error::Result<WorkspacePrediction> {
    let local_units = locally_covered_units_or_warn(config, &project.rustc_version)
        .await
        .unwrap_or_default();
    analyze_workspace_prediction_from_units(project, inputs, &local_units).await
}

async fn analyze_workspace_prediction_from_units(
    project: &ProjectFacts,
    inputs: AnalysisInputs,
    local_units: &[(String, String, String)],
) -> stow_types::error::Result<WorkspacePrediction> {
    // Everything past the local listing is synchronous work over the
    // index slices, the unit graph and the lockfile — input that grows
    // with the project and the published index — so it runs on a
    // blocking thread, under the caller's span (stow#624).
    let project = project.clone();
    let local_units = local_units.to_vec();
    let span = tracing::Span::current();
    smol::unblock(move || span.in_scope(|| predict_from_inputs(&project, inputs, &local_units)))
        .await
}

/// stow#882: the inexact report's entries — the direct-dep entries
/// above every inexactly-served node. `inexact_keys` names the nodes
/// the analysis could only serve through a superset; the report is
/// the exact chain, each such node and everything above it — posted
/// as `entries` + the full expanded graph, which the edge re-derives
/// into the enqueue set and the scheduler merge dedups against
/// coverage.
fn inexact_report_entries(
    entries: &[resolve::DirectUnit],
    expanded: &[ResolvedDependencyGraphEntry],
    inexact_keys: &BTreeSet<resolve::UnitKey>,
) -> Vec<DependencyGraphEntry> {
    if inexact_keys.is_empty() {
        return Vec::new();
    }
    // Analysis has checked the direct features against this graph. Walk
    // reverse edges on the same package and side, including host twins.
    let direct = entries
        .iter()
        .map(|entry| ((&entry.crate_name, &entry.version, entry.host_side), entry))
        .collect::<BTreeMap<_, _>>();
    let mut parents = BTreeMap::new();
    for node in expanded {
        let parent = (&node.crate_name, &node.version, node.host_side);
        for dep in &node.dependencies {
            parents
                .entry((&dep.crate_name, &dep.version, dep.host_side))
                .or_insert_with(Vec::new)
                .push(parent);
        }
    }
    let mut frontier = inexact_keys
        .iter()
        .map(|(pkg, host)| (&pkg.crate_name, &pkg.version, *host))
        .collect::<Vec<_>>();
    let mut roots = Vec::new();
    let mut seen = BTreeSet::new();
    while let Some(key) = frontier.pop() {
        if !seen.insert(key) {
            continue;
        }
        if let Some(entry) = direct.get(&key) {
            roots.push(DependencyGraphEntry {
                crate_name: entry.crate_name.clone(),
                version: entry.version.clone(),
                features: entry.features.clone(),
            });
        }
        // A direct dependency can itself occur below another direct root.
        if let Some(dependents) = parents.get(&key) {
            frontier.extend(dependents);
        }
    }
    roots.sort();
    roots.dedup();
    roots
}

fn signed_local_tasks<'a>(
    slice: Option<&'a index::IndexSlice>,
    host_slice: Option<&'a index::IndexSlice>,
) -> BTreeSet<&'a str> {
    [slice, host_slice]
        .into_iter()
        .flatten()
        .flat_map(|slice| &slice.index.outputs.local_builds)
        .filter_map(|(id, proof)| proof.is_current().then_some(id.as_str()))
        .collect()
}

fn lockfile_serve_packages(
    project: &ProjectFacts,
    slice: Option<&index::IndexSlice>,
    host_slice: Option<&index::IndexSlice>,
    local_units: &[(String, String, String)],
) -> stow_types::error::Result<BTreeSet<(String, semver::Version)>> {
    // The lockfile's registry packages exist only to name this build's
    // units for the serve map, and a unit graph names them better — so
    // the file is read, ahead of the map build, only when there is no
    // graph and the map has units to name: the local listing's units
    // (stow#617) or a slice's index rows (stow#805). A build whose
    // lockfile cargo has not written yet, and one with nothing to
    // admit, never opens the file (stow#608).
    let slices_carry_rows = [slice, host_slice]
        .into_iter()
        .flatten()
        .any(|slice| !slice.index.rows.is_empty());
    if !local_units.is_empty() || slices_carry_rows {
        Ok(
            workspace_deps::lockfile_registry_packages(&project.workspace_root)?
                .unwrap_or_default(),
        )
    } else {
        Ok(BTreeSet::new())
    }
}

/// Host keys live on the builder's host. Target rows in that slice
/// belong to an unrelated native build, even for an identical package.
fn prediction_rows<'a>(
    project: &ProjectFacts,
    consumer: &'a [stow_types::index::ArtifactIndexRow],
    host: Option<&'a index::IndexSlice>,
) -> impl Iterator<Item = &'a stow_types::index::ArtifactIndexRow> {
    use stow_types::public_cache::UnitSide;
    let native = project.cache_host() == Some(project.target.as_str());
    let separate = project.separate_cache_host();
    let host = host
        .filter(|slice| Some(slice.index.header.target.as_str()) == separate)
        .and_then(|slice| slice.compatible_index(&project.rustc_full_version));
    consumer
        .iter()
        .filter(move |row| native || row.unit_shape.side == UnitSide::Target)
        .chain(
            host.into_iter()
                .flat_map(|slice| &slice.rows)
                .filter(|row| row.unit_shape.side == UnitSide::Host),
        )
}

/// [`analyze_workspace_prediction_from`]'s synchronous half: the lockfile
/// read, the serve map's set algebra, the dependency-graph resolve and
/// the bookkeeping over its answer.
fn predict_from_inputs(
    project: &ProjectFacts,
    inputs: AnalysisInputs,
    local_units: &[(String, String, String)],
) -> stow_types::error::Result<WorkspacePrediction> {
    let AnalysisInputs {
        slice,
        host_slice,
        expanded,
        slice_pending,
    } = inputs;
    let expanded_in = expanded
        .as_ref()
        .map_or(&[][..], |expanded| expanded.entries.as_slice());
    let lockfile_packages = if expanded.is_none() {
        lockfile_serve_packages(project, slice.as_ref(), host_slice.as_ref(), local_units)?
    } else {
        BTreeSet::new()
    };
    let local_programs = [&slice, &host_slice]
        .into_iter()
        .flatten()
        .flat_map(|slice| slice.index.local_programs.iter().cloned())
        .collect::<Vec<_>>();
    let (mut unit_nodes, outputs) = if let Some(graph) = &expanded {
        let (nodes, outputs) =
            graph.unit_node_plan(project.target_given.then_some(project.target.as_str()))?;
        (Some(nodes), outputs)
    } else {
        (None, workspace_deps::UnitOutputs::new())
    };
    let rows: &[stow_types::index::ArtifactIndexRow] = slice
        .as_ref()
        .map_or(&[], |slice| slice.index.rows.as_slice());
    let mut map = tracing::debug_span!("stow.precargo.serve_map_build").in_scope(|| {
        build_serve_map(
            project,
            rows,
            host_slice.as_ref(),
            expanded_in,
            unit_nodes.as_ref(),
            local_units,
            &lockfile_packages,
        )
    });
    map.pending = slice_pending;
    let Some(expanded) = &expanded else {
        // No expanded graph on disk — a cold cache cannot have one — so
        // the lite pass cannot rank semantic upgrades; it answers with
        // the serve map alone, which needs no expanded entries, and the
        // in-build enrichment resolves the full analysis (stow#347).
        return Ok(WorkspacePrediction::serve_map_only(map));
    };
    let servable_units = Some(map);
    // The requested entries are the unit graph's direct registry
    // dependencies: cargo's own recorded feature sets, and only the
    // deps this target actually compiles (stow#551).
    let dependencies = direct_unit_dependencies(&expanded.direct_dependencies);
    let entries = dependencies
        .iter()
        .cloned()
        .map(into_direct_unit)
        .collect::<stow_types::error::Result<Vec<_>>>()?;
    let non_additive = expanded.non_additive_features();
    let analysis = resolve::analyze_dependency_graph_with_non_additive(
        prediction_rows(project, rows, host_slice.as_ref()),
        &entries,
        expanded_in,
        &project.target,
        &project.rustc_version,
        resolve::host_glibc(),
        &local_programs,
        &non_additive,
        &signed_local_tasks(slice.as_ref(), host_slice.as_ref()),
        &resolve::Downloads::new(expanded_in, &outputs, &project.target, project.target_given),
    )?;
    if let Some(table) = &mut unit_nodes {
        table.apply_evidence(&analysis.local_units);
    }
    // stow#882: the inexact report carries the exact chain — each
    // node the analysis marked superset-served plus every direct-dep
    // entry above it (the edge re-derives the enqueue set; the
    // scheduler merge dedups the already-published interior).
    let inexact_entries = inexact_report_entries(&entries, expanded_in, &analysis.inexact_keys);
    let mut analysis_by_key = index_analysis_entries(analysis.entries)?;
    let (current_cached, missing_current, mut candidates) =
        apply_dependency_analyses(dependencies, &mut analysis_by_key)?;
    // Ranking walks the unit graph's own reverse edges — the
    // lockfile resolve that used to build this map is gone from the
    // analysis path (stow#551).
    let parents_by_package = workspace_deps::parents_by_package(&expanded.entries);
    rank_upgrade_candidates(&mut candidates, &parents_by_package);
    let (prefetch_artifacts, cache_policy_entries) =
        prediction_fetch_lists(project, analysis.prefetch_artifacts);
    let servable_units = servable_units.map(|mut map| {
        prefetch_servable_wildcards(&mut map, &prefetch_artifacts);
        map
    });
    Ok(WorkspacePrediction {
        current_cached,
        current_total: entries.len(),
        expanded_cached: analysis.expanded_cached,
        expanded_total: analysis.expanded_total,
        verified_units: analysis.verified_units,
        unit_nodes,
        candidates,
        missing_current,
        prefetch_artifacts,
        cache_policy_entries,
        inexact_entries,
        servable_units,
    })
}

/// The serve map the facades answer from: the `(crate, version)` pairs
/// this build could serve at all — the resolved units an index slice
/// covers plus the ones the local cache holds — per side of the unit
/// graph (stow#347). Entries whose version is `"*"` are wildcards: the
/// crate may serve under another version — semantic fallback candidates,
/// prefetch ledger entries, and name-scoped local hits — so the facade
/// still asks the plan path for them.
///
/// The pair set errs on covering: a unit the map wrongly includes costs a
/// plan round trip, while a unit it wrongly excludes compiles despite an
/// artifact being available.
///
/// The two halves admit against the build's units *as far as the map
/// can prove them*: the expanded graph's own per-side unit sets when a
/// graph is cached — index coverage claims a feature set and a side
/// only the graph proves — and `lockfile_packages` on both sides when
/// it is not (stow#617, stow#805). A lockfile cannot tell the sides
/// apart, and the pair set errs on covering: a unit wrongly included
/// costs a plan round trip, a unit wrongly excluded compiles despite an
/// artifact being available. The local half still asks for less than
/// the index half: the exact-key local lookup the plan path runs needs
/// neither a graph nor a slice, so a locally stored unit is admitted
/// whenever the build's units name it. Without the graph the side is
/// unknowable, and a wrong side costs the round trip the map already
/// tolerates; the unit's side itself still comes from its row's
/// platform. The caller reads the lockfile only when the map has units
/// to name (stow#608), and a lockfile cargo has not written yet reads
/// as an empty set — no fallback, no error — so the in-build enrichment
/// covers such a build as today.
struct ServeMapKnownUnits {
    consumer: BTreeSet<(String, String)>,
    host: BTreeSet<(String, String)>,
    consumer_local: BTreeSet<(String, String)>,
    host_local: BTreeSet<(String, String)>,
}

type UnitPairSet = BTreeSet<(String, String)>;

fn unit_node_local_known_pairs(
    table: &crate::unit_node::UnitNodeTable,
) -> (UnitPairSet, UnitPairSet) {
    let mut consumer = BTreeSet::new();
    let mut host = BTreeSet::new();
    for node in &table.nodes {
        let pair = (
            crate::canonical_crate_name(node.crate_name.as_str()),
            node.version.to_string(),
        );
        if node.host_side {
            host.insert(pair);
        } else {
            consumer.insert(pair);
        }
    }
    (consumer, host)
}

fn serve_map_known_units(
    expanded_entries: &[ResolvedDependencyGraphEntry],
    unit_nodes: Option<&crate::unit_node::UnitNodeTable>,
    lockfile_packages: &BTreeSet<(String, semver::Version)>,
) -> ServeMapKnownUnits {
    let unit_pairs = |host_side: bool| -> BTreeSet<(String, String)> {
        expanded_entries
            .iter()
            .filter(|entry| entry.host_side == host_side)
            .map(|entry| {
                (
                    crate::canonical_crate_name(entry.crate_name.as_str()),
                    entry.version.to_string(),
                )
            })
            .collect()
    };
    // The units this build compiles as far as the map can prove: the
    // expanded graph's own sets when one is cached, and the lockfile's
    // registry packages on both sides when it is not (stow#617).
    // For the local half (`local-crates-io`), unnamed-profile units (such
    // as `[profile.dev.package."*"] opt-level = 3`) are compiled locally
    // and cached locally even though they have no named-profile entry in
    // `expanded_entries`, so local coverage checks against `unit_nodes`
    // (named + unnamed) when available.
    let lockfile_units = canonical_lockfile_packages(lockfile_packages);
    let (consumer, host) = if expanded_entries.is_empty() && unit_nodes.is_none() {
        (lockfile_units.clone(), lockfile_units.clone())
    } else {
        (unit_pairs(false), unit_pairs(true))
    };
    let (consumer_local, host_local) = unit_nodes.map_or_else(
        || {
            if expanded_entries.is_empty() {
                (lockfile_units.clone(), lockfile_units)
            } else {
                (consumer.clone(), host.clone())
            }
        },
        unit_node_local_known_pairs,
    );
    ServeMapKnownUnits {
        consumer,
        host,
        consumer_local,
        host_local,
    }
}

/// Overlay `local_units` (both exact `(crate, version)` pairs and name
/// wildcards) onto a cached base [`WorkspacePrediction`]'s [`crate::facade::ServeMap`]
/// using `prediction.unit_nodes` so `prediction_cache` stays decoupled from
/// global local-cache state.
fn overlay_local_units_on_serve_map(
    prediction: &mut WorkspacePrediction,
    project: &ProjectFacts,
    local_units: &[(String, String, String)],
) {
    if local_units.is_empty() {
        return;
    }
    let (Some(map), Some(unit_nodes)) = (
        prediction.servable_units.as_mut(),
        prediction.unit_nodes.as_ref(),
    ) else {
        return;
    };
    let (consumer_local, host_local) = unit_node_local_known_pairs(unit_nodes);
    let mut target: BTreeSet<(String, String)> = map.target.iter().cloned().collect();
    let mut host: BTreeSet<(String, String)> = map.host.iter().cloned().collect();
    insert_local_units_into_serve_map_sets(
        &mut target,
        &mut host,
        project.target_given,
        &project.target,
        &project.host_target,
        local_units,
        &consumer_local,
        &host_local,
    );
    map.target = target.into_iter().collect();
    map.host = host.into_iter().collect();
}

#[allow(clippy::too_many_arguments)]
fn insert_local_units_into_serve_map_sets(
    target: &mut BTreeSet<(String, String)>,
    host: &mut BTreeSet<(String, String)>,
    consumer_spelled: bool,
    project_target: &str,
    host_target: &str,
    local_units: &[(String, String, String)],
    consumer_local: &BTreeSet<(String, String)>,
    host_local: &BTreeSet<(String, String)>,
) {
    let consumer_local_known_names: std::collections::HashSet<&str> = consumer_local
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    let host_local_known_names: std::collections::HashSet<&str> =
        host_local.iter().map(|(name, _)| name.as_str()).collect();
    for (crate_name, crate_version, unit_target) in local_units {
        let name = crate::canonical_crate_name(crate_name);
        let pair = (name.clone(), crate_version.clone());
        if unit_target == project_target {
            let dest = if consumer_spelled {
                &mut *target
            } else {
                &mut *host
            };
            if consumer_local.contains(&pair) {
                dest.insert(pair.clone());
            }
            if consumer_local_known_names.contains(name.as_str()) {
                dest.insert((name.clone(), "*".to_owned()));
            }
        }
        if unit_target == host_target {
            if host_local.contains(&pair) {
                host.insert(pair);
            }
            if host_local_known_names.contains(name.as_str()) {
                host.insert((name, "*".to_owned()));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_serve_map(
    project: &ProjectFacts,
    consumer_rows: &[stow_types::index::ArtifactIndexRow],
    host: Option<&index::IndexSlice>,
    expanded_entries: &[ResolvedDependencyGraphEntry],
    unit_nodes: Option<&crate::unit_node::UnitNodeTable>,
    local_units: &[(String, String, String)],
    lockfile_packages: &BTreeSet<(String, semver::Version)>,
) -> crate::facade::ServeMap {
    fn known_names(pairs: &BTreeSet<(String, String)>) -> std::collections::HashSet<&str> {
        pairs.iter().map(|(name, _)| name.as_str()).collect()
    }
    let host_glibc = resolve::host_glibc();
    let known = serve_map_known_units(expanded_entries, unit_nodes, lockfile_packages);
    let consumer_known_names = known_names(&known.consumer);
    let host_known_names = known_names(&known.host);
    // The set a facade consults is keyed on whether ITS invocation spells
    // `--target`, and cargo spells it for consumer units only when the
    // user asked. On a `--target` build the split is the unit graph's two
    // sides; on a native build every unit arrives unspelled, so the whole
    // servable graph sits on the host side — the consumer slice and the
    // host slice are the same rows there.
    let consumer_spelled = project.target_given;
    // Unspelled units look up the slice for the build's own host triple:
    // the consumer slice on a native build, the fetched host slice on a
    // `--target` build — and none when no host slice was fetched.
    let host_target = project.cache_host();
    let host_shares_consumer = host_target == Some(project.target.as_str());
    let (consumer_index_pairs, consumer_index_names_owned) =
        scan_known_index_rows(consumer_rows, &consumer_known_names, host_glibc);
    let (host_index_pairs, host_index_names_owned) = if host_shares_consumer {
        if host_known_names == consumer_known_names {
            (
                consumer_index_pairs.clone(),
                consumer_index_names_owned.clone(),
            )
        } else {
            scan_known_index_rows(consumer_rows, &host_known_names, host_glibc)
        }
    } else if let Some(host_slice) = host {
        scan_known_index_rows(&host_slice.index.rows, &host_known_names, host_glibc)
    } else {
        (BTreeSet::new(), BTreeSet::new())
    };
    let consumer_index_names: BTreeSet<&String> = consumer_index_names_owned.iter().collect();
    let host_index_names: BTreeSet<&String> = host_index_names_owned.iter().collect();
    let consumer_servable: BTreeSet<(String, String)> = known
        .consumer
        .intersection(&consumer_index_pairs)
        .cloned()
        .collect();
    let host_servable: BTreeSet<(String, String)> = known
        .host
        .intersection(&host_index_pairs)
        .cloned()
        .collect();
    let (mut target, mut host) = if consumer_spelled {
        (consumer_servable, host_servable)
    } else {
        (
            BTreeSet::new(),
            consumer_servable.union(&host_servable).cloned().collect(),
        )
    };
    serve_map_index_wildcards(
        &mut target,
        &mut host,
        consumer_spelled,
        expanded_entries,
        &consumer_index_names,
        &host_index_names,
    );
    insert_local_units_into_serve_map_sets(
        &mut target,
        &mut host,
        consumer_spelled,
        &project.target,
        &project.host_target,
        local_units,
        &known.consumer_local,
        &known.host_local,
    );
    crate::facade::ServeMap {
        target: target.into_iter().collect(),
        host: host.into_iter().collect(),
        pending: false,
    }
}

fn scan_known_index_rows(
    rows: &[stow_types::index::ArtifactIndexRow],
    known_names: &std::collections::HashSet<&str>,
    host_glibc: Option<stow_types::glibc::GlibcVersion>,
) -> (BTreeSet<(String, String)>, BTreeSet<String>) {
    let mut pairs = BTreeSet::new();
    let mut names = BTreeSet::new();
    if known_names.is_empty() {
        return (pairs, names);
    }
    for row in rows {
        if !resolve::row_servable_on_host(row, host_glibc) {
            continue;
        }
        let canonical = crate::canonical_crate_name(row.crate_name.as_str());
        if !known_names.contains(canonical.as_str()) {
            continue;
        }
        let version = row.version.to_string();
        names.insert(canonical.clone());
        pairs.insert((canonical, version));
    }
    (pairs, names)
}

/// The lockfile's registry packages as the serve map's canonical
/// `(name, version)` pairs — the local half's unit set when no
/// expanded graph is cached (stow#617).
fn canonical_lockfile_packages(
    lockfile_packages: &BTreeSet<(String, semver::Version)>,
) -> BTreeSet<(String, String)> {
    lockfile_packages
        .iter()
        .map(|(name, version)| {
            (
                crate::canonical_crate_name(name.as_str()),
                version.to_string(),
            )
        })
        .collect()
}

/// The index wildcard half of the serve map: a `("name", "*")` entry says
/// this crate may serve under another semver-compatible version, so the
/// facade still asks the plan path.
fn serve_map_index_wildcards(
    target: &mut BTreeSet<(String, String)>,
    host: &mut BTreeSet<(String, String)>,
    consumer_spelled: bool,
    expanded_entries: &[ResolvedDependencyGraphEntry],
    consumer_index_names: &BTreeSet<&String>,
    host_index_names: &BTreeSet<&String>,
) {
    // The side a unit's invocation arrives on: spelled `--target` units
    // read `target`, every unspelled unit reads `host` — which is all of
    // them on a native build.
    let mut wildcard = |host_side: bool, name: String| {
        if host_side || !consumer_spelled {
            host.insert((name, "*".to_owned()));
        } else {
            target.insert((name, "*".to_owned()));
        }
    };
    // A non-empty expanded graph is what `semantic_fallback_enabled`
    // means downstream: a unit the index covers under another compatible
    // version may still serve, so its name wildcards its side.
    let semantic_fallback = !expanded_entries.is_empty();
    for entry in expanded_entries {
        let name = crate::canonical_crate_name(entry.crate_name.as_str());
        let index_names = if entry.host_side {
            host_index_names
        } else {
            consumer_index_names
        };
        if semantic_fallback && index_names.contains(&name) {
            wildcard(entry.host_side, name);
        }
    }
}

/// The prefetch ledger's crate names as serve-map wildcards on both
/// invocation spellings: a prefetched unit serves by content key, which
/// no facade-side version can reproduce, and the wrong side costs only
/// a plan round trip.
fn prefetch_servable_wildcards(
    servable_units: &mut crate::facade::ServeMap,
    prefetch_artifacts: &[PrefetchArtifact],
) {
    if prefetch_artifacts.is_empty() {
        return;
    }
    for artifact in prefetch_artifacts {
        let name = crate::canonical_crate_name(&artifact.crate_name);
        servable_units.target.push((name.clone(), "*".to_owned()));
        servable_units.host.push((name, "*".to_owned()));
    }
    servable_units.target.sort();
    servable_units.target.dedup();
    servable_units.host.sort();
    servable_units.host.dedup();
}

/// Fetch the index slices a consumer's lookups read: the project's own
/// target slice plus — when the consumer's family host differs — the
/// host slice the wrapper resolves host units from (a host unit's
/// `env.target` is the host triple, so its lookup reads
/// `cached_slice(host_triple)`; without the fetch every host dep
/// compiles locally even when published). The two fetches run
/// concurrently. The target slice's failure propagates; a host slice
/// that cannot be fetched warns and the build degrades to local
/// compiles the miss lane reports (stow#367).
async fn ensure_consumer_slices(
    config: &StowConfig,
    project: &ProjectFacts,
    slices: &index::SliceFetches,
) -> Result<(index::IndexSlice, Option<index::IndexSlice>), index::SliceFetchError> {
    let host_target = project.separate_cache_host();
    let host_fetch = async {
        match host_target {
            Some(target) => slices
                .ensure(config, target, &project.rustc_version)
                .await
                .map(Some),
            None => Ok(None),
        }
    };
    let (slice, host) = tokio::join!(
        slices.ensure(config, &project.target, &project.rustc_version),
        host_fetch,
    );
    let host_slice = match host {
        Ok(host_slice) => host_slice.filter(|slice| {
            crate::index_slice_matches_toolchain(&slice.index.header, &project.rustc_full_version)
        }),
        Err(error) => {
            tracing::warn!(
                error = %error,
                "could not fetch the host-side index slice; host deps will compile locally"
            );
            None
        }
    };
    let slice = slice?.consumer_view(&project.rustc_full_version);
    Ok((slice, host_slice))
}

/// The filesystem half of [`ensure_consumer_slices`]: the verified cached
/// slices only, never the network. The paths that must not stand between
/// the driver and cargo — the resolver attempt and the lite prediction —
/// read these and treat absence as "nothing proven servable yet" rather
/// than paying the pull and the signature verification for rows the
/// in-build enrichment fetches anyway (stow#347).
async fn cached_consumer_slices(
    config: &StowConfig,
    project: &ProjectFacts,
    slices: &index::SliceFetches,
) -> stow_types::error::Result<(Option<index::IndexSlice>, Option<index::IndexSlice>, bool)> {
    let host_target = project.separate_cache_host();
    let host_fetch = async {
        match host_target {
            Some(target) => slices.cached(config, target, &project.rustc_version).await,
            None => Ok(None),
        }
    };
    let (slice, host) = tokio::join!(
        slices.cached(config, &project.target, &project.rustc_version),
        host_fetch,
    );
    let host_slice = match host {
        Ok(host_slice) => host_slice.filter(|slice| {
            crate::index_slice_matches_toolchain(&slice.index.header, &project.rustc_full_version)
        }),
        Err(error) => {
            tracing::warn!(
                error = %error,
                "could not read the cached host-side index slice; host deps will compile locally"
            );
            None
        }
    };
    let slice = slice?.filter(|slice| {
        crate::index_slice_matches_toolchain(&slice.index.header, &project.rustc_full_version)
    });
    // "Pending" is a fetch fact, not an absence fact: the enrichment's
    // `ensure_slice` consults the registry whenever the pointer is
    // missing, stale past `index_refresh_interval`, or the interval is
    // 0 — the same rule `fetch_slice` itself applies (stow#788). A
    // stale-but-readable generation is provisional too: the map the
    // lite pass writes from it stays provisional until the fetched
    // answer replaces it.
    let pending = index::slice_fetch_pending(config, &project.target, &project.rustc_version)
        .await?
        || match host_target {
            Some(target) => {
                index::slice_fetch_pending(config, target, &project.rustc_version).await?
            }
            _ => false,
        };
    Ok((slice, host_slice, pending))
}

async fn observed_externs(
    config: &StowConfig,
    consumer_target: &str,
    rustc_version: &str,
    build_host: &str,
    observations: &[crate::artifact_cache::ObservedUnit],
) -> stow_types::error::Result<BTreeMap<String, crate::artifact_cache::ObservedDepIdentity>> {
    let extern_metadatas = observations
        .iter()
        .flat_map(|observation| {
            observation
                .externs
                .iter()
                .map(|extern_dep| extern_dep.c_metadata.clone())
        })
        .collect::<BTreeSet<_>>();
    let mut dep_identities = crate::artifact_cache::load_artifact_dep_identities(
        config,
        rustc_version,
        &extern_metadatas,
    )
    .await?;
    // A dep node's side comes from the dep's own published shape when
    // the index carries one — stamped off the consumer and host slices
    // (the dep's recorded target keys into one of them). One physical
    // unit may publish rows on both sides — a crate a consumer links
    // and a build script links share their bytes — and such a dep's
    // edge has to fall back to the invocation's own semantics, so only
    // rows that agree on a single side pin it.
    let mut published_shapes: BTreeMap<String, (UnitShape, bool)> = BTreeMap::new();
    for slice_target in BTreeSet::from([consumer_target, build_host]) {
        if let Some(slice) = index::cached_slice(config, slice_target, rustc_version).await? {
            for row in &slice.index.rows {
                if !dep_identities.contains_key(row.c_metadata.as_str()) {
                    continue;
                }
                published_shapes
                    .entry(row.c_metadata.as_str().to_owned())
                    .and_modify(|(shape, consistent)| {
                        if shape.side != row.unit_shape.side {
                            *consistent = false;
                        }
                    })
                    .or_insert((row.unit_shape, true));
            }
        }
    }
    let published_shapes: BTreeMap<String, UnitShape> = published_shapes
        .into_iter()
        .filter_map(|(c_metadata, (shape, consistent))| consistent.then_some((c_metadata, shape)))
        .collect();
    for (c_metadata, dep) in &mut dep_identities {
        dep.unit_shape = published_shapes.get(c_metadata).copied();
    }
    Ok(dep_identities)
}

/// Admit observed misses against the runner's unit graph. Only a build
/// sharing its host can supply the direct edges through local externs.
/// The journal retains failed admissions for a fresh challenge (#929).
pub async fn admit_observed_misses(
    config: &StowConfig,
    consumer_target: &str,
    rustc_version: &str,
    build_host: &str,
    consumer_spelled_target: bool,
    observations: &[crate::artifact_cache::ObservedUnit],
    expanded: &ExpandedDependencyGraph,
) -> stow_types::error::Result<()> {
    if observations.is_empty() {
        return Ok(());
    }
    if !stow_types::identity::is_stable_rustc_version(rustc_version) {
        tracing::info!(
            rustc_version = %rustc_version,
            "rustc version is not a stable release; not minting misses"
        );
        return Ok(());
    }
    let Some(family) = stow_types::api::runner_family(consumer_target) else {
        tracing::info!(
            target = %consumer_target,
            "consumer target is not a CI target; not minting misses"
        );
        return Ok(());
    };
    // A `--target` anywhere in the observations proves the consumer
    // spelled one, whatever the journal's flag says.
    let consumer_spelled_target = consumer_spelled_target
        || observations
            .iter()
            .any(|observation| observation.explicit_target.is_some());
    let task_units = expanded.task_units(
        consumer_spelled_target.then_some(consumer_target),
        family.host_triple(),
    )?;
    let resolved = stow_types::unit_graph::resolved_task_graph(
        &task_units,
        &stow_types::identity::WireRustcVersion::parse(rustc_version)
            .wrap_err("parse rustc_version")?,
    )?;
    let node_profiles =
        expanded.node_profiles(consumer_spelled_target.then_some(consumer_target))?;
    let graph = if family.host_triple() == build_host {
        let dep_identities = observed_externs(
            config,
            consumer_target,
            rustc_version,
            build_host,
            observations,
        )
        .await?;
        workspace_deps::observed_miss_graph(
            observations,
            &dep_identities,
            consumer_spelled_target,
            &resolved,
            &node_profiles,
        )?
    } else {
        // Local externs already reflect the consumer host's cfg. Only the
        // runner's resolution knows the dependencies of its host units.
        workspace_deps::observed_miss_graph(
            observations,
            &resolved,
            consumer_spelled_target,
            &resolved,
            &node_profiles,
        )?
    };
    if graph.roots.is_empty() {
        return Ok(());
    }
    let minted = query_admissions(
        config,
        consumer_target,
        rustc_version,
        stow_types::api::CliAdmissionSource::CacheMiss,
        &graph.roots,
        &graph.expanded,
    )
    .await?;
    redeem_minted(config, minted).await
}

/// Redeem every admission `/api/v1/admissions` minted, failing when any
/// was not redeemed — refused over the difficulty cap, unsolved before
/// the attempt budget ran out, cancelled, or whose enqueue post failed
/// or was not answered with a success status. The caller's journal
/// keeps the entries behind them (stow#929).
async fn redeem_minted(
    config: &StowConfig,
    minted: Vec<EnqueueAdmission>,
) -> stow_types::error::Result<()> {
    let mut admissions = crate::admission::AdmissionCollector::default();
    admissions.record(config, minted);
    let unredeemed = admissions.drain(config).await;
    if !unredeemed.is_empty() {
        return Err(stow_types::stow_error!(
            "{} enqueue admission(s) were not redeemed: {}",
            unredeemed.len(),
            unredeemed.join(", ")
        ));
    }
    Ok(())
}

/// Post an inexact superset-hit report (stow#882): the direct-dep
/// entries above the nodes the analysis could only serve through a
/// superset, plus the build's expanded graph — minted through the same
/// `/api/v1/admissions` proof-of-work a miss takes, carrying the
/// `InexactHit` source the scheduler queues at very low priority.
/// Called from the detached miss drain — the caller keeps its journal
/// line on failure, including an admission the drain could not redeem,
/// so a later drain retries it (stow#929).
pub async fn admit_inexact_report(
    config: &StowConfig,
    consumer_target: &str,
    rustc_version: &str,
    entries: &[DependencyGraphEntry],
    expanded: &ExpandedDependencyGraph,
) -> stow_types::error::Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    if !stow_types::identity::is_stable_rustc_version(rustc_version) {
        tracing::info!(
            rustc_version = %rustc_version,
            "rustc version is not a stable release; not posting the inexact report"
        );
        return Ok(());
    }
    let Some(_family) = stow_types::api::runner_family(consumer_target) else {
        tracing::info!(
            target = %consumer_target,
            "consumer target is not a CI target; not posting the inexact report"
        );
        return Ok(());
    };
    let minted = query_admissions(
        config,
        consumer_target,
        rustc_version,
        stow_types::api::CliAdmissionSource::InexactHit,
        entries,
        &expanded.entries,
    )
    .await?;
    redeem_minted(config, minted).await
}

/// Post the graph to `/api/v1/admissions` and return the enqueue
/// admissions the edge mints for its misses. This is the only call that
/// ships the dependency graph off the machine — the catalog lookup itself
/// is local.
async fn query_admissions(
    config: &StowConfig,
    target: &str,
    rustc_version: &str,
    source: stow_types::api::CliAdmissionSource,
    entries: &[DependencyGraphEntry],
    expanded_entries: &[ResolvedDependencyGraphEntry],
) -> stow_types::error::Result<Vec<EnqueueAdmission>> {
    let url = format!(
        "{}/api/v1/admissions",
        config.edge_url.trim_end_matches('/')
    );
    let request = AdmissionRequest {
        target: stow_types::identity::TargetTriple::parse(target).wrap_err("encode target")?,
        rustc_version: stow_types::identity::WireRustcVersion::parse(rustc_version)
            .wrap_err("encode rustc_version")?,
        source,
        entries: entries.to_vec(),
        expanded_entries: expanded_entries.to_vec(),
    };
    let mut client = crate::edge_client::client(config)?;
    let response = client
        .post(&url)?
        .json_body(&request)?
        .await
        .map_err(|error| stow_types::stow_error!("query admissions {url}: {error}"))?;
    response
        .into_json::<Vec<EnqueueAdmission>>()
        .await
        .map_err(|error| stow_types::stow_error!("parse admissions {url} response: {error}"))
}

/// The expanded (transitive) dependency graph for this invocation: the
/// on-disk cache entry when `use_graph_cache` is true and present, a live
/// `cargo --unit-graph` query on miss or load error (with the result written
/// back under the post-resolution lockfile key).
async fn expanded_graph(
    config: &StowConfig,
    project: &ProjectFacts,
    env: &SessionEnv,
    manifest_path: &Path,
    resolution_done: Option<&crate::ResolutionDone>,
    use_graph_cache: bool,
) -> stow_types::error::Result<ExpandedDependencyGraph> {
    if use_graph_cache {
        let expanded_cache_key = expanded_graph_cache_key(project, env).await?;
        match crate::lockfile_graph_cache::load(config, &expanded_cache_key).await {
            Ok(Some(graph)) => {
                tracing::debug!(
                    cache_key = %expanded_cache_key,
                    entries = graph.entries.len(),
                    "lockfile_graph_cache hit"
                );
                return Ok(graph);
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, "lockfile_graph_cache load failed; falling back to live resolve");
            }
        }
    }
    // Host-side units mint at the runner family's host triple — the
    // same platform the host slice and the scheduler key on (stow#588).
    let host_triple = stow_types::api::runner_family(&project.target)
        .map_or(project.target.as_str(), |family| family.host_triple());
    let graph = resolve_after_cargo_resolution(
        resolution_done,
        workspace_deps::resolve_graph(
            manifest_path,
            &project.action,
            &project.cargo_args,
            project.target_given.then_some(project.target.as_str()),
            &project.current_dir,
            host_triple,
            &stow_types::identity::WireRustcVersion::parse(project.rustc_version.as_str())
                .wrap_err("parse rustc_version")?,
            env,
            workspace_deps::FeatureMatching::Additive,
        ),
    )
    .await?;
    // Recompute the cache key after `cargo --unit-graph` so any lockfile
    // creation or augmentation Cargo performed in place is hashed into the
    // stored key rather than poisoning the pre-augmentation key.
    match expanded_graph_cache_key(project, env).await {
        Ok(store_key) => {
            if let Err(error) = crate::lockfile_graph_cache::store(config, &store_key, &graph).await
            {
                tracing::warn!(%error, "lockfile_graph_cache store failed; continuing");
            }
        }
        Err(error) => {
            tracing::warn!(%error, "recompute lockfile_graph_cache key failed; continuing");
        }
    }
    Ok(graph)
}

/// `resolve` runs only once cargo's own resolution is over. A missed
/// `lockfile_graph_cache` has the in-build enrichment spawning a
/// second cargo at the moment the build's starts, and whichever takes
/// the package-cache lock first makes the other's resolve wait —
/// printed on the user's build as `Blocking waiting for file lock on
/// package cache` (stow#608). `None` — a caller with no concurrent
/// cargo — resolves at once.
async fn resolve_after_cargo_resolution<T, F>(
    resolution_done: Option<&crate::ResolutionDone>,
    resolve: F,
) -> stow_types::error::Result<T>
where
    F: std::future::Future<Output = stow_types::error::Result<T>>,
{
    if let Some(done) = resolution_done {
        done.wait().await;
    }
    resolve.await
}

/// The filesystem half of [`expanded_graph`]: the persisted graph cache
/// only. `Ok(None)` means no usable snapshot is on disk — a path that
/// must not block cargo's start does not pay the `--unit-graph` re-run
/// to refill it; the in-build enrichment resolves it live instead
/// (stow#347).
async fn expanded_graph_cached(
    config: &StowConfig,
    project: &ProjectFacts,
    env: &SessionEnv,
) -> stow_types::error::Result<Option<ExpandedDependencyGraph>> {
    let expanded_cache_key = expanded_graph_cache_key(project, env).await?;
    match crate::lockfile_graph_cache::load(config, &expanded_cache_key).await {
        Ok(graph) => Ok(graph),
        Err(error) => {
            tracing::warn!(%error, "lockfile_graph_cache load failed; treating as no cached graph");
            Ok(None)
        }
    }
}

/// [`crate::lockfile_graph_cache::cache_key`] on a blocking thread: the
/// key reads and hashes the lockfile, whose size is the project's
/// package count (stow#624).
async fn expanded_graph_cache_key(
    project: &ProjectFacts,
    env: &SessionEnv,
) -> stow_types::error::Result<String> {
    let project = project.clone();
    let env = env.clone();
    smol::unblock(move || crate::lockfile_graph_cache::cache_key(&project, &env)).await
}

/// Depth assigned to direct workspace registry dependencies in
/// [`direct_unit_dependencies`] (workspace root is depth 0, direct deps are
/// depth 1, transitive deps are depth > 1).
const DIRECT_DEPENDENCY_DEPTH: usize = 1;

/// The unit graph's direct registry dependencies as depth-1
/// `ResolvedDependency` rows — cargo's own recorded feature sets and
/// only the deps the wrapped target compiles (stow#551).
fn direct_unit_dependencies(
    direct: &[workspace_deps::SelectedRegistryDependency],
) -> Vec<ResolvedDependency> {
    // Different workspace members may name the same compile. The same
    // features on opposite sides still have independent profiles and edges.
    let mut seen = BTreeSet::new();
    direct
        .iter()
        .filter(|dependency| {
            seen.insert((
                dependency.crate_name.clone(),
                dependency.version.clone(),
                dependency.features.clone(),
                dependency.host_side,
            ))
        })
        .map(|dependency| ResolvedDependency {
            host_side: dependency.host_side,
            package_key: PackageKey {
                crate_name: dependency.crate_name.clone(),
                version: dependency.version.clone(),
                source: Some(workspace_deps::CRATES_IO_SOURCE.to_owned()),
            },
            crate_name: dependency.crate_name.clone(),
            version: dependency.version.clone(),
            features: dependency.features.clone(),
            depth: DIRECT_DEPENDENCY_DEPTH,
        })
        .collect()
}

/// Per-dependency analysis rows keyed by (crate name, version, features, side).
type AnalysisByKey = BTreeMap<
    (
        stow_types::identity::CrateName,
        semver::Version,
        Vec<String>,
        bool,
    ),
    resolve::AnalysisEntry,
>;

/// Per-dependency analysis rows indexed by (crate name, version, features, side).
/// A duplicate key means the resolver emitted two rows for one request
/// entry — a bug — so this fails.
fn index_analysis_entries(
    entries: Vec<resolve::AnalysisEntry>,
) -> stow_types::error::Result<AnalysisByKey> {
    let mut analysis_by_key = AnalysisByKey::new();
    for entry in entries {
        validate_analysis_entry(&entry)?;
        let key = (
            entry.dependency.crate_name.clone(),
            entry.dependency.version.clone(),
            entry.dependency.features.clone(),
            entry.dependency.host_side,
        );
        if analysis_by_key.insert(key.clone(), entry).is_some() {
            return Err(stow_types::stow_error!(
                "resolver produced duplicate dependency analysis for {} {}",
                key.0,
                key.1
            ));
        }
    }
    Ok(analysis_by_key)
}

/// Match each requested dependency to its analysis row: count current-cache
/// coverage, collect upgrade candidates, and gather the deps with no cached
/// artifact sorted for display. The resolver emits exactly one row per
/// requested entry, so an omitted or extra row is a bug, and this fails.
fn apply_dependency_analyses(
    dependencies: Vec<ResolvedDependency>,
    analysis_by_key: &mut AnalysisByKey,
) -> stow_types::error::Result<(usize, Vec<ResolvedDependency>, Vec<CompatibleUpgrade>)> {
    let mut current_cached = 0usize;
    let mut missing_current = Vec::new();
    let mut candidates = Vec::new();
    for dependency in dependencies {
        let key_crate_name = stow_types::identity::CrateName::parse(dependency.crate_name.as_str())
            .map_err(|error| {
                stow_types::stow_error!(
                    "invalid analysis dependency crate_name `{}`: {error}",
                    dependency.crate_name
                )
            })?;
        let key = (
            key_crate_name,
            dependency.version.clone(),
            dependency.features.clone(),
            dependency.host_side,
        );
        let entry = analysis_by_key.remove(&key).ok_or_else(|| {
            stow_types::stow_error!(
                "resolver produced no dependency analysis for {} {}",
                dependency.crate_name,
                dependency.version
            )
        })?;
        if entry.current_artifact_count > 0 {
            current_cached = current_cached.saturating_add(1);
        } else {
            missing_current.push(dependency.clone());
        }
        if let Some(recommended) = entry.recommended {
            candidates.push(CompatibleUpgrade {
                package_key: dependency.package_key.clone(),
                crate_name: dependency.crate_name.clone(),
                from_version: dependency.version.clone(),
                to_version: recommended.version,
                depth: dependency.depth,
                current_artifact_count: entry.current_artifact_count,
                upgraded_artifact_count: recommended.artifact_count,
                is_root_candidate: false,
            });
        }
    }

    if !analysis_by_key.is_empty() {
        return Err(stow_types::stow_error!(
            "resolver produced {} unexpected dependency analyses",
            analysis_by_key.len()
        ));
    }

    missing_current.sort_by(|left, right| {
        left.crate_name
            .cmp(&right.crate_name)
            .then(left.version.cmp(&right.version))
            .then(left.features.cmp(&right.features))
    });
    Ok((current_cached, missing_current, candidates))
}

/// Rank upgrade candidates by artifact gain (then version, then name),
/// dedup identical rows, and flag root-eligible ones.
fn rank_upgrade_candidates(
    candidates: &mut Vec<CompatibleUpgrade>,
    parents_by_package: &BTreeMap<PackageKey, Vec<PackageKey>>,
) {
    candidates.sort_by(|left, right| {
        right
            .upgraded_artifact_count
            .cmp(&left.upgraded_artifact_count)
            .then(right.to_version.cmp(&left.to_version))
            .then(left.crate_name.cmp(&right.crate_name))
    });
    let mut seen_candidates = BTreeSet::<(String, semver::Version, semver::Version)>::new();
    candidates.retain(|candidate| {
        seen_candidates.insert((
            candidate.crate_name.clone(),
            candidate.from_version.clone(),
            candidate.to_version.clone(),
        ))
    });
    mark_root_candidates(candidates, parents_by_package);
}

/// The prefetch-artifact and cache-policy lists the prediction carries,
/// preserving the resolver's dependency order for downloads.
fn prediction_fetch_lists(
    project: &ProjectFacts,
    prefetch_artifacts: Vec<resolve::PrefetchArtifactRow>,
) -> (Vec<PrefetchArtifact>, Vec<CachePolicyEntry>) {
    let artifacts = prefetch_artifacts
        .iter()
        .map(|artifact| PrefetchArtifact {
            crate_name: artifact.crate_name.as_str().to_owned(),
            c_metadata: artifact.c_metadata.as_str().to_owned(),
            bundle_digest: artifact.bundle_digest.clone(),
            target: match artifact.side {
                stow_types::public_cache::UnitSide::Target => project.target.clone(),
                stow_types::public_cache::UnitSide::Host => project.host_target.clone(),
            },
            rustc_version: project.rustc_version.clone(),
            depth: artifact.depth,
            superset: artifact.superset,
        })
        .collect::<Vec<_>>();
    let mut cache_policy_entries = prefetch_artifacts
        .into_iter()
        .map(|artifact| CachePolicyEntry {
            // The lookup policy is scoped to the project even for an
            // unspelled host invocation. Downloads use the owning slice.
            target: project.target.clone(),
            crate_name: artifact.crate_name.into_inner(),
        })
        .collect::<Vec<_>>();
    cache_policy_entries.sort_by(|left, right| {
        left.target
            .cmp(&right.target)
            .then(left.crate_name.cmp(&right.crate_name))
    });
    cache_policy_entries
        .dedup_by(|left, right| left.target == right.target && left.crate_name == right.crate_name);
    (artifacts, cache_policy_entries)
}

const PINNED_RESOLVER_STAMP_VERSION: u32 = 9;
const MAX_PINNED_STAMPS_PER_WORKSPACE: usize = 16;

/// Number of closure-verified, host-servable units proven by `analysis`.
const fn verified_covered_units(analysis: &WorkspacePrediction) -> usize {
    analysis.verified_units
}

/// Whether a workspace's existing `Cargo.lock` already has every dependency
/// unit closure-verified and covered by the cache, leaving nothing for
/// lockfile synthesis to improve.
const fn workspace_already_fully_covered(analysis: &WorkspacePrediction) -> bool {
    analysis.expanded_total > 0
        && analysis.expanded_cached >= analysis.expanded_total
        && verified_covered_units(analysis) >= analysis.expanded_total
}

/// Whether a mirror workspace strictly improves closure-verified cache
/// coverage compared to the workspace's own `Cargo.lock` (stow#1760).
///
/// Compare requested units in the host-servable closure. The full catalog
/// includes local programs and glibc exclusions. The download list also
/// includes extra output shapes and artifacts outside the request.
const fn pinned_mirror_improves_coverage(
    original: &WorkspacePrediction,
    mirror: &WorkspacePrediction,
) -> bool {
    let original_verified = verified_covered_units(original);
    let mirror_verified = verified_covered_units(mirror);
    if mirror_verified == 0 || mirror_verified < original_verified {
        return false;
    }
    mirror.expanded_total - mirror_verified < original.expanded_total - original_verified
}

/// Whether a post-upgrade mirror analysis strictly improves verified coverage
/// over the original workspace analysis; a missing/failed mirror analysis is
/// always rejected so the build falls back to the original workspace.
const fn mirrored_upgrade_improves_coverage(
    original: Option<&WorkspacePrediction>,
    mirror: Option<&WorkspacePrediction>,
) -> bool {
    let Some(mirror) = mirror else {
        return false;
    };
    match original {
        Some(original) => pinned_mirror_improves_coverage(original, mirror),
        None => verified_covered_units(mirror) > 0,
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PinnedResolverStamp {
    version: u32,
    input_digest: String,
    outcome: CachedResolverOutcome,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
enum CachedResolverOutcome {
    Rejected,
    Accepted {
        lockfile_toml: String,
        seed: crate::daemon::session::Seed,
        covered_units: usize,
    },
}

struct AcceptedPinnedMirror {
    pinned: PinnedMirror,
    lockfile_toml: String,
    mirror_analysis: WorkspacePrediction,
}

enum ResolverDecision {
    /// Could not evaluate the workspace (e.g. broken manifest or missing slice);
    /// fall back without caching a persistent rejection stamp.
    Skip,
    /// Evaluated against the current slice and manifests: no lockfile takeover
    /// improves on the workspace's own lockfile. Safe to stamp as rejected.
    Reject,
    /// Validated mirror lockfile that strictly reduces uncovered units (or covers
    /// a lockfile-less workspace).
    Accept(Box<AcceptedPinnedMirror>),
}

async fn try_stow_resolver(
    config: &StowConfig,
    project: &ProjectContext,
    invocation: &CargoInvocation,
    slices: &index::SliceFetches,
) -> stow_types::error::Result<Option<ExitStatus>> {
    // Read only `current.json` (~120 B) first: when no cached slice exists,
    // or when a persisted stamp already settled this exact `(manifests,
    // invocation, slice digest)` tuple, the short-lived CLI driver never
    // decompresses the multi-hundred-MiB index slice or spawns pre-Cargo
    // validation subprocesses (stow#1631).
    let (consumer_digest, host_digest) =
        consumer_slice_pointer_digests(config, &project.facts).await?;
    if consumer_digest.is_none() && host_digest.is_none() {
        tracing::info!("no cached index slice pointer; nothing for the resolver to pin to");
        return Ok(None);
    }

    let (mirror_base, input_digest) = resolver_cache_slot(
        config,
        &project.facts,
        invocation,
        consumer_digest.as_deref(),
        host_digest.as_deref(),
    )
    .await?;
    let mirror_dir = mirror_base.join("mirror");
    let stamp_path = mirror_base
        .join("stamps")
        .join(format!("{input_digest}.json"));

    if let Some(stamp) = read_pinned_resolver_stamp(&stamp_path, &input_digest).await {
        return match stamp.outcome {
            CachedResolverOutcome::Rejected => Ok(None),
            CachedResolverOutcome::Accepted {
                lockfile_toml,
                seed,
                covered_units,
            } => {
                let pinned =
                    reuse_pinned_mirror(&project.facts, invocation, &mirror_dir, &lockfile_toml)
                        .await?;
                let public_cache_mode =
                    PublicCacheMode::for_build(&project.facts.rustc_version, config.cache);
                run_pinned_mirror_seed_build(
                    config,
                    project,
                    invocation,
                    &pinned,
                    &public_cache_mode,
                    &seed,
                    covered_units,
                )
                .await
                .map(Some)
            }
        };
    }

    match evaluate_pinned_mirror(config, project, invocation, &mirror_dir, slices).await? {
        ResolverDecision::Skip => Ok(None),
        ResolverDecision::Reject => {
            write_pinned_resolver_stamp(
                &stamp_path,
                &input_digest,
                CachedResolverOutcome::Rejected,
            )
            .await;
            Ok(None)
        }
        ResolverDecision::Accept(accepted) => {
            let AcceptedPinnedMirror {
                pinned,
                lockfile_toml,
                mirror_analysis,
            } = *accepted;
            let public_cache_mode =
                PublicCacheMode::for_build(&project.facts.rustc_version, config.cache);
            let (seed, covered_units) = seed_from_mirror_analysis(mirror_analysis);
            write_pinned_resolver_stamp(
                &stamp_path,
                &input_digest,
                CachedResolverOutcome::Accepted {
                    lockfile_toml,
                    seed: seed.clone(),
                    covered_units,
                },
            )
            .await;
            run_pinned_mirror_seed_build(
                config,
                project,
                invocation,
                &pinned,
                &public_cache_mode,
                &seed,
                covered_units,
            )
            .await
            .map(Some)
        }
    }
}

async fn evaluate_pinned_mirror(
    config: &StowConfig,
    project: &ProjectContext,
    invocation: &CargoInvocation,
    mirror_dir: &Path,
    slices: &index::SliceFetches,
) -> stow_types::error::Result<ResolverDecision> {
    let lockfile_exists = project.facts.workspace_root.join("Cargo.lock").exists();
    let (cached_slices, original_graph) = if lockfile_exists {
        let (slices_res, graph_outcome) = tokio::join!(
            cached_consumer_slices(config, &project.facts, slices)
                .instrument(tracing::debug_span!("stow.precargo.cached_slices")),
            expanded_graph_for_mirror(
                config,
                &project.facts,
                &project.facts,
                &project.env,
                true,
                true,
            )
            .instrument(tracing::debug_span!("stow.precargo.original_graph")),
        );
        (slices_res?, Some(graph_outcome))
    } else {
        (
            cached_consumer_slices(config, &project.facts, slices)
                .instrument(tracing::debug_span!("stow.precargo.cached_slices"))
                .await?,
            None,
        )
    };
    let (slice, host_slice, _) = cached_slices;
    let Some(slice) = slice else {
        tracing::info!("no cached index slice; nothing for the resolver to pin to");
        return Ok(ResolverDecision::Skip);
    };
    let prefetched_original = match original_graph {
        None => None,
        Some(MirrorGraphOutcome::Graph(graph)) => Some(graph),
        Some(MirrorGraphOutcome::TransientFetchFailed) => {
            tracing::info!("workspace crate source fetch failed; skipping resolver takeover");
            return Ok(ResolverDecision::Skip);
        }
        Some(MirrorGraphOutcome::Failed(error)) => {
            tracing::info!(
                %error,
                "workspace graph analysis from cached slices failed; falling back"
            );
            return Ok(ResolverDecision::Skip);
        }
    };
    evaluate_pinned_mirror_with_slices(
        config,
        project,
        invocation,
        mirror_dir,
        slice,
        host_slice,
        prefetched_original,
    )
    .await
}

struct OriginalLockfileBaseline {
    analysis: Option<WorkspacePrediction>,
    versions: BTreeMap<String, BTreeSet<semver::Version>>,
    locked_floors: lockfile_resolver::LockedVersionFloors,
}

/// Evaluates an existing workspace `Cargo.lock` against the held slices to
/// obtain baseline coverage, locked package versions, and minimum version
/// floors, or returns an early [`ResolverDecision`] (`Skip`/`Reject`).
async fn load_original_lockfile_baseline(
    config: &StowConfig,
    project: &ProjectContext,
    slice: &index::IndexSlice,
    host_slice: Option<&index::IndexSlice>,
    prefetched_original_graph: Option<ExpandedDependencyGraph>,
) -> stow_types::error::Result<Result<OriginalLockfileBaseline, ResolverDecision>> {
    let lockfile_path = project.facts.workspace_root.join("Cargo.lock");
    if !lockfile_path.exists() {
        return Ok(Ok(OriginalLockfileBaseline {
            analysis: None,
            versions: BTreeMap::new(),
            locked_floors: lockfile_resolver::LockedVersionFloors::default(),
        }));
    }
    let Some(original) = analyze_workspace_from_slices(
        config,
        &project.facts,
        &project.env,
        slice.clone(),
        host_slice.cloned(),
        true,
        prefetched_original_graph,
    )
    .await
    else {
        return Ok(Err(ResolverDecision::Skip));
    };
    if workspace_already_fully_covered(&original) {
        tracing::info!(
            verified_covered = verified_covered_units(&original),
            expanded_cached = original.expanded_cached,
            expanded_total = original.expanded_total,
            "workspace Cargo.lock is already fully covered; skipping stow resolver takeover"
        );
        return Ok(Err(ResolverDecision::Reject));
    }
    let versions = load_current_lockfile_versions(&lockfile_path).await?;
    let locked_floors = lockfile_resolver::LockedVersionFloors::from_locked_versions(&versions);
    Ok(Ok(OriginalLockfileBaseline {
        analysis: Some(original),
        versions,
        locked_floors,
    }))
}

async fn evaluate_pinned_mirror_with_slices(
    config: &StowConfig,
    project: &ProjectContext,
    invocation: &CargoInvocation,
    mirror_dir: &Path,
    slice: index::IndexSlice,
    host_slice: Option<index::IndexSlice>,
    prefetched_original_graph: Option<ExpandedDependencyGraph>,
) -> stow_types::error::Result<ResolverDecision> {
    let baseline = match load_original_lockfile_baseline(
        config,
        project,
        &slice,
        host_slice.as_ref(),
        prefetched_original_graph,
    )
    .await?
    {
        Ok(baseline) => baseline,
        Err(decision) => return Ok(decision),
    };

    let Some(synthesized_lockfile_toml) = synthesize_lockfile_from_slices(
        &project.facts,
        slice.clone(),
        host_slice.clone(),
        baseline.locked_floors,
    )
    .await?
    else {
        return Ok(ResolverDecision::Reject);
    };

    let Some(pinned) = prepare_pinned_mirror(
        &project.facts,
        &project.env,
        invocation,
        mirror_dir,
        &synthesized_lockfile_toml,
    )
    .await?
    else {
        return Ok(ResolverDecision::Reject);
    };
    if !hydrate_synthesized_mirror_if_needed(
        config,
        &project.facts,
        &pinned.project,
        &project.env,
        &synthesized_lockfile_toml,
        &baseline.versions,
    )
    .await
    {
        return Ok(ResolverDecision::Skip);
    }
    let mirror_analysis = match analyze_mirror_from_slices(
        config,
        &project.facts,
        &pinned.project,
        &project.env,
        slice,
        host_slice,
        false,
    )
    .await
    {
        MirrorSliceAnalysis::Analyzed(analysis) => *analysis,
        MirrorSliceAnalysis::TransientFetchFailed => return Ok(ResolverDecision::Skip),
        MirrorSliceAnalysis::Failed => return Ok(ResolverDecision::Reject),
    };

    if !resolver_mirror_accepted(baseline.analysis.as_ref(), &mirror_analysis) {
        return Ok(ResolverDecision::Reject);
    }

    // `analyze_mirror_from_slices` runs `cargo --unit-graph` on the mirror,
    // which augments the synthesized `Cargo.lock` in place with workspace
    // members and dev/build/optional dependencies. Persist that finalized
    // lockfile rather than `synthesized_lockfile_toml` so warm stamp hits keep
    // the exact lockfile `mirror_analysis` was computed against.
    let finalized_lockfile_path = pinned.mirror.root().join("Cargo.lock");
    let lockfile_toml = async_fs::read_to_string(&finalized_lockfile_path)
        .await
        .wrap_err_with(|| {
            format!(
                "read finalized mirror lockfile {}",
                finalized_lockfile_path.display()
            )
        })?;

    Ok(ResolverDecision::Accept(Box::new(AcceptedPinnedMirror {
        pinned,
        lockfile_toml,
        mirror_analysis,
    })))
}

fn resolver_mirror_accepted(
    original_analysis: Option<&WorkspacePrediction>,
    mirror_analysis: &WorkspacePrediction,
) -> bool {
    original_analysis.map_or_else(
        || verified_covered_units(mirror_analysis) > 0,
        |original| {
            let improves = pinned_mirror_improves_coverage(original, mirror_analysis);
            if !improves {
                tracing::info!(
                    original_verified = verified_covered_units(original),
                    original_cached = original.expanded_cached,
                    original_total = original.expanded_total,
                    mirror_verified = verified_covered_units(mirror_analysis),
                    mirror_cached = mirror_analysis.expanded_cached,
                    mirror_total = mirror_analysis.expanded_total,
                    "synthesized lockfile does not improve verified cache coverage over workspace Cargo.lock; keeping original workspace"
                );
            }
            improves
        },
    )
}

async fn consumer_slice_pointer_digests(
    config: &StowConfig,
    project: &ProjectFacts,
) -> stow_types::error::Result<(Option<String>, Option<String>)> {
    let consumer =
        index::cached_slice_pointer_digest(config, &project.target, &project.rustc_version);
    if project.target_given && project.host_target != project.target {
        let host = index::cached_slice_pointer_digest(
            config,
            &project.host_target,
            &project.rustc_version,
        );
        tokio::try_join!(consumer, host)
    } else {
        Ok((consumer.await?, None))
    }
}

async fn resolver_cache_slot(
    config: &StowConfig,
    project: &ProjectFacts,
    invocation: &CargoInvocation,
    consumer_digest: Option<&str>,
    host_digest: Option<&str>,
) -> stow_types::error::Result<(PathBuf, String)> {
    let canonical_root = workspace_deps::canonicalize_or_original(&project.workspace_root);
    let ws_key = blake3::hash(canonical_root.to_string_lossy().as_bytes())
        .to_hex()
        .to_string();
    let mirror_base = config.cache_dir.join("pinned-mirrors").join(&ws_key[..32]);
    let manifests =
        workspace_manifest_files(&project.workspace_root, &project.manifest_path).await?;
    let input_digest = compute_resolver_stamp_digest(
        project,
        &invocation.action,
        &invocation.cargo_args,
        consumer_digest,
        host_digest,
        &manifests,
    );
    Ok((mirror_base, input_digest))
}

async fn workspace_manifest_files(
    workspace_root: &Path,
    entry_manifest: &Path,
) -> stow_types::error::Result<Vec<(PathBuf, Vec<u8>)>> {
    let mut paths = BTreeSet::new();
    paths.insert(entry_manifest.to_path_buf());
    let root_manifest = workspace_root.join("Cargo.toml");
    if root_manifest.exists() {
        paths.insert(root_manifest.clone());
        if let Ok(text) = async_fs::read_to_string(&root_manifest).await
            && let Ok(doc) = text.parse::<toml_edit::DocumentMut>()
            && let Some(members) = doc
                .get("workspace")
                .and_then(toml_edit::Item::as_table_like)
                .and_then(|ws| ws.get("members"))
                .and_then(toml_edit::Item::as_array)
        {
            let patterns: Vec<String> = members
                .iter()
                .filter_map(|entry| entry.as_str().map(str::to_owned))
                .collect();
            for pattern in patterns {
                for dir in expand_member_pattern(workspace_root, &pattern) {
                    let member_manifest = dir.join("Cargo.toml");
                    if member_manifest.exists() {
                        paths.insert(member_manifest);
                    }
                }
            }
        }
    }
    let root_lockfile = workspace_root.join("Cargo.lock");
    if root_lockfile.exists() {
        paths.insert(root_lockfile);
    }
    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        let bytes = async_fs::read(&path)
            .await
            .wrap_err_with(|| format!("read manifest {}", path.display()))?;
        let rel = path
            .strip_prefix(workspace_root)
            .map_or_else(|_| path.clone(), Path::to_path_buf);
        files.push((rel, bytes));
    }
    Ok(files)
}

fn compute_resolver_stamp_digest(
    project: &ProjectFacts,
    action: &str,
    cargo_args: &[OsString],
    consumer_digest: Option<&str>,
    host_digest: Option<&str>,
    manifests: &[(PathBuf, Vec<u8>)],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&PINNED_RESOLVER_STAMP_VERSION.to_le_bytes());
    let feed = |hasher: &mut blake3::Hasher, bytes: &[u8]| {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        hasher.update(&len.to_le_bytes());
        hasher.update(bytes);
    };
    feed(&mut hasher, action.as_bytes());
    feed(
        &mut hasher,
        project.current_dir_relative.to_string_lossy().as_bytes(),
    );
    feed(&mut hasher, project.target.as_bytes());
    hasher.update(&[u8::from(project.target_given)]);
    feed(&mut hasher, project.host_target.as_bytes());
    feed(&mut hasher, project.rustc_version.as_bytes());
    feed(&mut hasher, consumer_digest.unwrap_or("").as_bytes());
    feed(&mut hasher, host_digest.unwrap_or("").as_bytes());
    let normalized_args = crate::lockfile_graph_cache::normalized_args(action, cargo_args);
    let arg_count = u64::try_from(normalized_args.len()).unwrap_or(u64::MAX);
    hasher.update(&arg_count.to_le_bytes());
    for arg in &normalized_args {
        feed(&mut hasher, arg);
    }
    let manifest_count = u64::try_from(manifests.len()).unwrap_or(u64::MAX);
    hasher.update(&manifest_count.to_le_bytes());
    for (rel, bytes) in manifests {
        feed(&mut hasher, rel.to_string_lossy().as_bytes());
        feed(&mut hasher, bytes);
    }
    hasher.finalize().to_hex().to_string()
}

async fn read_pinned_resolver_stamp(
    stamp_path: &Path,
    expected_digest: &str,
) -> Option<PinnedResolverStamp> {
    let bytes = async_fs::read(stamp_path).await.ok()?;
    let stamp: PinnedResolverStamp = serde_json::from_slice(&bytes).ok()?;
    (stamp.version == PINNED_RESOLVER_STAMP_VERSION && stamp.input_digest == expected_digest)
        .then_some(stamp)
}

async fn upgrade_cache_slot(
    config: &StowConfig,
    project: &ProjectContext,
    invocation: &CargoInvocation,
    consumer_digest: Option<&str>,
    host_digest: Option<&str>,
    selected: &[CompatibleUpgrade],
) -> stow_types::error::Result<(PathBuf, String)> {
    let canonical_root = workspace_deps::canonicalize_or_original(&project.facts.workspace_root);
    let ws_key = blake3::hash(canonical_root.to_string_lossy().as_bytes())
        .to_hex()
        .to_string();
    let mirror_base = config.cache_dir.join("pinned-mirrors").join(&ws_key[..32]);
    let manifests =
        workspace_manifest_files(&project.facts.workspace_root, &project.facts.manifest_path)
            .await?;
    let input_digest = compute_upgrade_stamp_digest(
        &project.facts,
        &invocation.action,
        &invocation.cargo_args,
        consumer_digest,
        host_digest,
        &manifests,
        selected,
        user_invoked_offline(&project.facts, &project.env),
        config.cache.reaches_network(),
    );
    Ok((mirror_base, input_digest))
}

#[allow(clippy::too_many_arguments)]
fn compute_upgrade_stamp_digest(
    project: &ProjectFacts,
    action: &str,
    cargo_args: &[OsString],
    consumer_digest: Option<&str>,
    host_digest: Option<&str>,
    manifests: &[(PathBuf, Vec<u8>)],
    selected: &[CompatibleUpgrade],
    offline: bool,
    reaches_network: bool,
) -> String {
    let mut hasher = blake3::Hasher::new();
    let base = compute_resolver_stamp_digest(
        project,
        action,
        cargo_args,
        consumer_digest,
        host_digest,
        manifests,
    );
    hasher.update(b"mirrored-upgrade-v1:");
    hasher.update(base.as_bytes());
    hasher.update(&[u8::from(offline), u8::from(reaches_network)]);
    let mut sorted: Vec<(&str, String, String)> = selected
        .iter()
        .map(|u| {
            (
                u.crate_name.as_str(),
                u.from_version.to_string(),
                u.to_version.to_string(),
            )
        })
        .collect();
    sorted.sort();
    let count = u64::try_from(sorted.len()).unwrap_or(u64::MAX);
    hasher.update(&count.to_le_bytes());
    for (name, from, to) in sorted {
        for part in [name.as_bytes(), from.as_bytes(), to.as_bytes()] {
            let len = u64::try_from(part.len()).unwrap_or(u64::MAX);
            hasher.update(&len.to_le_bytes());
            hasher.update(part);
        }
    }
    hasher.finalize().to_hex().to_string()
}

async fn write_pinned_resolver_stamp(
    stamp_path: &Path,
    input_digest: &str,
    outcome: CachedResolverOutcome,
) {
    let Some(parent) = stamp_path.parent() else {
        return;
    };
    if async_fs::create_dir_all(parent).await.is_err() {
        return;
    }
    let stamp = PinnedResolverStamp {
        version: PINNED_RESOLVER_STAMP_VERSION,
        input_digest: input_digest.to_owned(),
        outcome,
    };
    let Ok(bytes) = serde_json::to_vec(&stamp) else {
        return;
    };
    let tmp = parent.join(format!(
        "stamp.{}.{}.tmp",
        std::process::id(),
        &input_digest[..input_digest.len().min(8)]
    ));
    if async_fs::write(&tmp, bytes).await.is_ok() {
        let _ = async_fs::rename(&tmp, stamp_path).await;
        let parent_dir = parent.to_path_buf();
        smol::unblock(move || prune_stamp_dir(&parent_dir)).await;
    }
}

fn prune_stamp_dir(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
        .filter_map(|entry| {
            let modified = entry.metadata().ok()?.modified().ok()?;
            Some((modified, entry.path()))
        })
        .collect::<Vec<_>>();
    if files.len() <= MAX_PINNED_STAMPS_PER_WORKSPACE {
        return;
    }
    files.sort_by_key(|(modified, _)| *modified);
    let excess = files.len() - MAX_PINNED_STAMPS_PER_WORKSPACE;
    for (_, path) in files.into_iter().take(excess) {
        let _ = std::fs::remove_file(path);
    }
}

fn seed_from_mirror_analysis(
    mirror_analysis: WorkspacePrediction,
) -> (crate::daemon::session::Seed, usize) {
    let covered_units = verified_covered_units(&mirror_analysis);
    let semantic_fallback_enabled = mirror_analysis
        .unit_nodes
        .as_ref()
        .is_some_and(|table| !table.nodes.is_empty());
    let cache_policy_entries = (!mirror_analysis.cache_policy_entries.is_empty())
        .then_some(mirror_analysis.cache_policy_entries);
    (
        crate::daemon::session::Seed {
            serve_map: mirror_analysis.servable_units,
            cache_policy_entries,
            unit_nodes: mirror_analysis.unit_nodes,
            prefetch_artifacts: Some(mirror_analysis.prefetch_artifacts),
            semantic_fallback_enabled,
            deferred: false,
            inexact_entries: mirror_analysis.inexact_entries,
        },
        covered_units,
    )
}

async fn synthesize_lockfile_from_slices(
    project: &ProjectFacts,
    slice: index::IndexSlice,
    host_slice: Option<index::IndexSlice>,
    locked_floors: lockfile_resolver::LockedVersionFloors,
) -> stow_types::error::Result<Option<String>> {
    let direct = collect_user_direct_dependencies(
        &project.manifest_path,
        &project.workspace_root,
        &project.metadata_args,
        &project.cargo_args,
    )
    .await?;
    if direct.is_empty() {
        return Ok(None);
    }
    let outcome = tokio::task::spawn_blocking(move || {
        // Host-side rows pin host-only subtrees the same way: on a
        // `--target` build a direct dep can exist only in the host
        // slice (stow#788).
        lockfile_resolver::resolve_lockfile_slices(
            &slice.index.rows,
            host_slice.as_ref().map(|host| host.index.rows.as_slice()),
            &direct,
            &locked_floors,
        )
    })
    .await
    .wrap_err("join lockfile resolver")??;
    let Some(stow_lockfile_toml) = outcome.lockfile_toml else {
        tracing::info!(
            uncovered_direct = ?outcome.uncovered_direct,
            candidates_considered = outcome.candidates_considered,
            seed_diagnostics = ?outcome.seed_diagnostics,
            "stow resolver found no consistent cache-optimized assignment; falling back"
        );
        return Ok(None);
    };
    tracing::info!(
        candidates_considered = outcome.candidates_considered,
        "stow resolver produced a synthesized cache-optimized lockfile; running cargo --locked dry-run gate"
    );
    Ok(Some(stow_lockfile_toml))
}

/// A workspace mirror prepared for a resolver-pinned build: the synthesized
/// lockfile is installed and cargo's own resolver already accepted it.
struct PinnedMirror {
    mirror: WorkspaceMirror,
    args: Vec<OsString>,
    project: ProjectFacts,
}

async fn reuse_pinned_mirror(
    project: &ProjectFacts,
    invocation: &CargoInvocation,
    mirror_dir: &Path,
    stow_lockfile_toml: &str,
) -> stow_types::error::Result<PinnedMirror> {
    let mirror = sync_persistent_workspace_mirror(
        project,
        &project.workspace_root,
        mirror_dir,
        stow_lockfile_toml,
    )
    .await?;
    let args = rewrite_args_for_mirror(&invocation.cargo_args, project, &mirror)?;
    let mirror_project = build_mirror_project_facts(project, &mirror)?;
    Ok(PinnedMirror {
        mirror,
        args,
        project: mirror_project,
    })
}

/// Mirror `project` into its deterministic persistent mirror directory,
/// install the synthesized lockfile, and run cargo's `--locked` dry-run
/// correctness gate. Returns `None` when the gate rejects the lockfile.
async fn prepare_pinned_mirror(
    project: &ProjectFacts,
    env: &SessionEnv,
    invocation: &CargoInvocation,
    mirror_dir: &Path,
    stow_lockfile_toml: &str,
) -> stow_types::error::Result<Option<PinnedMirror>> {
    let pinned = reuse_pinned_mirror(project, invocation, mirror_dir, stow_lockfile_toml).await?;

    // Note: we do NOT add `--locked` to `pinned.args`. The synthesized
    // lockfile covers only the runtime graph the resolver could cache-pin
    // from the artifacts table. Manifest-declared optional/dev/build deps
    // that the user's project doesn't enable for `cargo check` may not
    // appear in the lockfile, and `--locked` would block cargo from
    // augmenting those missing entries — failing the build with a
    // "lock file needs to be updated" error. Without `--locked`, cargo
    // preserves every cache-hit pin (matching versions never get
    // rewritten unless the manifest forbids them) and only consults
    // the local index for the gaps the resolver intentionally omitted.
    //
    // Correctness gate: cargo's own resolver verifies the synthesized
    // lockfile against the workspace's `Cargo.toml`. Under `--locked`,
    // cargo rejects any lockfile that violates a declared semver
    // requirement OR mismatches feature unification. Anything it accepts
    // here is provably semver-compatible — anything it rejects we fall
    // back from, so the takeover never produces a less-correct build than
    // cargo would on its own.
    if !validate_pinned_lockfile(&pinned.project, env).await? {
        tracing::info!(
            "cargo --locked dry-run rejected stow-synthesized lockfile; falling back to cargo's resolver"
        );
        return Ok(None);
    }
    Ok(Some(pinned))
}

enum MirrorSliceAnalysis {
    Analyzed(Box<WorkspacePrediction>),
    TransientFetchFailed,
    Failed,
}

impl MirrorSliceAnalysis {
    fn into_prediction(self) -> Option<WorkspacePrediction> {
        match self {
            Self::Analyzed(prediction) => Some(*prediction),
            Self::TransientFetchFailed | Self::Failed => None,
        }
    }
}

async fn analyze_mirror_from_slices(
    config: &StowConfig,
    original_project: &ProjectFacts,
    mirror_project: &ProjectFacts,
    env: &SessionEnv,
    slice: index::IndexSlice,
    host_slice: Option<index::IndexSlice>,
    locked: bool,
) -> MirrorSliceAnalysis {
    let expanded = match expanded_graph_for_mirror(
        config,
        original_project,
        mirror_project,
        env,
        locked,
        false,
    )
    .await
    {
        MirrorGraphOutcome::Graph(expanded) => expanded,
        MirrorGraphOutcome::TransientFetchFailed => {
            tracing::info!("mirror crate source fetch failed; falling back to original workspace");
            return MirrorSliceAnalysis::TransientFetchFailed;
        }
        MirrorGraphOutcome::Failed(error) => {
            tracing::info!(
                %error,
                "workspace graph analysis from cached slices failed; falling back"
            );
            return MirrorSliceAnalysis::Failed;
        }
    };
    match analyze_workspace_prediction_from(
        mirror_project,
        config,
        AnalysisInputs {
            slice: Some(slice),
            host_slice,
            expanded: Some(expanded),
            slice_pending: false,
        },
    )
    .await
    {
        Ok(analysis) => {
            tracing::info!(
                expanded_cached = analysis.expanded_cached,
                expanded_total = analysis.expanded_total,
                prefetch_artifacts = analysis.prefetch_artifacts.len(),
                "workspace graph analysis from cached slices succeeded"
            );
            MirrorSliceAnalysis::Analyzed(Box::new(analysis))
        }
        Err(error) => {
            tracing::info!(
                %error,
                "workspace graph analysis from cached slices failed; falling back"
            );
            MirrorSliceAnalysis::Failed
        }
    }
}

/// Analyze a workspace's graph against already-decoded index slices —
/// avoiding a second slice decode and keeping any registry revalidation off
/// the pre-Cargo path (stow#1740). Returns `None` on failure: in mirror mode
/// dev/build dep pins are intentionally absent and the lockfile walk hydrates
/// all dep kinds, so failure falls back to the workspace's own lockfile.
async fn analyze_workspace_from_slices(
    config: &StowConfig,
    workspace_project: &ProjectFacts,
    env: &SessionEnv,
    slice: index::IndexSlice,
    host_slice: Option<index::IndexSlice>,
    use_graph_cache: bool,
    prefetched_expanded: Option<ExpandedDependencyGraph>,
) -> Option<WorkspacePrediction> {
    let expanded = match prefetched_expanded {
        Some(expanded) => expanded,
        None => match expanded_graph_for_mirror(
            config,
            workspace_project,
            workspace_project,
            env,
            true,
            use_graph_cache,
        )
        .await
        {
            MirrorGraphOutcome::Graph(expanded) => expanded,
            MirrorGraphOutcome::TransientFetchFailed => {
                tracing::info!("workspace crate source fetch failed; skipping resolver evaluation");
                return None;
            }
            MirrorGraphOutcome::Failed(error) => {
                tracing::info!(
                    %error,
                    "workspace graph analysis from cached slices failed; falling back"
                );
                return None;
            }
        },
    };
    match analyze_workspace_prediction_from(
        workspace_project,
        config,
        AnalysisInputs {
            slice: Some(slice),
            host_slice,
            expanded: Some(expanded),
            slice_pending: false,
        },
    )
    .await
    {
        Ok(analysis) => {
            tracing::info!(
                expanded_cached = analysis.expanded_cached,
                expanded_total = analysis.expanded_total,
                prefetch_artifacts = analysis.prefetch_artifacts.len(),
                "workspace graph analysis from cached slices succeeded"
            );
            Some(analysis)
        }
        Err(error) => {
            tracing::info!(
                %error,
                "workspace graph analysis from cached slices failed; falling back"
            );
            None
        }
    }
}

/// Run cargo against a `PinnedMirror` whose seed is settled: cargo spawns
/// immediately while the daemon warms `seed.prefetch_artifacts` in the
/// background (stow#652, stow#1631).
async fn run_pinned_mirror_seed_build(
    config: &StowConfig,
    project: &ProjectContext,
    invocation: &CargoInvocation,
    pinned: &PinnedMirror,
    public_cache_mode: &PublicCacheMode,
    seed: &crate::daemon::session::Seed,
    covered_units: usize,
) -> stow_types::error::Result<ExitStatus> {
    let mirror_current_dir = pinned.mirror.current_dir();
    run_cargo(&CargoRunPlan {
        project,
        analysis_facts: Some(&pinned.project),
        config: Some(config),
        action: &invocation.action,
        cargo_args: &pinned.args,
        source_root: pinned.mirror.root(),
        current_dir: &mirror_current_dir,
        cache_policy_entries: seed.cache_policy_entries.as_deref(),
        public_cache_mode,
        unit_nodes: seed.unit_nodes.as_ref(),
        prefetch_artifacts: seed.prefetch_artifacts.as_deref(),
        servable_units: seed.serve_map.as_ref(),
        inexact_entries: Some(&seed.inexact_entries),
        deferred_analysis: false,
        semantic_fallback_enabled: seed.semantic_fallback_enabled,
        covered_units,
        isolation: &invocation.isolation,
    })
    .await
}

/// Inherited dependency specification declared in `[workspace.dependencies]`.
#[derive(Debug, Clone)]
struct WorkspaceDepSpec {
    req: Option<String>,
    package: Option<String>,
    path: Option<PathBuf>,
    is_git: bool,
    is_custom_registry: bool,
    default_features: bool,
    features: Vec<String>,
}

/// Workspace-level metadata parsed once from `<workspace_root>/Cargo.toml`.
#[derive(Debug, Default)]
struct WorkspaceManifestMetadata {
    root_has_package: bool,
    workspace_deps: BTreeMap<String, WorkspaceDepSpec>,
    member_manifests: Vec<PathBuf>,
    default_member_manifests: Vec<PathBuf>,
}

async fn load_workspace_manifest_metadata(workspace_root: &Path) -> WorkspaceManifestMetadata {
    let root_manifest = workspace_root.join("Cargo.toml");
    let Ok(text) = async_fs::read_to_string(&root_manifest).await else {
        return WorkspaceManifestMetadata::default();
    };
    let Ok(document) = text.parse::<toml_edit::DocumentMut>() else {
        return WorkspaceManifestMetadata::default();
    };
    let root_has_package = document.get("package").is_some();
    let Some(workspace_table) = document
        .get("workspace")
        .and_then(toml_edit::Item::as_table_like)
    else {
        return WorkspaceManifestMetadata {
            root_has_package,
            ..WorkspaceManifestMetadata::default()
        };
    };

    let mut workspace_deps = BTreeMap::new();
    if let Some(deps_table) = workspace_table
        .get("dependencies")
        .and_then(toml_edit::Item::as_table_like)
    {
        for (dep_key, item) in deps_table.iter() {
            let path = extract_dependency_str(item, "path")
                .map(|raw| workspace_deps::canonicalize_or_original(&workspace_root.join(raw)));
            let is_git = extract_dependency_str(item, "git").is_some();
            let is_custom_registry = extract_dependency_str(item, "registry").is_some();
            let req = extract_dependency_req(item);
            let package = extract_dependency_str(item, "package");
            let (default_features, features) = extract_dependency_feature_spec(item);
            workspace_deps.insert(
                dep_key.to_owned(),
                WorkspaceDepSpec {
                    req,
                    package,
                    path,
                    is_git,
                    is_custom_registry,
                    default_features,
                    features,
                },
            );
        }
    }

    let excluded_dirs: BTreeSet<PathBuf> = workspace_table
        .get("exclude")
        .and_then(toml_edit::Item::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml_edit::Value::as_str)
        .flat_map(|pattern| expand_member_pattern(workspace_root, pattern))
        .map(|dir| workspace_deps::canonicalize_or_original(&dir))
        .collect();

    let collect_member_list = |key: &str| -> Vec<PathBuf> {
        let mut manifests = Vec::new();
        let mut seen = BTreeSet::new();
        if let Some(array) = workspace_table.get(key).and_then(toml_edit::Item::as_array) {
            for pattern in array.iter().filter_map(toml_edit::Value::as_str) {
                for dir in expand_member_pattern(workspace_root, pattern) {
                    let canonical_dir = workspace_deps::canonicalize_or_original(&dir);
                    if excluded_dirs.contains(&canonical_dir) {
                        continue;
                    }
                    let manifest = canonical_dir.join("Cargo.toml");
                    if manifest.exists() && seen.insert(manifest.clone()) {
                        manifests.push(manifest);
                    }
                }
            }
        }
        manifests
    };

    let member_manifests = collect_member_list("members");
    let default_member_manifests = collect_member_list("default-members");

    WorkspaceManifestMetadata {
        root_has_package,
        workspace_deps,
        member_manifests,
        default_member_manifests,
    }
}

/// Package selection flags extracted from user cargo args before `--`.
struct CargoSelectionFlags {
    workspace: bool,
    packages: Vec<String>,
}

fn parse_cargo_selection_flags(cargo_args: &[OsString]) -> CargoSelectionFlags {
    let mut flags = CargoSelectionFlags {
        workspace: false,
        packages: Vec::new(),
    };
    let mut iter = cargo_args
        .iter()
        .take_while(|arg| arg.as_encoded_bytes() != b"--");
    while let Some(arg) = iter.next() {
        let Some(arg_str) = arg.to_str() else {
            continue;
        };
        if matches!(arg_str, "--workspace" | "--all") {
            flags.workspace = true;
            continue;
        }
        if let Some(pkg) = arg_str.strip_prefix("--package=") {
            flags.packages.push(pkg.to_owned());
            continue;
        }
        if matches!(arg_str, "-p" | "--package") {
            if let Some(value) = iter.next().and_then(|v| v.to_str()) {
                flags.packages.push(value.to_owned());
            }
            continue;
        }
        if let Some(pkg) = arg_str.strip_prefix("-p")
            && !pkg.is_empty()
        {
            flags.packages.push(pkg.to_owned());
        }
    }
    flags
}

async fn manifest_package_name(manifest_path: &Path) -> Option<String> {
    let text = async_fs::read_to_string(manifest_path).await.ok()?;
    let doc = text.parse::<toml_edit::DocumentMut>().ok()?;
    doc.get("package")
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|pkg| pkg.get("name"))
        .and_then(toml_edit::Item::as_str)
        .map(str::to_owned)
}

async fn select_seed_manifests(
    manifest_path: &Path,
    workspace_root: &Path,
    ws: &WorkspaceManifestMetadata,
    cargo_args: &[OsString],
) -> Vec<PathBuf> {
    let canonical_entry = workspace_deps::canonicalize_or_original(manifest_path);
    let canonical_root_manifest =
        workspace_deps::canonicalize_or_original(&workspace_root.join("Cargo.toml"));
    let selection = parse_cargo_selection_flags(cargo_args);

    let mut all_members = ws.member_manifests.clone();
    if ws.root_has_package && !all_members.contains(&canonical_root_manifest) {
        all_members.insert(0, canonical_root_manifest.clone());
    }

    if selection.workspace && !all_members.is_empty() {
        return all_members;
    }

    if !selection.packages.is_empty() && !all_members.is_empty() {
        let wanted: BTreeSet<&str> = selection
            .packages
            .iter()
            .map(|spec| spec.split_once('@').map_or(spec.as_str(), |(name, _)| name))
            .collect();
        let mut matched = Vec::new();
        for member in &all_members {
            if let Some(name) = manifest_package_name(member).await
                && wanted.contains(name.as_str())
            {
                matched.push(member.clone());
            }
        }
        if !matched.is_empty() {
            return matched;
        }
    }

    if canonical_entry == canonical_root_manifest && !ws.default_member_manifests.is_empty() {
        return ws.default_member_manifests.clone();
    }
    if manifest_package_name(&canonical_entry).await.is_some() {
        return vec![canonical_entry];
    }

    if !ws.default_member_manifests.is_empty() {
        return ws.default_member_manifests.clone();
    }
    if !all_members.is_empty() {
        return all_members;
    }
    vec![canonical_entry]
}

#[derive(Debug, Clone)]
struct ManifestVisit {
    manifest_path: PathBuf,
    is_entry: bool,
    default_features: bool,
    all_features: bool,
    features: Vec<String>,
}

type SeenManifestState = BTreeMap<PathBuf, (bool, bool, BTreeSet<String>)>;

fn merge_manifest_visit(
    seen_state: &mut SeenManifestState,
    canonical: &Path,
    visit: ManifestVisit,
) -> Option<(bool, bool, Vec<String>)> {
    match seen_state.entry(canonical.to_path_buf()) {
        std::collections::btree_map::Entry::Vacant(slot) => {
            let feats: BTreeSet<String> = visit.features.into_iter().collect();
            slot.insert((visit.default_features, visit.all_features, feats.clone()));
            Some((
                visit.default_features,
                visit.all_features,
                feats.into_iter().collect(),
            ))
        }
        std::collections::btree_map::Entry::Occupied(mut slot) => {
            let (seen_default, seen_all, seen_feats) = slot.get_mut();
            let mut changed =
                (!*seen_default && visit.default_features) || (!*seen_all && visit.all_features);
            *seen_default |= visit.default_features;
            *seen_all |= visit.all_features;
            for feature in visit.features {
                if seen_feats.insert(feature) {
                    changed = true;
                }
            }
            changed.then(|| {
                (
                    *seen_default,
                    *seen_all,
                    seen_feats.iter().cloned().collect(),
                )
            })
        }
    }
}

/// Collect active external crates.io direct dependencies reachable from the
/// selected manifest(s), walking active local/workspace `path` dependencies
/// transitively without emitting path/git crates or inactive workspace
/// members (such as optional-feature subcrates) as crates.io requirements.
async fn collect_user_direct_dependencies(
    manifest_path: &Path,
    workspace_root: &Path,
    metadata_args: &MetadataArgs,
    cargo_args: &[OsString],
) -> stow_types::error::Result<Vec<lockfile_resolver::DirectDependency>> {
    let ws = load_workspace_manifest_metadata(workspace_root).await;
    let seed_manifests =
        select_seed_manifests(manifest_path, workspace_root, &ws, cargo_args).await;

    let mut out: Vec<lockfile_resolver::DirectDependency> = Vec::new();
    let mut index_by_name = BTreeMap::<String, usize>::new();

    // BFS across active workspace/local `path` dependencies. Track the feature
    // activation state already processed per manifest so a downstream path
    // crate reached through a second edge with additional features re-runs
    // cleanly and terminates.
    let mut queue = std::collections::VecDeque::new();
    let mut seen_state = SeenManifestState::new();

    for seed in seed_manifests {
        queue.push_back(ManifestVisit {
            manifest_path: seed,
            is_entry: true,
            default_features: !metadata_args.no_default_features,
            all_features: metadata_args.all_features,
            features: metadata_args.features.clone(),
        });
    }

    while let Some(visit) = queue.pop_front() {
        let is_entry = visit.is_entry;
        let canonical = workspace_deps::canonicalize_or_original(&visit.manifest_path);
        let Some((effective_default, effective_all, effective_features)) =
            merge_manifest_visit(&mut seen_state, &canonical, visit)
        else {
            continue;
        };
        let effective_args = MetadataArgs {
            manifest_path: Some(canonical.clone()),
            targets: metadata_args.targets.clone(),
            features: effective_features,
            all_features: effective_all,
            no_default_features: !effective_default,
        };
        let child_visits = collect_dependencies_from_manifest(
            &canonical,
            &effective_args,
            &ws.workspace_deps,
            &mut out,
            &mut index_by_name,
        )
        .await;
        match child_visits {
            Ok(children) => {
                for (child_manifest, child_default_features, child_features) in children {
                    if !child_manifest.exists() {
                        continue;
                    }
                    let child_canonical = workspace_deps::canonicalize_or_original(&child_manifest);
                    let adds_info = match seen_state.get(&child_canonical) {
                        None => true,
                        Some((seen_default, _, seen_feats)) => {
                            (child_default_features && !*seen_default)
                                || child_features.iter().any(|feat| !seen_feats.contains(feat))
                        }
                    };
                    if adds_info {
                        queue.push_back(ManifestVisit {
                            manifest_path: child_canonical,
                            is_entry: false,
                            default_features: child_default_features,
                            all_features: false,
                            features: child_features,
                        });
                    }
                }
            }
            Err(error) => {
                if is_entry && out.is_empty() && queue.is_empty() {
                    return Err(error);
                }
                tracing::debug!(
                    manifest = %canonical.display(),
                    %error,
                    "skipping workspace member with unreadable manifest"
                );
            }
        }
    }

    Ok(out)
}

async fn collect_dependencies_from_manifest(
    manifest_path: &Path,
    metadata_args: &MetadataArgs,
    workspace_deps: &BTreeMap<String, WorkspaceDepSpec>,
    out: &mut Vec<lockfile_resolver::DirectDependency>,
    index_by_name: &mut BTreeMap<String, usize>,
) -> stow_types::error::Result<Vec<(PathBuf, bool, Vec<String>)>> {
    let manifest_text = async_fs::read_to_string(manifest_path)
        .await
        .map_err(|error| {
            stow_types::stow_error!("read manifest {}: {error}", manifest_path.display())
        })?;
    let document = manifest_text
        .parse::<toml_edit::DocumentMut>()
        .wrap_err_with(|| format!("parse manifest {}", manifest_path.display()))?;
    let activated =
        match workspace_deps::manifest_activated_dependencies(manifest_path, metadata_args) {
            Ok(activated) => activated,
            Err(error) => {
                tracing::debug!(
                    manifest = %manifest_path.display(),
                    %error,
                    "feature graph parse failed; skipping optional-dep activation check"
                );
                workspace_deps::ManifestActivatedDependencies::default()
            }
        };
    // Only `[dependencies]` participate in the resolver's seed search.
    // `[build-dependencies]` compile under a separate context with their
    // own c_metadata chains; a binary preheat captures only the runtime
    // closure, so mixing them in here makes find_seed_artifact reject
    // every otherwise-valid candidate. Build-deps still get handled by
    // cargo's own resolver in the fall-back path.
    let Some(table) = document
        .get("dependencies")
        .and_then(toml_edit::Item::as_table_like)
    else {
        return Ok(Vec::new());
    };
    let manifest_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let mut path_children = Vec::new();

    for (name, item) in table.iter() {
        // Optional dep that no active feature activates? cargo doesn't
        // pin it in `Cargo.lock`, so the resolver shouldn't seed-search
        // for a candidate either — its absence from the closure is
        // intentional.
        if dependency_is_optional(item) && !activated.enabled_optional_deps.contains(name) {
            continue;
        }

        let inherited = dependency_uses_workspace(item)
            .then(|| workspace_deps.get(name))
            .flatten();

        // Local or workspace `path` dependencies are compiled as workspace/path
        // crates, never crates.io cache seeds — walk into their manifests so
        // their active external crates.io dependencies participate instead.
        let inline_path = extract_dependency_str(item, "path")
            .map(|raw| workspace_deps::canonicalize_or_original(&manifest_dir.join(raw)));
        if let Some(dep_dir) = inline_path.or_else(|| inherited.and_then(|w| w.path.clone())) {
            let (default_features, mut features) = extract_merged_feature_spec(item, inherited);
            if let Some(propagated) = activated.dep_features.get(name) {
                features.extend(propagated.iter().cloned());
            }
            features.sort();
            features.dedup();
            path_children.push((dep_dir.join("Cargo.toml"), default_features, features));
            continue;
        }

        // Git and alternative-registry dependencies never resolve from the
        // crates.io public cache.
        if extract_dependency_str(item, "git").is_some()
            || extract_dependency_str(item, "registry").is_some()
            || inherited.is_some_and(|spec| spec.is_git || spec.is_custom_registry)
        {
            continue;
        }

        let Some(req) =
            extract_dependency_req(item).or_else(|| inherited.and_then(|spec| spec.req.clone()))
        else {
            continue;
        };
        let package_name = extract_dependency_str(item, "package")
            .or_else(|| inherited.and_then(|spec| spec.package.clone()))
            .unwrap_or_else(|| name.to_owned());
        let Ok(crate_name) = stow_types::identity::CrateName::parse(&package_name) else {
            continue;
        };
        let (default_features, mut features) = extract_merged_feature_spec(item, inherited);
        if default_features {
            features.push("default".to_owned());
        }
        if let Some(propagated) = activated.dep_features.get(name) {
            features.extend(propagated.iter().cloned());
        }
        features.sort();
        features.dedup();

        if let Some(&existing_index) = index_by_name.get(crate_name.as_str()) {
            let existing = &mut out[existing_index];
            existing.features.extend(features);
            existing.features.sort();
            existing.features.dedup();
            continue;
        }
        let idx = out.len();
        index_by_name.insert(crate_name.as_str().to_owned(), idx);
        out.push(lockfile_resolver::DirectDependency {
            crate_name,
            req,
            features,
        });
    }
    Ok(path_children)
}

fn dependency_bool_field(item: &toml_edit::Item, field: &str) -> Option<bool> {
    match item {
        toml_edit::Item::Value(toml_edit::Value::InlineTable(table)) => {
            table.get(field).and_then(toml_edit::Value::as_bool)
        }
        toml_edit::Item::Table(table) => table
            .get(field)
            .and_then(toml_edit::Item::as_value)
            .and_then(toml_edit::Value::as_bool),
        _ => None,
    }
}

fn dependency_is_optional(item: &toml_edit::Item) -> bool {
    dependency_bool_field(item, "optional").unwrap_or(false)
}

fn dependency_uses_workspace(item: &toml_edit::Item) -> bool {
    dependency_bool_field(item, "workspace").unwrap_or(false)
}

fn extract_dependency_str(item: &toml_edit::Item, field: &str) -> Option<String> {
    match item {
        toml_edit::Item::Value(toml_edit::Value::InlineTable(table)) => table
            .get(field)
            .and_then(toml_edit::Value::as_str)
            .map(str::to_owned),
        toml_edit::Item::Table(table) => table
            .get(field)
            .and_then(toml_edit::Item::as_str)
            .map(str::to_owned),
        _ => None,
    }
}

/// Resolve a `[workspace] members = ["..."]` glob entry into concrete
/// directories. Supports literal names and a single trailing `*` wildcard
/// — the two patterns Cargo's own resolver actually uses in practice. More
/// exotic globs fall back to "treat as literal", which is harmless: the
/// caller will simply skip the missing manifest.
fn expand_member_pattern(workspace_root: &Path, pattern: &str) -> Vec<PathBuf> {
    if !pattern.contains('*') {
        return vec![workspace_root.join(pattern)];
    }
    let prefix = pattern.trim_end_matches('*').trim_end_matches('/');
    let dir = if prefix.is_empty() {
        workspace_root.to_path_buf()
    } else {
        workspace_root.join(prefix)
    };
    let mut entries = Vec::new();
    let Ok(read_dir) = std::fs::read_dir(&dir) else {
        return entries;
    };
    for child in read_dir.flatten() {
        if child.file_type().is_ok_and(|kind| kind.is_dir()) {
            entries.push(child.path());
        }
    }
    entries
}

fn extract_dependency_req(item: &toml_edit::Item) -> Option<String> {
    match item {
        toml_edit::Item::Value(toml_edit::Value::String(value)) => Some(value.value().clone()),
        _ => extract_dependency_str(item, "version"),
    }
}

fn extract_dependency_feature_spec(item: &toml_edit::Item) -> (bool, Vec<String>) {
    let (features_array, default_features) = match item {
        toml_edit::Item::Value(toml_edit::Value::String(_)) => return (true, Vec::new()),
        toml_edit::Item::Value(toml_edit::Value::InlineTable(table)) => (
            table.get("features").and_then(toml_edit::Value::as_array),
            table
                .get("default-features")
                .and_then(toml_edit::Value::as_bool)
                .unwrap_or(true),
        ),
        toml_edit::Item::Table(table) => (
            table.get("features").and_then(toml_edit::Item::as_array),
            table
                .get("default-features")
                .and_then(toml_edit::Item::as_value)
                .and_then(toml_edit::Value::as_bool)
                .unwrap_or(true),
        ),
        _ => return (false, Vec::new()),
    };
    let mut features = Vec::new();
    if let Some(array) = features_array {
        for entry in array {
            if let Some(value) = entry.as_str() {
                features.push(value.to_owned());
            }
        }
    }
    features.sort();
    features.dedup();
    (default_features, features)
}

fn extract_merged_feature_spec(
    item: &toml_edit::Item,
    inherited: Option<&WorkspaceDepSpec>,
) -> (bool, Vec<String>) {
    let (item_default_opt, item_features) = match item {
        toml_edit::Item::Value(toml_edit::Value::String(_)) => (Some(true), Vec::new()),
        _ => (
            dependency_bool_field(item, "default-features"),
            extract_dependency_feature_spec(item).1,
        ),
    };
    let default_features = match (item_default_opt, inherited) {
        (Some(explicit), _) => explicit,
        (None, Some(spec)) => spec.default_features,
        (None, None) => true,
    };
    let mut features = inherited.map_or_else(Vec::new, |spec| spec.features.clone());
    features.extend(item_features);
    features.sort();
    features.dedup();
    (default_features, features)
}

/// Run `cargo metadata --locked --no-deps --offline` against the pinned
/// mirror. cargo's resolver loads `Cargo.lock` strictly under `--locked`
/// and rejects anything that violates the workspace `Cargo.toml`'s semver
/// or feature requirements at the root level. A non-zero exit means the
/// candidate lockfile is incompatible — caller falls back to passthrough.
///
/// `--no-deps` skips the heavy transitive-graph hydration; we only need
/// cargo to confirm the resolver can satisfy the root constraints under
/// `--locked`. We deliberately do NOT hydrate dev-dependencies/
/// build-dependencies here — the resolver synthesizes a runtime-graph
/// lockfile, and forcing dev-dep coverage would reject every project
/// with a `[dev-dependencies]` table even though `cargo check` works
/// fine without those pins. The downstream pipeline catches incomplete
/// pins via `analyze_workspace_prediction`, and falls back to passthrough
/// then.
async fn validate_pinned_lockfile(
    mirror_project: &ProjectFacts,
    env: &SessionEnv,
) -> stow_types::error::Result<bool> {
    let mut command = async_process::Command::new("cargo");
    command
        .arg("metadata")
        .arg("--locked")
        .arg("--no-deps")
        .arg("--offline")
        .arg("--format-version")
        .arg("1")
        .arg("--manifest-path")
        .arg(&mirror_project.manifest_path)
        .stdin(async_process::Stdio::null())
        .stdout(async_process::Stdio::null())
        .stderr(async_process::Stdio::piped());
    let child = env
        .exec_write_gate()
        .spawn_process_async(async { command.spawn() })
        .await
        .map_err(|error| {
            stow_types::stow_error!("invoke cargo metadata --locked dry-run: {error}")
        })?;
    let output = child.output().await.map_err(|error| {
        stow_types::stow_error!("invoke cargo metadata --locked dry-run: {error}")
    })?;
    if output.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    tracing::debug!(
        status = %output.status,
        manifest = %mirror_project.manifest_path.display(),
        %stderr,
        "cargo metadata --locked rejected pinned lockfile"
    );
    Ok(false)
}

fn into_direct_unit(
    dependency: ResolvedDependency,
) -> stow_types::error::Result<resolve::DirectUnit> {
    let crate_name = stow_types::identity::CrateName::parse(dependency.crate_name.as_str())
        .map_err(|error| {
            stow_types::stow_error!(
                "invalid resolved dependency crate_name `{}`: {error}",
                dependency.crate_name
            )
        })?;
    Ok(resolve::DirectUnit {
        crate_name,
        host_side: dependency.host_side,
        version: dependency.version,
        features: dependency.features,
    })
}

fn validate_analysis_entry(entry: &resolve::AnalysisEntry) -> stow_types::error::Result<()> {
    let current_artifact_count = u32::try_from(entry.current_artifacts.len()).map_err(|_| {
        stow_types::stow_error!(
            "resolver produced more than u32::MAX exact artifacts for {} {}",
            entry.dependency.crate_name,
            entry.dependency.version
        )
    })?;
    if entry.current_artifact_count != current_artifact_count {
        return Err(stow_types::stow_error!(
            "resolver produced inconsistent exact artifact count for {} {}",
            entry.dependency.crate_name,
            entry.dependency.version
        ));
    }
    if let Some(recommended) = &entry.recommended {
        if !is_semver_compatible_upgrade(&entry.dependency.version, &recommended.version) {
            return Err(stow_types::stow_error!(
                "resolver produced invalid upgrade for {}: {} -> {}",
                entry.dependency.crate_name,
                entry.dependency.version,
                recommended.version
            ));
        }
        if recommended.artifact_count <= entry.current_artifact_count {
            return Err(stow_types::stow_error!(
                "resolver produced non-improving upgrade for {}: {} -> {}",
                entry.dependency.crate_name,
                entry.current_artifact_count,
                recommended.artifact_count
            ));
        }
    }
    Ok(())
}

async fn prefetch_graph_artifacts(
    config: &StowConfig,
    held: &index::HeldSlices,
    artifacts: &[PrefetchArtifact],
    env: &SessionEnv,
    scope: &prefetch::Scope,
) {
    let budget = CacheBudget::for_covered_units(artifacts.len(), env);
    match prefetch::warm_exact_artifacts(config, held, artifacts, &budget, scope).await {
        Ok(summary) if summary.failed > 0 => tracing::warn!(
            failed = summary.failed,
            total = summary.total(),
            "some exact graph artifact prefetches failed; cargo will continue and runtime fetch may still be needed"
        ),
        Ok(_) => (),
        Err(error) => tracing::warn!(
            %error,
            "background artifact prefetch failed; the plan path fetches on demand"
        ),
    }
}

/// The allow entries a deferred-analysis build starts cargo with: none
/// yet. They come from the graph analysis, which now runs while cargo
/// builds and commits them through the enrichment's
/// `write_policy_entries`; the session and the facades read the
/// directory per plan call, so markers land mid-build and gate the units
/// they name from the write onward (stow#347).
///
/// An empty directory denies every public-cache serve until the
/// enrichment commits — the conservative answer, and the right one for
/// an all-miss build, where nothing is servable anyway. Only a build
/// whose lite pass already found coverage (`analysis` is `Some`) gets a
/// policy at all; `None` leaves the wrapper treating every invocation
/// as allowed.
fn deferred_cache_policy(
    deferred_analysis: bool,
    analysis: Option<&WorkspacePrediction>,
) -> Option<Vec<CachePolicyEntry>> {
    (deferred_analysis && analysis.is_some()).then(Vec::new)
}

async fn select_upgrades(
    analysis: Option<&WorkspacePrediction>,
    silent_compatible_upgrades: bool,
) -> stow_types::error::Result<Vec<CompatibleUpgrade>> {
    let Some(analysis) = analysis else {
        return Ok(Vec::new());
    };
    if analysis.candidates.is_empty() {
        return Ok(Vec::new());
    }
    if silent_compatible_upgrades {
        return Ok(root_candidate_upgrades(analysis));
    }

    if !io::stdin().is_terminal() {
        return Ok(Vec::new());
    }

    let summary = render_upgrade_summary(analysis);
    write_stdout(&summary)?;
    write_stdout("Apply all recommended compatible upgrades for this run? [y/N] ")?;
    smol::unblock(read_confirmation).await.map(|yes| {
        if yes {
            analysis.candidates.clone()
        } else {
            Vec::new()
        }
    })
}

fn render_upgrade_summary(analysis: &WorkspacePrediction) -> String {
    let mut lines = Vec::new();
    let upgraded_cached = predicted_cached_after_upgrades(analysis);
    lines.push(format!(
        "Compatible upgrade candidates: {}. Projected direct dependency coverage: {} / {} -> {} / {} ({:.1}%).",
        analysis.candidates.len(),
        analysis.current_cached,
        analysis.current_total,
        upgraded_cached,
        analysis.current_total,
        percentage(upgraded_cached, analysis.current_total),
    ));
    for candidate in analysis.candidates.iter().take(12) {
        lines.push(format!(
            "  {} {} -> {} ({} -> {} cached artifacts)",
            candidate.crate_name,
            candidate.from_version,
            candidate.to_version,
            candidate.current_artifact_count,
            candidate.upgraded_artifact_count
        ));
    }
    if analysis.candidates.len() > 12 {
        lines.push(format!("  ... and {} more", analysis.candidates.len() - 12));
    }
    format!("{}\n", lines.join("\n"))
}

fn root_candidate_upgrades(analysis: &WorkspacePrediction) -> Vec<CompatibleUpgrade> {
    let roots = analysis
        .candidates
        .iter()
        .filter(|candidate| candidate.is_root_candidate)
        .cloned()
        .collect::<Vec<_>>();
    if roots.is_empty() {
        return analysis.candidates.clone();
    }
    roots
}

fn render_prediction_summary(analysis: &WorkspacePrediction) -> String {
    let mut lines = vec![
        "stow semantic cache prediction for this workspace:".to_owned(),
        format!(
            "  index has rows for: {} / {} transitive dependencies ({:.1}%)",
            analysis.expanded_cached,
            analysis.expanded_total,
            percentage(analysis.expanded_cached, analysis.expanded_total),
        ),
        format!(
            "  direct deps with cached artifacts: {} / {} ({:.1}%)",
            analysis.current_cached,
            analysis.current_total,
            percentage(analysis.current_cached, analysis.current_total),
        ),
        "    Index coverage is an upper bound. A cache hit also requires matching compiler inputs and dependency outputs.".to_owned(),
    ];

    if !analysis.missing_current.is_empty() {
        lines.push("top currently uncached dependencies:".to_owned());
        for dep in analysis.missing_current.iter().take(12) {
            lines.push(format!("  {} {}", dep.crate_name, dep.version));
        }
        if analysis.missing_current.len() > 12 {
            lines.push(format!(
                "  ... and {} more",
                analysis.missing_current.len() - 12
            ));
        }
    }

    if !analysis.candidates.is_empty() {
        lines.push(String::new());
        lines.push(render_upgrade_summary(analysis).trim_end().to_owned());
    }

    format!("{}\n", lines.join("\n"))
}

fn render_prediction_failure(config: &StowConfig, error: &stow_types::error::Error) -> String {
    let reason = error.to_string();
    let networkish = [
        "Connection refused",
        "timed out",
        "network error",
        "Connection reset",
        "os error",
    ];
    if networkish.iter().any(|pattern| reason.contains(pattern)) {
        return format!(
            "stow predict could not reach the cache catalog at {}.\nThe workspace is still buildable, but cache prediction is unavailable right now.\nreason: {}\n",
            config.edge_url, reason,
        );
    }

    format!("stow predict could not compute cache coverage for this workspace.\nreason: {reason}\n")
}

fn read_confirmation() -> stow_types::error::Result<bool> {
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .wrap_err("read upgrade confirmation from stdin")?;
    Ok(matches!(input.trim(), "y" | "Y" | "yes" | "YES"))
}

fn predicted_cached_after_upgrades(analysis: &WorkspacePrediction) -> usize {
    let newly_covered = analysis
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.depth == DIRECT_DEPENDENCY_DEPTH
                && candidate.current_artifact_count == 0
                && candidate.upgraded_artifact_count > 0
        })
        .map(|candidate| &candidate.package_key)
        .collect::<BTreeSet<_>>()
        .len();
    analysis
        .current_cached
        .saturating_add(newly_covered)
        .min(analysis.current_total)
}

fn mark_root_candidates(
    candidates: &mut [CompatibleUpgrade],
    parents_by_package: &BTreeMap<PackageKey, Vec<PackageKey>>,
) {
    let candidate_keys = candidates
        .iter()
        .map(|candidate| candidate.package_key.clone())
        .collect::<BTreeSet<_>>();
    for candidate in candidates {
        candidate.is_root_candidate =
            !has_candidate_ancestor(&candidate.package_key, &candidate_keys, parents_by_package);
    }
}

fn has_candidate_ancestor(
    package_key: &PackageKey,
    candidate_keys: &BTreeSet<PackageKey>,
    parents_by_package: &BTreeMap<PackageKey, Vec<PackageKey>>,
) -> bool {
    let mut stack = parents_by_package
        .get(package_key)
        .cloned()
        .unwrap_or_default();
    let mut visited = BTreeSet::<PackageKey>::new();
    while let Some(parent) = stack.pop() {
        if !visited.insert(parent.clone()) {
            continue;
        }
        if candidate_keys.contains(&parent) {
            return true;
        }
        if let Some(next_parents) = parents_by_package.get(&parent) {
            stack.extend(next_parents.iter().cloned());
        }
    }
    false
}

#[derive(Debug)]
enum MirrorBacking {
    Temp(TempDir),
    Persistent(PathBuf),
}

#[derive(Debug)]
struct WorkspaceMirror {
    backing: MirrorBacking,
    current_dir_relative: PathBuf,
}

impl WorkspaceMirror {
    fn root(&self) -> &Path {
        match &self.backing {
            MirrorBacking::Temp(dir) => dir.path(),
            MirrorBacking::Persistent(dir) => dir.as_path(),
        }
    }

    fn current_dir(&self) -> PathBuf {
        self.root().join(&self.current_dir_relative)
    }
}

async fn create_workspace_mirror(
    project: &ProjectFacts,
    source_root: &Path,
) -> stow_types::error::Result<WorkspaceMirror> {
    let workspace_root = source_root.to_path_buf();
    let current_dir_relative = project.current_dir_relative.clone();
    smol::unblock(move || {
        let tempdir = TempDir::new().wrap_err("create workspace mirror tempdir")?;
        let mirror_root = tempdir.path().to_path_buf();

        for entry in std::fs::read_dir(&workspace_root)
            .wrap_err_with(|| format!("read workspace root {}", workspace_root.display()))?
        {
            let entry = entry?;
            let file_name = entry.file_name();
            let file_name_str = file_name.to_string_lossy();
            if file_name_str == "target" {
                continue;
            }

            let source_path = entry.path();
            let destination_path = mirror_root.join(&file_name);
            if file_name_str == "Cargo.lock" {
                std::fs::copy(&source_path, &destination_path).wrap_err_with(|| {
                    format!(
                        "copy {} into workspace mirror {}",
                        source_path.display(),
                        destination_path.display()
                    )
                })?;
                continue;
            }

            symlink_path(&source_path, &destination_path).wrap_err_with(|| {
                format!(
                    "symlink {} into workspace mirror {}",
                    source_path.display(),
                    destination_path.display()
                )
            })?;
        }

        Ok(WorkspaceMirror {
            backing: MirrorBacking::Temp(tempdir),
            current_dir_relative,
        })
    })
    .await
}

/// Synchronize a deterministic persistent workspace mirror under
/// `<cache_dir>/pinned-mirrors/<key>/mirror` so warm `stow build` runs keep
/// a stable workspace root and leave `Cargo.lock`'s mtime untouched when its
/// bytes already match `lockfile_toml` (stow#1631).
async fn sync_persistent_workspace_mirror(
    project: &ProjectFacts,
    source_root: &Path,
    mirror_dir: &Path,
    lockfile_toml: &str,
) -> stow_types::error::Result<WorkspaceMirror> {
    let workspace_root = source_root.to_path_buf();
    let mirror_root = mirror_dir.to_path_buf();
    let current_dir_relative = project.current_dir_relative.clone();
    let lockfile_toml = lockfile_toml.to_owned();
    smol::unblock(move || {
        std::fs::create_dir_all(&mirror_root)
            .wrap_err_with(|| format!("create workspace mirror {}", mirror_root.display()))?;

        let mut wanted = BTreeSet::new();
        for entry in std::fs::read_dir(&workspace_root)
            .wrap_err_with(|| format!("read workspace root {}", workspace_root.display()))?
        {
            let entry = entry?;
            let file_name = entry.file_name();
            let file_name_str = file_name.to_string_lossy();
            if matches!(file_name_str.as_ref(), "target" | "Cargo.lock") {
                continue;
            }
            wanted.insert(file_name.clone());
            let source_path = entry.path();
            let destination_path = mirror_root.join(&file_name);
            let same_link =
                std::fs::read_link(&destination_path).is_ok_and(|existing| existing == source_path);
            if !same_link {
                remove_mirror_entry(&destination_path)?;
                symlink_path(&source_path, &destination_path).wrap_err_with(|| {
                    format!(
                        "symlink {} into workspace mirror {}",
                        source_path.display(),
                        destination_path.display()
                    )
                })?;
            }
        }

        for existing in std::fs::read_dir(&mirror_root)
            .wrap_err_with(|| format!("read workspace mirror {}", mirror_root.display()))?
        {
            let existing = existing?;
            let name = existing.file_name();
            if name == "Cargo.lock" || wanted.contains(&name) {
                continue;
            }
            remove_mirror_entry(&existing.path())?;
        }

        let lock_path = mirror_root.join("Cargo.lock");
        let already_matches =
            std::fs::read_to_string(&lock_path).is_ok_and(|current| current == lockfile_toml);
        if !already_matches {
            std::fs::write(&lock_path, &lockfile_toml)
                .wrap_err_with(|| format!("write pinned lockfile {}", lock_path.display()))?;
        }

        Ok(WorkspaceMirror {
            backing: MirrorBacking::Persistent(mirror_root),
            current_dir_relative,
        })
    })
    .await
}

fn remove_mirror_entry(path: &Path) -> stow_types::error::Result<()> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        // On Windows a directory symlink is removed with `remove_dir`,
        // while a file symlink or Unix symlink is removed with `remove_file`.
        std::fs::remove_file(path)
            .or_else(|_| std::fs::remove_dir(path))
            .wrap_err_with(|| format!("remove {}", path.display()))
    } else if meta.is_file() {
        std::fs::remove_file(path).wrap_err_with(|| format!("remove {}", path.display()))
    } else {
        stow_types::fs::remove_dir_all(path).wrap_err_with(|| format!("remove {}", path.display()))
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct UpgradePassSummary {
    applied: usize,
    already_satisfied: usize,
    source_absent: usize,
    yanked: usize,
    skipped_conflicts: usize,
}

trait UpgradeRunner {
    fn attempt<'a>(
        &'a mut self,
        upgrade: &'a CompatibleUpgrade,
    ) -> BoxFuture<'a, stow_types::error::Result<UpgradeAttempt>>;
}

struct MirrorUpgradeRunner<'a> {
    mirror: &'a WorkspaceMirror,
    env: &'a SessionEnv,
    manifest_path: PathBuf,
    lockfile_path: PathBuf,
    current_versions: BTreeMap<String, BTreeSet<semver::Version>>,
    allow_online: bool,
}

impl UpgradeRunner for MirrorUpgradeRunner<'_> {
    fn attempt<'a>(
        &'a mut self,
        upgrade: &'a CompatibleUpgrade,
    ) -> BoxFuture<'a, stow_types::error::Result<UpgradeAttempt>> {
        async move {
            let attempt = try_apply_upgrade(
                self.mirror,
                self.env,
                &self.manifest_path,
                &self.current_versions,
                upgrade,
                self.allow_online,
            )
            .await?;
            if matches!(attempt, UpgradeAttempt::Applied | UpgradeAttempt::Deferred) {
                self.current_versions = load_current_lockfile_versions(&self.lockfile_path).await?;
            }
            Ok(attempt)
        }
        .boxed()
    }
}

async fn run_upgrade_passes<R: UpgradeRunner>(
    mut pending: Vec<CompatibleUpgrade>,
    runner: &mut R,
) -> stow_types::error::Result<UpgradePassSummary> {
    let mut summary = UpgradePassSummary::default();
    while !pending.is_empty() {
        let mut made_progress = false;
        let mut deferred = Vec::new();
        for upgrade in pending {
            match runner.attempt(&upgrade).await? {
                UpgradeAttempt::Applied => {
                    summary.applied = summary.applied.saturating_add(1);
                    made_progress = true;
                }
                UpgradeAttempt::AlreadySatisfied => {
                    summary.already_satisfied = summary.already_satisfied.saturating_add(1);
                }
                UpgradeAttempt::SourceAbsent => {
                    summary.source_absent = summary.source_absent.saturating_add(1);
                }
                UpgradeAttempt::Yanked => {
                    summary.yanked = summary.yanked.saturating_add(1);
                }
                UpgradeAttempt::Deferred => deferred.push(upgrade),
            }
        }

        if deferred.is_empty() {
            break;
        }
        if !made_progress {
            summary.skipped_conflicts = summary.skipped_conflicts.saturating_add(deferred.len());
            for upgrade in deferred {
                tracing::warn!(
                    crate_name = %upgrade.crate_name,
                    from_version = %upgrade.from_version,
                    to_version = %upgrade.to_version,
                    "skipping compatible upgrade because cargo could not resolve it after retrying the remaining upgrade set"
                );
            }
            break;
        }
        pending = deferred;
    }
    Ok(summary)
}

async fn apply_selected_upgrades(
    project: &ProjectFacts,
    env: &SessionEnv,
    mirror: &WorkspaceMirror,
    selected: &[CompatibleUpgrade],
    allow_online: bool,
) -> stow_types::error::Result<usize> {
    let started = Instant::now();
    let mut ordered = selected.to_vec();
    ordered.sort_by(|left, right| {
        left.depth
            .cmp(&right.depth)
            .then(
                right
                    .upgraded_artifact_count
                    .cmp(&left.upgraded_artifact_count),
            )
            .then(left.crate_name.cmp(&right.crate_name))
            .then(left.to_version.cmp(&right.to_version))
    });
    let manifest_path = mirror_manifest_path(project, mirror)?;
    let lockfile_path = mirror.root().join("Cargo.lock");
    let current_versions = load_current_lockfile_versions(&lockfile_path).await?;
    let mut runner = MirrorUpgradeRunner {
        mirror,
        env,
        manifest_path,
        lockfile_path,
        current_versions,
        allow_online,
    };
    let summary = run_upgrade_passes(ordered, &mut runner).await?;

    tracing::info!(
        total_candidates = selected.len(),
        applied = summary.applied,
        already_satisfied = summary.already_satisfied,
        source_absent = summary.source_absent,
        yanked = summary.yanked,
        skipped_conflicts = summary.skipped_conflicts,
        elapsed_ms = started.elapsed().as_millis(),
        "applied compatible dependency upgrades for this stow run"
    );

    Ok(summary.applied)
}

/// The outcome of one `cargo update --precise` attempt against the mirror.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpgradeAttempt {
    /// The pin moved; the lockfile changed and progress was made.
    Applied,
    /// A previous update already landed the target version.
    AlreadySatisfied,
    /// The source version is gone from the lockfile entirely.
    SourceAbsent,
    /// The target version was yanked on the registry; retrying cannot resolve it.
    Yanked,
    /// Cargo could not resolve this pin in the current lockfile state;
    /// retry after the rest of the set makes progress.
    Deferred,
}

/// Classify a failed `cargo update --precise` invocation's stderr: a yanked
/// target version can never resolve on retry and is skipped quietly rather
/// than deferred and retried.
fn classify_failed_upgrade_stderr(stderr: &str) -> UpgradeAttempt {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("was yanked")
        || lower.contains("is yanked")
        || lower.contains("has been yanked")
        || lower.contains("yanked version")
    {
        UpgradeAttempt::Yanked
    } else {
        UpgradeAttempt::Deferred
    }
}

fn stderr_may_need_online_index_refresh(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("--offline") || lower.contains("attempting to make an http request") {
        return true;
    }
    if lower.contains("candidate versions found which didn't match") {
        return false;
    }
    lower.contains("failed to select a version")
        || lower.contains("did not match any")
        || lower.contains("no matching package")
}

async fn run_cargo_update_precise(
    mirror: &WorkspaceMirror,
    env: &SessionEnv,
    manifest_path: &Path,
    package_spec: &str,
    precise: &str,
    offline: bool,
) -> stow_types::error::Result<std::process::Output> {
    let mut command = Command::new("cargo");
    command
        .env_clear()
        .envs(env.environ().iter().map(|(key, value)| (key, value)))
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
        .arg("update");
    if offline {
        command.arg("--offline");
    }
    command
        .arg("--manifest-path")
        .arg(manifest_path)
        .arg("-p")
        .arg(package_spec)
        .arg("--precise")
        .arg(precise)
        .current_dir(mirror.current_dir())
        .output()
        .await
        .wrap_err_with(|| format!("run cargo update for {package_spec}"))
}

/// One `cargo update --precise` attempt for `upgrade` against the mirror's
/// current lockfile state. Tries `--offline` first and retries once online
/// when allowed and the local sparse index cache lacks the target version.
async fn try_apply_upgrade(
    mirror: &WorkspaceMirror,
    env: &SessionEnv,
    manifest_path: &Path,
    current_versions: &BTreeMap<String, BTreeSet<semver::Version>>,
    upgrade: &CompatibleUpgrade,
    allow_online: bool,
) -> stow_types::error::Result<UpgradeAttempt> {
    let current = current_versions
        .get(&upgrade.crate_name)
        .cloned()
        .unwrap_or_default();
    if !current.contains(&upgrade.from_version) {
        if current.contains(&upgrade.to_version) {
            tracing::info!(
                crate_name = %upgrade.crate_name,
                from_version = %upgrade.from_version,
                to_version = %upgrade.to_version,
                "compatible upgrade already satisfied by a previous cargo update"
            );
            return Ok(UpgradeAttempt::AlreadySatisfied);
        }
        tracing::info!(
            crate_name = %upgrade.crate_name,
            from_version = %upgrade.from_version,
            to_version = %upgrade.to_version,
            "skipping compatible upgrade because source version is no longer present in the current lockfile"
        );
        return Ok(UpgradeAttempt::SourceAbsent);
    }

    let package_spec = format!("{}@{}", upgrade.crate_name, upgrade.from_version);
    let precise = upgrade.to_version.to_string();
    let mut output =
        run_cargo_update_precise(mirror, env, manifest_path, &package_spec, &precise, true).await?;
    if output.status.success() {
        return Ok(UpgradeAttempt::Applied);
    }

    let mut stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    let mut attempt = classify_failed_upgrade_stderr(&stderr);
    if allow_online
        && attempt != UpgradeAttempt::Yanked
        && stderr_may_need_online_index_refresh(&stderr)
    {
        tracing::debug!(
            crate_name = %upgrade.crate_name,
            from_version = %upgrade.from_version,
            to_version = %upgrade.to_version,
            "offline cargo update missed target version; retrying with sparse index refresh"
        );
        output =
            run_cargo_update_precise(mirror, env, manifest_path, &package_spec, &precise, false)
                .await?;
        if output.status.success() {
            return Ok(UpgradeAttempt::Applied);
        }
        stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        attempt = classify_failed_upgrade_stderr(&stderr);
    }
    match attempt {
        UpgradeAttempt::Yanked => {
            tracing::debug!(
                crate_name = %upgrade.crate_name,
                from_version = %upgrade.from_version,
                to_version = %upgrade.to_version,
                status = %output.status,
                stderr,
                "skipping compatible upgrade because target version is yanked"
            );
        }
        _ => {
            tracing::warn!(
                crate_name = %upgrade.crate_name,
                from_version = %upgrade.from_version,
                to_version = %upgrade.to_version,
                status = %output.status,
                stderr,
                "deferring compatible upgrade because cargo could not resolve it in the current lockfile state"
            );
        }
    }
    Ok(attempt)
}

async fn load_current_lockfile_versions(
    lockfile_path: &Path,
) -> stow_types::error::Result<BTreeMap<String, BTreeSet<semver::Version>>> {
    let lockfile_path = lockfile_path.to_path_buf();
    smol::unblock(move || {
        let lockfile = cargo_lock::Lockfile::load(&lockfile_path).map_err(|error| {
            stow_types::stow_error!("load lockfile {}: {error}", lockfile_path.display())
        })?;
        let mut versions = BTreeMap::<String, BTreeSet<semver::Version>>::new();
        for package in lockfile.packages {
            if package.source.is_none() {
                continue;
            }
            versions
                .entry(package.name.to_string())
                .or_default()
                .insert(package.version);
        }
        Ok(versions)
    })
    .await
}

fn mirror_manifest_path(
    project: &ProjectFacts,
    mirror: &WorkspaceMirror,
) -> stow_types::error::Result<PathBuf> {
    relative_path(&project.workspace_root, &project.manifest_path)
        .map(|relative| mirror.root().join(relative))
}

fn rewrite_args_for_mirror(
    cargo_args: &[OsString],
    project: &ProjectFacts,
    mirror: &WorkspaceMirror,
) -> stow_types::error::Result<Vec<OsString>> {
    rewrite_args_for_root(cargo_args, project, mirror.root())
}

fn rewrite_args_for_root(
    cargo_args: &[OsString],
    project: &ProjectFacts,
    root: &Path,
) -> stow_types::error::Result<Vec<OsString>> {
    let mut rewritten = Vec::with_capacity(cargo_args.len());
    let mut iter = cargo_args.iter();
    let mut saw_manifest_path = false;

    while let Some(arg) = iter.next() {
        let Some(arg_str) = arg.to_str() else {
            rewritten.push(arg.clone());
            continue;
        };

        if let Some(path) = arg_str.strip_prefix("--manifest-path=") {
            let rewritten_path = rewrite_path_for_root(
                project,
                root,
                &resolve_user_path(project.current_dir(), path),
            )?;
            rewritten.push(OsString::from(format!(
                "--manifest-path={}",
                rewritten_path.display()
            )));
            saw_manifest_path = true;
            continue;
        }

        rewritten.push(arg.clone());
        if arg_str == "--manifest-path" {
            let value = iter
                .next()
                .ok_or_else(|| stow_types::stow_error!("missing value after --manifest-path"))?;
            let value_str = value
                .to_str()
                .ok_or_else(|| stow_types::stow_error!("manifest path is not valid UTF-8"))?;
            let rewritten_path = rewrite_path_for_root(
                project,
                root,
                &resolve_user_path(project.current_dir(), value_str),
            )?;
            rewritten.push(rewritten_path.into_os_string());
            saw_manifest_path = true;
            continue;
        }

        if arg_str == "--target" {
            let value = iter
                .next()
                .ok_or_else(|| stow_types::stow_error!("missing value after --target"))?;
            rewritten.push(value.clone());
        }
    }

    if !saw_manifest_path {
        let manifest_path = rewrite_path_for_root(project, root, &project.manifest_path)?;
        rewritten.push(OsString::from("--manifest-path"));
        rewritten.push(manifest_path.into_os_string());
    }

    Ok(rewritten)
}

fn rewrite_path_for_root(
    project: &ProjectFacts,
    root: &Path,
    path: &Path,
) -> stow_types::error::Result<PathBuf> {
    let relative = relative_path(&project.workspace_root, path)?;
    Ok(root.join(relative))
}

fn relative_path(root: &Path, path: &Path) -> stow_types::error::Result<PathBuf> {
    // Both sides through the same lossy canonicalization: the spelled
    // manifest often does not exist yet, while the root always does, so
    // a plain `canonicalize` + fallback resolves one side through a
    // symlink (macOS `/var -> /private/var`, Windows short-name temp
    // dirs) and leaves the other spelled — the prefix check then fails
    // on a path that is inside the root.
    crate::workspace_deps::canonicalize_or_original(path)
        .strip_prefix(crate::workspace_deps::canonicalize_or_original(root))
        .map(Path::to_path_buf)
        .map_err(|_| {
            stow_types::stow_error!(
                "path {} is outside workspace root {}",
                path.display(),
                root.display()
            )
        })
}

/// Transparent cargo pass-through with no `RUSTC_WRAPPER` and no env mutations.
///
/// Used by the resolver-failed fast fallback so `stow check` cannot be slower
/// than `cargo check` — which means it must look exactly like `cargo check`
/// to the toolchain. Returns cargo's own exit status, success or not (stow#652).
async fn run_cargo_passthrough(
    project: &ProjectContext,
    action: &str,
    cargo_args: &[OsString],
    current_dir: &Path,
    isolation: &crate::isolation::Isolation,
) -> stow_types::error::Result<ExitStatus> {
    if let Some(confinement) = isolation.level.confinement() {
        return run_cargo_passthrough_sandboxed(
            project,
            action,
            cargo_args,
            current_dir,
            confinement,
            isolation,
        )
        .await;
    }
    let status = passthrough_command(project, action, cargo_args, current_dir)
        .await?
        .status()
        .await
        .wrap_err_with(|| format!("run cargo {action} (passthrough)"))?;
    // Cargo's status is back, so its resolution — the only stretch that
    // needs the package-cache lock exclusively — is over: drains may
    // derive again (stow#667).
    project.foreground.release();
    Ok(status)
}

/// The passthrough's sandboxed form (stow#779): no `RUSTC_WRAPPER`, no
/// session — the sandbox alone enforces the boundary. At `strict` and
/// `offline` the dependencies are fetched on the host first and cargo
/// runs `--offline` inside; at `protect` cargo fetches for itself through
/// the sandbox's proxy. With no facades there is no IPC router either: an
/// `offline` build's only channel out does not exist, which is the point.
async fn run_cargo_passthrough_sandboxed(
    project: &ProjectContext,
    action: &str,
    cargo_args: &[OsString],
    current_dir: &Path,
    confinement: crate::isolation::Confinement,
    isolation: &crate::isolation::Isolation,
) -> stow_types::error::Result<ExitStatus> {
    if confinement.is_allowlist() {
        crate::sandbox::fetch_dependencies(current_dir, cargo_args).await?;
    }
    let mold_args = project.mold.config_args().await?;
    let mut argv = Vec::with_capacity(cargo_args.len() + mold_args.len() * 2 + 2);
    argv.push(OsString::from(action));
    for config_arg in mold_args.iter() {
        argv.push(OsString::from("--config"));
        argv.push(OsString::from(config_arg));
    }
    argv.extend(cargo_args.iter().cloned());
    if confinement.is_allowlist()
        && !argv
            .iter()
            .any(|arg| arg == "--offline" || arg == "--frozen")
    {
        argv.push(OsString::from("--offline"));
    }
    let mut envs: Vec<(OsString, OsString)> = Vec::new();
    if project.env.var_os("CARGO_TARGET_DIR").is_none() && !has_explicit_target_dir(cargo_args) {
        envs.push((
            OsString::from("CARGO_TARGET_DIR"),
            project.facts.workspace_root.join("target").into_os_string(),
        ));
    }
    let target_dir = resolved_target_dir(&project.facts, &project.env, cargo_args, current_dir);
    let build_dir = cargo_build_dir(&project.facts, &project.env, cargo_args, current_dir).await?;
    let runtime = std::env::current_exe().wrap_err("resolve current executable")?;
    // The workspace root plus the manifest directory `current_dir`
    // walks up to: a member's cargo reads its workspace root manifest,
    // and a mirrored run's sources link into the real workspace — both
    // spellings are covered.
    let mut source_roots = vec![project.facts.workspace_root.clone()];
    let manifest_root = enclosing_manifest_dir(current_dir);
    if !source_roots.contains(&manifest_root) {
        source_roots.push(manifest_root);
    }
    let is_test_action = matches!(action, "test" | "nextest");
    let test_sandbox_config = if is_test_action {
        Some(crate::config::load_test_sandbox_config(&project.env)?)
    } else {
        None
    };
    let test_pure_writes = test_sandbox_config
        .as_ref()
        .filter(|cfg| cfg.mode == crate::test_sandbox::TestSandboxMode::Pure)
        .map(|cfg| cfg.write.as_slice());
    let run_dir = crate::daemon::RunDir::locate_resolved()?;
    let request = crate::sandbox::SandboxRequest {
        confinement,
        isolation,
        lockfile_root: &project.facts.workspace_root,
        source_roots: &source_roots,
        target_dir: &target_dir,
        build_dir: build_dir.as_deref(),
        run_dir: &run_dir,
        shims_dir: None,
        runtime_executable: &runtime,
        rustc_executable: Path::new(project.build_rustc.executable()),
        host_target: project.facts.host_target.as_str(),
        cargo_dir: current_dir,
        cargo_args,
        ipc: None,
        is_test_action,
        test_pure_writes,
    };
    envs.extend(crate::sandbox::prepare_toolchain().await?);
    let sandbox = crate::sandbox::BuildSandbox::create(request).await?;
    envs.push((
        OsString::from("CARGO_TARGET_DIR"),
        target_dir.into_os_string(),
    ));
    let command = crate::sandbox::SandboxedCommand::new("cargo", &argv, &envs, current_dir)?;
    let status = sandbox
        .status(&command)
        .await
        .wrap_err_with(|| format!("run cargo {action} (sandboxed passthrough)"))?;
    project.foreground.release();
    Ok(status)
}

/// The nearest ancestor of `dir` that holds a `Cargo.toml` — where cargo
/// finds the manifest it walks up to. `dir` itself when none names one.
fn enclosing_manifest_dir(dir: &Path) -> PathBuf {
    let dir = crate::workspace_deps::canonicalize_or_original(dir);
    dir.ancestors()
        .find(|ancestor| ancestor.join("Cargo.toml").exists())
        .map_or_else(|| dir.clone(), Path::to_path_buf)
}

/// The passthrough's cargo invocation: the action, the build's mold
/// selection as `--config` arguments — awaited before the command is
/// built, so no cargo build assembles ahead of the provisioning
/// (stow#653) — then the user's own arguments.
async fn passthrough_command(
    project: &ProjectContext,
    action: &str,
    cargo_args: &[OsString],
    current_dir: &Path,
) -> stow_types::error::Result<Command> {
    let mold_args = project.mold.config_args().await?;
    let mut command = Command::new("cargo");
    command.arg(action);
    for config_arg in mold_args.iter() {
        command.arg("--config").arg(config_arg);
    }
    command.args(cargo_args).current_dir(current_dir);
    if project.env.var_os("CARGO_TARGET_DIR").is_none() && !has_explicit_target_dir(cargo_args) {
        command.env(
            "CARGO_TARGET_DIR",
            project.facts.workspace_root.join("target").into_os_string(),
        );
    }
    Ok(command)
}

/// The launch plan for one cargo invocation under the stow wrapper: the
/// resolved workspace context plus the cache inputs earlier phases
/// computed for this build.
struct CargoRunPlan<'a> {
    project: &'a ProjectContext,
    /// When building inside a workspace mirror, the mirror's `ProjectFacts`
    /// so the daemon session's analysis and miss journal read the mirror's
    /// `Cargo.lock` while `DriverFacts::real_workspace_root` still tracks
    /// the real workspace.
    analysis_facts: Option<&'a ProjectFacts>,
    config: Option<&'a StowConfig>,
    action: &'a str,
    cargo_args: &'a [OsString],
    source_root: &'a Path,
    current_dir: &'a Path,
    /// `Some` means the build's cache-policy directory must exist before
    /// cargo starts — inside the build's scratch directory — and carries
    /// the allow markers to seed it with: the mirror paths' completed
    /// analysis, or an empty list on the deferred path, whose entries
    /// the in-build enrichment commits later (stow#347, stow#630).
    cache_policy_entries: Option<&'a [CachePolicyEntry]>,
    public_cache_mode: &'a PublicCacheMode,
    /// The build's per-side unit node table — the lib nodes' `(crate,
    /// version, side, cargo-resolved feature set)` plus the spelled
    /// `--target` fact — for the wrapper's semantic identity and miss
    /// path (stow#615). `None` carries no graph.
    unit_nodes: Option<&'a crate::unit_node::UnitNodeTable>,
    prefetch_artifacts: Option<&'a [PrefetchArtifact]>,
    /// The serve map the facades answer their uncovered checks from —
    /// `None` exports no map file and every invocation plans.
    servable_units: Option<&'a crate::facade::ServeMap>,
    /// The analysis's inexact superset-hit report — the direct-dep
    /// entries above every superset-served node (stow#882). Journaled
    /// beside the build's misses after cargo exits; a detached drain
    /// posts it behind the same `PoW` admission.
    inexact_entries: Option<&'a [DependencyGraphEntry]>,
    /// The analysis deferral: `true` when the facts this build starts
    /// with came from the filesystem-only pass and the full graph
    /// analysis is owed to the build while cargo runs (stow#347).
    /// `false` on the mirror paths: they already paid the full analysis
    /// for their pinned graph.
    deferred_analysis: bool,
    semantic_fallback_enabled: bool,
    covered_units: usize,
    /// The level the build's cargo, build scripts and proc macros run at
    /// (stow#1000).
    isolation: &'a crate::isolation::Isolation,
}

/// The build's cargo run under the wrapper. Returns cargo's own exit
/// status, success or not — the status travels up to the caller that
/// owns what the build leaves behind, and only the top of the command
/// turns it into the process's exit (stow#652).
/// The build's pre-cargo state — everything `run_cargo` lays out before
/// the build's session opens and cargo spawns: the wrapper shims, the argv
/// and the environment cargo reads.
struct CargoRunSetup {
    wrappers: crate::commands::WrapperCommands,
    launch: CargoLaunch,
}

async fn prepare_cargo_run(plan: &CargoRunPlan<'_>) -> stow_types::error::Result<CargoRunSetup> {
    let wrappers =
        tracing::debug_span!("stow.precargo.detect_wrappers").in_scope(detect_wrapper_commands)?;
    let argv = cargo_argv(plan).await?;
    let envs = tracing::debug_span!("stow.precargo.export_env")
        .in_scope(|| collect_wrapper_env(plan, &wrappers));
    Ok(CargoRunSetup {
        wrappers,
        launch: CargoLaunch { argv, envs },
    })
}

/// The facts the build's session opens with, gathered from what the
/// driver's analysis settled before cargo starts.
fn session_facts(
    plan: &CargoRunPlan<'_>,
    toolchain: &crate::toolchain::BuildToolchain,
    registry_sources: crate::RegistrySources,
    build_dir: Option<PathBuf>,
) -> stow_types::error::Result<crate::daemon::session::SessionFacts> {
    let project = plan.project;
    let driver_project = plan
        .analysis_facts
        .map_or_else(|| project.facts.clone(), Clone::clone);
    let real_workspace_root = (driver_project.workspace_root != project.facts.workspace_root)
        .then(|| project.facts.workspace_root.clone());
    let roots = resolved_output_roots(
        &project.facts,
        &project.env,
        plan.cargo_args,
        plan.current_dir,
        build_dir,
    );
    let rustc_extra_args =
        rustc_wrapper_extra_args(plan.source_root, &project.env, &roots, plan.config)?;
    Ok(crate::daemon::session::SessionFacts {
        build: crate::daemon::session::BuildFacts {
            environ: project.env.environ().to_vec(),
            cwd: project.env.cwd().to_owned(),
            toolchain: toolchain.facts(),
            config: plan.config.cloned(),
            isolation: plan.isolation.level,
            public_cache_disabled: !plan.public_cache_mode.is_enabled(),
            public_cache_target: Some(project.facts.target.clone()),
            roots,
            refusal_policy: crate::daemon::session::invocation::RefusalPolicy::of_this_build(),
            registry_sources,
            rustc_extra_args,
        },
        driver: crate::daemon::session::DriverFacts {
            project: driver_project,
            real_workspace_root,
            build_rustc: project.build_rustc.executable().to_owned(),
            seed: crate::daemon::session::Seed {
                serve_map: plan.servable_units.cloned(),
                cache_policy_entries: plan.cache_policy_entries.map(<[_]>::to_vec),
                unit_nodes: plan.unit_nodes.cloned(),
                prefetch_artifacts: plan.prefetch_artifacts.map(<[_]>::to_vec),
                semantic_fallback_enabled: plan.semantic_fallback_enabled,
                deferred: plan.deferred_analysis,
                inexact_entries: plan.inexact_entries.unwrap_or(&[]).to_vec(),
            },
        },
    })
}

async fn run_cargo(plan: &CargoRunPlan<'_>) -> stow_types::error::Result<ExitStatus> {
    let CargoRunPlan {
        project,
        config,
        action,
        covered_units,
        ..
    } = *plan;
    let (setup, registry_sources) = futures_util::try_join!(
        prepare_cargo_run(plan),
        crate::RegistrySources::from_lockfile(plan.source_root, &project.env)
            .instrument(tracing::debug_span!("stow.precargo.registry_sources")),
    )?;
    let CargoRunSetup { wrappers, launch } = setup;

    // Every rustc invocation this cargo run spawns is a wrapper that asks
    // the build's session on the daemon what to do, so the whole build
    // shares the daemon's one transport — one pooled connection, one QUIC
    // endpoint (stow#347). The driver-built wrapper base lands here: the
    // task spawned in `run_inner` has been running beside mold's
    // provisioning and the analysis, so this await is almost always an
    // immediate take (stow#608).
    let toolchain = join_toolchain(&project.toolchain).await?;
    // Cargo's own answer, asked once: the daemon's output roots and the
    // sandbox's grant are the same directory.
    let build_dir = cargo_build_dir(
        &project.facts,
        &project.env,
        plan.cargo_args,
        plan.current_dir,
    )
    .await?;
    let facts = session_facts(plan, &toolchain, registry_sources, build_dir.clone())?;
    let exe = std::env::current_exe().wrap_err("resolve the current executable")?;
    let settings = crate::daemon::Settings::from_env()?;
    let session = crate::daemon::client::DaemonSession::open(exe.clone(), facts, settings).await?;
    // The release task rides the session's resolution signal: once cargo
    // holds the package-cache lock only shared, a drain's cargo can no
    // longer make this build wait (stow#667).
    let release_hold = spawn_hold_release(session.resolution_done(), project.foreground.clone());
    let mut cargo_run = spawn_cargo_run(
        plan,
        &session,
        exe,
        settings,
        &wrappers,
        launch,
        build_dir.as_deref(),
    )
    .await?;

    let before = coverage_snapshot(config).await;

    tracing::debug!("stow.precargo.cargo_spawn");
    // A daemon that dies or drops the session mid-build fails the build,
    // naming it: nothing decides in this process in its place. Cargo's
    // future is dropped with the select, and with it cargo.
    let status = tokio::select! {
        status = cargo_run.status() => {
            status.wrap_err_with(|| format!("run cargo {action}"))
        }
        reason = session.lost() => Err(stow_types::stow_error!("{reason}")),
    };
    // The release task stops with cargo, whichever way cargo ended — a
    // hold released after this build ends would open the gate on a lie.
    stop_build_task(release_hold).await;
    let status = status?;
    finish_cargo_run(plan, cargo_run, session, status, before, covered_units).await
}

/// The build's tail once cargo has exited: the run — and with it a
/// sandbox — is released, the session ends — its analysis stops and the
/// last unit's store and miss observation drain (stow#618) — then
/// coverage reports and the miss journal run in the same order on either
/// transport (stow#317, stow#667).
async fn finish_cargo_run(
    plan: &CargoRunPlan<'_>,
    cargo_run: CargoRun,
    session: crate::daemon::client::DaemonSession,
    status: ExitStatus,
    before: CoverageSnapshot,
    covered_units: usize,
) -> stow_types::error::Result<ExitStatus> {
    // Cargo has exited, so every wrapper has, and the relay's connections
    // close with the sandbox.
    drop(cargo_run);
    // On Windows the daemon starts the drain once it has ended the session
    // (`Session::conclude`): this process may run inside the job object of
    // a cargo (`cargo stow`) that ends with every process it holds, a drain
    // started here included. The drain must find the gate open, so the
    // hold is given up before the session ends.
    #[cfg(windows)]
    plan.project.foreground.release();
    // The session drains the last connections' post-compile bookkeeping
    // and writes the miss journal as it ends — the build's compile
    // observations are its miss list (stow#317), a failed build's units
    // included — and removes its directory.
    let end = session.end().await?;
    if let Some(config) = plan.config {
        if status.success() {
            report_cache_coverage(config, before, covered_units).await;
        }
        plan.project.foreground.release();
        // Misses, admissions and the usage report exist only to reach the
        // network; the local-only and off cache modes keep none of them.
        #[cfg(not(windows))]
        if config.cache.reaches_network() {
            admit_build_misses(plan, config).await;
        }
    }
    // A request the session refused fails the build, whatever cargo made
    // of it: a one-way report has no answer to carry the refusal, so it
    // is raised here, naming the field of each.
    if !end.refusals.is_empty() {
        return Err(stow_types::stow_error!(
            "the stow daemon refused {} request(s) of this build: {}",
            end.refusals.len(),
            end.refusals.join("; ")
        ));
    }
    Ok(status)
}

/// A detached drain posts the build's miss admission — the command returns
/// as soon as cargo does. The caller has given up the foreground hold
/// first: the drain this build spawns must find the gate open (stow#667).
#[cfg(not(windows))]
async fn admit_build_misses(plan: &CargoRunPlan<'_>, config: &StowConfig) {
    // The day's usage report posts from the detached drain — never on the
    // build's wall clock — so a due report is a reason to spawn that drain
    // even when this build leaves no journal (stow#889).
    let report_due = crate::report::report_due_today(config).await;
    let facts = &plan.project.facts;
    let target_dir =
        resolved_target_dir(facts, &plan.project.env, plan.cargo_args, plan.current_dir);
    crate::miss_journal::spawn_drain(target_dir, plan.project.env.clone(), report_due).await;
    // One session is one build the install ran — counted here rather
    // than by the journal, whose session files the drain skips to keep
    // the count single.
    crate::report::bump_build(config).await;
}

/// The cargo invocation the build runs: the action, the build's mold
/// selection as `--config` arguments — awaited, so the command cannot
/// be assembled before the provisioning answers (stow#653) — then the
/// user's own arguments.
#[cfg(test)]
async fn cargo_command(plan: &CargoRunPlan<'_>) -> stow_types::error::Result<Command> {
    let mut command = Command::new("cargo");
    command
        .args(cargo_argv(plan).await?)
        .current_dir(plan.current_dir);
    Ok(command)
}

/// The argv a build's cargo runs with — spelled as a list so both the
/// direct spawn and the sandboxed one assemble from the same value:
/// the action, the mold selection's `--config` pairs, then the user's
/// own arguments.
async fn cargo_argv(plan: &CargoRunPlan<'_>) -> stow_types::error::Result<Vec<OsString>> {
    let mold_args = plan.project.mold.config_args().await?;
    let mut argv = Vec::with_capacity(plan.cargo_args.len() + mold_args.len() * 2 + 1);
    argv.push(OsString::from(plan.action));
    for config_arg in mold_args.iter() {
        argv.push(OsString::from("--config"));
        argv.push(OsString::from(config_arg));
    }
    argv.extend(plan.cargo_args.iter().cloned());
    Ok(argv)
}

/// One build's cargo spawn — a plain child process, or the same launch
/// inside the heel sandbox the isolation level asks for (stow#1000).
enum CargoRun {
    /// The unsandboxed spawn.
    Plain(Command),
    /// The sandbox and the command it will run; the sandbox itself stays
    /// alive until `status` returns — its drop tears the profile down
    /// around whatever cargo left running.
    Sandboxed(Box<SandboxedRun>),
}

/// The sandboxed spawn — the sandbox stays alive until `status` returns,
/// since its drop tears the profile down around whatever cargo left
/// running.
struct SandboxedRun {
    sandbox: crate::sandbox::BuildSandbox,
    command: crate::sandbox::SandboxedCommand,
}

impl CargoRun {
    async fn status(&mut self) -> stow_types::error::Result<ExitStatus> {
        match self {
            Self::Plain(command) => command.status().await.map_err(Into::into),
            Self::Sandboxed(run) => run.sandbox.status(&run.command).await,
        }
    }
}

/// The argv and environment a build's cargo launches with — one value so
/// the plain and sandboxed spawns stay identical below how the wrappers
/// reach the daemon.
struct CargoLaunch {
    argv: Vec<OsString>,
    envs: Vec<(OsString, OsString)>,
}

/// How `run_cargo` starts cargo: the plain spawn names the daemon's
/// session and run directory for its wrappers to dial; the sandboxed one
/// gives them the driver's relay, the only outbound channel a `deny
/// network*` profile leaves open (stow#779).
async fn spawn_cargo_run(
    plan: &CargoRunPlan<'_>,
    session: &crate::daemon::client::DaemonSession,
    exe: PathBuf,
    settings: crate::daemon::Settings,
    wrappers: &crate::commands::WrapperCommands,
    mut launch: CargoLaunch,
    build_dir: Option<&Path>,
) -> stow_types::error::Result<CargoRun> {
    match plan.isolation.level.confinement() {
        None => {
            launch.envs.push((
                OsString::from(crate::daemon::client::STOW_SESSION_ENV),
                crate::daemon::client::SessionLink::Direct(session.id()).encode(),
            ));
            // The wrappers dial the directory the driver resolved, whatever
            // their own environment would resolve to.
            launch.envs.push((
                OsString::from(crate::daemon::STOW_DAEMON_DIR_ENV),
                crate::daemon::RunDir::locate()?.into_os_string(),
            ));
            let mut command = Command::new("cargo");
            command
                .args(&launch.argv)
                .current_dir(plan.current_dir)
                .envs(launch.envs.iter().cloned())
                // A daemon that dies mid-build drops the cargo run, which
                // must take cargo with it.
                .kill_on_drop(true);
            Ok(CargoRun::Plain(command))
        }
        Some(confinement) => {
            sandboxed_cargo_run(
                plan,
                confinement,
                (session.id(), exe, settings),
                wrappers,
                launch,
                build_dir,
            )
            .await
        }
    }
}

/// The sandboxed half of `run_cargo`. At `strict` and `offline` the
/// dependencies land on the host first — `cargo fetch` needs network and
/// cargo-home writes the sandbox denies — and the sandboxed cargo runs
/// `--offline`, so no cargo network call can even be attempted; `protect`
/// leaves both to cargo, which has the network through the sandbox's proxy
/// and a writable cargo home. The wrappers reach the daemon through the
/// driver's relay over heel's IPC socket, the one channel every level
/// leaves open.
async fn sandboxed_cargo_run(
    plan: &CargoRunPlan<'_>,
    confinement: crate::isolation::Confinement,
    (session, exe, settings): (
        crate::daemon::session::SessionId,
        PathBuf,
        crate::daemon::Settings,
    ),
    wrappers: &crate::commands::WrapperCommands,
    mut launch: CargoLaunch,
    build_dir: Option<&Path>,
) -> stow_types::error::Result<CargoRun> {
    if confinement.is_allowlist() {
        crate::sandbox::fetch_dependencies(plan.current_dir, plan.cargo_args).await?;
    }
    let router = crate::daemon::relay::router(session, exe, settings);
    if confinement.is_allowlist()
        && !launch
            .argv
            .iter()
            .any(|arg| arg == "--offline" || arg == "--frozen")
    {
        launch.argv.push(OsString::from("--offline"));
    }
    let target_dir = resolved_target_dir(
        &plan.project.facts,
        &plan.project.env,
        plan.cargo_args,
        plan.current_dir,
    );
    let shims_dir = Path::new(&wrappers.rustc).parent().ok_or_else(|| {
        stow_types::stow_error!("rustc wrapper shim {} has no parent", wrappers.rustc)
    })?;
    // The mirror build compiles inside the mirror, whose sources are
    // links into the real workspace — both must be readable.
    let source_roots: Vec<PathBuf> = if plan.source_root == plan.project.facts.workspace_root {
        vec![plan.source_root.to_path_buf()]
    } else {
        vec![
            plan.source_root.to_path_buf(),
            plan.project.facts.workspace_root.clone(),
        ]
    };
    let is_test_action = matches!(plan.action, "test" | "nextest");
    let test_sandbox_config = if is_test_action {
        Some(crate::config::load_test_sandbox_config(&plan.project.env)?)
    } else {
        None
    };
    let test_pure_writes = test_sandbox_config
        .as_ref()
        .filter(|cfg| cfg.mode == crate::test_sandbox::TestSandboxMode::Pure)
        .map(|cfg| cfg.write.as_slice());
    let run_dir = crate::daemon::RunDir::locate_resolved()?;
    let request = crate::sandbox::SandboxRequest {
        confinement,
        isolation: plan.isolation,
        lockfile_root: plan.source_root,
        source_roots: &source_roots,
        target_dir: &target_dir,
        build_dir,
        run_dir: &run_dir,
        shims_dir: Some(shims_dir),
        runtime_executable: &wrappers.runtime_executable,
        rustc_executable: Path::new(plan.project.build_rustc.executable()),
        host_target: plan.project.facts.host_target.as_str(),
        cargo_dir: plan.current_dir,
        cargo_args: plan.cargo_args,
        ipc: Some(router),
        is_test_action,
        test_pure_writes,
    };
    launch
        .envs
        .extend(crate::sandbox::prepare_toolchain().await?);
    let sandbox = crate::sandbox::BuildSandbox::create(request).await?;
    let endpoint = sandbox.ipc_endpoint().ok_or_else(|| {
        stow_types::stow_error!("the build sandbox's IPC server exposed no endpoint")
    })?;
    // The env passthrough filters `CARGO_TARGET_DIR` — the target dir is
    // a grant the sandbox resolves itself, so it is spelled out here
    // rather than inherited (stow#779).
    launch.envs.push((
        OsString::from("CARGO_TARGET_DIR"),
        target_dir.into_os_string(),
    ));
    // A sandboxed wrapper holds neither the daemon's endpoint nor the
    // session's id: it names the relay, which speaks for the session.
    launch.envs.push((
        OsString::from(crate::daemon::client::STOW_SESSION_ENV),
        crate::daemon::client::SessionLink::Relay(endpoint.to_path_buf()).encode(),
    ));
    let command = crate::sandbox::SandboxedCommand::new(
        "cargo",
        &launch.argv,
        &launch.envs,
        plan.current_dir,
    )?;
    Ok(CargoRun::Sandboxed(Box::new(SandboxedRun {
        sandbox,
        command,
    })))
}

/// The build's pre-cargo coverage snapshot, instrumented as its own
/// span.
async fn coverage_snapshot(config: Option<&StowConfig>) -> CoverageSnapshot {
    CoverageSnapshot::capture(config)
        .instrument(tracing::debug_span!("stow.precargo.coverage_snapshot"))
        .await
}

/// The task `run_cargo` stops with cargo: release the foreground hold
/// the moment `resolution_done` fires — the first wrapper frame that
/// describes a real compile unit, so a `stow run` that stays up for hours
/// must not keep every drain shut (stow#667).
fn spawn_hold_release(
    resolution_done: crate::ResolutionDone,
    foreground: crate::derive_gate::ForegroundHold,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        resolution_done.wait().await;
        foreground.release();
    })
}

/// Abort a build-scoped task — the in-build analysis, the foreground
/// hold's release — and return once its future is gone, so nothing of
/// it outlives the build: no write into the scratch directory, no
/// cargo child. A panic inside it is the build's panic.
pub async fn stop_build_task(task: tokio::task::JoinHandle<()>) {
    task.abort();
    match task.await {
        Ok(()) => {}
        Err(error) if error.is_cancelled() => {}
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}

/// The environment `run_cargo` exports to its cargo: the toolchain shims
/// and the target directory. Everything a wrapper decides with lives in the
/// build's session on the daemon, so none of it travels on the
/// environment. Collected once so the plain spawn's `Command` and the
/// sandboxed `SandboxedCommand` both build on the same list (stow#779).
fn collect_wrapper_env(
    plan: &CargoRunPlan<'_>,
    wrappers: &crate::commands::WrapperCommands,
) -> Vec<(OsString, OsString)> {
    let mut envs = Vec::new();
    export_wrapper_env(&mut envs, plan, wrappers);
    envs
}

/// The shim identity a build exports: `RUSTC_WRAPPER`, the `cc`-scoped
/// compiler keys and the `CMAKE_*_COMPILER_LAUNCHER` variables — extracted because they move
/// together and keep `export_wrapper_env` readable.
fn export_wrapper_shim_envs(
    envs: &mut Vec<(OsString, OsString)>,
    wrappers: &crate::commands::WrapperCommands,
    target: &str,
) {
    envs.push((
        OsString::from("RUSTC_WRAPPER"),
        OsString::from(&wrappers.rustc),
    ));
    // The shims ride the `cc` crate's target-scoped keys for this build's
    // target rather than bare CC/CXX, the same scope `stow setup` writes —
    // other targets keep the toolchain cc-rs resolves for them. An
    // explicitly configured compiler is recorded so the shims exec it; a
    // target with nothing configured leaves the shims resolving the
    // platform toolchain per invocation.
    let scoped = target.replace(['-', '.'], "_");
    envs.push((
        OsString::from(format!("CC_{scoped}")),
        OsString::from(&wrappers.cc_compiler),
    ));
    envs.push((
        OsString::from(format!("CXX_{scoped}")),
        OsString::from(&wrappers.cxx_compiler),
    ));
    if let Some(real_cc) = crate::commands::configured_c_compiler(target) {
        envs.push((OsString::from("STOW_REAL_CC"), OsString::from(real_cc)));
    }
    if let Some(real_cxx) = crate::commands::configured_cxx_compiler(target) {
        envs.push((OsString::from("STOW_REAL_CXX"), OsString::from(real_cxx)));
    }
    envs.push((
        OsString::from("CMAKE_C_COMPILER_LAUNCHER"),
        OsString::from(&wrappers.cc_launcher),
    ));
    envs.push((
        OsString::from("CMAKE_CXX_COMPILER_LAUNCHER"),
        OsString::from(&wrappers.cc_launcher),
    ));
}

fn export_wrapper_env(
    envs: &mut Vec<(OsString, OsString)>,
    plan: &CargoRunPlan<'_>,
    wrappers: &crate::commands::WrapperCommands,
) {
    let CargoRunPlan {
        project,
        cargo_args,
        ..
    } = *plan;
    let facts = &project.facts;
    export_wrapper_shim_envs(envs, wrappers, &facts.target);
    if project.env.var_os("CARGO_TARGET_DIR").is_none() && !has_explicit_target_dir(cargo_args) {
        envs.push((
            OsString::from("CARGO_TARGET_DIR"),
            facts.workspace_root.join("target").into_os_string(),
        ));
    }
}

/// What the in-build enrichment needs: the project and config the full
/// analysis resolves, and the three places its answer lands — the
/// session's fact cell, the serve map its plans read, and the
/// policy directory the allow markers gate (stow#347).
pub struct BuildEnrichment {
    pub(crate) project: ProjectFacts,
    pub(crate) env: SessionEnv,
    pub(crate) config: StowConfig,
    pub(crate) cell: std::sync::Arc<std::sync::OnceLock<crate::AnalysisFacts>>,
    /// Replaces the build's serve map; `None` for a build that started
    /// without one.
    pub(crate) map: Option<crate::facade::ServeMapWriter>,
    /// The side that replaces the build's allow set; `None` for a build
    /// with no policy.
    pub(crate) allow: Option<cache_policy::AllowWriter>,
    /// The build fetch's completion guard: held until the consumer
    /// slices have settled — its drop releases the plans waiting on a
    /// pending serve map and the slice memo's lookups, whichever way the
    /// analysis ends (stow#347, stow#735).
    pub(crate) readiness: Option<crate::facade::ServeMapWaiters>,
    /// The policy gate's completion guard: dropped right after the
    /// coarse allow commit lands the fetched slices' entries — or by an
    /// early return — so a denied unit waits out the commit once, never
    /// the task's whole lifetime (stow#788).
    pub(crate) policy_ready: Option<crate::facade::ServeMapWaiters>,
    /// The full analysis cell's completion guard: dropped right after
    /// `cell.set(...)` lands `unit_nodes` and `prefetch_candidates` — or on
    /// early return — so a cold-build unit whose exact `c_metadata` misses a
    /// slice that carries candidate rows for its `(crate, version)` waits out
    /// the graph once instead of falling back to local compilation.
    pub(crate) analysis_ready: Option<crate::facade::ServeMapWaiters>,
    /// Held until the session's first compile-unit frame says
    /// cargo's resolution is over: only then may this task's own
    /// `--unit-graph` cargo take the package-cache lock — before that
    /// it would queue the user's real build behind a whole second
    /// resolve (stow#608).
    pub(crate) resolution_done: crate::ResolutionDone,
    /// The build's circuit handle — tripped when the index fetch finds
    /// the registry unreachable, releasing the plan path and in-flight
    /// downloads to local compile at once (stow#977).
    pub(crate) circuit: crate::circuit::BuildCircuit,
    /// Share verified slice rows and lookup tables with the compiler wrappers.
    pub(crate) slices: index::HeldSlices,
}

/// The policy gate's first commit — every crate the fetched slices
/// name that this build compiles. The marker is name-keyed, so the set
/// is a superset of every marker the full analysis could add, and a
/// crate absent from it can never gain one: that is what makes the
/// commit's `policy_ready` release the final deny answer (stow#788).
/// An over-broad allow costs the plan path one indexed lookup, never a
/// wrong serve. When the compiled-name set is not on disk yet — no
/// lockfile, no cached graph — the commit falls back to every row name
/// rather than wait on the resolve it exists to outrun.
async fn coarse_cache_policy_entries(
    config: &StowConfig,
    project: &ProjectFacts,
    env: &SessionEnv,
    slice: &index::IndexSlice,
    host_slice: Option<&index::IndexSlice>,
) -> stow_types::error::Result<(Vec<cache_policy::CachePolicyEntry>, bool)> {
    let row_names: std::collections::BTreeSet<&str> = slice
        .index
        .rows
        .iter()
        .chain(host_slice.iter().flat_map(|slice| slice.index.rows.iter()))
        .map(|row| row.crate_name.as_str())
        .collect();
    let compiled: Option<std::collections::BTreeSet<String>> =
        if let Some(graph) = expanded_graph_cached(config, project, env).await? {
            Some(
                graph
                    .entries
                    .iter()
                    .map(|entry| entry.crate_name.as_str().to_owned())
                    .collect(),
            )
        } else {
            let workspace_root = project.workspace_root.clone();
            tokio::task::spawn_blocking(move || {
                workspace_deps::lockfile_registry_packages(&workspace_root)
            })
            .await
            .wrap_err("join lockfile registry package read")??
            .map(|packages| packages.into_iter().map(|(name, _)| name).collect())
        };
    // With neither graph nor lockfile on disk the compiled set is not yet
    // written — cargo creates the lockfile during this build's own
    // resolution — so bound the commit to the manifest's direct deps, the
    // lockfile-free answer the build already has (never the whole slice),
    // and report the commit incomplete: the latch stays pending until the
    // analysis writes the exact set.
    let names: Vec<String> = if let Some(compiled) = &compiled {
        row_names
            .into_iter()
            .filter(|name| compiled.contains(*name))
            .map(str::to_owned)
            .collect()
    } else {
        let direct = collect_user_direct_dependencies(
            &project.manifest_path,
            &project.workspace_root,
            &project.metadata_args,
            &project.cargo_args,
        )
        .await?;
        let direct: std::collections::BTreeSet<String> = direct
            .into_iter()
            .map(|dep| dep.crate_name.as_str().to_owned())
            .collect();
        row_names
            .into_iter()
            .filter(|name| direct.contains(*name))
            .map(str::to_owned)
            .collect()
    };
    Ok((
        names
            .into_iter()
            .map(|crate_name| cache_policy::CachePolicyEntry {
                target: project.target.clone(),
                crate_name,
            })
            .collect(),
        compiled.is_some(),
    ))
}

/// Run the full graph analysis while cargo builds and commit what it
/// proves. Failures degrade, never fail the build: the serve map keeps
/// its filesystem-only answer, the policy directory keeps denying, and
/// the plan path keeps its conservative defaults.
pub fn spawn_build_enrichment(
    span: tracing::Span,
    work: BuildEnrichment,
) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn(
        async move {
            if let Err(error) = Box::pin(run_build_enrichment(work)).await {
                tracing::warn!(
                    error = %error,
                    "background build analysis failed; the build keeps its filesystem-only plan"
                );
            }
        }
        .instrument(span),
    )
}

/// Warm pre-settled `artifacts` asynchronously inside the daemon session
/// while cargo runs instead of blocking before cargo spawns (stow#1631).
pub fn spawn_seeded_prefetch(
    span: tracing::Span,
    config: StowConfig,
    env: SessionEnv,
    slices: index::HeldSlices,
    artifacts: Vec<PrefetchArtifact>,
    scope: prefetch::Scope,
) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn(
        async move {
            prefetch_graph_artifacts(&config, &slices, &artifacts, &env, &scope).await;
        }
        .instrument(span),
    )
}

async fn run_build_enrichment(mut work: BuildEnrichment) -> stow_types::error::Result<()> {
    // Everything the build consults downstream reads the fetched
    // generation, so the consumer slices are fetched first — the coarse
    // allow commit and the serve map's final write both follow it
    // (stow#788). The build's slice memo holds this pair, so the analysis
    // below reuses it.
    let slices = index::SliceFetches::backed_by(work.slices.clone());
    let (slice, host_slice) =
        match ensure_consumer_slices(&work.config, &work.project, &slices).await {
            Ok(slices) => slices,
            Err(error) if error.is_transport() => {
                // The registry answered nothing — one diagnostic, not a
                // stall the build re-pays per unit: trip the breaker so the
                // plan path stops offering remote serves and in-flight
                // downloads abandon, then end the enrichment. The guards'
                // drop settles `serve_map_ready` and the policy latch, so
                // every waiter releases at once to local compile (stow#977).
                work.circuit.trip(&work.config).await;
                tracing::warn!(
                    registry = %work.config.registry_base_url,
                    error = %error,
                    "stow index registry is unreachable; this build runs local-only"
                );
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
    // The policy gate commits as soon as the rows exist — before the
    // `resolution_done` gate and the second resolve. The marker is
    // name-keyed, so "the crate has any row the fetched slices carry"
    // is already the final allow answer; the guard's drop releases the
    // plan path's waiters, and an early return releases them the same
    // way (stow#788).
    if let Some(allow) = &work.allow {
        let (entries, complete) = coarse_cache_policy_entries(
            &work.config,
            &work.project,
            &work.env,
            &slice,
            host_slice.as_ref(),
        )
        .await?;
        allow.commit(&entries);
        if complete {
            drop(work.policy_ready.take());
        }
    } else {
        drop(work.policy_ready.take());
    }
    // The build's slice waiters — a `pending` map's facades, and the
    // slice memo's lookups (stow#735) — hold until coverage is knowable:
    // the fresh slices landed, the filesystem pass rebuilt the map with
    // them. Answer as soon as the fetch settles rather than after the
    // metadata resolve and the prefetch. The write clears `pending`
    // (the cached slices now exist) and the guard's drop releases the
    // waiters; an early return releases them the same way (stow#347).
    if work.readiness.is_some() {
        if let Some(map) = &work.map {
            let expanded = expanded_graph_cached(&work.config, &work.project, &work.env).await?;
            let lite = analyze_workspace_prediction_from(
                &work.project,
                &work.config,
                AnalysisInputs {
                    slice: Some(slice.clone()),
                    host_slice: host_slice.clone(),
                    expanded,
                    slice_pending: false,
                },
            )
            .await?;
            map.publish(lite.servable_units.unwrap_or_default());
        }
        drop(work.readiness.take());
    }
    let analysis = analyze_workspace_prediction(
        AnalysisScope {
            project: &work.project,
            env: &work.env,
            slices: &slices,
        },
        work.project.current_dir(),
        &work.project.manifest_path,
        &work.config,
        Some(&work.resolution_done),
    )
    .await?;
    if let Some(map) = &work.map {
        map.publish(analysis.servable_units.clone().unwrap_or_default());
    }
    // The coarse commit stayed incomplete — no lockfile and no cached
    // graph to bound it — so the analysis's exact allow set is the
    // release-worthy commit for the units still parked on the latch.
    if work.policy_ready.is_some()
        && let Some(allow) = &work.allow
    {
        allow.commit(&analysis.cache_policy_entries);
    }
    drop(work.policy_ready.take());
    work.cell
        .set(crate::AnalysisFacts {
            semantic_fallback_enabled: analysis
                .unit_nodes
                .as_ref()
                .is_some_and(|table| !table.nodes.is_empty()),
            unit_nodes: analysis.unit_nodes.clone(),
            prefetch_candidates: crate::prefetch_candidates(&analysis.prefetch_artifacts),
        })
        .expect(
            "the analysis cell is written once per build; a deferred build's enrichment is its \
             only writer",
        );
    drop(work.analysis_ready.take());
    // The prefetch is the last step and best-effort: the artifacts it
    // warms are what the plan path serves, and a unit reached before its
    // artifact lands still fetches on demand.
    prefetch_graph_artifacts(
        &work.config,
        &work.slices,
        &analysis.prefetch_artifacts,
        &work.env,
        &work.project.prefetch_scope(),
    )
    .await;
    Ok(())
}

/// What the cache counters held before cargo ran.
///
/// Every one of them is cumulative across stow invocations, so a single
/// build's coverage only exists as a delta.
struct CoverageSnapshot {
    stats: stats::StatsSummary,
    errors: std::collections::BTreeMap<String, u64>,
    divergence: Option<stats::ProfileDivergence>,
}

impl CoverageSnapshot {
    async fn capture(config: Option<&StowConfig>) -> Self {
        let Some(config) = config else {
            return Self {
                stats: stats::StatsSummary::default(),
                errors: std::collections::BTreeMap::new(),
                divergence: None,
            };
        };
        let (counters, divergence) = futures_util::join!(
            stats::read_counters(config)
                .instrument(tracing::debug_span!("stow.precargo.stats_summary")),
            stats::read_profile_divergence(config)
                .instrument(tracing::debug_span!("stow.precargo.stats_divergence")),
        );
        let counters = counters.unwrap_or_default();
        Self {
            stats: counters.summary,
            errors: counters.errors,
            divergence: divergence.unwrap_or_default(),
        }
    }
}

/// Print what the cache actually served, at default verbosity.
///
/// Without this the only signal that stow is working is the clock, and a
/// cache serving nothing looks exactly like a cache serving everything. Every
/// defect in `docs/acceleration-audit.md` was silent until someone measured.
async fn report_cache_coverage(
    config: &StowConfig,
    before: CoverageSnapshot,
    covered_units: usize,
) {
    let Ok(after) = stats::read_counters(config).await else {
        return;
    };
    let delta = after.summary.since(before.stats);
    if delta.rust_lookups() == 0 && delta.rust_local_dependency_builds == 0 && covered_units == 0 {
        return;
    }
    // An errored unit resolved a cached artifact and then could not use
    // it — the expensive failure, since the fetch was paid for and the
    // crate was compiled anyway. The wrapper explains each one, but not at
    // default verbosity, so the count alone leaves nothing to act on.
    let errored_crates = if delta.rust_errors > 0 {
        stats::newly_errored(&before.errors, &after.errors)
    } else {
        Vec::new()
    };
    log_nonfatal_result(
        "failed to print stow cache coverage",
        write_stdout(&delta.summary_line(covered_units, &errored_crates)),
    );
    log_nonfatal_result(
        "failed to print why units errored",
        write_stdout(&stats::failure_lines(&errored_crates, &after.failures)),
    );
    let divergence_after = stats::read_profile_divergence(config)
        .await
        .unwrap_or_default();
    if let Some(line) =
        stats::profile_divergence_line(before.divergence.as_ref(), divergence_after.as_ref())
    {
        log_nonfatal_result(
            "failed to print the profile divergence",
            write_stdout(&line),
        );
    }
}

fn has_explicit_target_dir(cargo_args: &[OsString]) -> bool {
    cargo_args.iter().any(|arg| {
        arg == "--target-dir"
            || arg
                .to_str()
                .is_some_and(|value| value.starts_with("--target-dir="))
    })
}

/// The directory cargo resolves as this run's target dir — an
/// inherited `CARGO_TARGET_DIR`, a spelled `--target-dir`, else the
/// workspace's own `target/`; a relative value resolves against
/// `current_dir`, the directory cargo runs in.
fn resolved_target_dir(
    project: &ProjectFacts,
    env: &SessionEnv,
    cargo_args: &[OsString],
    current_dir: &Path,
) -> PathBuf {
    env.var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .map_or_else(
            || cargo_target_dir(&project.workspace_root, cargo_args, current_dir),
            |dir| {
                if dir.is_absolute() {
                    dir
                } else {
                    current_dir.join(dir)
                }
            },
        )
}

/// The directories this run's rustc invocations write under: the target
/// directory, and the build directory when cargo is configured with one
/// elsewhere.
fn resolved_output_roots(
    project: &ProjectFacts,
    env: &SessionEnv,
    cargo_args: &[OsString],
    current_dir: &Path,
    build_dir: Option<PathBuf>,
) -> crate::daemon::session::invocation::OutputRoots {
    crate::daemon::session::invocation::OutputRoots::new(
        resolved_target_dir(project, env, cargo_args, current_dir),
        build_dir,
    )
}

/// The directory cargo keeps a build's intermediate outputs in when
/// `build.build-dir` places them away from the target directory — a
/// spelled `--config`, `CARGO_BUILD_BUILD_DIR`, or a config file, in
/// cargo's precedence — else `None`: they are in the target directory.
///
/// Cargo expands every template (`{workspace-root}`, `{cargo-cache-home}`,
/// `{workspace-path-hash}`), so its own `cargo metadata` answer is the
/// directory — exactly this workspace's, never the directory above it.
/// `--config` arguments are forwarded, since they set `build.build-dir`
/// too.
async fn cargo_build_dir(
    project: &ProjectFacts,
    env: &SessionEnv,
    cargo_args: &[OsString],
    current_dir: &Path,
) -> stow_types::error::Result<Option<PathBuf>> {
    let mut metadata = env.command("cargo")?;
    metadata
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .arg("--manifest-path")
        .arg(&project.manifest_path)
        .current_dir(current_dir)
        .kill_on_drop(true);
    let mut args = cargo_args.iter();
    while let Some(arg) = args.next() {
        if arg == "--config" {
            metadata.arg(arg).args(args.next());
        } else if arg.to_str().is_some_and(|arg| arg.starts_with("--config=")) {
            metadata.arg(arg);
        }
    }
    let output = metadata.output().await.wrap_err("spawn cargo metadata")?;
    if !output.status.success() {
        return Err(stow_types::stow_error!(
            "cargo metadata failed ({}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    placed_build_dir(&output.stdout)
}

/// The `build_directory` of `cargo metadata`'s answer when it is not the
/// target directory — the intermediates are in the target directory
/// otherwise, and `None` says so.
fn placed_build_dir(metadata: &[u8]) -> stow_types::error::Result<Option<PathBuf>> {
    #[derive(serde::Deserialize)]
    struct Metadata {
        target_directory: PathBuf,
        #[serde(default)]
        build_directory: Option<PathBuf>,
    }
    let Metadata {
        target_directory,
        build_directory,
    } = serde_json::from_slice(metadata).wrap_err("parse cargo metadata")?;
    Ok(build_directory.filter(|dir| dir != &target_directory))
}

fn cargo_target_dir(workspace_root: &Path, cargo_args: &[OsString], current_dir: &Path) -> PathBuf {
    let mut iter = cargo_args.iter();
    while let Some(arg) = iter.next() {
        let Some(arg_str) = arg.to_str() else {
            continue;
        };
        if let Some(value) = arg_str.strip_prefix("--target-dir=") {
            return resolve_user_path(current_dir, value);
        }
        if arg_str == "--target-dir"
            && let Some(value) = iter.next().and_then(|value| value.to_str())
        {
            return resolve_user_path(current_dir, value);
        }
    }
    workspace_root.join("target")
}

fn resolve_user_path(current_dir: &Path, raw: &str) -> PathBuf {
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        path
    } else {
        current_dir.join(path)
    }
}

fn split_features(raw: &str) -> Vec<String> {
    raw.split([',', ' '])
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

// Crate counts stay far below 2^52, so the usize -> f64 conversion is exact.
#[allow(clippy::cast_precision_loss)]
fn percentage(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        numerator as f64 * 100.0 / denominator as f64
    }
}

#[derive(Debug, Clone)]
pub enum PublicCacheMode {
    Enabled,
    /// The public cache is off for this build. `message` is the warning for a
    /// cause the user did not choose; the remote cache layer being off is the
    /// user's own choice and prints nothing.
    Disabled {
        message: Option<String>,
    },
}

impl PublicCacheMode {
    pub(crate) fn for_build(rustc_version: &str, cache: crate::config::CacheLayers) -> Self {
        if !cache.reaches_network() {
            return Self::Disabled { message: None };
        }
        let Some(reason) = unsupported_public_cache_reason(rustc_version) else {
            return Self::Enabled;
        };

        Self::Disabled {
            message: Some(format!(
                "warning: stow public cache is disabled for rustc `{rustc_version}` because only the most recent two stable toolchains are supported. {reason} toolchains currently invalidate public cache."
            )),
        }
    }

    // Enrichment fetches signed slices even if the lite pass found no coverage.
    // A profile or toolchain exclusion overrides the configured remote layer.
    fn defer_analysis(&self, config: Option<&StowConfig>) -> bool {
        self.is_enabled() && config.is_some_and(|config| config.cache.reaches_network())
    }

    pub(crate) const fn is_enabled(&self) -> bool {
        matches!(self, Self::Enabled)
    }
}

fn unsupported_public_cache_reason(rustc_version: &str) -> Option<&'static str> {
    if stow_types::identity::is_stable_rustc_version(rustc_version) {
        return None;
    }
    if rustc_version.contains("-nightly") {
        Some("nightly")
    } else if rustc_version.contains("-beta") {
        Some("beta")
    } else if rustc_version.contains("-dev") {
        Some("dev")
    } else {
        Some("non-stable")
    }
}

/// The rustc arguments the session appends to every unit: complete
/// deterministic `--remap-path-prefix` mappings for workspace, `$CARGO_HOME`,
/// `CARGO_TARGET_DIR` (and distinct `build.build-dir`), and `$RUSTUP_HOME`
/// when a remote bucket cache is configured. Without a remote bucket, leaving
/// source paths unremapped preserves local `rustc` diagnostic snippets and
/// `trybuild` UI tests while keeping public prebuilt and local caches intact.
fn rustc_wrapper_extra_args(
    source_root: &Path,
    env: &SessionEnv,
    roots: &crate::daemon::session::invocation::OutputRoots,
    config: Option<&crate::config::StowConfig>,
) -> stow_types::error::Result<Vec<String>> {
    if config.is_none_or(|cfg| cfg.bucket.is_none()) {
        return Ok(Vec::new());
    }
    let rustup_home = env.rustup_home();
    rustc_args::build_rustc_remap_args(
        Some(source_root),
        env.cargo_home(),
        roots.dirs().first().map(PathBuf::as_path),
        roots.dirs().get(1).map(PathBuf::as_path),
        rustup_home.as_deref(),
    )
    .map_err(stow_types::error::Error::msg)
}

#[cfg(unix)]
fn symlink_path(source: &Path, destination: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(source, destination)
}

#[cfg(windows)]
fn symlink_path(source: &Path, destination: &Path) -> io::Result<()> {
    let metadata = std::fs::metadata(source)?;
    if metadata.is_dir() {
        std::os::windows::fs::symlink_dir(source, destination)
    } else {
        std::os::windows::fs::symlink_file(source, destination)
    }
}

#[cfg(test)]
mod tests {
    use super::build_serve_map;
    #[cfg(unix)]
    use super::create_workspace_mirror;
    use super::{
        CargoRunPlan, MetadataArgs, MoldSelection, ProjectContext, ProjectFacts, PublicCacheMode,
        WorkspaceMirror, relative_path, rewrite_args_for_mirror, rewrite_args_for_root,
    };
    use crate::prefetch::PrefetchArtifact;
    use crate::session_env::SessionEnv;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    fn test_config(cache_dir: &Path) -> crate::config::StowConfig {
        crate::config::StowConfig {
            cache: crate::config::CacheLayers::default(),
            edge_url: "http://127.0.0.1:9".to_owned(),
            registry_base_url: "http://127.0.0.1:9".to_owned(),
            cache_dir: cache_dir.to_path_buf(),
            request_timeout: std::time::Duration::from_millis(200),
            negative_cache_ttl: std::time::Duration::ZERO,
            circuit_reset_after: std::time::Duration::ZERO,
            circuit_trip_threshold: 1,
            artifact_cache_max_bytes: 0,
            index_refresh_interval: std::time::Duration::ZERO,
            build_dir_idle: crate::config::DEFAULT_BUILD_DIR_IDLE,
            build_dir_max_bytes: crate::config::DEFAULT_BUILD_DIR_MAX_BYTES,
            build_dir_min_free_bytes: crate::config::DEFAULT_BUILD_DIR_MIN_FREE_BYTES,
            fuse: false,
            verify_mode: crate::config::VerifyMode::GithubCi,
            switches: crate::config::Switches::default(),
            state_db: crate::state_db::StateDb::default(),
            trust_material: std::sync::Arc::default(),
            registry_http: std::sync::Arc::default(),
            artifact_cache_staging: std::sync::Arc::default(),
            version_leases: crate::artifact_cache::SharedVersionLeases::default(),
            bucket: None,
            bucket_handles: crate::bucket_cache::BucketCacheHandles::default(),
            non_additive_cache: std::sync::Arc::default(),
            stats_buffer: None,
            inflight_prefetches: crate::prefetch::InflightPrefetches::default(),
            exec_write_gate: crate::wrapper_shim::ExecWriteGate::default(),
        }
    }

    #[test]
    fn deferred_analysis_requires_an_eligible_build_and_remote_layer() {
        let mut config = test_config(Path::new("cache"));
        let enabled = PublicCacheMode::Enabled;
        assert!(enabled.defer_analysis(Some(&config)));
        assert!(!enabled.defer_analysis(None));

        let profile = PublicCacheMode::Disabled {
            message: Some("divergent profile".to_owned()),
        };
        assert!(!profile.defer_analysis(Some(&config)));
        let nightly = PublicCacheMode::for_build("1.90.0-nightly", config.cache);
        assert!(!nightly.defer_analysis(Some(&config)));

        config.cache.remote = false;
        assert!(!enabled.defer_analysis(Some(&config)));
    }

    fn project_facts() -> ProjectFacts {
        ProjectFacts {
            action: "check".to_owned(),
            cargo_args: Vec::new(),
            workspace_root: PathBuf::from("/workspace"),
            current_dir: PathBuf::from("/workspace"),
            current_dir_relative: PathBuf::new(),
            manifest_path: PathBuf::from("/workspace/Cargo.toml"),
            metadata_args: MetadataArgs::default(),
            target: "aarch64-apple-darwin".to_owned(),
            target_given: false,
            host_target: "aarch64-apple-darwin".to_owned(),
            rustc_version: "1.91.1".to_owned(),
            rustc_full_version: "rustc 1.91.1 (000000000 2026-01-01)".to_owned(),
        }
    }

    fn project_context() -> ProjectContext {
        ProjectContext {
            facts: project_facts(),
            env: SessionEnv::of_this_process().expect("the test process's environment"),
            mold: MoldSelection::resolved(Vec::new()),
            // These tests open no session, so nothing awaits it.
            toolchain: super::pending_toolchain(),
            build_rustc: crate::rustc_args::BuildRustc::ToolchainDefault,
            foreground: crate::derive_gate::ForegroundHold::detached(),
        }
    }

    fn as_strings(values: &[OsString]) -> Vec<String> {
        values
            .iter()
            .map(|value| value.to_str().expect("utf8 arg").to_owned())
            .collect()
    }

    /// The live `--unit-graph` resolve must not start while the real
    /// cargo still holds the package-cache lock — it waits on
    /// `ResolutionDone`, and an unarmed caller resolves at once
    /// (stow#608).
    #[tokio::test]
    async fn the_live_resolve_waits_for_cargos_resolution() {
        let resolution_done = crate::ResolutionDone::pending();
        let started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = started.clone();
        let gated = tokio::spawn({
            let resolution_done = resolution_done.clone();
            async move {
                super::resolve_after_cargo_resolution(Some(&resolution_done), async move {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok::<_, stow_types::error::Error>(())
                })
                .await
            }
        });
        // The gated resolve parks on the latch; from there only the
        // completion lets it run.
        resolution_done.parked(1).await;
        assert!(
            !started.load(std::sync::atomic::Ordering::SeqCst),
            "the unit-graph resolve ran before cargo's resolution was over"
        );
        resolution_done.complete();
        gated.await.expect("gated resolve task").unwrap();
        assert!(started.load(std::sync::atomic::Ordering::SeqCst));

        // A caller with no concurrent cargo resolves at once.
        super::resolve_after_cargo_resolution(None, async {
            Ok::<_, stow_types::error::Error>(())
        })
        .await
        .unwrap();
    }

    #[test]
    fn rewrite_args_for_root_keeps_manifest_path_but_does_not_force_target() {
        let project = project_facts();
        let rewritten = rewrite_args_for_root(
            &[
                OsString::from("--manifest-path"),
                OsString::from("Cargo.toml"),
            ],
            &project,
            Path::new("/mirror"),
        )
        .expect("rewrite args");

        assert_eq!(
            as_strings(&rewritten),
            vec![
                "--manifest-path".to_owned(),
                Path::new("/mirror")
                    .join("Cargo.toml")
                    .to_string_lossy()
                    .into_owned(),
            ]
        );
    }

    /// A spelled absolute `--manifest-path` is the user's own
    /// manifest: forwarding it would make the mirror query the user's
    /// workspace and store that graph under the mirror's key — it must
    /// be replaced with the mirror's copy (stow#551).
    #[test]
    fn rewrite_args_for_mirror_replaces_an_absolute_manifest_path() {
        let workspace = tempfile::tempdir().expect("workspace tempdir");
        let mirror_dir = tempfile::tempdir().expect("mirror tempdir");
        let project = ProjectFacts {
            workspace_root: workspace.path().to_path_buf(),
            manifest_path: workspace.path().join("Cargo.toml"),
            ..project_facts()
        };
        let mirror = WorkspaceMirror {
            backing: super::MirrorBacking::Temp(mirror_dir),
            current_dir_relative: PathBuf::new(),
        };
        let mirror_manifest = mirror.root().join("Cargo.toml");
        let rewritten = rewrite_args_for_mirror(
            &[
                OsString::from("--manifest-path"),
                project.manifest_path.clone().into_os_string(),
            ],
            &project,
            &mirror,
        )
        .expect("rewrite args");
        assert_eq!(
            as_strings(&rewritten),
            vec![
                "--manifest-path".to_owned(),
                mirror_manifest.to_string_lossy().into_owned(),
            ]
        );
        let rewritten = rewrite_args_for_mirror(
            &[OsString::from(format!(
                "--manifest-path={}",
                workspace.path().join("sub/Cargo.toml").display()
            ))],
            &project,
            &mirror,
        )
        .expect("rewrite args");
        assert_eq!(
            as_strings(&rewritten),
            vec![format!(
                "--manifest-path={}",
                mirror.root().join("sub").join("Cargo.toml").display()
            )],
        );
    }

    /// Both sides of `relative_path`'s prefix check go through the same
    /// lossy canonicalization — resolving only the root through a
    /// symlink leaves the spelled path on the link's spelling and the
    /// check fails on a path that is inside the root (the macOS
    /// `/var -> /private/var` merge-queue failure).
    #[cfg(unix)]
    #[test]
    fn relative_path_matches_spelled_and_canonical_sides() {
        let base = tempfile::tempdir().expect("base");
        let real = base.path().join("real");
        std::fs::create_dir_all(&real).expect("real dir");
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let canonical_root = std::fs::canonicalize(&link).expect("canonical root");
        // A manifest that does not exist yet, spelled through the link.
        let spelled = link.join("member").join("Cargo.toml");
        let relative = relative_path(&canonical_root, &spelled).expect("inside root");
        assert_eq!(relative, Path::new("member").join("Cargo.toml"));
    }

    /// A manifest spelled before it exists still compares under the
    /// root — the missing tail must not break the prefix check.
    #[test]
    fn relative_path_keeps_missing_tail_components() {
        let root = tempfile::tempdir().expect("root");
        let spelled = root.path().join("sub").join("member").join("Cargo.toml");
        let relative = relative_path(root.path(), &spelled).expect("inside root");
        assert_eq!(relative, Path::new("sub").join("member").join("Cargo.toml"));
    }

    /// The mirror rewrite resolves the same way: a workspace under a
    /// symlink must accept an absolute `--manifest-path` spelled
    /// through the link (the reported failure shape).
    #[cfg(unix)]
    #[test]
    fn rewrite_args_for_mirror_resolves_through_symlinked_root() {
        let base = tempfile::tempdir().expect("base");
        let real = base.path().join("real");
        std::fs::create_dir_all(&real).expect("real dir");
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let project = ProjectFacts {
            workspace_root: std::fs::canonicalize(&link).expect("canonical root"),
            manifest_path: link.join("Cargo.toml"),
            ..project_facts()
        };
        let mirror = WorkspaceMirror {
            backing: super::MirrorBacking::Temp(tempfile::tempdir().expect("mirror")),
            current_dir_relative: PathBuf::new(),
        };
        let rewritten = rewrite_args_for_mirror(
            &[
                OsString::from("--manifest-path"),
                link.join("Cargo.toml").into_os_string(),
            ],
            &project,
            &mirror,
        )
        .expect("rewrite args");
        assert_eq!(
            as_strings(&rewritten),
            vec![
                "--manifest-path".to_owned(),
                mirror
                    .root()
                    .join("Cargo.toml")
                    .to_string_lossy()
                    .into_owned(),
            ]
        );
    }

    /// A `MoldSelection` a test completes by hand: the provisioning is
    /// the oneshot's send, so the reader waits exactly until the test
    /// releases it.
    fn hand_completed_selection() -> (tokio::sync::oneshot::Sender<Vec<String>>, MoldSelection) {
        let (release, selected) = tokio::sync::oneshot::channel();
        let selection = MoldSelection::deferred(async move {
            selected.await.map_err(|error| {
                stow_types::stow_error!("the test's mold selection channel closed: {error}")
            })
        });
        (release, selection)
    }

    /// stow#653: the passthrough's cargo command cannot be assembled
    /// before the mold selection resolves — the `--config` arguments
    /// exist only behind the provisioning's await.
    #[tokio::test]
    async fn a_passthrough_command_waits_for_the_mold_selection() {
        let (release, mold) = hand_completed_selection();
        let project = ProjectContext {
            mold,
            ..project_context()
        };
        let cargo_args = vec![OsString::from("--offline")];
        let command = tokio::spawn(async move {
            super::passthrough_command(&project, "build", &cargo_args, project.facts.current_dir())
                .await
        });
        // The released `--config` value in the assembled args is the
        // proof the command waited: it exists only behind the
        // selection's await (stow#810).
        release
            .send(vec![
                "target.x86_64-unknown-linux-gnu.linker=\"clang\"".to_owned(),
            ])
            .expect("release the mold selection");
        let command = command
            .await
            .expect("passthrough command task")
            .expect("passthrough command");
        let args: Vec<String> = command
            .get_args()
            .map(|arg| arg.to_str().expect("utf8 arg").to_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "build".to_owned(),
                "--config".to_owned(),
                "target.x86_64-unknown-linux-gnu.linker=\"clang\"".to_owned(),
                "--offline".to_owned(),
            ]
        );
    }

    /// stow#653: the session path's cargo command waits on the same
    /// selection — `cargo_command` reads it at assembly like the
    /// passthrough does.
    #[tokio::test]
    async fn a_session_cargo_command_waits_for_the_mold_selection() {
        let (release, mold) = hand_completed_selection();
        let project = ProjectContext {
            mold,
            ..project_context()
        };
        let cargo_args = vec![OsString::from("--offline")];
        let command = tokio::spawn(async move {
            let plan = CargoRunPlan {
                project: &project,
                analysis_facts: None,
                config: None,
                action: "check",
                cargo_args: &cargo_args,
                source_root: &project.facts.workspace_root,
                current_dir: &project.facts.current_dir,
                cache_policy_entries: None,
                public_cache_mode: &PublicCacheMode::Enabled,
                unit_nodes: None,
                prefetch_artifacts: None,
                servable_units: None,
                inexact_entries: None,
                deferred_analysis: false,
                semantic_fallback_enabled: false,
                covered_units: 0,
                isolation: &crate::isolation::Isolation::off(),
            };
            super::cargo_command(&plan).await
        });
        // As on the passthrough: the released `--config` value in the
        // assembled args proves the command waited for the selection.
        release
            .send(vec![
                "target.x86_64-unknown-linux-gnu.linker=\"clang\"".to_owned(),
            ])
            .expect("release the mold selection");
        let command = command
            .await
            .expect("cargo command task")
            .expect("cargo command");
        let args: Vec<String> = command
            .get_args()
            .map(|arg| arg.to_str().expect("utf8 arg").to_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "check".to_owned(),
                "--config".to_owned(),
                "target.x86_64-unknown-linux-gnu.linker=\"clang\"".to_owned(),
                "--offline".to_owned(),
            ]
        );
    }

    /// A selection that resolves to an error assembles no cargo
    /// command: the build fails on the provisioning's error rather
    /// than running without the linker selection (stow#653).
    #[tokio::test]
    async fn a_failed_provisioning_fails_the_command() {
        let project = ProjectContext {
            mold: MoldSelection::deferred(async {
                Err(stow_types::stow_error!("mold is not installable here"))
            }),
            ..project_context()
        };
        let error = super::passthrough_command(&project, "build", &[], project.facts.current_dir())
            .await
            .expect_err("a failed provisioning must not assemble a cargo command");
        assert!(
            error.to_string().contains("mold is not installable here"),
            "the provisioning error is the command's error: {error}"
        );
    }

    /// A deferred selection runs its provisioning only when read —
    /// nothing polls it for a context that assembles no cargo build
    /// (stow#653).
    #[tokio::test]
    async fn a_deferred_selection_runs_only_when_read() {
        let polled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = polled.clone();
        let selection = MoldSelection::deferred(async move {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(vec!["selected".to_owned()])
        });
        // Nothing but a reader can poll the provisioning: no task was
        // spawned to drive it, so the flag is settled until the read —
        // not merely unset after a few scheduler turns (stow#810).
        assert_eq!(
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks(),
            0,
            "a deferred selection spawned its provisioning"
        );
        assert!(
            !polled.load(std::sync::atomic::Ordering::SeqCst),
            "a deferred selection's provisioning ran without a reader"
        );
        selection.config_args().await.expect("read the selection");
        assert!(polled.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// stow#652: a failing cargo hands its exit status back to the
    /// mirror's owner instead of exiting inside it — the test process
    /// surviving the call is the point, and the dropped mirror removes
    /// its directory. The passthrough is the cargo run a unit test can
    /// make without touching the per-user wrapper tools.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failing_cargo_returns_to_the_mirrors_owner() {
        let temp = tempfile::tempdir().expect("temp workspace");
        let workspace = temp.path();
        std::fs::write(
            workspace.join("Cargo.toml"),
            "[workspace]\nmembers = [\"member\"]\n",
        )
        .expect("write workspace manifest");
        let member = workspace.join("member");
        std::fs::create_dir(&member).expect("create member dir");
        std::fs::write(
            member.join("Cargo.toml"),
            "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write member manifest");
        let src = member.join("src");
        std::fs::create_dir(&src).expect("create member src dir");
        std::fs::write(src.join("lib.rs"), "pub fn f() -> u32 { \"x\" }\n")
            .expect("write a lib that does not compile");

        let project = ProjectContext {
            facts: ProjectFacts {
                action: "build".to_owned(),
                workspace_root: workspace.to_path_buf(),
                current_dir: member.clone(),
                current_dir_relative: PathBuf::from("member"),
                manifest_path: member.join("Cargo.toml"),
                ..project_facts()
            },
            ..project_context()
        };
        let mirror = create_workspace_mirror(&project.facts, &project.facts.workspace_root)
            .await
            .expect("create workspace mirror");
        let target_dir = tempfile::tempdir().expect("target dir");
        let cargo_args = vec![
            OsString::from("--target-dir"),
            target_dir.path().as_os_str().to_os_string(),
            OsString::from("--offline"),
        ];
        let status = super::run_cargo_passthrough(
            &project,
            "build",
            &cargo_args,
            &mirror.current_dir(),
            &crate::isolation::Isolation::off(),
        )
        .await
        .expect("run cargo");
        // 101 is cargo's own exit code for a build that did not compile:
        // the status is cargo's, not a wrapper's or a spawn failure's.
        assert_eq!(
            status.code(),
            Some(101),
            "a lib that does not compile ended with {status}"
        );
        let mirror_root = mirror.root().to_path_buf();
        drop(mirror);
        assert!(
            !mirror_root.exists(),
            "the mirror's directory survived its owner: {}",
            mirror_root.display()
        );
    }

    /// A `(crate, version)` unit-graph entry for `build_serve_map`'s
    /// expanded-graph input.
    fn graph_entry(
        name: &str,
        version: &str,
        host_side: bool,
    ) -> stow_types::api::ResolvedDependencyGraphEntry {
        stow_types::api::ResolvedDependencyGraphEntry {
            crate_name: stow_types::identity::CrateName::parse(name).expect("crate name"),
            version: semver::Version::parse(version).expect("version"),
            features: Vec::new(),
            host_side,
            dependencies: Vec::new(),
            dependency_subgraph: stow_types::api::TaskSubgraph::default(),
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
            profile: stow_types::node_profile::NodeProfile::Dev,
        }
    }

    #[test]
    fn inexact_report_does_not_walk_up_a_matching_host_twin() {
        use stow_types::api::{DependencyGraphEntry, ResolvedDependencyGraphDependency};
        let target = graph_entry("shared", "1.0.0", false);
        let host = graph_entry("shared", "1.0.0", true);
        let parent = |name, dependency: &stow_types::api::ResolvedDependencyGraphEntry| {
            let mut root = graph_entry(name, "1.0.0", false);
            root.dependencies.push(ResolvedDependencyGraphDependency {
                crate_name: dependency.crate_name.clone(),
                version: dependency.version.clone(),
                host_side: dependency.host_side,
                profile: dependency.profile.clone(),
            });
            root
        };
        let client = parent("client", &target);
        let tool = parent("tool", &host);
        let outer = parent("outer", &client);
        let entries = [&client, &outer, &tool, &host].map(|root| crate::resolve::DirectUnit {
            host_side: root.host_side,
            crate_name: root.crate_name.clone(),
            version: root.version.clone(),
            features: Vec::new(),
        });
        let keys = std::collections::BTreeSet::from([(
            crate::resolve::PackageKey {
                crate_name: target.crate_name.clone(),
                version: target.version.clone(),
            },
            false,
        )]);
        let report =
            super::inexact_report_entries(&entries, &[host, target, client, tool, outer], &keys);
        assert_eq!(
            report,
            [&entries[0], &entries[1]].map(|entry| DependencyGraphEntry {
                crate_name: entry.crate_name.clone(),
                version: entry.version.clone(),
                features: Vec::new(),
            })
        );
    }

    /// The map `build_serve_map` produces with no index rows — these
    /// tests exercise the local half's unit set alone.
    fn local_only_map(
        project: &ProjectFacts,
        expanded_entries: &[stow_types::api::ResolvedDependencyGraphEntry],
        local_units: &[(&str, &str, &str)],
        lockfile_packages: &[(&str, &str)],
    ) -> crate::facade::ServeMap {
        let local_units = local_units
            .iter()
            .map(|(name, version, target)| {
                (name.to_string(), version.to_string(), target.to_string())
            })
            .collect::<Vec<_>>();
        let lockfile_packages = lockfile_packages
            .iter()
            .map(|(name, version)| {
                (
                    (*name).to_owned(),
                    semver::Version::parse(version).expect("version"),
                )
            })
            .collect();
        build_serve_map(
            project,
            &[],
            None,
            expanded_entries,
            None,
            &local_units,
            &lockfile_packages,
        )
    }

    /// stow#608: with no cached graph and no local units the lite
    /// answer never opens the lockfile — a workspace root whose
    /// `Cargo.lock` cargo has not written yet is not an error, and the
    /// map's local half is empty.
    #[tokio::test]
    async fn no_graph_and_no_local_units_never_reads_the_lockfile() {
        let workspace = tempfile::tempdir().expect("workspace");
        let cache = tempfile::tempdir().expect("cache");
        // No Cargo.toml and no Cargo.lock: there is nothing to read.
        let config = test_config(cache.path());
        let project = ProjectFacts {
            workspace_root: workspace.path().to_path_buf(),
            manifest_path: workspace.path().join("Cargo.toml"),
            ..project_facts()
        };
        let prediction = super::analyze_workspace_prediction_from(
            &project,
            &config,
            super::AnalysisInputs {
                slice: None,
                host_slice: None,
                expanded: None,
                slice_pending: false,
            },
        )
        .await
        .expect("an absent lockfile is not an error");
        let map = prediction.servable_units.expect("a serve map");
        assert!(
            map.target.is_empty() && map.host.is_empty(),
            "nothing local to admit: {map:?}"
        );
    }

    /// stow#617 through the real pass: no cached graph and a locally
    /// stored unit the lockfile's registry packages name — the read runs
    /// and the map's local half covers it.
    #[tokio::test]
    async fn a_lockfile_named_local_unit_lands_in_the_serve_map() {
        let workspace = tempfile::tempdir().expect("workspace");
        let cache = tempfile::tempdir().expect("cache");
        std::fs::write(
            workspace.path().join("Cargo.lock"),
            "version = 4\n\n\
             [[package]]\nname = \"probe\"\nversion = \"0.1.0\"\n\n\
             [[package]]\nname = \"cfg-if\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        )
        .expect("write lockfile");
        let config = test_config(cache.path());
        let pool = config
            .tier_db_pool(crate::state_db::CacheTier::LocalCratesIo)
            .await
            .expect("local-crates-io tier db pool");
        sqlx::query(sqlx::AssertSqlSafe(
            "INSERT INTO artifact_cache_entries \
             (rustc_version, cache_key, relative_dir, size_bytes, last_accessed_ms, \
              oci_reference, oci_digest, crate_name, crate_version, target, provenance, reach) \
             VALUES ('1.91.1', 'key', 'dir', 0, 0, '', '', 'cfg-if', '1.0.0', \
              'aarch64-apple-darwin', 'local', 0)",
        ))
        .execute(&pool)
        .await
        .expect("seed the local unit");
        let project = ProjectFacts {
            workspace_root: workspace.path().to_path_buf(),
            manifest_path: workspace.path().join("Cargo.toml"),
            ..project_facts()
        };
        let prediction = super::analyze_workspace_prediction_from(
            &project,
            &config,
            super::AnalysisInputs {
                slice: None,
                host_slice: None,
                expanded: None,
                slice_pending: false,
            },
        )
        .await
        .expect("analysis");
        let map = prediction.servable_units.expect("a serve map");
        assert_eq!(map.target, Vec::<(String, String)>::new());
        assert_eq!(
            map.host,
            vec![
                ("cfg_if".to_owned(), "*".to_owned()),
                ("cfg_if".to_owned(), "1.0.0".to_owned()),
            ]
        );
    }

    /// stow#617: with no expanded graph on disk the lockfile's registry
    /// packages name the build's units — a locally stored one of them
    /// serves whether the graph was ever resolved, and one the lockfile
    /// does not name stays out.
    #[test]
    fn a_local_unit_serves_without_an_expanded_graph() {
        let project = project_facts();
        let map = local_only_map(
            &project,
            &[],
            &[
                ("a", "1.0.0", "aarch64-apple-darwin"),
                ("c", "3.0.0", "aarch64-apple-darwin"),
            ],
            &[("a", "1.0.0"), ("b", "2.0.0")],
        );
        // A native build spells no `--target`: every unit arrives
        // unspelled, so the covered pair and the name wildcard both
        // land on the host list.
        assert_eq!(map.target, Vec::<(String, String)>::new());
        assert_eq!(
            map.host,
            vec![
                ("a".to_owned(), "*".to_owned()),
                ("a".to_owned(), "1.0.0".to_owned())
            ]
        );
    }

    /// The same admission under a spelled `--target`: a row whose
    /// platform is the build's host triple lands on the host list, and
    /// a consumer-platform row lands on the target list (stow#617).
    #[test]
    fn a_host_platform_row_lands_on_the_host_list() {
        let project = ProjectFacts {
            target: "aarch64-apple-ios".to_owned(),
            target_given: true,
            ..project_facts()
        };
        let map = local_only_map(
            &project,
            &[],
            &[
                ("a", "1.0.0", "aarch64-apple-darwin"),
                ("b", "2.0.0", "aarch64-apple-ios"),
                ("c", "3.0.0", "aarch64-apple-ios"),
            ],
            &[("a", "1.0.0"), ("b", "2.0.0")],
        );
        assert_eq!(
            map.host,
            vec![
                ("a".to_owned(), "*".to_owned()),
                ("a".to_owned(), "1.0.0".to_owned())
            ]
        );
        assert_eq!(
            map.target,
            vec![
                ("b".to_owned(), "*".to_owned()),
                ("b".to_owned(), "2.0.0".to_owned())
            ]
        );
    }

    /// An index row naming `name` at `version` — the serve-map tests
    /// need the pair the map intersects, on a row `row_servable_on_host`
    /// admits (`min_glibc: None`).
    fn index_row(name: &str, version: &str) -> stow_types::index::ArtifactIndexRow {
        let mut row = crate::index::index_test_row("deadbeef");
        row.crate_name = stow_types::identity::CrateName::parse(name).expect("crate name");
        row.version = stow_types::identity::CrateVersion::new(
            semver::Version::parse(version).expect("version"),
        );
        row
    }

    /// A verified slice over `rows` — `build_serve_map` and the lite
    /// pass read only `index.rows`, so the pointer fields carry test
    /// constants.
    fn slice_for(rows: Vec<stow_types::index::ArtifactIndexRow>) -> crate::index::IndexSlice {
        crate::index::IndexSlice {
            manifest_digest: Some("sha256:deadbeef".to_owned()),
            index: std::sync::Arc::new(stow_types::index::ArtifactIndex {
                outputs: stow_types::index::TaskOutputs::default(),
                header: stow_types::index::ArtifactIndexHeader {
                    format_version: stow_types::index::ARTIFACT_INDEX_FORMAT_VERSION,
                    target: stow_types::identity::TargetTriple::parse("aarch64-apple-darwin")
                        .expect("target"),
                    rustc_version: stow_types::identity::WireRustcVersion::parse("1.91.1")
                        .expect("rustc"),
                    rustc_full_version: None,
                    provisional: false,
                    generated_at: "2026-10-19T00:00:00Z".to_owned(),
                    generation: 1,
                    row_count: rows.len() as u64,
                },
                rows,
                build_scripts: Vec::new(),
                local_programs: Vec::new(),
            }),
        }
    }

    /// `local_only_map` for the index half: the map `build_serve_map`
    /// produces over index rows, with no expanded graph and no local
    /// units.
    fn index_rows_map(
        project: &ProjectFacts,
        consumer_rows: &[stow_types::index::ArtifactIndexRow],
        host_rows: &[stow_types::index::ArtifactIndexRow],
        lockfile_packages: &[(&str, &str)],
    ) -> crate::facade::ServeMap {
        let host_slice = (!host_rows.is_empty()).then(|| slice_for(host_rows.to_vec()));
        let lockfile_packages = lockfile_packages
            .iter()
            .map(|(name, version)| {
                (
                    (*name).to_owned(),
                    semver::Version::parse(version).expect("version"),
                )
            })
            .collect();
        build_serve_map(
            project,
            consumer_rows,
            host_slice.as_ref(),
            &[],
            None,
            &[],
            &lockfile_packages,
        )
    }

    /// stow#805: a cold project — no cached expanded graph — serves the
    /// lockfile's registry packages the slice covers. A native build
    /// spells no `--target`, so the covered pair lands on the host list.
    #[test]
    fn a_cold_project_serves_index_units_natively() {
        let project = project_facts();
        let consumer_rows = [index_row("a", "1.0.0"), index_row("b", "2.0.0")];
        let map = index_rows_map(
            &project,
            &consumer_rows,
            &[],
            &[("a", "1.0.0"), ("c", "3.0.0")],
        );
        assert_eq!(map.target, Vec::<(String, String)>::new());
        assert_eq!(map.host, vec![("a".to_owned(), "1.0.0".to_owned())]);
    }

    /// stow#805 under a spelled `--target`: a lockfile cannot name a
    /// side, so a package the consumer slice covers lands on the target
    /// list and one the host slice covers on the host list.
    #[test]
    fn a_cold_project_serves_index_units_on_both_sides_of_a_target_build() {
        let project = ProjectFacts {
            target: "aarch64-apple-ios".to_owned(),
            target_given: true,
            ..project_facts()
        };
        let consumer_rows = [index_row("b", "2.0.0")];
        let host_rows = [index_row("a", "1.0.0")];
        let map = index_rows_map(
            &project,
            &consumer_rows,
            &host_rows,
            &[("a", "1.0.0"), ("b", "2.0.0")],
        );
        assert_eq!(map.target, vec![("b".to_owned(), "2.0.0".to_owned())]);
        assert_eq!(map.host, vec![("a".to_owned(), "1.0.0".to_owned())]);
    }

    /// stow#805 through the real pass: no cached graph and no local
    /// units, but a slice row the lockfile names — the lockfile read
    /// runs for the index half and the map covers it.
    #[tokio::test]
    async fn a_lockfile_named_index_unit_lands_in_the_serve_map() {
        let workspace = tempfile::tempdir().expect("workspace");
        let cache = tempfile::tempdir().expect("cache");
        std::fs::write(
            workspace.path().join("Cargo.lock"),
            "version = 4\n\n\
             [[package]]\nname = \"probe\"\nversion = \"0.1.0\"\n\n\
             [[package]]\nname = \"cfg-if\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        )
        .expect("write lockfile");
        let config = test_config(cache.path());
        let project = ProjectFacts {
            workspace_root: workspace.path().to_path_buf(),
            manifest_path: workspace.path().join("Cargo.toml"),
            ..project_facts()
        };
        let prediction = super::analyze_workspace_prediction_from(
            &project,
            &config,
            super::AnalysisInputs {
                slice: Some(slice_for(vec![index_row("cfg-if", "1.0.0")])),
                host_slice: None,
                expanded: None,
                slice_pending: false,
            },
        )
        .await
        .expect("analysis");
        let map = prediction.servable_units.expect("a serve map");
        assert_eq!(map.target, Vec::<(String, String)>::new());
        assert_eq!(map.host, vec![("cfg_if".to_owned(), "1.0.0".to_owned())]);
    }

    /// With a cached expanded graph nothing changes: the local half is
    /// still gated on the graph's own per-side unit sets, and a locally
    /// stored crate the graph does not name stays out.
    #[test]
    fn a_cached_graph_still_gates_the_local_half() {
        let project = project_facts();
        let entries = [
            graph_entry("a", "1.0.0", false),
            graph_entry("d", "4.0.0", true),
        ];
        let map = local_only_map(
            &project,
            &entries,
            &[
                ("a", "1.0.0", "aarch64-apple-darwin"),
                ("d", "4.0.0", "aarch64-apple-darwin"),
                ("b", "2.0.0", "aarch64-apple-darwin"),
            ],
            &[],
        );
        assert_eq!(map.target, Vec::<(String, String)>::new());
        assert_eq!(
            map.host,
            vec![
                ("a".to_owned(), "*".to_owned()),
                ("a".to_owned(), "1.0.0".to_owned()),
                ("d".to_owned(), "*".to_owned()),
                ("d".to_owned(), "4.0.0".to_owned()),
            ]
        );
    }

    fn stow_config(cache_dir: &Path) -> crate::config::StowConfig {
        crate::config::StowConfig {
            cache: crate::config::CacheLayers::default(),
            edge_url: "http://127.0.0.1:1".to_owned(),
            registry_base_url: "http://127.0.0.1:1".to_owned(),
            cache_dir: cache_dir.to_path_buf(),
            request_timeout: std::time::Duration::from_secs(1),
            negative_cache_ttl: std::time::Duration::from_secs(1),
            circuit_reset_after: std::time::Duration::from_secs(1),
            circuit_trip_threshold: 1,
            artifact_cache_max_bytes: 1,
            index_refresh_interval: std::time::Duration::from_secs(1),
            build_dir_idle: crate::config::DEFAULT_BUILD_DIR_IDLE,
            build_dir_max_bytes: crate::config::DEFAULT_BUILD_DIR_MAX_BYTES,
            build_dir_min_free_bytes: crate::config::DEFAULT_BUILD_DIR_MIN_FREE_BYTES,
            fuse: false,
            verify_mode: crate::config::VerifyMode::GithubCi,
            switches: crate::config::Switches::default(),
            state_db: crate::state_db::StateDb::default(),
            trust_material: std::sync::Arc::default(),
            registry_http: std::sync::Arc::default(),
            artifact_cache_staging: std::sync::Arc::default(),
            version_leases: crate::artifact_cache::SharedVersionLeases::default(),
            bucket: None,
            bucket_handles: crate::bucket_cache::BucketCacheHandles::default(),
            non_additive_cache: std::sync::Arc::default(),
            stats_buffer: None,
            inflight_prefetches: crate::prefetch::InflightPrefetches::default(),
            exec_write_gate: crate::wrapper_shim::ExecWriteGate::default(),
        }
    }

    fn unit_table(nodes: usize) -> crate::unit_node::UnitNodeTable {
        crate::unit_node::UnitNodeTable {
            consumer_spelled_target: true,
            nodes: (0..nodes)
                .map(|index| crate::unit_node::UnitNode {
                    requires_local: false,
                    crate_name: stow_types::identity::CrateName::parse(format!("crate-{index}"))
                        .expect("crate name"),
                    version: semver::Version::new(1, (index / 100) as u64, (index % 100) as u64),
                    host_side: index % 2 == 0,
                    features: vec![
                        "default".to_owned(),
                        format!("feature-{index}"),
                        format!("a-longer-feature-name-{index}"),
                    ],
                    profile: None,
                    node_profile: Some(stow_types::node_profile::NodeProfile::Dev),
                })
                .collect(),
        }
    }

    #[test]
    fn prefetch_ledger_only_authorizes_graph_selected_target_supersets() {
        use stow_types::public_cache::UnitSide;
        let mut rows = prefetch_ledger(3);
        rows[1].crate_name = rows[0].crate_name.clone();
        rows[1].superset = true;
        let by_package = crate::prefetch_candidates(&rows);
        let package = &by_package[&crate::canonical_crate_name(&rows[0].crate_name)];
        assert_eq!(package.artifacts.len(), 2);
        assert!(package.allowed_supersets(None).is_empty());
        assert!(package.allowed_supersets(Some(UnitSide::Host)).is_empty());
        assert_eq!(
            package.allowed_supersets(Some(UnitSide::Target)),
            std::collections::BTreeSet::from([rows[1].c_metadata.clone()])
        );
    }

    fn prefetch_ledger(rows: usize) -> Vec<PrefetchArtifact> {
        (0..rows)
            .map(|index| PrefetchArtifact {
                crate_name: format!("crate-{index}"),
                c_metadata: format!("{index:016x}"),
                bundle_digest: format!("sha256:{index:064x}"),
                target: "aarch64-apple-darwin".to_owned(),
                rustc_version: "1.91.1".to_owned(),
                depth: index,
                superset: false,
            })
            .collect()
    }

    /// Run `export_wrapper_env` against a `nodes`-entry unit table and a
    /// `ledger_rows`-entry prefetch ledger, collecting the environment
    /// it hands cargo.
    fn exported_wrapper_env(nodes: usize, ledger_rows: usize) -> Vec<(OsString, OsString)> {
        let cache = tempfile::tempdir().expect("cache dir");
        let workspace = cache.path().join("ws");
        let project = ProjectContext {
            facts: ProjectFacts {
                workspace_root: workspace.clone(),
                current_dir: workspace.clone(),
                manifest_path: workspace.join("Cargo.toml"),
                ..project_facts()
            },
            ..project_context()
        };
        let config = stow_config(cache.path());
        let table = unit_table(nodes);
        let ledger = prefetch_ledger(ledger_rows);
        let wrappers = crate::commands::WrapperCommands {
            rustc: "/tools/stow-rustc-wrapper".to_owned(),
            cc_launcher: "/tools/stow-cc-launcher".to_owned(),
            cc_compiler: "/tools/stow-cc".to_owned(),
            cxx_compiler: "/tools/stow-cxx".to_owned(),
            test_runner: "/tools/stow-test-runner".to_owned(),
            runtime_executable: PathBuf::from("/usr/local/bin/stow-cli"),
        };
        let plan = CargoRunPlan {
            project: &project,
            analysis_facts: None,
            config: Some(&config),
            action: "check",
            cargo_args: &[],
            source_root: &project.facts.workspace_root,
            current_dir: &project.facts.current_dir,
            cache_policy_entries: None,
            public_cache_mode: &PublicCacheMode::Enabled,
            unit_nodes: Some(&table),
            prefetch_artifacts: Some(&ledger),
            servable_units: None,
            inexact_entries: None,
            semantic_fallback_enabled: true,
            deferred_analysis: false,
            covered_units: ledger.len(),
            isolation: &crate::isolation::Isolation::off(),
        };
        super::collect_wrapper_env(&plan, &wrappers)
    }

    #[test]
    fn a_workspace_sized_build_exports_nothing_build_sized_to_cargo() {
        let env = exported_wrapper_env(3_000, 3_000);
        for (key, value) in &env {
            assert!(
                value.len() <= 4_096,
                "{} holds {} bytes; the session carries the build's tables, not the environment",
                key.to_string_lossy(),
                value.len()
            );
        }
        for key in [
            "STOW_CONFIG_BLOB",
            "STOW_EXPANDED_GRAPH_PATH",
            "STOW_PREFETCH_ARTIFACTS_PATH",
            "STOW_ENABLE_SEMANTIC_FALLBACK",
            "STOW_RUSTC_EXTRA_ARGS_FILE",
            "STOW_PUBLIC_CACHE_RUSTC_VERSION",
            "STOW_PUBLIC_CACHE_TARGET",
        ] {
            assert!(
                !env.iter().any(|(name, _)| name.as_os_str() == key),
                "{key} is exported although no wrapper reads it from a driver any more"
            );
        }
    }

    /// How a build here places its build directory.
    #[cfg(unix)]
    struct Setup<'a> {
        label: &'a str,
        /// Extra environment variables.
        extra: Vec<(&'a str, &'a Path)>,
        /// The project's `.cargo/config.toml`, when it has one.
        config_file: Option<String>,
    }

    /// A project directory with a library, a build script and a wrapper
    /// script that records each rustc invocation it is given — its
    /// `OUT_DIR`, its working directory, then its arguments, one per
    /// line — under `records`.
    #[cfg(unix)]
    struct WrappedProject {
        dir: tempfile::TempDir,
    }

    #[cfg(unix)]
    impl WrappedProject {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = tempfile::tempdir().expect("project dir");
            std::fs::create_dir_all(dir.path().join("src")).expect("create src");
            std::fs::write(
                dir.path().join("Cargo.toml"),
                "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .expect("write the manifest");
            std::fs::write(dir.path().join("src/lib.rs"), "pub fn probe() {}\n")
                .expect("write the library");
            std::fs::write(dir.path().join("build.rs"), "fn main() {}\n")
                .expect("write the build script");
            std::fs::create_dir_all(dir.path().join("records")).expect("create records");
            let wrapper = dir.path().join("wrapper.sh");
            std::fs::write(
                &wrapper,
                format!(
                    "#!/bin/sh\n{{ printf '%s\\n' \"$OUT_DIR\"; pwd; printf '%s\\n' \"$@\"; }} > '{}/'\"$$\"\nexec \"$@\"\n",
                    dir.path().join("records").display()
                ),
            )
            .expect("write the wrapper");
            std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755))
                .expect("make the wrapper executable");
            Self { dir }
        }

        fn path(&self) -> &Path {
            self.dir.path()
        }

        /// The environment of a build here: cargo's own, a target
        /// directory beside the project, and `extra`.
        fn vars(&self, extra: &[(&str, &Path)]) -> Vec<(OsString, OsString)> {
            let mut vars: Vec<(OsString, OsString)> =
                ["PATH", "HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN"]
                    .into_iter()
                    .filter_map(|name| Some((OsString::from(name), std::env::var_os(name)?)))
                    .collect();
            let mut set = |name: &str, value: &Path| {
                vars.push((OsString::from(name), value.as_os_str().to_owned()));
            };
            set("CARGO_HOME", &self.path().join("cargo-home"));
            set("CARGO_TARGET_DIR", &self.path().join("target"));
            set("RUSTC_WRAPPER", &self.path().join("wrapper.sh"));
            for (name, value) in extra {
                set(name, value);
            }
            vars
        }

        /// Run `cargo build` here under `vars`; the recorded invocations.
        fn build(&self, vars: &[(OsString, OsString)]) -> Vec<(OsString, PathBuf, Vec<OsString>)> {
            let status = std::process::Command::new("cargo")
                .arg("build")
                .current_dir(self.path())
                .env_clear()
                .envs(vars.iter().map(|(name, value)| (name, value)))
                .status()
                .expect("run cargo");
            assert!(status.success(), "cargo build failed: {status}");
            std::fs::read_dir(self.path().join("records"))
                .expect("read the records")
                .map(|record| {
                    let text = std::fs::read_to_string(record.expect("record").path())
                        .expect("read a record");
                    let mut lines = text.lines();
                    let out_dir = OsString::from(lines.next().expect("OUT_DIR line"));
                    let cwd = PathBuf::from(lines.next().expect("cwd line"));
                    (out_dir, cwd, lines.map(OsString::from).collect())
                })
                .collect()
        }
    }

    /// Every rustc invocation a real cargo makes, with the build directory
    /// left at its default, spelled in the environment or placed by a
    /// config file, names an `--out-dir` and an `OUT_DIR` the resolved
    /// roots accept — and one outside them is still refused.
    #[cfg(unix)]
    #[tokio::test]
    async fn every_out_dir_cargo_chooses_is_under_the_resolved_roots() {
        let toolchain = crate::toolchain::BuildToolchain::for_tests().await;
        let separate = tempfile::tempdir().expect("separate build dir");
        let by_env = separate.path().join("by-env");
        let from_file = separate.path().join("from-file");
        let from_file_spelling = from_file.to_str().expect("utf8 path");

        let setups = [
            Setup {
                label: "the default",
                extra: Vec::new(),
                config_file: None,
            },
            Setup {
                label: "CARGO_BUILD_BUILD_DIR",
                extra: vec![("CARGO_BUILD_BUILD_DIR", by_env.as_path())],
                config_file: None,
            },
            Setup {
                label: "a config file",
                extra: Vec::new(),
                config_file: Some(format!("[build]\nbuild-dir = \"{from_file_spelling}\"\n")),
            },
        ];
        for Setup {
            label,
            extra,
            config_file,
        } in setups
        {
            let project = WrappedProject::new();
            if let Some(contents) = config_file {
                std::fs::create_dir_all(project.path().join(".cargo")).expect("create .cargo");
                std::fs::write(project.path().join(".cargo/config.toml"), contents)
                    .expect("write the config file");
            }
            let vars = project.vars(&extra);
            let session = SessionEnv::new(vars.clone(), project.path().to_path_buf());
            let facts = ProjectFacts {
                workspace_root: project.path().to_path_buf(),
                current_dir: project.path().to_path_buf(),
                manifest_path: project.path().join("Cargo.toml"),
                ..project_facts()
            };
            let build_dir = super::cargo_build_dir(&facts, &session, &[], project.path())
                .await
                .unwrap_or_else(|error| panic!("{label}: {error}"));
            let roots =
                super::resolved_output_roots(&facts, &session, &[], project.path(), build_dir);

            let records = project.build(&vars);
            assert!(!records.is_empty(), "{label}: cargo ran no rustc");
            let mut named = 0;
            for (out_dir, cwd, args) in records {
                named += args.iter().filter(|arg| *arg == "--out-dir").count();
                let mut env = crate::daemon::wrapper::InvocationEnv::in_dir(&cwd);
                env.out_dir = (!out_dir.is_empty())
                    .then(|| crate::daemon::session::os_bytes::encode(&out_dir));
                crate::daemon::session::invocation::VerifiedInvocation::verify(
                    &toolchain,
                    Some(&roots),
                    OsString::from("rustc"),
                    args.into_iter().skip(1).collect(),
                    &env,
                )
                .await
                .unwrap_or_else(|refusal| panic!("{label}: {refusal} (roots {roots:?})"));
            }
            assert!(named > 0, "{label}: no invocation named an --out-dir");
        }
    }

    #[test]
    fn a_build_directory_is_placed_only_when_it_differs_from_the_target_directory() {
        let placed =
            br#"{"target_directory":"/p/target","build_directory":"/c/build-dir/e5/31c0"}"#;
        assert_eq!(
            super::placed_build_dir(placed).expect("parse"),
            Some(PathBuf::from("/c/build-dir/e5/31c0"))
        );
        let default = br#"{"target_directory":"/p/target","build_directory":"/p/target"}"#;
        assert_eq!(super::placed_build_dir(default).expect("parse"), None);
        let legacy = br#"{"target_directory":"/p/target"}"#;
        assert_eq!(super::placed_build_dir(legacy).expect("parse"), None);
    }

    /// Cargo expands the template: the directory is this workspace's own,
    /// below the templated one, with no template left in it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_templated_build_directory_is_the_one_cargo_expands() {
        let project = WrappedProject::new();
        let root = tempfile::tempdir().expect("build dir root");
        let templated = root.path().join("{workspace-path-hash}");
        let vars = project.vars(&[("CARGO_BUILD_BUILD_DIR", templated.as_path())]);
        let session = SessionEnv::new(vars, project.path().to_path_buf());
        let facts = ProjectFacts {
            workspace_root: project.path().to_path_buf(),
            current_dir: project.path().to_path_buf(),
            manifest_path: project.path().join("Cargo.toml"),
            ..project_facts()
        };
        let build_dir = super::cargo_build_dir(&facts, &session, &[], project.path())
            .await
            .expect("ask cargo")
            .expect("a placed build directory");
        let below = build_dir.strip_prefix(root.path()).expect("under the root");
        assert!(below.components().count() >= 1, "{}", build_dir.display());
        assert!(!build_dir.to_string_lossy().contains('{'));
    }

    #[tokio::test]
    async fn persistent_workspace_mirror_preserves_unchanged_lockfile_mtime_and_syncs_entries() {
        let ws = tempfile::tempdir().expect("workspace");
        let mirror_parent = tempfile::tempdir().expect("mirror parent");
        let mirror_dir = mirror_parent.path().join("mirror");
        std::fs::write(ws.path().join("Cargo.toml"), "[package]\nname = \"p\"\n").expect("toml");
        std::fs::create_dir_all(ws.path().join("src")).expect("src");
        std::fs::write(ws.path().join("src/main.rs"), "fn main() {}\n").expect("main");
        std::fs::write(ws.path().join("extra.txt"), "hello").expect("extra");

        let facts = ProjectFacts {
            workspace_root: ws.path().to_path_buf(),
            current_dir: ws.path().to_path_buf(),
            manifest_path: ws.path().join("Cargo.toml"),
            ..project_facts()
        };
        let lock_v1 = "version = 4\n";
        let m1 = super::sync_persistent_workspace_mirror(&facts, ws.path(), &mirror_dir, lock_v1)
            .await
            .expect("first sync");
        assert_eq!(m1.root(), mirror_dir.as_path());
        assert!(mirror_dir.join("extra.txt").exists());
        let backdate = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        std::fs::set_times(
            mirror_dir.join("Cargo.lock"),
            std::fs::FileTimes::new().set_modified(backdate),
        )
        .expect("backdate lock");

        std::fs::remove_file(ws.path().join("extra.txt")).expect("remove extra");
        super::sync_persistent_workspace_mirror(&facts, ws.path(), &mirror_dir, lock_v1)
            .await
            .expect("second sync with unchanged lock");
        assert!(!mirror_dir.join("extra.txt").exists());
        let kept = std::fs::metadata(mirror_dir.join("Cargo.lock"))
            .expect("lock metadata")
            .modified()
            .expect("lock mtime");
        assert_eq!(kept, backdate, "unchanged Cargo.lock must not bump mtime");

        super::sync_persistent_workspace_mirror(&facts, ws.path(), &mirror_dir, "version = 3\n")
            .await
            .expect("sync with updated lock");
        assert_eq!(
            std::fs::read_to_string(mirror_dir.join("Cargo.lock")).expect("read lock"),
            "version = 3\n"
        );
    }

    #[tokio::test]
    async fn pinned_resolver_stamp_roundtrips_and_invalidates_on_manifest_or_slice_change() {
        let dir = tempfile::tempdir().expect("stamp dir");
        let stamp_path = dir.path().join("stamp.json");
        let facts = project_facts();
        let manifests_v1 = vec![(
            PathBuf::from("Cargo.toml"),
            b"[dependencies]\na = \"1\"\n".to_vec(),
        )];
        let digest_v1 = super::compute_resolver_stamp_digest(
            &facts,
            "build",
            &[],
            Some("sha256:1111"),
            None,
            &manifests_v1,
        );
        let seed = crate::daemon::session::Seed {
            semantic_fallback_enabled: true,
            ..crate::daemon::session::Seed::default()
        };
        super::write_pinned_resolver_stamp(
            &stamp_path,
            &digest_v1,
            super::CachedResolverOutcome::Accepted {
                lockfile_toml: "version = 4\n".to_owned(),
                seed,
                covered_units: 12,
            },
        )
        .await;

        let hit = super::read_pinned_resolver_stamp(&stamp_path, &digest_v1)
            .await
            .expect("warm stamp hit");
        assert!(matches!(
            hit.outcome,
            super::CachedResolverOutcome::Accepted {
                covered_units: 12,
                ..
            }
        ));

        let digest_slice_moved = super::compute_resolver_stamp_digest(
            &facts,
            "build",
            &[],
            Some("sha256:2222"),
            None,
            &manifests_v1,
        );
        assert_ne!(digest_v1, digest_slice_moved);
        assert!(
            super::read_pinned_resolver_stamp(&stamp_path, &digest_slice_moved)
                .await
                .is_none()
        );

        let manifests_v2 = vec![(
            PathBuf::from("Cargo.toml"),
            b"[dependencies]\na = \"2\"\n".to_vec(),
        )];
        let digest_manifest_changed = super::compute_resolver_stamp_digest(
            &facts,
            "build",
            &[],
            Some("sha256:1111"),
            None,
            &manifests_v2,
        );
        assert_ne!(digest_v1, digest_manifest_changed);

        // Changing `--target-dir` (split or `=` form) selects where artifacts
        // land, never what lockfile or seed resolves (stow#1740).
        let digest_target_dir_split = super::compute_resolver_stamp_digest(
            &facts,
            "build",
            &[OsString::from("--target-dir"), OsString::from("/tmp/t1")],
            Some("sha256:1111"),
            None,
            &manifests_v1,
        );
        let digest_target_dir_eq = super::compute_resolver_stamp_digest(
            &facts,
            "build",
            &[OsString::from("--target-dir=/tmp/t2")],
            Some("sha256:1111"),
            None,
            &manifests_v1,
        );
        assert_eq!(digest_v1, digest_target_dir_split);
        assert_eq!(digest_v1, digest_target_dir_eq);
    }

    #[tokio::test]
    async fn synthesize_lockfile_from_slices_pins_covered_direct_dependency_for_predict() {
        let ws = tempfile::tempdir().expect("workspace");
        std::fs::write(
            ws.path().join("Cargo.toml"),
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nitoa = \"1.0\"\n",
        )
        .expect("write manifest");
        std::fs::create_dir_all(ws.path().join("src")).expect("src");
        std::fs::write(ws.path().join("src/main.rs"), "fn main() {}\n").expect("main");

        let facts = ProjectFacts {
            action: "predict".to_owned(),
            workspace_root: ws.path().to_path_buf(),
            current_dir: ws.path().to_path_buf(),
            manifest_path: ws.path().join("Cargo.toml"),
            ..project_facts()
        };
        let slice = slice_for(vec![index_row("itoa", "1.0.18")]);
        let lock = super::synthesize_lockfile_from_slices(
            &facts,
            slice,
            None,
            crate::lockfile_resolver::LockedVersionFloors::default(),
        )
        .await
        .expect("synthesize")
        .expect("pinned lockfile");
        assert!(lock.contains("name = \"itoa\"") && lock.contains("version = \"1.0.18\""));
        assert!(!ws.path().join("Cargo.lock").exists());
    }

    #[test]
    fn pinned_mirror_only_replaces_workspace_when_uncovered_units_strictly_decrease() {
        let prediction = |cached, total| super::WorkspacePrediction {
            current_cached: cached,
            current_total: total,
            expanded_cached: cached,
            expanded_total: total,
            unit_nodes: None,
            candidates: Vec::new(),
            missing_current: Vec::new(),
            verified_units: cached,
            prefetch_artifacts: prefetch_ledger(cached),
            cache_policy_entries: Vec::new(),
            inexact_entries: Vec::new(),
            servable_units: None,
        };

        // Already fully covered: mirror cannot reduce uncovered units (0 -> 0 or 0 -> 23).
        assert!(super::workspace_already_fully_covered(&prediction(92, 92)));
        assert!(!super::pinned_mirror_improves_coverage(
            &prediction(92, 92),
            &prediction(43, 66),
        ));
        assert!(!super::pinned_mirror_improves_coverage(
            &prediction(92, 92),
            &prediction(92, 92),
        ));

        // Partial coverage improved: 7 uncovered -> 0 uncovered.
        assert!(!super::workspace_already_fully_covered(&prediction(85, 92)));
        assert!(super::pinned_mirror_improves_coverage(
            &prediction(85, 92),
            &prediction(92, 92),
        ));

        // Partial coverage made worse or unchanged: rejected.
        assert!(!super::pinned_mirror_improves_coverage(
            &prediction(85, 92),
            &prediction(80, 92),
        ));
        assert!(!super::pinned_mirror_improves_coverage(
            &prediction(85, 92),
            &prediction(85, 92),
        ));

        // Zero cached units in mirror: never accepted even if total shrank.
        assert!(!super::pinned_mirror_improves_coverage(
            &prediction(0, 10),
            &prediction(0, 5),
        ));
    }

    #[tokio::test]
    async fn resolver_stamp_digest_invalidates_when_cargo_lock_changes() {
        let ws = tempfile::tempdir().expect("workspace");
        let manifest = ws.path().join("Cargo.toml");
        std::fs::write(
            &manifest,
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\n",
        )
        .expect("manifest");
        let lockfile = ws.path().join("Cargo.lock");
        std::fs::write(&lockfile, "version = 3\n# v1\n").expect("lock v1");
        let files_v1 = super::workspace_manifest_files(ws.path(), &manifest)
            .await
            .expect("files v1");
        assert!(
            files_v1
                .iter()
                .any(|(rel, _)| rel == Path::new("Cargo.lock")),
            "Cargo.lock must enter the resolver stamp input set"
        );

        std::fs::write(&lockfile, "version = 3\n# v2\n").expect("lock v2");
        let files_v2 = super::workspace_manifest_files(ws.path(), &manifest)
            .await
            .expect("files v2");
        let facts = project_facts();
        let d1 = super::compute_resolver_stamp_digest(
            &facts,
            "build",
            &[],
            Some("sha256:1111"),
            None,
            &files_v1,
        );
        let d2 = super::compute_resolver_stamp_digest(
            &facts,
            "build",
            &[],
            Some("sha256:1111"),
            None,
            &files_v2,
        );
        assert_ne!(d1, d2);
    }

    /// `[profile.dev.package."*"] opt-level = 3` (like `bottom`): target deps
    /// have no named profile, so `expanded_entries` holds only host proc-macros
    /// while `unit_nodes` holds both named host units and unnamed target units.
    /// `build_serve_map` must still admit locally cached unnamed-profile target
    /// units so warm builds hit `local-crates-io` instead of ruling all of them
    /// out before lookup.
    #[test]
    fn build_serve_map_covers_locally_cached_unnamed_profile_units() {
        let project = project_facts();
        let host_entry = stow_types::api::ResolvedDependencyGraphEntry {
            crate_name: stow_types::identity::CrateName::parse("proc-macro2").unwrap(),
            version: semver::Version::parse("1.0.95").unwrap(),
            features: vec!["default".to_owned()],
            host_side: true,
            profile: stow_types::node_profile::NodeProfile::Dev,
            dependencies: Vec::new(),
            dependency_subgraph: stow_types::api::TaskSubgraph::default(),
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
        };
        let unit_nodes = crate::unit_node::UnitNodeTable {
            consumer_spelled_target: false,
            nodes: vec![
                crate::unit_node::UnitNode {
                    requires_local: false,
                    crate_name: stow_types::identity::CrateName::parse("proc-macro2").unwrap(),
                    version: semver::Version::parse("1.0.95").unwrap(),
                    host_side: true,
                    features: vec!["default".to_owned()],
                    profile: None,
                    node_profile: Some(stow_types::node_profile::NodeProfile::Dev),
                },
                crate::unit_node::UnitNode {
                    requires_local: false,
                    crate_name: stow_types::identity::CrateName::parse("ratatui").unwrap(),
                    version: semver::Version::parse("0.29.0").unwrap(),
                    host_side: false,
                    features: vec!["crossterm".to_owned()],
                    profile: Some(stow_types::platform::Profile {
                        opt_level: "3".to_owned(),
                        debuginfo: 2,
                        debug_assertions: true,
                        overflow_checks: true,
                        panic: stow_types::platform::PanicStrategy::Unwind,
                        strip: stow_types::platform::StripLevel::None,
                    }),
                    node_profile: None,
                },
            ],
        };
        let local_units = vec![(
            "ratatui".to_owned(),
            "0.29.0".to_owned(),
            project.target.clone(),
        )];
        let map = build_serve_map(
            &project,
            &[],
            None,
            &[host_entry],
            Some(&unit_nodes),
            &local_units,
            &std::collections::BTreeSet::new(),
        );
        assert!(
            map.covers(false, "ratatui", "0.29.0"),
            "unnamed-profile locally cached target unit must be covered in ServeMap: {map:?}"
        );
    }

    /// stow#705: on-disk prediction cache round-trips and invalidates when any
    /// recorded workspace manifest changes.
    #[tokio::test]
    async fn prediction_cache_round_trips_and_invalidates_on_manifest_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest = dir.path().join("Cargo.toml");
        std::fs::write(
            &manifest,
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .expect("write manifest");
        let hash = crate::workspace_deps::manifest_fingerprint(&manifest).unwrap();
        let manifests = vec![crate::workspace_deps::LocalManifestHash {
            path: manifest.clone(),
            blake3: hash,
        }];
        let config = test_config(&dir.path().join("cache"));
        let prediction = super::WorkspacePrediction::serve_map_only(crate::facade::ServeMap {
            target: Vec::new(),
            host: vec![("serde".to_owned(), "1.0.219".to_owned())],
            pending: false,
        });
        let key = "test-prediction-key";
        super::store_prediction_cache(&config, key, &manifests, &prediction).await;

        let loaded = super::load_prediction_cache(&config, key)
            .await
            .expect("unchanged manifest hits prediction cache");
        assert!(
            loaded
                .servable_units
                .as_ref()
                .is_some_and(|map| map.covers(false, "serde", "1.0.219"))
        );

        std::fs::write(
            &manifest,
            "[package]\nname = \"demo\"\nversion = \"0.2.0\"\n",
        )
        .expect("modify manifest");
        assert!(
            super::load_prediction_cache(&config, key).await.is_none(),
            "modified manifest must invalidate cached prediction"
        );
    }

    fn overlay_manifest(dir: &Path) -> PathBuf {
        let manifest = dir.join("Cargo.toml");
        std::fs::write(
            &manifest,
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .expect("write manifest");
        manifest
    }

    fn overlay_test_unit_graph(dir: &Path, platform_json: &str) -> String {
        let root_url = url::Url::from_file_path(dir).expect("root url");
        let src_path = serde_json::to_string(&dir.join("src/lib.rs")).expect("src_path json");
        format!(
            r#"{{
                "version": 1,
                "units": [
                    {{
                        "pkg_id": "path+{root_url}#demo@0.1.0",
                        "target": {{"kind": ["lib"], "crate_types": ["lib"], "name": "demo", "src_path": {src_path}}},
                        "profile": {{"name": "dev", "opt_level": "0", "debuginfo": 2, "debug_assertions": true, "overflow_checks": true, "panic": "unwind", "strip": {{"deferred": "None"}}}},
                        "features": [],
                        "platform": {platform_json},
                        "mode": "build",
                        "dependencies": [
                            {{"index": 1, "extern_crate_name": "serde"}},
                            {{"index": 2, "extern_crate_name": "ratatui"}},
                            {{"index": 3, "extern_crate_name": "proc_macro2"}}
                        ]
                    }},
                    {{
                        "pkg_id": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.219",
                        "target": {{"kind": ["lib"], "crate_types": ["lib"], "name": "serde"}},
                        "profile": {{"name": "dev", "opt_level": "0", "debuginfo": 2, "debug_assertions": true, "overflow_checks": true, "panic": "unwind", "strip": {{"deferred": "None"}}}},
                        "features": ["default", "std"],
                        "platform": {platform_json},
                        "mode": "build",
                        "dependencies": []
                    }},
                    {{
                        "pkg_id": "registry+https://github.com/rust-lang/crates.io-index#ratatui@0.29.0",
                        "target": {{"kind": ["lib"], "crate_types": ["lib"], "name": "ratatui"}},
                        "profile": {{"name": "dev", "opt_level": "3", "debuginfo": 2, "debug_assertions": true, "overflow_checks": true, "panic": "unwind", "strip": {{"deferred": "None"}}}},
                        "features": ["crossterm"],
                        "platform": {platform_json},
                        "mode": "build",
                        "dependencies": []
                    }},
                    {{
                        "pkg_id": "registry+https://github.com/rust-lang/crates.io-index#proc-macro2@1.0.95",
                        "target": {{"kind": ["proc-macro"], "crate_types": ["proc-macro"], "name": "proc-macro2"}},
                        "profile": {{"name": "dev", "opt_level": "0", "debuginfo": 2, "debug_assertions": true, "overflow_checks": true, "panic": "unwind", "strip": {{"deferred": "None"}}}},
                        "features": ["default"],
                        "platform": null,
                        "mode": "build",
                        "dependencies": []
                    }}
                ],
                "roots": [0]
            }}"#,
        )
    }

    #[tokio::test]
    async fn an_upgrade_keeps_the_journal_key_but_recomputes_graph_and_prediction() {
        use crate::lockfile_graph_cache as graphs;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let project = ProjectFacts {
            workspace_root: root.to_owned(),
            current_dir: root.to_owned(),
            manifest_path: root.join("Cargo.toml"),
            ..project_facts()
        };
        std::fs::write(
            &project.manifest_path,
            "[package]\nname='demo'\nversion='0.1.0'\n",
        )
        .unwrap();
        let env = SessionEnv::of_this_process().unwrap();
        let config = test_config(&root.join("cache"));
        let key = graphs::cache_key(&project, &env).unwrap();
        let expanded = crate::workspace_deps::expanded_dependency_graph(
            overlay_test_unit_graph(root, "null").as_bytes(),
            None,
            &project.host_target,
            &stow_types::identity::WireRustcVersion::parse(&project.rustc_version).unwrap(),
        )
        .unwrap();
        let pool = config.state_db_pool().await.unwrap();
        let previous = i64::try_from(crate::state_db::now_millis()).unwrap();
        sqlx::query("INSERT INTO lockfile_graph_cache (cache_key, inserted_at_ms, expanded_json) VALUES (?, ?, ?)")
            .bind(&key)
            .bind(previous)
            .bind(serde_json::to_string(&expanded).unwrap())
            .execute(&pool)
            .await
            .unwrap();
        let probe = super::probe_lite_prediction_inputs(&project, &env, &config)
            .await
            .unwrap();
        assert_eq!(probe.expanded_cache_key, key);
        assert!(probe.pred_key.is_none());
        assert!(graphs::load(&config, &key).await.unwrap().is_none());

        graphs::store(&config, &key, &expanded).await.unwrap();
        let probe = super::probe_lite_prediction_inputs(&project, &env, &config)
            .await
            .unwrap();
        assert_eq!(probe.expanded_cache_key, key);
        assert!(graphs::load(&config, &key).await.unwrap().is_some());
        let timestamp = graphs::inserted_at(&config, &key).await.unwrap().unwrap();
        let prediction_key = probe.pred_key.unwrap();
        assert_eq!(
            prediction_key,
            super::prediction_cache_key(&key, timestamp, None, None, &project)
        );

        // Even the same graph timestamp and slice digests cannot make the
        // previous release's on-disk prediction usable.
        let old = super::CachedPredictionEntry {
            local_manifests: expanded.local_manifests,
            prediction: super::WorkspacePrediction::serve_map_only(crate::facade::ServeMap {
                target: Vec::new(),
                host: vec![("serde".to_owned(), "1.0.219".to_owned())],
                pending: false,
            }),
        };
        let directory = config.cache_dir.join(super::PREDICTION_CACHE_DIR);
        std::fs::create_dir_all(&directory).unwrap();
        let file = directory.join(format!("{prediction_key}.json"));
        std::fs::write(&file, serde_json::to_vec(&old).unwrap()).unwrap();
        assert!(
            super::load_prediction_cache(&config, &prediction_key)
                .await
                .is_none()
        );
        super::store_prediction_cache(
            &config,
            &prediction_key,
            &old.local_manifests,
            &old.prediction,
        )
        .await;
        std::fs::remove_file(file).unwrap();
        assert!(
            super::load_prediction_cache(&config, &prediction_key)
                .await
                .is_some()
        );
    }

    fn cross_target_slice(
        project: &ProjectFacts,
        owner: &str,
        rows: Vec<stow_types::index::ArtifactIndexRow>,
    ) -> crate::index::IndexSlice {
        let mut slice = slice_for(rows);
        let header = &mut std::sync::Arc::make_mut(&mut slice.index).header;
        header.target = stow_types::identity::TargetTriple::parse(owner).unwrap();
        header.rustc_full_version = Some(project.rustc_full_version.clone());
        slice
    }

    #[test]
    fn cross_target_prediction_keeps_download_owners_and_one_project_policy() {
        use stow_types::identity::{FeaturesJson, WireRustcVersion};
        use stow_types::public_cache::{UnitInvocation, UnitSide};

        let dir = tempfile::tempdir().unwrap();
        let project = ProjectFacts {
            manifest_path: overlay_manifest(dir.path()),
            target: "wasm32-unknown-unknown".to_owned(),
            target_given: true,
            host_target: "x86_64-unknown-linux-gnu".to_owned(),
            ..project_facts()
        };
        let target = &project.target;
        let host = &project.host_target;
        let graph = overlay_test_unit_graph(dir.path(), &serde_json::to_string(target).unwrap());
        let expanded = crate::workspace_deps::expanded_dependency_graph(
            graph.as_bytes(),
            Some(target),
            host,
            &WireRustcVersion::parse(&project.rustc_version).unwrap(),
        )
        .unwrap();
        let row = |name: &str, metadata| {
            let entry = expanded
                .entries
                .iter()
                .find(|e| e.crate_name.as_str() == name)
                .unwrap();
            let mut row = crate::index::index_test_row(metadata);
            row.crate_name = entry.crate_name.clone();
            row.version = stow_types::identity::CrateVersion::new(entry.version.clone());
            row.features_json = FeaturesJson::canonicalize(entry.features.clone()).unwrap();
            row.node_profile = entry.profile.clone();
            row.unit_shape.invocation = UnitInvocation::Target;
            if entry.host_side {
                row.unit_shape.side = UnitSide::Host;
            }
            row
        };
        let library = row("serde", "aaaaaaaaaaaaaaaa");
        let program = row("proc-macro2", "bbbbbbbbbbbbbbbb");
        let native_twin = row("serde", "cccccccccccccccc");
        let host_slice = cross_target_slice(&project, host, vec![program, native_twin]);
        let predict = |facts: &ProjectFacts, host_slice| {
            super::predict_from_inputs(
                facts,
                super::AnalysisInputs {
                    slice: Some(cross_target_slice(facts, target, vec![library.clone()])),
                    host_slice,
                    expanded: Some(expanded.clone()),
                    slice_pending: false,
                },
                &[],
            )
            .unwrap()
        };
        let plan = predict(&project, Some(host_slice.clone()));
        assert_eq!(plan.verified_units, 2);
        let downloads = plan
            .prefetch_artifacts
            .iter()
            .map(|r| (r.c_metadata.as_str(), r.target.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            downloads,
            [
                ("bbbbbbbbbbbbbbbb", host.as_str()),
                ("aaaaaaaaaaaaaaaa", target.as_str())
            ]
        );
        assert_eq!(plan.cache_policy_entries.len(), 2);
        assert!(
            plan.cache_policy_entries
                .iter()
                .all(|entry| &entry.target == target)
        );

        let mut other_host = project.clone();
        other_host.host_target = project_facts().host_target;
        let mut patched = project.clone();
        patched.rustc_full_version.push_str(" patched");
        for miss in [
            predict(&project, None),
            predict(&other_host, Some(host_slice.clone())),
            predict(&patched, Some(host_slice)),
        ] {
            assert_eq!(miss.verified_units, 1);
            assert_eq!(miss.prefetch_artifacts.len(), 1);
            assert_eq!(miss.prefetch_artifacts[0].target, *target);
        }
    }

    #[tokio::test]
    async fn cross_target_prefetch_accepts_only_the_project_host_and_compiler() {
        use crate::{budget::CacheBudget, index, prefetch};

        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path());
        let held = index::HeldSlices::default();
        let budget = CacheBudget::for_covered_units(2, &project_context().env);
        let project = ProjectFacts {
            target: "aarch64-apple-ios".to_owned(),
            target_given: true,
            ..project_facts()
        };
        let scope = project.prefetch_scope();
        let mut requests = prefetch_ledger(2);
        requests[1].target.clone_from(&project.target);
        let warm =
            |requests| prefetch::warm_exact_artifacts(&config, &held, requests, &budget, &scope);
        let mut wrong = requests.clone();
        wrong[0].target = "wasm32-unknown-unknown".to_owned();
        assert!(warm(&wrong).await.is_err());
        let mut wrong_version = requests.clone();
        wrong_version[1].rustc_version = "1.91.0".to_owned();
        assert!(warm(&wrong_version).await.is_err());
        let missing = warm(&requests).await.unwrap();
        assert_eq!((missing.misses, missing.total()), (2, 2));

        // Even a matching digest from a different compiler cannot start a pull.
        let mut patched = project.clone();
        patched.rustc_full_version.push_str(" patched");
        for request in &requests {
            let row = index::index_test_row(&request.c_metadata);
            assert_eq!(row.bundle_digest, request.bundle_digest);
            let slice = cross_target_slice(&patched, &request.target, vec![row]);
            index::write_cached_test_slice(
                &config,
                &request.target,
                &request.rustc_version,
                &slice.index,
            )
            .await
            .unwrap();
        }
        let refused = warm(&requests).await.unwrap();
        assert_eq!((refused.misses, refused.total()), (2, 2));
    }

    #[tokio::test]
    async fn prediction_cache_overlay_matches_fresh_predict_from_inputs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest = overlay_manifest(dir.path());
        let config = test_config(&dir.path().join("cache"));
        let rustc = stow_types::identity::WireRustcVersion::parse("1.91.1").expect("rustc");

        for (target, target_given, platform_json) in [
            ("x86_64-unknown-linux-gnu", false, "null"),
            ("wasm32-unknown-unknown", true, "\"wasm32-unknown-unknown\""),
        ] {
            let unit_graph_json = overlay_test_unit_graph(dir.path(), platform_json);
            let expanded = crate::workspace_deps::expanded_dependency_graph(
                unit_graph_json.as_bytes(),
                target_given.then_some(target),
                "x86_64-unknown-linux-gnu",
                &rustc,
            )
            .expect("expand unit graph");
            assert_eq!(expanded.raw_unit_graph, unit_graph_json.as_bytes());

            let project = ProjectFacts {
                workspace_root: dir.path().to_path_buf(),
                current_dir: dir.path().to_path_buf(),
                manifest_path: manifest.clone(),
                target: target.to_owned(),
                target_given,
                host_target: "x86_64-unknown-linux-gnu".to_owned(),
                rustc_version: "1.91.1".to_owned(),
                ..project_facts()
            };
            let local_units = vec![
                ("serde".to_owned(), "1.0.219".to_owned(), target.to_owned()),
                ("serde".to_owned(), "1.0.218".to_owned(), target.to_owned()),
                ("ratatui".to_owned(), "0.29.0".to_owned(), target.to_owned()),
                (
                    "proc-macro2".to_owned(),
                    "1.0.95".to_owned(),
                    "x86_64-unknown-linux-gnu".to_owned(),
                ),
                (
                    "unrelated".to_owned(),
                    "0.1.0".to_owned(),
                    target.to_owned(),
                ),
                (
                    "unrelated".to_owned(),
                    "0.1.0".to_owned(),
                    "x86_64-unknown-linux-gnu".to_owned(),
                ),
            ];

            let fresh = super::predict_from_inputs(
                &project,
                super::AnalysisInputs {
                    slice: None,
                    host_slice: None,
                    expanded: Some(expanded.clone()),
                    slice_pending: false,
                },
                &local_units,
            )
            .expect("fresh prediction");
            let base = super::predict_from_inputs(
                &project,
                super::AnalysisInputs {
                    slice: None,
                    host_slice: None,
                    expanded: Some(expanded.clone()),
                    slice_pending: false,
                },
                &[],
            )
            .expect("base prediction");

            let key = super::prediction_cache_key("expanded-key", 1234, None, None, &project);
            super::store_prediction_cache(&config, &key, &expanded.local_manifests, &base).await;
            let mut cached = super::load_prediction_cache(&config, &key)
                .await
                .expect("prediction cache hit");
            super::overlay_local_units_on_serve_map(&mut cached, &project, &local_units);

            assert_eq!(
                cached.servable_units, fresh.servable_units,
                "cached + overlay ServeMap must match fresh predict_from_inputs for target={target} target_given={target_given}"
            );
            let map = cached.servable_units.as_ref().expect("serve map");
            assert!(map.covers(target_given, "serde", "1.0.219"));
            assert!(map.covers(target_given, "ratatui", "0.29.0"));
            assert!(map.covers(false, "proc_macro2", "1.0.95"));
            assert!(!map.covers(target_given, "unrelated", "0.1.0"));
            assert!(!map.covers(false, "unrelated", "0.1.0"));
        }
    }

    fn setup_vendored_devdep_workspace(ws: &Path) {
        std::fs::create_dir_all(ws.join("src")).expect("src");
        std::fs::create_dir_all(ws.join("devhelper/src")).expect("devhelper src");
        std::fs::create_dir_all(ws.join("vendor/tinydep/src")).expect("vendor src");
        std::fs::create_dir_all(ws.join(".cargo")).expect(".cargo");

        std::fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\ntinydep = \"1.0.0\"\n\n\
             [dev-dependencies]\ndevhelper = { path = \"devhelper\" }\n",
        )
        .expect("root manifest");
        std::fs::write(
            ws.join("src/main.rs"),
            "fn main() { let _ = tinydep::value(); }\n",
        )
        .expect("main.rs");
        std::fs::write(
            ws.join("devhelper/Cargo.toml"),
            "[package]\nname = \"devhelper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("devhelper manifest");
        std::fs::write(ws.join("devhelper/src/lib.rs"), "pub fn help() {}\n")
            .expect("devhelper lib");
        std::fs::write(
            ws.join("vendor/tinydep/Cargo.toml"),
            "[package]\nname = \"tinydep\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
        )
        .expect("tinydep manifest");
        std::fs::write(
            ws.join("vendor/tinydep/src/lib.rs"),
            "pub fn value() -> u32 { 1 }\n",
        )
        .expect("tinydep lib");
        std::fs::write(
            ws.join("vendor/tinydep/.cargo-checksum.json"),
            "{\"files\":{}}\n",
        )
        .expect("tinydep checksum");
        std::fs::write(
            ws.join(".cargo/config.toml"),
            "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n\
             [source.vendored-sources]\ndirectory = \"vendor\"\n",
        )
        .expect("cargo config");
    }

    fn offline_pinned_mirror_context(
        ws: &Path,
        cache: &Path,
    ) -> (ProjectFacts, ProjectContext, super::CargoInvocation) {
        let mut env_vars: Vec<(OsString, OsString)> = std::env::vars_os()
            .filter(|(name, _)| {
                let key = name.to_string_lossy();
                let upper = key.to_ascii_uppercase();
                !matches!(
                    upper.as_str(),
                    "CARGO_HOME"
                        | "CARGO_TARGET_DIR"
                        | "RUSTC_WRAPPER"
                        | "RUSTC_WORKSPACE_WRAPPER"
                        | "RUSTFLAGS"
                        | "CARGO_ENCODED_RUSTFLAGS"
                ) && !upper.starts_with("STOW_")
                    && !upper.starts_with("CARGO_BUILD_")
            })
            .collect();
        env_vars.push((
            OsString::from("CARGO_HOME"),
            cache.join("cargo-home").into_os_string(),
        ));
        let facts = ProjectFacts {
            action: "check".to_owned(),
            cargo_args: vec![OsString::from("--offline")],
            workspace_root: ws.to_path_buf(),
            current_dir: ws.to_path_buf(),
            current_dir_relative: PathBuf::new(),
            manifest_path: ws.join("Cargo.toml"),
            ..project_facts()
        };
        let project = ProjectContext {
            facts: facts.clone(),
            env: SessionEnv::new(env_vars, ws.to_path_buf()),
            ..project_context()
        };
        let invocation = super::CargoInvocation {
            action: "check".to_owned(),
            cargo_args: vec![OsString::from("--offline")],
            silent_compatible_upgrades: false,
            use_stow_resolver: true,
            isolation: crate::isolation::Isolation::off(),
        };
        (facts, project, invocation)
    }

    /// Regression test for pinned-mirror lockfile drift (observed on `sharkdp/bat`):
    /// `synthesize_lockfile_from_slices` emits a partial `Cargo.lock` lacking
    /// workspace members and dev-dependencies, which `cargo --unit-graph` inside
    /// `analyze_workspace_from_slices` augments in place on disk. The persisted
    /// `stamp.json` MUST store that finalized on-disk lockfile rather than the
    /// stale pre-augmentation string so subsequent warm builds never overwrite
    /// `mirror/Cargo.lock` back to the incomplete lockfile.
    #[tokio::test]
    async fn evaluate_pinned_mirror_persists_cargo_augmented_lockfile_in_stamp() {
        let ws = tempfile::tempdir().expect("workspace");
        let cache = tempfile::tempdir().expect("cache");
        let slot = cache.path().join("pinned-mirrors").join("slot");
        let mirror_dir = slot.join("mirror");
        let stamp_path = slot.join("stamp.json");
        setup_vendored_devdep_workspace(ws.path());

        let mut row = index_row("tinydep", "1.0.0");
        row.c_metadata =
            stow_types::identity::CMetadata::parse("0123456789abcdef").expect("c_metadata");
        row.compile_key = "0123456789abcdef0123456789abcdef".to_owned();
        row.features_json = stow_types::identity::FeaturesJson::default();
        // The mirror runs cargo check. Give it both published outputs.
        let mut check = row.clone();
        check.c_metadata =
            stow_types::identity::CMetadata::parse("fedcba9876543210").expect("check metadata");
        check.compile_key = "fedcba9876543210fedcba9876543210".to_owned();
        check.unit_shape.kind = stow_types::public_cache::UnitKind::Unlinked;
        check.emit = vec!["metadata".to_owned()];
        check.bundle_digest = format!("sha256:{}", "b".repeat(64));
        let slice = slice_for(vec![row, check.clone()]);
        let (facts, project, invocation) = offline_pinned_mirror_context(ws.path(), cache.path());
        let config = test_config(cache.path());

        let pre_augmented = super::synthesize_lockfile_from_slices(
            &facts,
            slice.clone(),
            None,
            crate::lockfile_resolver::LockedVersionFloors::default(),
        )
        .await
        .expect("synthesize")
        .expect("synthesized lockfile");
        assert!(!pre_augmented.contains("name = \"probe\""));
        assert!(!pre_augmented.contains("name = \"devhelper\""));

        let decision = super::evaluate_pinned_mirror_with_slices(
            &config,
            &project,
            &invocation,
            &mirror_dir,
            slice,
            None,
            None,
        )
        .await
        .expect("evaluate pinned mirror");
        let super::ResolverDecision::Accept(accepted) = decision else {
            panic!("expected pinned mirror to be accepted");
        };
        let on_disk = std::fs::read_to_string(mirror_dir.join("Cargo.lock"))
            .expect("read finalized mirror Cargo.lock");
        assert_eq!(accepted.lockfile_toml, on_disk);
        assert_ne!(accepted.lockfile_toml, pre_augmented);
        assert!(accepted.lockfile_toml.contains("name = \"probe\""));
        assert!(accepted.lockfile_toml.contains("name = \"devhelper\""));

        let artifacts = &accepted.mirror_analysis.prefetch_artifacts;
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].bundle_digest, check.bundle_digest);
        let (seed, covered_units) = super::seed_from_mirror_analysis(accepted.mirror_analysis);
        assert_eq!(covered_units, 1);
        super::write_pinned_resolver_stamp(
            &stamp_path,
            "digest-1",
            super::CachedResolverOutcome::Accepted {
                lockfile_toml: accepted.lockfile_toml.clone(),
                seed,
                covered_units,
            },
        )
        .await;
        let hit = super::read_pinned_resolver_stamp(&stamp_path, "digest-1")
            .await
            .expect("stamp hit");
        let super::CachedResolverOutcome::Accepted {
            lockfile_toml: persisted_lockfile,
            ..
        } = hit.outcome
        else {
            panic!("expected Accepted stamp outcome");
        };
        assert_eq!(persisted_lockfile, on_disk);

        let backdate = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        std::fs::set_times(
            mirror_dir.join("Cargo.lock"),
            std::fs::FileTimes::new().set_modified(backdate),
        )
        .expect("backdate lockfile");
        let _reused =
            super::reuse_pinned_mirror(&facts, &invocation, &mirror_dir, &persisted_lockfile)
                .await
                .expect("reuse pinned mirror");
        let mtime_after_reuse = std::fs::metadata(mirror_dir.join("Cargo.lock"))
            .expect("lock metadata")
            .modified()
            .expect("lock mtime");
        assert_eq!(mtime_after_reuse, backdate);
    }

    #[test]
    fn pinned_mirror_rejects_higher_expanded_cached_when_verified_prefetch_regresses() {
        let prediction = |expanded_cached, expanded_total, verified| super::WorkspacePrediction {
            current_cached: 0,
            current_total: 0,
            expanded_cached,
            expanded_total,
            unit_nodes: None,
            candidates: Vec::new(),
            missing_current: Vec::new(),
            verified_units: verified,
            prefetch_artifacts: prefetch_ledger(verified),
            cache_policy_entries: Vec::new(),
            inexact_entries: Vec::new(),
            servable_units: None,
        };

        // Original (`ripgrep`-shaped): 39/41 verified; mirror raises loose
        // `expanded_cached` to 40/41 while actual closure-verified
        // units regress to 34 even though the mirror downloads more files.
        let original = prediction(39, 41, 39);
        let mut regressed = prediction(40, 41, 34);
        regressed.prefetch_artifacts = prefetch_ledger(45);
        assert!(!super::pinned_mirror_improves_coverage(
            &original, &regressed
        ));

        // Higher loose `expanded_cached` with unchanged verified coverage -> rejected.
        let flat_verified = prediction(41, 41, 39);
        assert!(!super::pinned_mirror_improves_coverage(
            &original,
            &flat_verified
        ));

        // More verified units but also MORE uncovered units (2 -> 10) -> rejected.
        let more_uncovered = prediction(40, 50, 40);
        assert!(!super::pinned_mirror_improves_coverage(
            &original,
            &more_uncovered
        ));

        // Already 100% verified covered: adding extra packages (41/41 -> 45/45) -> rejected.
        let full_orig = prediction(41, 41, 41);
        let full_larger = prediction(45, 45, 45);
        assert!(super::workspace_already_fully_covered(&full_orig));
        assert!(!super::pinned_mirror_improves_coverage(
            &full_orig,
            &full_larger
        ));

        // Loose `expanded_cached == expanded_total` is NOT fully covered when
        // several files download for the same verified unit.
        let mut loose_full_unverified = prediction(41, 41, 34);
        loose_full_unverified.prefetch_artifacts = prefetch_ledger(47);
        assert!(!super::workspace_already_fully_covered(
            &loose_full_unverified
        ));
        assert!(super::pinned_mirror_improves_coverage(
            &loose_full_unverified,
            &prediction(41, 41, 39),
        ));

        // Strictly more verified covered units and fewer verified uncovered units -> accepted.
        let improved = prediction(40, 41, 40);
        assert!(super::pinned_mirror_improves_coverage(&original, &improved));

        // `mirrored_upgrade_improves_coverage` rejects failed mirror analysis
        // (`None`) and any non-improving mirror analysis so
        // `run_mirrored_upgrade_build` falls back to the original workspace.
        assert!(!super::mirrored_upgrade_improves_coverage(
            Some(&original),
            None
        ));
        assert!(!super::mirrored_upgrade_improves_coverage(
            Some(&original),
            Some(&regressed)
        ));
        assert!(!super::mirrored_upgrade_improves_coverage(
            Some(&original),
            Some(&flat_verified)
        ));
        assert!(super::mirrored_upgrade_improves_coverage(
            Some(&original),
            Some(&improved)
        ));
        assert!(!super::mirrored_upgrade_improves_coverage(
            None,
            Some(&prediction(5, 10, 0))
        ));
        assert!(super::mirrored_upgrade_improves_coverage(
            None,
            Some(&prediction(5, 10, 5))
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn workspace_mirrors_symlink_git_and_exclude_target() {
        for git_is_dir in [true, false] {
            let ws = tempfile::tempdir().expect("workspace");
            std::fs::write(
                ws.path().join("Cargo.toml"),
                "[package]\nname = \"p\"\nversion = \"0.1.0\"\n",
            )
            .expect("manifest");
            std::fs::write(ws.path().join("Cargo.lock"), "version = 4\n").expect("lock");
            if git_is_dir {
                std::fs::create_dir_all(ws.path().join(".git")).expect("create .git dir");
                std::fs::write(ws.path().join(".git/HEAD"), "ref: refs/heads/main\n")
                    .expect("write HEAD");
            } else {
                std::fs::write(ws.path().join(".git"), "gitdir: /repo/.git/worktrees/wt\n")
                    .expect("write .git file");
            }
            std::fs::create_dir_all(ws.path().join("target/debug")).expect("create target");
            std::fs::write(ws.path().join("target/debug/stamp"), "x").expect("write target file");

            let facts = ProjectFacts {
                workspace_root: ws.path().to_path_buf(),
                current_dir: ws.path().to_path_buf(),
                manifest_path: ws.path().join("Cargo.toml"),
                ..project_facts()
            };

            let temp_mirror = create_workspace_mirror(&facts, ws.path())
                .await
                .expect("create temp mirror");
            let temp_git = temp_mirror.root().join(".git");
            assert!(
                std::fs::symlink_metadata(&temp_git)
                    .expect("temp .git metadata")
                    .file_type()
                    .is_symlink(),
                "temp mirror must symlink .git (git_is_dir={git_is_dir})"
            );
            assert_eq!(
                std::fs::read_link(&temp_git).expect("temp .git link"),
                ws.path().join(".git")
            );
            assert!(
                !temp_mirror.root().join("target").exists(),
                "temp mirror must exclude target"
            );
            assert!(
                !std::fs::symlink_metadata(temp_mirror.root().join("Cargo.lock"))
                    .expect("temp Cargo.lock metadata")
                    .file_type()
                    .is_symlink(),
                "temp mirror must own Cargo.lock as a regular file"
            );

            let pinned_parent = tempfile::tempdir().expect("pinned mirror parent");
            let pinned_dir = pinned_parent.path().join("mirror");
            let pinned_mirror = super::sync_persistent_workspace_mirror(
                &facts,
                ws.path(),
                &pinned_dir,
                "version = 4\n",
            )
            .await
            .expect("sync pinned mirror");
            let pinned_git = pinned_mirror.root().join(".git");
            assert!(
                std::fs::symlink_metadata(&pinned_git)
                    .expect("pinned .git metadata")
                    .file_type()
                    .is_symlink(),
                "pinned mirror must symlink .git (git_is_dir={git_is_dir})"
            );
            assert_eq!(
                std::fs::read_link(&pinned_git).expect("pinned .git link"),
                ws.path().join(".git")
            );
            assert!(
                !pinned_mirror.root().join("target").exists(),
                "pinned mirror must exclude target"
            );
            assert!(
                !std::fs::symlink_metadata(pinned_mirror.root().join("Cargo.lock"))
                    .expect("pinned Cargo.lock metadata")
                    .file_type()
                    .is_symlink(),
                "pinned mirror must own Cargo.lock as a regular file"
            );
        }
    }

    fn test_upgrade_candidate(
        name: &str,
        from: &str,
        to: &str,
        depth: usize,
        cur: u32,
        up: u32,
    ) -> super::CompatibleUpgrade {
        super::CompatibleUpgrade {
            package_key: crate::workspace_deps::PackageKey {
                crate_name: name.to_owned(),
                version: semver::Version::parse(from).expect("from"),
                source: Some(crate::workspace_deps::CRATES_IO_SOURCE.to_owned()),
            },
            crate_name: name.to_owned(),
            from_version: semver::Version::parse(from).expect("from"),
            to_version: semver::Version::parse(to).expect("to"),
            depth,
            current_artifact_count: cur,
            upgraded_artifact_count: up,
            is_root_candidate: true,
        }
    }

    fn test_prediction_with_candidates(
        current_cached: usize,
        current_total: usize,
        candidates: Vec<super::CompatibleUpgrade>,
    ) -> super::WorkspacePrediction {
        super::WorkspacePrediction {
            current_cached,
            current_total,
            expanded_cached: current_cached,
            expanded_total: current_total,
            verified_units: 0,
            unit_nodes: None,
            candidates,
            missing_current: Vec::new(),
            prefetch_artifacts: Vec::new(),
            cache_policy_entries: Vec::new(),
            inexact_entries: Vec::new(),
            servable_units: None,
        }
    }

    #[tokio::test]
    async fn yanked_upgrade_stderr_maps_to_yanked_and_is_never_deferred_or_retried() {
        struct MockRunner {
            calls: std::collections::BTreeMap<String, usize>,
        }
        impl super::UpgradeRunner for MockRunner {
            fn attempt<'a>(
                &'a mut self,
                upgrade: &'a super::CompatibleUpgrade,
            ) -> futures_util::future::BoxFuture<'a, stow_types::error::Result<super::UpgradeAttempt>>
            {
                let count = self.calls.entry(upgrade.crate_name.clone()).or_insert(0);
                *count += 1;
                let attempt = match upgrade.crate_name.as_str() {
                    "serde" => super::UpgradeAttempt::Yanked,
                    "foo" if *count == 1 => super::UpgradeAttempt::Deferred,
                    "foo" | "bar" => super::UpgradeAttempt::Applied,
                    other => panic!("unexpected crate {other}"),
                };
                futures_util::future::FutureExt::boxed(futures_util::future::ready(Ok(attempt)))
            }
        }

        for yanked_stderr in [
            "error: failed to select a version for `serde`: version `1.0.229` was yanked by the author",
            "error: package `serde v1.0.229` is yanked",
            "error: cannot update `serde`, it has been yanked from crates.io",
            "error: cannot select yanked version 1.0.229",
        ] {
            assert_eq!(
                super::classify_failed_upgrade_stderr(yanked_stderr),
                super::UpgradeAttempt::Yanked,
                "stderr should classify as Yanked: {yanked_stderr}"
            );
        }
        assert_eq!(
            super::classify_failed_upgrade_stderr(
                "error: failed to select a version for the requirement `serde = \"^1.0\"`"
            ),
            super::UpgradeAttempt::Deferred
        );

        let mut runner = MockRunner {
            calls: std::collections::BTreeMap::new(),
        };
        let summary = super::run_upgrade_passes(
            vec![
                test_upgrade_candidate(
                    "serde",
                    "1.0.228",
                    "1.0.229",
                    super::DIRECT_DEPENDENCY_DEPTH,
                    0,
                    5,
                ),
                test_upgrade_candidate(
                    "foo",
                    "1.0.0",
                    "1.0.1",
                    super::DIRECT_DEPENDENCY_DEPTH,
                    0,
                    5,
                ),
                test_upgrade_candidate(
                    "bar",
                    "1.0.0",
                    "1.0.1",
                    super::DIRECT_DEPENDENCY_DEPTH,
                    0,
                    5,
                ),
            ],
            &mut runner,
        )
        .await
        .expect("run upgrade passes");

        assert_eq!(runner.calls.get("serde").copied(), Some(1));
        assert_eq!(runner.calls.get("foo").copied(), Some(2));
        assert_eq!(runner.calls.get("bar").copied(), Some(1));
        assert_eq!(
            summary,
            super::UpgradePassSummary {
                applied: 2,
                already_satisfied: 0,
                source_absent: 0,
                yanked: 1,
                skipped_conflicts: 0,
            }
        );
    }

    #[test]
    fn predicted_cached_after_upgrades_counts_only_distinct_uncovered_direct_deps() {
        let direct = super::DIRECT_DEPENDENCY_DEPTH;
        let transitive = super::DIRECT_DEPENDENCY_DEPTH + 1;

        // (a) Already-cached direct dep (`8 -> 37`, like `hyperfine`/`bat`)
        // must NOT push predicted count above `current_total`.
        let already_cached = test_prediction_with_candidates(
            18,
            18,
            vec![test_upgrade_candidate(
                "clap", "4.5.20", "4.5.30", direct, 8, 37,
            )],
        );
        assert_eq!(super::predicted_cached_after_upgrades(&already_cached), 18);
        let rendered = super::render_prediction_summary(&already_cached);
        assert!(
            rendered.contains("18 / 18 -> 18 / 18 (100.0%)"),
            "{rendered}"
        );
        assert!(!rendered.contains("would gain"));
        assert!(!rendered.contains("top-binaries"));

        // (b) Transitive candidate (`depth > DIRECT_DEPENDENCY_DEPTH`) must NOT
        // inflate the direct-dep count.
        let transitive_only = test_prediction_with_candidates(
            17,
            18,
            vec![test_upgrade_candidate(
                "trans", "1.0.0", "1.0.1", transitive, 0, 6,
            )],
        );
        assert_eq!(super::predicted_cached_after_upgrades(&transitive_only), 17);

        // (c) Uncovered direct dep (`0 -> 6`) DOES increment the count by 1.
        let uncovered_direct = test_prediction_with_candidates(
            17,
            18,
            vec![test_upgrade_candidate(
                "serde", "1.0.210", "1.0.219", direct, 0, 6,
            )],
        );
        assert_eq!(
            super::predicted_cached_after_upgrades(&uncovered_direct),
            18
        );

        let summary = super::render_upgrade_summary(&uncovered_direct);
        assert!(summary.contains("17 / 18 -> 18 / 18 (100.0%)"), "{summary}");
        assert!(super::render_prediction_summary(&uncovered_direct).contains(&summary));

        // Duplicate candidates for the same uncovered direct package_key count
        // once, and mixed sets only count distinct uncovered direct deps.
        let mixed = test_prediction_with_candidates(
            30,
            32,
            vec![
                test_upgrade_candidate("already", "1.0.0", "1.0.1", direct, 8, 37),
                test_upgrade_candidate("trans", "1.0.0", "1.0.1", transitive, 0, 12),
                test_upgrade_candidate("uncovered", "1.0.0", "1.0.1", direct, 0, 6),
                test_upgrade_candidate("uncovered", "1.0.0", "1.0.2", direct, 0, 9),
                test_upgrade_candidate("still-empty", "1.0.0", "1.0.1", direct, 0, 0),
            ],
        );
        assert_eq!(super::predicted_cached_after_upgrades(&mixed), 31);
    }

    fn setup_workspace_direct_deps_fixture() -> tempfile::TempDir {
        let ws = tempfile::tempdir().expect("workspace");
        std::fs::create_dir_all(ws.path().join("crates/core/src")).expect("core dir");
        std::fs::create_dir_all(ws.path().join("crates/opt/src")).expect("opt dir");

        std::fs::write(
            ws.path().join("Cargo.toml"),
            r#"
[package]
name = "root-app"
version = "0.1.0"
edition = "2024"

[workspace]
members = ["crates/core", "crates/opt"]

[workspace.dependencies]
ws_serde = { version = "1.0", package = "serde", features = ["derive"] }
ws_git = { git = "https://example.com/private.git" }
ws_custom = { version = "1.0", registry = "corp" }

[features]
pcre2 = ["dep:opt-crate"]

[dependencies]
anyhow = "1.0"
core-crate = { version = "0.1", path = "crates/core", features = ["extra"] }
opt-crate = { version = "0.1", path = "crates/opt", optional = true }
ws_serde = { workspace = true, features = ["rc"] }
ws_git = { workspace = true }
ws_custom = { workspace = true }
renamed = { package = "memchr", version = "2.7", default-features = false }
"#,
        )
        .expect("root manifest");
        std::fs::write(
            ws.path().join("crates/core/Cargo.toml"),
            r#"
[package]
name = "core-crate"
version = "0.1.0"
edition = "2024"

[features]
extra = ["dep:regex"]

[dependencies]
bstr = "1.9"
regex = { version = "1.10", optional = true }
"#,
        )
        .expect("core manifest");
        std::fs::write(
            ws.path().join("crates/opt/Cargo.toml"),
            r#"
[package]
name = "opt-crate"
version = "0.1.0"
edition = "2024"

[dependencies]
pcre2 = "0.2"
"#,
        )
        .expect("opt manifest");
        ws
    }

    #[tokio::test]
    async fn collect_user_direct_dependencies_filters_path_git_inactive_members_and_resolves_workspace_renames()
     {
        let ws = setup_workspace_direct_deps_fixture();
        let root_manifest = ws.path().join("Cargo.toml");
        let default_deps = super::collect_user_direct_dependencies(
            &root_manifest,
            ws.path(),
            &super::MetadataArgs::default(),
            &[],
        )
        .await
        .expect("default direct deps");
        let by_name: std::collections::BTreeMap<&str, &crate::lockfile_resolver::DirectDependency> =
            default_deps
                .iter()
                .map(|dep| (dep.crate_name.as_str(), dep))
                .collect();
        let names: Vec<&str> = by_name.keys().copied().collect();
        assert_eq!(names, vec!["anyhow", "bstr", "memchr", "regex", "serde"]);
        assert_eq!(by_name["memchr"].features, Vec::<String>::new());
        assert_eq!(
            by_name["serde"].features,
            vec!["default".to_owned(), "derive".to_owned(), "rc".to_owned()]
        );

        let with_pcre2_meta = super::MetadataArgs {
            features: vec!["pcre2".to_owned()],
            ..super::MetadataArgs::default()
        };
        let with_pcre2_deps = super::collect_user_direct_dependencies(
            &root_manifest,
            ws.path(),
            &with_pcre2_meta,
            &[OsString::from("--features"), OsString::from("pcre2")],
        )
        .await
        .expect("pcre2 direct deps");
        let mut with_pcre2_names: Vec<&str> = with_pcre2_deps
            .iter()
            .map(|dep| dep.crate_name.as_str())
            .collect();
        with_pcre2_names.sort_unstable();
        assert_eq!(
            with_pcre2_names,
            vec!["anyhow", "bstr", "memchr", "pcre2", "regex", "serde"]
        );

        let workspace_deps = super::collect_user_direct_dependencies(
            &root_manifest,
            ws.path(),
            &super::MetadataArgs::default(),
            &[OsString::from("--workspace")],
        )
        .await
        .expect("workspace direct deps");
        let mut workspace_names: Vec<&str> = workspace_deps
            .iter()
            .map(|dep| dep.crate_name.as_str())
            .collect();
        workspace_names.sort_unstable();
        assert_eq!(
            workspace_names,
            vec!["anyhow", "bstr", "memchr", "pcre2", "regex", "serde"]
        );
    }

    #[test]
    fn user_invoked_offline_and_offline_download_miss_detection() {
        let env_online = crate::session_env::SessionEnv::new(Vec::new(), PathBuf::from("."));
        let env_offline = crate::session_env::SessionEnv::new(
            vec![(OsString::from("CARGO_NET_OFFLINE"), OsString::from("true"))],
            PathBuf::from("."),
        );
        let env_offline_false = crate::session_env::SessionEnv::new(
            vec![(OsString::from("CARGO_NET_OFFLINE"), OsString::from("false"))],
            PathBuf::from("."),
        );

        let base = project_facts();
        assert!(!super::user_invoked_offline(&base, &env_online));
        assert!(super::user_invoked_offline(&base, &env_offline));
        assert!(!super::user_invoked_offline(&base, &env_offline_false));

        let with_offline = ProjectFacts {
            cargo_args: vec![OsString::from("--offline")],
            ..project_facts()
        };
        assert!(super::user_invoked_offline(&with_offline, &env_online));

        let with_frozen = ProjectFacts {
            cargo_args: vec![OsString::from("--frozen")],
            ..project_facts()
        };
        assert!(super::user_invoked_offline(&with_frozen, &env_online));

        let after_separator = ProjectFacts {
            cargo_args: vec![OsString::from("--"), OsString::from("--offline")],
            ..project_facts()
        };
        assert!(!super::user_invoked_offline(&after_separator, &env_online));

        let offline_miss = stow_types::stow_error!(
            "error: failed to download `anyhow v1.0.105`\nCaused by:\n  attempting to make an HTTP request, but --offline was specified"
        );
        assert!(super::error_is_offline_download_miss(&offline_miss));
        let cold_index_miss = stow_types::stow_error!(
            "error: no matching package named `aho-corasick` found\nlocation searched: crates.io index\nnote: offline mode (via `--offline`) can sometimes cause surprising resolution failures"
        );
        assert!(super::error_is_offline_download_miss(&cold_index_miss));
        let other_error = stow_types::stow_error!("error: failed to select a version for `serde`");
        assert!(!super::error_is_offline_download_miss(&other_error));
        assert!(super::stderr_may_need_online_index_refresh(
            "error: failed to select a version for the requirement `anyhow = \"^1.0\"`"
        ));
        assert!(super::stderr_may_need_online_index_refresh(
            "attempting to make an HTTP request, but --offline was specified"
        ));
        assert!(!super::stderr_may_need_online_index_refresh(
            "error: failed to select a version for the requirement `idna_adapter = \"=1.0.0\"`\ncandidate versions found which didn't match: 1.2.2"
        ));
        assert!(!super::stderr_may_need_online_index_refresh(
            "error: manifest path does not exist"
        ));
    }

    #[test]
    fn lockfile_has_new_versions_detects_upgraded_registry_pins_only() {
        let mut original = std::collections::BTreeMap::new();
        original.insert(
            "anyhow".to_owned(),
            std::collections::BTreeSet::from([semver::Version::new(1, 0, 104)]),
        );
        let unchanged = r#"
version = 4

[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "anyhow"
version = "1.0.104"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        assert!(!super::lockfile_has_new_versions(unchanged, &original));

        let upgraded = unchanged.replace("1.0.104", "1.0.105");
        assert!(super::lockfile_has_new_versions(&upgraded, &original));
        assert!(super::lockfile_has_new_versions(
            unchanged,
            &std::collections::BTreeMap::new()
        ));
    }

    #[tokio::test]
    async fn upgrade_stamp_digest_and_bounded_multi_digest_stamps() {
        let project = project_facts();
        let manifests = vec![(PathBuf::from("Cargo.toml"), b"name = \"app\"\n".to_vec())];
        let up_a = test_upgrade_candidate(
            "anyhow",
            "1.0.104",
            "1.0.105",
            super::DIRECT_DEPENDENCY_DEPTH,
            0,
            1,
        );
        let up_b = test_upgrade_candidate(
            "serde",
            "1.0.210",
            "1.0.219",
            super::DIRECT_DEPENDENCY_DEPTH,
            0,
            4,
        );

        let base = super::compute_upgrade_stamp_digest(
            &project,
            "build",
            &[],
            Some("sha256:aaa"),
            None,
            &manifests,
            &[up_a.clone(), up_b.clone()],
            false,
            true,
        );
        let reordered_and_display_flags = super::compute_upgrade_stamp_digest(
            &project,
            "build",
            &[
                OsString::from("--timings"),
                OsString::from("-vv"),
                OsString::from("-j"),
                OsString::from("4"),
                OsString::from("--color=always"),
                OsString::from("--target-dir"),
                OsString::from("/tmp/alt"),
            ],
            Some("sha256:aaa"),
            None,
            &manifests,
            &[up_b.clone(), up_a.clone()],
            false,
            true,
        );
        assert_eq!(
            base, reordered_and_display_flags,
            "display/scheduling flags and selected upgrade order must not split upgrade stamps"
        );

        let different_slice = super::compute_upgrade_stamp_digest(
            &project,
            "build",
            &[],
            Some("sha256:bbb"),
            None,
            &manifests,
            &[up_a.clone(), up_b.clone()],
            false,
            true,
        );
        assert_ne!(base, different_slice);

        let offline = super::compute_upgrade_stamp_digest(
            &project,
            "build",
            &[],
            Some("sha256:aaa"),
            None,
            &manifests,
            &[up_a, up_b],
            true,
            true,
        );
        assert_ne!(base, offline);

        // Multiple per-digest stamp files coexist and `prune_stamp_dir` keeps
        // at most `MAX_PINNED_STAMPS_PER_WORKSPACE`.
        let dir = tempfile::tempdir().expect("stamp dir");
        for i in 0..(super::MAX_PINNED_STAMPS_PER_WORKSPACE + 4) {
            let digest = format!("digest-{i:04}");
            let path = dir.path().join(format!("{digest}.json"));
            super::write_pinned_resolver_stamp(
                &path,
                &digest,
                super::CachedResolverOutcome::Rejected,
            )
            .await;
        }
        let remaining: Vec<PathBuf> = std::fs::read_dir(dir.path())
            .expect("read stamp dir")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .collect();
        assert_eq!(remaining.len(), super::MAX_PINNED_STAMPS_PER_WORKSPACE);
    }

    #[test]
    fn rustc_wrapper_extra_args_remaps_paths_only_with_bucket_cache() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cargo_home = dir.path().join("cargo");
        let rustup_home = dir.path().join("rustup");
        let target_dir = dir.path().join("target");
        std::fs::create_dir_all(&cargo_home).expect("cargo home");
        std::fs::create_dir_all(&rustup_home).expect("rustup home");
        let env = SessionEnv::new(
            vec![
                (OsString::from("CARGO_HOME"), cargo_home.into_os_string()),
                (OsString::from("RUSTUP_HOME"), rustup_home.into_os_string()),
            ],
            dir.path().to_path_buf(),
        );
        let roots = crate::daemon::session::invocation::OutputRoots::new(target_dir, None);

        let none_args =
            super::rustc_wrapper_extra_args(dir.path(), &env, &roots, None).expect("no config");
        assert_eq!(none_args, [] as [std::string::String; 0]);

        let mut config = test_config(dir.path());
        let no_bucket_args =
            super::rustc_wrapper_extra_args(dir.path(), &env, &roots, Some(&config))
                .expect("config without bucket");
        assert_eq!(no_bucket_args, [] as [std::string::String; 0]);

        config.bucket = Some(Box::new(crate::config::BucketCacheConfig::for_bucket(
            "team-cache",
        )));
        let bucket_args = super::rustc_wrapper_extra_args(dir.path(), &env, &roots, Some(&config))
            .expect("config with bucket");
        assert!(
            bucket_args
                .iter()
                .any(|arg| arg.starts_with("--remap-path-prefix=")),
            "bucket cache builds must keep deterministic --remap-path-prefix mappings: {bucket_args:?}"
        );
    }
}
