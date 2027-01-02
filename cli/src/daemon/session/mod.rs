//! One build's session: the state that decides its units.
//!
//! A driver opens a session with [`SessionFacts`] before it starts cargo.
//! The session answers every rustc and C/C++ wrapper of that build: it
//! holds the build's toolchain, config, serve map, allow set, in-flight
//! units and the observations that become the build's miss journal. The
//! analysis that used to run in the driver while cargo builds runs here, as
//! a task of the session.
//!
//! Facts are set only when the session opens. A request can neither change
//! them nor name another session's paths, and the session's own derived
//! state is written only by the session's tasks.

mod cargo;
mod collection;
mod facts;
pub mod handler;
mod id;
pub mod invocation;
pub mod os_bytes;
mod resources;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use stow_types::error::{Context, Result};
use tracing::Instrument as _;

pub use cargo::{Cargo, Opener, open_facts};
pub use facts::{BuildFacts, DriverFacts, Seed, SessionFacts};
pub use id::{SessionDir, SessionId, keep_only_owner, recorded_owner};
pub use resources::{CacheDirHandles, Resources};

use crate::cache_policy;
use crate::config::StowConfig;
use crate::daemon::owner::CargoOwner;
use crate::daemon::wrapper::{DepInfoProbed, InvocationEnv, RustcDiagnostics};
use crate::session_env::SessionEnv;
use crate::state_db::now_millis;
use crate::toolchain::{BuildToolchain, InvocationDriver};
use crate::{
    AnalysisFacts, BuildContext, Outcome, PostCompile, ResolutionDone, UnitOutcome,
    WrapperEnvCache, artifact_cache, classify_for_build, classify_invocation, classify_or_log,
    decide_rustc_invocation, describes_compile_unit, detect_unit_source_post_compile,
    finish_rustc_compile, miss_journal, record_local_build_mark, record_unit_outcome,
    registry_unit_identity, resolve_native_target_cpu, rustc_args,
};
use handler::{
    CONNECTION_DRAIN_BUDGET, Decision, DepInfoProbeDecision, Handler, InFlightUnits, Reports,
};
use invocation::{OutputRoots, Refusal, VerifiedInvocation};

/// What a session reports when its build ends.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionEnd {
    /// Every request the session refused under
    /// [`crate::daemon::session::invocation::RefusalPolicy::FailBuild`], in the
    /// order they arrived. The driver fails the build on any.
    pub refusals: Vec<String>,
    /// The build's miss journal was written.
    pub journal_written: bool,
}

/// What a session's opener contributes beyond the facts every build has:
/// the analysis a driver settled before cargo started, or the cargo
/// process a session shares its life with. The parts of a session that
/// differ by opener are these.
pub trait Origin: Send + Sync + 'static {
    /// The analysis a driver settled before cargo started; `None` for an
    /// origin with none, whose session then decides every unit through
    /// the lookup chain.
    fn driver(&self) -> Option<&DriverFacts> {
        None
    }

    /// The manifests of the workspace members the build is known to
    /// compile so far: what a build directory stow placed is attributed
    /// to (stow#1540).
    fn manifests(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    /// Called with the environment of each plan request before it is
    /// decided. The default observes nothing.
    fn planned(&self, _env: &InvocationEnv) {}

    /// Write the build's miss journal from the units it compiled locally.
    /// Returns whether anything was journaled.
    fn journal(
        &self,
        build: &BuildFacts,
        env: &SessionEnv,
        id: SessionId,
        observations: &[artifact_cache::ObservedUnit],
    ) -> bool;
}

/// A driver's session: its analysis names the project, the rustc spelling
/// the drain runs and the superset hits to report.
impl Origin for DriverFacts {
    fn driver(&self) -> Option<&DriverFacts> {
        Some(self)
    }

    fn manifests(&self) -> Vec<PathBuf> {
        let root = self
            .real_workspace_root
            .as_deref()
            .unwrap_or(&self.project.workspace_root);
        vec![root.join("Cargo.toml")]
    }

    fn journal(
        &self,
        build: &BuildFacts,
        env: &SessionEnv,
        id: SessionId,
        observations: &[artifact_cache::ObservedUnit],
    ) -> bool {
        let facts = &self.project;
        let target_dir = build
            .roots
            .dirs()
            .first()
            .expect("a build's output roots start with its target directory");
        // The drain mints each miss's dependency subgraph off the build's
        // persisted expanded graph when it can load it, and off the
        // journal's context sidecar when it cannot (stow#588).
        let expanded_cache_key = crate::lockfile_graph_cache::cache_key(facts, env)
            .unwrap_or_else(|error| {
                tracing::warn!(error = %error, "could not key the expanded graph for the miss journal");
                String::new()
            });
        let key_inputs = crate::lockfile_graph_cache::KeyInputs {
            action: &facts.action,
            cargo_args: &facts.cargo_args,
            current_dir: &facts.current_dir,
            manifest_path: &facts.manifest_path,
            workspace_root: &facts.workspace_root,
            host_target: &facts.host_target,
            target: &facts.target,
            target_given: facts.target_given,
            rustc_version: &facts.rustc_version,
            env,
        };
        let consumer = miss_journal::JournalConsumer {
            build_host: &facts.host_target,
            manifest_dir: Some(
                facts
                    .manifest_path
                    .parent()
                    .unwrap_or(facts.current_dir.as_path()),
            ),
            rustc_version: &facts.rustc_version,
            target: &facts.target,
            target_given: facts.target_given,
            key: Some(&key_inputs),
        };
        miss_journal::journal_session(
            id,
            &self.build_rustc,
            &consumer,
            observations,
            target_dir,
            &expanded_cache_key,
            &self.seed.inexact_entries,
        )
    }
}

/// A build's session, opened by `O`.
#[derive(Debug)]
pub struct Session<O = DriverFacts> {
    id: SessionId,
    /// Everything the session's tasks and requests record is recorded
    /// under this span, which names the session: the daemon routes those
    /// events to the driver that owns it.
    span: tracing::Span,
    build: BuildFacts,
    env: SessionEnv,
    origin: O,
    dir: SessionDir,
    build_dir_lease: Option<crate::file_lock::FileLock>,
    /// The bookkeeping tasks the build's reports spawned, drained when the
    /// session ends (stow#618, stow#1431).
    reports: Reports,
    /// The build-scoped wrapper environment memo: one config, rustc probe
    /// pair and cache lease for the whole build.
    env_cache: WrapperEnvCache,
    /// The build's facts as the decision path reads them.
    ctx: BuildContext,
    /// Completed by the first request that describes a real compile unit —
    /// the boundary after which the enrichment's own cargo may take the
    /// package-cache lock without holding the real cargo back (stow#608).
    resolution_done: ResolutionDone,
    observations: std::sync::Mutex<Vec<artifact_cache::ObservedUnit>>,
    refusals: std::sync::Mutex<Vec<Refusal>>,
    /// The background analysis, stopped when the build's cargo exits.
    enrichment: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Shared handles of this session's cache directory (retains any FUSE
    /// mount and allows deferred mounting once cargo releases its lock).
    handles: CacheDirHandles,
}

impl Session {
    /// Open the session `facts` describe, with its directory under
    /// `sessions`. The config gets `handles` of its cache directory; the
    /// background analysis and the wrapper environment start as tasks of
    /// the session and this returns before they finish.
    ///
    /// # Errors
    ///
    /// The toolchain's files cannot be reopened, or the session directory
    /// cannot be created.
    pub(crate) async fn open(
        id: SessionId,
        facts: SessionFacts,
        handles: &CacheDirHandles,
        sessions: &Path,
    ) -> Result<Arc<Self>> {
        let SessionFacts { build, driver } = facts;
        Self::assemble(id, build, driver, handles, sessions).await
    }
}

impl Session<Cargo> {
    /// Open the session of a cargo, from the facts its first wrapper's
    /// environment gave. No analysis ran before cargo started, so the
    /// session has no serve map, cache policy or unit graph.
    ///
    /// # Errors
    ///
    /// As [`Session::open`].
    pub(crate) async fn open_cargo(
        id: SessionId,
        owner: CargoOwner,
        build: BuildFacts,
        handles: &CacheDirHandles,
        sessions: &Path,
    ) -> Result<Arc<Self>> {
        let cargo_home = SessionEnv::new(build.environ.clone(), build.cwd.clone())
            .with_compilers(handles.compilers().clone())
            .cargo_home()
            .map(Path::to_path_buf);
        let mut initial_dirs = Vec::with_capacity(3);
        if let Some(owner_cwd) = crate::daemon::owner::process_cwd(owner.pid) {
            initial_dirs.push(owner_cwd);
        }
        initial_dirs.push(build.cwd.clone());
        if let Some(target_parent) = build.roots.dirs().first().and_then(|dir| dir.parent()) {
            initial_dirs.push(target_parent.to_path_buf());
        }
        let session = Self::assemble(
            id,
            build,
            Cargo::with_initial_dirs(cargo_home, initial_dirs),
            handles,
            sessions,
        )
        .await?;
        session.dir.record_owner(owner)?;
        Ok(session)
    }
}

impl<O: Origin> Session<O> {
    /// What follows a build once its session has ended: the day's usage
    /// report, the detached miss drain over the journal the session wrote,
    /// and the count of builds. The daemon runs it for a build with no
    /// driver, and for a driver's build on Windows, where a driver may sit
    /// inside the job object of a cargo that ends with the drain it
    /// started. Misses, the report and the count exist only to reach the
    /// network, so the local-only and off cache modes keep none of them.
    pub(crate) async fn conclude(&self) {
        let Some(config) = self.env_cache.config() else {
            return;
        };
        if !config.cache.reaches_network() {
            return;
        }
        let target_dir = self
            .build
            .roots
            .dirs()
            .first()
            .expect("a build's output roots start with its target directory");
        let report_due = crate::report::report_due_today(config).await;
        miss_journal::spawn_drain(target_dir.to_owned(), self.env.clone(), report_due).await;
        crate::report::bump_build(config).await;
    }

    /// The session of `origin`.
    async fn assemble(
        id: SessionId,
        build: BuildFacts,
        origin: O,
        handles: &CacheDirHandles,
        sessions: &Path,
    ) -> Result<Arc<Self>> {
        let no_analysis = Seed::default();
        let seed = origin.driver().map_or(&no_analysis, |driver| &driver.seed);
        let span = tracing::info_span!(crate::daemon::events::SESSION_SPAN, session = %id);
        let env = SessionEnv::new(build.environ.clone(), build.cwd.clone())
            .with_compilers(handles.compilers().clone())
            .for_project(true);
        let toolchain = BuildToolchain::from_facts(build.toolchain.clone(), &env)
            .await
            .map(Arc::new)
            .map_err(stow_types::error::Error::msg)
            .wrap_err("reopen the build's toolchain")?;
        let config = session_config(&build, handles, id);
        let build_dir_lease = if let Some(config) = config.as_ref()
            && let Some((dir, owned)) = leased_build_dir(config, &build.roots)
        {
            if owned {
                handles
                    .ensure_fuse_mounted(&config.cache_dir, config.fuse)
                    .await;
            }
            Some(smol::unblock(move || crate::build_dirs::lease(&dir)).await?)
        } else {
            None
        };
        let dir = SessionDir::create(sessions, id)?;
        let channels = SessionChannels::new(seed, config.is_some(), origin.driver().is_some());
        let resolution_done = ResolutionDone::pending();
        let ctx = BuildContext {
            // Every session records its locally built crates in daemon
            // memory (stow#651): a session with no cache policy still serves
            // remote artifacts, so a dependent of a locally built crate must
            // be found and kept off the cache.
            local_marks: Some(Arc::new(crate::provenance::LocalBuildMarks::default())),
            allowed: channels.allowed,
            public_cache_target: build.public_cache_target.clone(),
            public_cache_disabled: build.public_cache_disabled,
            cache: config
                .as_ref()
                .map_or_else(crate::config::CacheLayers::default, |config| config.cache),
            analysis: Arc::clone(&channels.analysis),
            serve_map: channels.serve_map,
            serve_map_ready: channels.serve_map_ready,
            policy_ready: channels.policy_ready,
            analysis_ready: channels.analysis_ready,
            in_flight: InFlightUnits::default(),
            registry_sources: build.registry_sources.clone(),
            cargo_home: env.cargo_home().map(Path::to_path_buf),
        };
        spawn_build_dir_bookkeeping(
            &span,
            &handles.collection,
            config.as_ref(),
            &build.roots,
            origin.manifests(),
        );
        let env_cache = WrapperEnvCache::for_session(
            config.clone(),
            toolchain,
            handles.held_slices(),
            handles.compilers().hashes.clone(),
        );
        let enrichment = spawn_session_background(SessionBackground {
            span: &span,
            seed,
            driver: origin.driver(),
            config,
            env: env.clone(),
            circuit: env_cache.circuit.clone(),
            cell: channels.analysis,
            map: channels.serve_map_writer,
            allow: channels.allow_writer,
            readiness: channels.serve_waiters,
            policy_ready: channels.policy_waiters,
            analysis_ready: channels.analysis_waiters,
            resolution_done: resolution_done.clone(),
            slices: handles.held_slices(),
        });
        let session = Arc::new(Self {
            id,
            span: span.clone(),
            build,
            env,
            origin,
            dir,
            build_dir_lease,
            reports: Reports::default(),
            env_cache,
            ctx,
            resolution_done,
            observations: std::sync::Mutex::default(),
            refusals: std::sync::Mutex::default(),
            enrichment: std::sync::Mutex::new(enrichment),
            handles: handles.clone(),
        });
        // The probes and the cache lease overlap the build's start instead
        // of waiting for its first unit (stow#608).
        let warm = Arc::clone(&session);
        tokio::spawn(
            async move {
                warm.env_cache.base().await;
            }
            .instrument(span),
        );
        Ok(session)
    }

    /// The session's id.
    #[must_use]
    pub const fn id(&self) -> SessionId {
        self.id
    }

    /// The span everything done for this session is recorded under.
    #[must_use]
    pub const fn span(&self) -> &tracing::Span {
        &self.span
    }

    /// The bookkeeping tasks this session's reports spawn.
    #[must_use]
    pub const fn reports(&self) -> &Reports {
        &self.reports
    }

    /// The signal that cargo's resolution is over: the first request that
    /// describes a compile unit completes it.
    #[must_use]
    pub(crate) fn resolution_done(&self) -> ResolutionDone {
        self.resolution_done.clone()
    }

    /// Stop the background analysis and wait until its future is gone, so
    /// nothing of it outlives the build: no write into the session, no
    /// cargo child (stow#624). A panic inside it is the session's panic.
    pub(crate) async fn stop_enrichment(&self) {
        let task = self.enrichment.lock().expect("enrichment mutex").take();
        if let Some(task) = task {
            crate::cargo_cmd::stop_build_task(task).await;
        }
    }

    /// End the build: stop the analysis, drain the wrappers' bookkeeping —
    /// the last unit's store and miss observation are inside that tail
    /// (stow#618) — write the miss journal and remove the session's
    /// directory.
    ///
    /// # Errors
    ///
    /// The session directory cannot be removed.
    pub(crate) async fn end(self: &Arc<Self>) -> Result<SessionEnd> {
        self.stop_enrichment().await;
        self.reports.drain(CONNECTION_DRAIN_BUDGET).await;
        self.flush_stats().await;
        let session = Arc::clone(self);
        let journal_written = smol::unblock(move || session.write_journal()).await;
        self.record_manifests().await;
        self.spawn_post_session_gc();
        let refusals = self
            .refusals
            .lock()
            .expect("refusals mutex")
            .iter()
            .map(ToString::to_string)
            .collect();
        self.remove_dir().await?;
        self.ensure_fuse_mounted().await;
        Ok(SessionEnd {
            refusals,
            journal_written,
        })
    }

    async fn flush_stats(&self) {
        let Some(config) = self.env_cache.config() else {
            return;
        };
        if let Err(error) = self.handles.flush_stats(&config.cache_dir).await {
            tracing::warn!(error = %error, "failed to flush buffered local usage statistics");
        }
    }

    async fn ensure_fuse_mounted(&self) {
        if let Some(config) = self.env_cache.config()
            && stow_build_dir(config, &self.build.roots).is_some()
        {
            self.handles
                .ensure_fuse_mounted(&config.cache_dir, config.fuse)
                .await;
        }
    }

    /// Attribute the build directory to the workspace members the build
    /// compiled, which only a finished build knows (stow#1540). One
    /// database transaction per session.
    async fn record_manifests(&self) {
        let manifests = self.origin.manifests();
        let Some(config) = self.env_cache.config() else {
            return;
        };
        let Some(build_dir) = stow_build_dir(config, &self.build.roots) else {
            return;
        };
        if manifests.is_empty() {
            return;
        }
        let recorded = async {
            let pool = config.state_db.pool(&config.cache_dir).await?;
            crate::build_dirs::record(&pool, &build_dir, &manifests, now_millis()).await
        }
        .await;
        if let Err(error) = recorded {
            tracing::warn!(error = %error, "could not record the build directory's workspace");
        }
    }

    async fn remove_dir(&self) -> Result<()> {
        let dir = self.dir.path().to_owned();
        smol::unblock(move || {
            stow_types::fs::remove_dir_all(&dir)
                .wrap_err_with(|| format!("remove the session directory {}", dir.display()))
        })
        .await
    }

    /// End a session whose driver went away: stop the analysis, let the
    /// bookkeeping already running finish and remove the directory. No
    /// journal is written — nothing is left to admit it.
    ///
    /// # Errors
    ///
    /// The session directory cannot be removed.
    pub(crate) async fn abort(&self) -> Result<()> {
        self.stop_enrichment().await;
        self.reports.drain(CONNECTION_DRAIN_BUDGET).await;
        self.flush_stats().await;
        self.record_manifests().await;
        self.spawn_post_session_gc();
        let removed = self.remove_dir().await;
        self.ensure_fuse_mounted().await;
        removed
    }

    fn spawn_post_session_gc(&self) {
        if let Some(lease) = &self.build_dir_lease {
            lease.release();
        }
        let Some(config) = self.env_cache.config() else {
            return;
        };
        self.handles
            .collection
            .for_cache(config)
            .released(build_dir_policy(config));
    }

    /// The build's compile observations are its miss list (stow#317) — a
    /// failed build's units are real misses too, whatever its last unit
    /// did. They land in the same journal a plain-cargo wrapper writes;
    /// only a build whose public cache is active has anything to admit.
    fn write_journal(&self) -> bool {
        let Some(config) = &self.build.config else {
            return false;
        };
        if !config.cache.reaches_network() || self.build.public_cache_disabled {
            return false;
        }
        self.origin
            .journal(&self.build, &self.env, self.id, &self.observations())
    }

    /// The build's registry of units whose bookkeeping has not finished.
    pub(crate) const fn in_flight(&self) -> &InFlightUnits {
        &self.ctx.in_flight
    }

    /// Every unit this build compiled locally, in compile order.
    pub(crate) fn observations(&self) -> Vec<artifact_cache::ObservedUnit> {
        self.observations
            .lock()
            .expect("observations mutex")
            .clone()
    }

    /// `compiled` and the observed report finish the same way: resolve the
    /// build's own outputs, then mint its miss observation.
    async fn finish_and_observe(
        &self,
        post: &PostCompile,
        success: bool,
        local_base: Option<&crate::WrapperEnvBase>,
    ) {
        if let Ok(Some(build)) =
            finish_rustc_compile(post, success, local_base, &self.env_cache, &self.ctx).await
            && !self.build.public_cache_disabled
            && let Some(parsed) = post.parsed.as_ref()
            && let Some(unit) = miss_journal::observed_unit(parsed, &build)
        {
            // The unit compiled locally: it is a cache miss by
            // definition, so the build records it for the post-build
            // admissions post (stow#317).
            self.observations
                .lock()
                .expect("observations mutex")
                .push(unit);
        }
    }

    /// Whether the build's serve map rules `parsed` out before any lookup:
    /// a registry unit nothing in the build could serve. A pending map's
    /// "not covered" is provisional while the build's fetch is in flight,
    /// so the plan holds, bounded, for the final map rather than compile a
    /// unit the fetch is about to cover (stow#347, stow#788). A build with
    /// no map, every cache layer off and the identity trace — which wants
    /// the full decision's probes — never rule a unit out.
    async fn serve_map_rules_out(&self, parsed: &rustc_args::ParsedRustcArgs) -> bool {
        // A cold registry unit can still need sandboxed expansion evidence
        // for local storage. Resolve its actual extern instances before
        // taking the fast path, including re-exported macros.
        if self.ctx.cache.is_off()
            || (self.ctx.cache.local_crates_io && !parsed.extern_crates.is_empty())
            || self.env_cache.config().is_some_and(|config| {
                config.switches.identity_trace.is_some() || config.bucket_syncs_local_crates_io()
            })
        {
            return false;
        }
        let Some(mut map) = self.ctx.serve_map.current() else {
            return false;
        };
        let Some((crate_name, version)) = registry_unit_identity(parsed) else {
            return false;
        };
        let Ok(version) = semver::Version::parse(&version) else {
            return false;
        };
        let name = crate::canonical_crate_name(&crate_name);
        let version = version.to_string();
        let covered =
            |map: &crate::facade::ServeMap| map.covers(parsed.target.is_some(), &name, &version);
        if covered(&map) {
            return false;
        }
        if map.pending {
            if tokio::time::timeout(
                crate::facade::SERVE_MAP_WAIT_TIMEOUT,
                self.ctx.serve_map_ready.wait(),
            )
            .await
            .is_err()
            {
                // A driver that is alive but stuck: decide on the map in
                // hand.
                tracing::warn!(
                    crate_name = %parsed.crate_name,
                    "the pending serve map did not settle in time; deciding on the map in hand"
                );
            }
            let Some(settled) = self.ctx.serve_map.current() else {
                return false;
            };
            map = settled;
            if covered(&map) {
                return false;
            }
        }
        true
    }

    /// The bookkeeping of a compile the serve map ruled out: the miss
    /// outcome a lookup would have recorded, then the same resolution of
    /// the unit's own outputs every local compile gets.
    async fn report_uncovered(&self, mut post: Box<PostCompile>, success: bool) {
        let Some(local_base) = self.env_cache.base().await else {
            return;
        };
        let Some(mut parsed) = post.parsed.take() else {
            return;
        };
        // The mark's key is the target decide computes: the unit's own
        // spelled `--target`, else this build's rustc host triple — the
        // key a dependent's `must_build_locally` checks under.
        let target = parsed
            .target
            .clone()
            .unwrap_or_else(|| self.env_cache.toolchain.host_target().to_owned());
        resolve_native_target_cpu(&mut parsed, &self.env_cache).await;
        if parsed.build_script_out_dir.is_none()
            && let Ok(Some(out_dir)) = post.env.out_dir()
        {
            parsed.build_script_out_dir = Some(out_dir);
        }
        let source = match (post.env.manifest_dir(), post.env.cwd()) {
            (Ok(manifest_dir), Ok(cwd)) => detect_unit_source_post_compile(
                &parsed,
                manifest_dir.as_deref(),
                cwd.as_deref(),
                &self.env_cache,
                &self.ctx,
                &post.env,
                success,
                post.discovered.as_ref(),
            )
            .await
            .map(|(source, discovered)| {
                if post.discovered.is_none() {
                    post.discovered = discovered;
                }
                source
            })
            .map_err(|error| error.to_string()),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        match source {
            Ok(source) => {
                let class = classify_for_build(&self.ctx, &parsed, source, &post.env, &target);
                // Only a publicly-missable unit counts: a git source or
                // extra codegen could never have been served remotely,
                // so its local compile is not a cache miss (stow#1006).
                record_unit_outcome(
                    &local_base.config,
                    &parsed,
                    &target,
                    local_base.rustc_version(),
                    UnitOutcome::Miss,
                    class.remote_missable(),
                )
                .await;
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    crate_name = %parsed.crate_name,
                    "failed to detect an uncovered unit's source; miss outcome skipped"
                );
            }
        }
        post.parsed = Some(parsed);
        self.finish_and_observe(&post, success, Some(&local_base))
            .await;
    }

    /// Resolve the executable path of an eligible crates.io build script, or
    /// `None` if this invocation should not be wrapped.
    fn eligible_build_script_exe(
        &self,
        parsed: &stow_types::rustc::ParsedRustcArgs,
        invocation_env: &InvocationEnv,
    ) -> Option<PathBuf> {
        if !parsed.is_build_script() || invocation_env.primary_package {
            return None;
        }
        let config = self.env_cache.config()?;
        if !config.cache.local_crates_io {
            return None;
        }
        let input_path = parsed.input_path.as_deref()?;
        let slot = stow_types::public_cache::detect_registry_package_slot_of_path(input_path)?;
        if !self
            .ctx
            .registry_sources
            .is_crates_io(&slot.package, &slot.version, &slot.index_dir)
        {
            return None;
        }
        let exe = parsed
            .output_binary_path(self.env_cache.toolchain.host_target())
            .ok()
            .flatten()?;
        Some(if exe.is_absolute() {
            exe
        } else if let Ok(Some(cwd)) = invocation_env.cwd() {
            cwd.join(exe)
        } else {
            exe
        })
    }

    /// Wrap an eligible crates.io build-script binary with the thin-client
    /// launcher before Cargo executes it, offloaded to the blocking pool so
    /// acquiring `ExecWriteGate` never stalls async runtime workers (`stow#1933`).
    async fn wrap_build_script_exe(&self, exe_path: PathBuf) {
        let gate = self.handles.exec_write_gate().clone();
        let span = tracing::Span::current();
        smol::unblock(move || {
            span.in_scope(|| {
                if !exe_path.exists() {
                    return;
                }
                let Ok(launcher_target) = std::env::current_exe() else {
                    return;
                };
                if let Err(error) = crate::wrapper_shim::wrap_build_script_executable_with_gate(
                    &exe_path,
                    &launcher_target,
                    &gate,
                ) {
                    tracing::warn!(
                        error = %error,
                        exe = %exe_path.display(),
                        "failed to wrap crates.io build-script binary; Cargo will run it uncached"
                    );
                }
            });
        })
        .await;
    }

    async fn wrap_build_script_if_eligible(
        &self,
        parsed: &stow_types::rustc::ParsedRustcArgs,
        invocation_env: &InvocationEnv,
    ) {
        if let Some(exe_path) = self.eligible_build_script_exe(parsed, invocation_env) {
            self.wrap_build_script_exe(exe_path).await;
        }
    }

    /// Remove any stale build-script launcher symlink before rustc compiles a
    /// build script into `exe_path`.
    fn unwrap_build_script_before_compile(
        &self,
        parsed: &stow_types::rustc::ParsedRustcArgs,
        invocation_env: &InvocationEnv,
    ) {
        if !parsed.is_build_script() {
            return;
        }
        let Ok(Some(exe)) = parsed.output_binary_path(self.env_cache.toolchain.host_target())
        else {
            return;
        };
        let exe_path = if exe.is_absolute() {
            exe
        } else if let Ok(Some(cwd)) = invocation_env.cwd() {
            cwd.join(exe)
        } else {
            exe
        };
        if let Err(error) =
            crate::wrapper_shim::unwrap_build_script_executable_if_wrapped(&exe_path)
        {
            tracing::debug!(
                error = %error,
                exe = %exe_path.display(),
                "failed to unwrap stale build-script launcher before rustc compile"
            );
        }
    }

    async fn snapshot_target(
        &self,
        parsed: &rustc_args::ParsedRustcArgs,
        env: &mut InvocationEnv,
    ) -> std::result::Result<(), String> {
        if let Some(target) = parsed.target.as_deref()
            && (stow_types::rustc::is_custom_target_spec(target)
                || env.lookup_var("RUST_TARGET_PATH").is_some())
        {
            let spec = crate::resolve_cache_target(
                parsed,
                &self.env_cache.toolchain,
                self.env_cache.toolchain_file_hashes(),
                env,
            )
            .await?;
            if spec.custom_spec_digest.is_some() {
                env.custom_target = Some(Arc::new(spec));
            }
        }
        Ok(())
    }

    async fn plan_with_probe(
        self: &Arc<Self>,
        mut invocation: VerifiedInvocation,
        invocation_env: InvocationEnv,
        probed_dep_info: Option<crate::ProbedDepInfo>,
    ) -> Decision<Box<PostCompile>> {
        if probed_dep_info.is_none() {
            self.origin.planned(&invocation_env);
        }
        let driver = invocation.driver().clone();
        let rustc_args = invocation.rustc_args();
        let cwd = invocation_env.cwd().ok().flatten();
        let classified = classify_invocation(rustc_args, cwd.as_deref(), &invocation_env);
        if !self.resolution_done.has_completed() && describes_compile_unit(&classified) {
            self.resolution_done.complete();
        }
        let Some(parsed) = classify_or_log(classified, rustc_args) else {
            return Decision::Compile(Box::new(PostCompile::raw()));
        };
        let mut invocation_env = invocation_env;
        if let Err(error) = self.snapshot_target(&parsed, &mut invocation_env).await {
            tracing::warn!(%error, "cannot resolve target specification, compiling uncached");
            return Decision::Compile(Box::new(PostCompile::raw()));
        }
        let target = crate::compile_target(&parsed, &self.env_cache, &invocation_env);
        if matches!(driver, InvocationDriver::CustomWorkspaceWrapper(_))
            || (crate::inject::debug_files::linux_unpacked(&parsed, target)
                && parsed.can_restore_debug_files(target)
                && !crate::inject::debug_files::projectable(&parsed, target))
        {
            record_local_build_mark(&parsed, target, self.ctx.local_marks.as_deref());
            return Decision::Compile(Box::new(PostCompile::raw()));
        }
        if probed_dep_info.is_none()
            && matches!(driver, InvocationDriver::Rustc)
            && invocation_env.custom_target.is_none()
            && self.serve_map_rules_out(&parsed).await
        {
            // The map ruled the unit out: no lookup runs, so nothing
            // before the compile waits on a dependency's records either.
            // The marker is the one a `Compile` decision writes before
            // rustc runs, for the reason `compile` states.
            self.unwrap_build_script_before_compile(&parsed, &invocation_env);
            record_local_build_mark(&parsed, target, self.ctx.local_marks.as_deref());
            let capture_diagnostics = parsed.is_restorable_artifact();
            return Decision::Compile(Box::new(PostCompile {
                parsed: Some(parsed),
                driver,
                env: invocation_env,
                compile_time: std::time::Duration::ZERO,
                diagnostics: RustcDiagnostics::default(),
                diagnostics_truncated: false,
                capture_diagnostics,
                owes_miss: true,
                local_store_mode: crate::LocalStoreMode::KeepExisting,
                discovered: None,
                fresh_archives: Vec::new(),
            }));
        }
        // Every lookup the decision makes reads the `--extern`
        // dependencies' `materialized_outputs` rows, and a facade exits
        // with its rustc: a dependency cargo finished before starting
        // this unit may still be writing them. Wait for the ones whose
        // rustc has exited — not for one still compiling, which a
        // pipelined unit plans against unrecorded, as it always did
        // (stow#1431). The dependency's flight also spans its store,
        // which `load_cached_bundle_by_compile_key` in the serve binding
        // reads from the dependent's plan.
        self.ctx.in_flight.wait_for_exited_externs(&parsed).await;
        let wrap_build_script_exe = matches!(driver, InvocationDriver::Rustc)
            .then(|| self.eligible_build_script_exe(&parsed, &invocation_env))
            .flatten();
        invocation.lookup.probed_dep_info = probed_dep_info;
        match Box::pin(decide_rustc_invocation(
            parsed,
            driver,
            &self.env_cache,
            &self.ctx,
            &invocation_env,
            &mut invocation.lookup,
        ))
        .await
        {
            Outcome::Served(output) => {
                if let Some(exe_path) = wrap_build_script_exe {
                    self.wrap_build_script_exe(exe_path).await;
                }
                Decision::Served(output)
            }
            Outcome::Compile(post) => {
                if let Some(parsed) = post.parsed.as_ref() {
                    self.unwrap_build_script_before_compile(parsed, &post.env);
                }
                Decision::Compile(post)
            }
            Outcome::NeedDepInfoProbe(probe) => {
                Decision::NeedDepInfoProbe(Box::new(DepInfoProbeDecision {
                    executable: probe.executable,
                    expansion: probe.expansion,
                    args: probe.args,
                    temp_dir: probe.temp_dir,
                    invocation,
                    env: invocation_env,
                }))
            }
        }
    }
}

impl<O: Origin> Handler for Session<O> {
    type Pending = Box<PostCompile>;

    fn cc_config(self: &Arc<Self>) -> Option<&StowConfig> {
        self.env_cache.config()
    }

    fn cc_cache(self: &Arc<Self>) -> Option<&crate::cc::CcDaemonCache> {
        Some(self.handles.cc_cache())
    }

    fn build_script_cache(
        self: &Arc<Self>,
    ) -> Option<&crate::build_script_cache::BuildScriptDaemonCache> {
        // Only a confined execution can prove the script's inputs. At
        // isolation off the wrapper runs the script normally, even when
        // another session sharing these handles has populated the cache.
        self.build
            .isolation
            .confinement()
            .map(|_| self.handles.build_script_cache())
    }

    fn registry_sources(self: &Arc<Self>) -> Option<&crate::RegistrySources> {
        Some(&self.ctx.registry_sources)
    }

    fn captures_diagnostics(self: &Arc<Self>, pending: &Self::Pending) -> bool {
        pending.capture_diagnostics
    }

    async fn before_compile_receipt(
        self: &Arc<Self>,
        pending: &mut Self::Pending,
        report: &crate::daemon::wrapper::Compiled,
    ) -> std::result::Result<(), String> {
        if report.success
            && let Some(parsed) = pending.parsed.as_ref()
        {
            if let Some(inputs) = pending.discovered.as_ref()
                && let crate::dep_info::InputEvidence::Expanded(actual) = inputs.evidence
                && report.repeated_expansion != Some(actual)
            {
                tracing::debug!(crate_name=%parsed.crate_name, "macro expansion did not repeat, skipping local cache");
                pending.discovered = None;
            }
            self.wrap_build_script_if_eligible(parsed, &pending.env)
                .await;
            // Cargo may start the final link as soon as the wrapper exits.
            pending.fresh_archives =
                crate::inject::debug_files::fresh(parsed, self.env_cache.toolchain.host_target())
                    .await
                    .map_err(|e| {
                        format!("restore fresh debug output for {}: {e}", parsed.crate_name)
                    })?;
        }
        Ok(())
    }

    fn output_roots(self: &Arc<Self>) -> Option<&crate::daemon::session::invocation::OutputRoots> {
        Some(&self.build.roots)
    }

    fn plan_args(
        self: &Arc<Self>,
        mut args: Vec<std::ffi::OsString>,
        env: &InvocationEnv,
    ) -> std::result::Result<Vec<std::ffi::OsString>, String> {
        // The build's extra rustc arguments (workspace path remap and any
        // flags it selected) go after the argv so the user's own rustflags
        // sources — env or config — keep their cargo semantics.
        args.extend(
            self.build
                .rustc_extra_args
                .iter()
                .map(std::ffi::OsString::from),
        );
        let out_dir = env.out_dir()?;
        if let Some(out_dir) = out_dir.as_deref() {
            stow_types::rustc::remap_build_output(&mut args, Some(out_dir.as_os_str()));
            if let Ok(canonical) = std::fs::canonicalize(out_dir)
                && canonical != out_dir
            {
                stow_types::rustc::remap_build_output(&mut args, Some(canonical.as_os_str()));
            }
        }
        Ok(args)
    }

    async fn plan(
        self: &Arc<Self>,
        invocation: VerifiedInvocation,
        invocation_env: InvocationEnv,
    ) -> Decision<Self::Pending> {
        Box::pin(self.plan_with_probe(invocation, invocation_env, None)).await
    }

    async fn plan_after_dep_info_probe(
        self: &Arc<Self>,
        invocation: VerifiedInvocation,
        invocation_env: InvocationEnv,
        probed: DepInfoProbed,
    ) -> Decision<Self::Pending> {
        let probed_dep_info = match (probed.dep_info, probed.error) {
            (Some(content), None) => {
                crate::ProbedDepInfo::Content(content, probed.expansion_sha256)
            }
            (_, Some(error)) => crate::ProbedDepInfo::Failed(error),
            (None, None) => crate::ProbedDepInfo::Failed(
                "wrapper dep-info probe returned neither content nor error".to_owned(),
            ),
        };
        Box::pin(self.plan_with_probe(invocation, invocation_env, Some(probed_dep_info))).await
    }

    async fn compiled(
        self: &Arc<Self>,
        mut pending: Self::Pending,
        success: bool,
        compile_time: std::time::Duration,
        diagnostics: RustcDiagnostics,
        diagnostics_truncated: bool,
    ) {
        pending.compile_time = compile_time;
        pending.diagnostics = diagnostics;
        pending.diagnostics_truncated = diagnostics_truncated;
        if pending.owes_miss {
            self.report_uncovered(pending, success).await;
            return;
        }
        let local_base = self.env_cache.base().await;
        self.finish_and_observe(&pending, success, local_base.as_deref())
            .await;
    }

    fn toolchain(self: &Arc<Self>) -> &Arc<BuildToolchain> {
        &self.env_cache.toolchain
    }

    fn refusal_policy(self: &Arc<Self>) -> crate::daemon::session::invocation::RefusalPolicy {
        self.build.refusal_policy
    }

    fn refused(self: &Arc<Self>, refusal: Refusal) {
        self.refusals.lock().expect("refusals mutex").push(refusal);
    }
}

struct SessionChannels {
    allowed: Option<cache_policy::AllowSet>,
    allow_writer: Option<cache_policy::AllowWriter>,
    serve_map: crate::facade::ServeMapView,
    serve_map_writer: Option<crate::facade::ServeMapWriter>,
    serve_map_ready: Arc<crate::facade::ServeMapSignal>,
    serve_waiters: Option<crate::facade::ServeMapWaiters>,
    policy_ready: Arc<crate::facade::ServeMapSignal>,
    policy_waiters: Option<crate::facade::ServeMapWaiters>,
    analysis_ready: Arc<crate::facade::ServeMapSignal>,
    analysis_waiters: Option<crate::facade::ServeMapWaiters>,
    analysis: Arc<std::sync::OnceLock<AnalysisFacts>>,
}

impl SessionChannels {
    fn new(seed: &Seed, has_config: bool, has_driver: bool) -> Self {
        let has_policy = seed.cache_policy_entries.is_some();
        let (allow_writer, allowed) = seed.cache_policy_entries.as_ref().map_or_else(
            || (None, None),
            |entries| {
                let (writer, set) = cache_policy::allow_cell(entries);
                (Some(writer), Some(set))
            },
        );
        // A map still `pending` arms the waiters' signal alongside: plans
        // for units it cannot cover hold until the final write lands
        // rather than compiling what the in-flight fetch may cover.
        let serve_map_ready = Arc::new(crate::facade::ServeMapSignal::pending());
        let mut serve_waiters = seed
            .serve_map
            .as_ref()
            .filter(|map| map.pending)
            .map(|_| crate::facade::ServeMapWaiters::new(Arc::clone(&serve_map_ready)));
        let (serve_map_writer, serve_map) = {
            let (writer, view) = crate::facade::serve_map_cell(seed.serve_map.clone());
            (seed.serve_map.as_ref().map(|_| writer), view)
        };
        arm_or_settle_serve_map_ready(seed, has_config, &serve_map_ready, &mut serve_waiters);
        let policy_ready = policy_ready_signal(has_policy && seed.deferred);
        let policy_waiters = (!policy_ready.has_completed())
            .then(|| crate::facade::ServeMapWaiters::new(Arc::clone(&policy_ready)));
        let analysis_ready = policy_ready_signal(seed.deferred && has_config && has_driver);
        let analysis_waiters = (!analysis_ready.has_completed())
            .then(|| crate::facade::ServeMapWaiters::new(Arc::clone(&analysis_ready)));
        Self {
            allowed,
            allow_writer,
            serve_map,
            serve_map_writer,
            serve_map_ready,
            serve_waiters,
            policy_ready,
            policy_waiters,
            analysis_ready,
            analysis_waiters,
            analysis: seeded_analysis(seed),
        }
    }
}

struct SessionBackground<'a> {
    span: &'a tracing::Span,
    seed: &'a Seed,
    driver: Option<&'a DriverFacts>,
    config: Option<StowConfig>,
    env: SessionEnv,
    circuit: crate::circuit::BuildCircuit,
    cell: Arc<std::sync::OnceLock<AnalysisFacts>>,
    map: Option<crate::facade::ServeMapWriter>,
    allow: Option<cache_policy::AllowWriter>,
    readiness: Option<crate::facade::ServeMapWaiters>,
    policy_ready: Option<crate::facade::ServeMapWaiters>,
    analysis_ready: Option<crate::facade::ServeMapWaiters>,
    resolution_done: ResolutionDone,
    slices: crate::index::HeldSlices,
}

fn spawn_session_background(bg: SessionBackground<'_>) -> Option<tokio::task::JoinHandle<()>> {
    if bg.seed.deferred
        && let Some(ref config) = bg.config
        && let Some(driver) = bg.driver
    {
        return Some(crate::cargo_cmd::spawn_build_enrichment(
            bg.span.clone(),
            crate::cargo_cmd::BuildEnrichment {
                project: driver.project.clone(),
                env: bg.env,
                config: config.clone(),
                circuit: bg.circuit,
                cell: bg.cell,
                map: bg.map,
                allow: bg.allow,
                readiness: bg.readiness,
                policy_ready: bg.policy_ready,
                analysis_ready: bg.analysis_ready,
                resolution_done: bg.resolution_done,
                slices: bg.slices,
            },
        ));
    }
    drop(bg.readiness);
    drop(bg.analysis_ready);
    let config = bg.config.filter(|cfg| cfg.cache.reaches_network())?;
    let artifacts = bg
        .seed
        .prefetch_artifacts
        .as_ref()
        .filter(|artifacts| !artifacts.is_empty())?;
    Some(crate::cargo_cmd::spawn_seeded_prefetch(
        bg.span.clone(),
        config,
        bg.env,
        bg.slices,
        artifacts.clone(),
        bg.driver?.project.prefetch_scope(),
    ))
}

/// The analysis cell, written now when the driver's analysis was complete
/// and left for the enrichment otherwise.
fn seeded_analysis(seed: &Seed) -> Arc<std::sync::OnceLock<AnalysisFacts>> {
    let analysis = Arc::new(std::sync::OnceLock::new());
    if !seed.deferred {
        analysis
            .set(AnalysisFacts {
                semantic_fallback_enabled: seed.semantic_fallback_enabled,
                unit_nodes: seed.unit_nodes.clone(),
                prefetch_candidates: crate::prefetch_candidates(seed.prefetch_artifacts.as_deref().unwrap_or_default()),
            })
            .expect("a new cell is written once; this is its only writer when the analysis is not deferred");
    }
    analysis
}

/// A missing slice is final only once the build's fetch has settled — the
/// same settling a pending serve map's plans wait on — so `serve_map_ready`
/// must complete in lockstep with that fetch or a lookup waits forever
/// (stow#735). When the lite pass produced no map the enrichment still
/// fetches the consumer slices mid-build, so the guard rides with it; when
/// nothing in this build can land a slice the signal settles now — a build
/// that cannot serve must not hold a lookup for a fetch that is never
/// coming.
fn arm_or_settle_serve_map_ready(
    seed: &Seed,
    has_config: bool,
    serve_map_ready: &Arc<crate::facade::ServeMapSignal>,
    serve_waiters: &mut Option<crate::facade::ServeMapWaiters>,
) {
    if serve_waiters.is_some() {
        return;
    }
    if seed.deferred && has_config && seed.serve_map.as_ref().is_none_or(|map| map.pending) {
        *serve_waiters = Some(crate::facade::ServeMapWaiters::new(Arc::clone(
            serve_map_ready,
        )));
    } else {
        serve_map_ready.complete();
    }
}

/// The build's config as session `id` runs it: on the cache directory's
/// shared handles, and with its identity trace pointed at a directory of
/// the session's own. One daemon serves many builds, so its pid cannot
/// tell their identity records apart.
fn session_config(
    build: &BuildFacts,
    handles: &CacheDirHandles,
    id: SessionId,
) -> Option<StowConfig> {
    let mut config = build.config.clone()?;
    handles.install(&mut config);
    if let Some(trace) = &mut config.switches.identity_trace {
        trace.push(id.to_string());
    }
    Some(config)
}

/// Cargo can still be using the absolute template installed by setup
/// after the artifact cache changes. Protect that workspace against its
/// own collector without recording or mounting it in the selected cache.
pub(super) fn leased_build_dir(
    config: &StowConfig,
    roots: &OutputRoots,
) -> Option<(PathBuf, bool)> {
    stow_build_dir(config, roots)
        .map(|dir| (dir, true))
        .or_else(|| {
            roots
                .dirs()
                .iter()
                .find(|dir| crate::build_dirs::is_placed_workspace(dir))
                .map(|dir| (dir.clone(), false))
        })
}

/// The build directory of a build, when stow placed it: the root under
/// `<cache>/build-dir/`. A build directory elsewhere is not stow's to
/// collect and is not recorded.
pub(super) fn stow_build_dir(config: &StowConfig, roots: &OutputRoots) -> Option<PathBuf> {
    let parent = config.cache_dir.join(crate::build_dirs::BUILD_DIR_PARENT);
    roots
        .dirs()
        .iter()
        .find(|root| root.starts_with(&parent))
        .cloned()
}

const fn build_dir_policy(config: &StowConfig) -> crate::build_dirs::Policy {
    crate::build_dirs::Policy {
        idle: config.build_dir_idle,
        max_bytes: config.build_dir_max_bytes,
        min_free_bytes: config.build_dir_min_free_bytes,
    }
}

/// Record every session's attribution before requesting the periodic sweep.
/// Only the sweep requests can be combined.
fn spawn_build_dir_bookkeeping(
    span: &tracing::Span,
    collection: &collection::Collection,
    config: Option<&StowConfig>,
    roots: &OutputRoots,
    manifests: Vec<PathBuf>,
) {
    let Some(config) = config else {
        return;
    };
    let sweeps = collection.for_cache(config);
    let policy = build_dir_policy(config);
    let Some(build_dir) = stow_build_dir(config, roots) else {
        sweeps.opened(policy);
        return;
    };
    let cache_dir = config.cache_dir.clone();
    let state_db = config.state_db.clone();
    tokio::spawn(
        async move {
            let recorded = async {
                let pool = state_db.pool(&cache_dir).await?;
                crate::build_dirs::record(&pool, &build_dir, &manifests, now_millis()).await
            }
            .await;
            match recorded {
                Ok(()) => sweeps.opened(policy),
                Err(error) => tracing::warn!(%error, "build directory bookkeeping failed"),
            }
        }
        .instrument(span.clone()),
    );
}

/// The policy gate's readiness latch for this build: pending only while a
/// deferred build's enrichment still owes the allow set its coarse commit
/// — released by the commit or by the guard dropping with the task; every
/// other build answers a missing entry at once (stow#788).
fn policy_ready_signal(commit_pending: bool) -> Arc<crate::facade::ServeMapSignal> {
    Arc::new(if commit_pending {
        crate::facade::ServeMapSignal::pending()
    } else {
        crate::facade::ServeMapSignal::settled()
    })
}

#[cfg(test)]
impl Session {
    /// A session a test assembles from the parts its decisions read, with
    /// its directory under `sessions`. Nothing starts: no analysis, no
    /// warm-up.
    pub(crate) fn from_parts_for_tests(parts: TestParts, sessions: &Path) -> Arc<Self> {
        let id = SessionId::mint();
        let facts = SessionFacts::for_tests(
            parts.env_cache.toolchain.facts(),
            parts.roots,
            parts.refusal_policy,
        );
        Arc::new(Self {
            id,
            span: tracing::Span::none(),
            env: SessionEnv::new(facts.build.environ.clone(), facts.build.cwd.clone())
                .for_project(true),
            build: facts.build,
            origin: facts.driver,
            dir: SessionDir::create(sessions, id).expect("create the session directory"),
            reports: Reports::default(),
            build_dir_lease: None,
            env_cache: parts.env_cache,
            ctx: parts.ctx,
            resolution_done: parts.resolution_done,
            observations: std::sync::Mutex::default(),
            refusals: std::sync::Mutex::default(),
            enrichment: std::sync::Mutex::new(None),
            handles: CacheDirHandles::default(),
        })
    }
}

/// What [`Session::from_parts_for_tests`] assembles a session from.
#[cfg(test)]
pub struct TestParts {
    pub(crate) ctx: BuildContext,
    pub(crate) env_cache: WrapperEnvCache,
    pub(crate) roots: crate::daemon::session::invocation::OutputRoots,
    pub(crate) refusal_policy: crate::daemon::session::invocation::RefusalPolicy,
    pub(crate) resolution_done: ResolutionDone,
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;
    use std::time::Duration;

    use super::*;
    use crate::daemon::session::invocation::{OutputRoots, RefusalPolicy};

    const HOST_TARGET: &str = "aarch64-apple-darwin";

    /// A config with its own cache directory, nothing reaching the
    /// network.
    fn config_in(cache_dir: &Path) -> StowConfig {
        StowConfig {
            cache: crate::config::CacheLayers {
                remote: false,
                local_crates_io: true,
                local_git: true,
            },
            edge_url: "http://127.0.0.1:9".to_owned(),
            registry_base_url: "http://127.0.0.1:9".to_owned(),
            cache_dir: cache_dir.to_owned(),
            request_timeout: Duration::from_millis(200),
            negative_cache_ttl: Duration::from_mins(10),
            circuit_reset_after: Duration::ZERO,
            circuit_trip_threshold: 1,
            artifact_cache_max_bytes: u64::MAX,
            index_refresh_interval: Duration::ZERO,
            build_dir_idle: crate::config::DEFAULT_BUILD_DIR_IDLE,
            build_dir_max_bytes: crate::config::DEFAULT_BUILD_DIR_MAX_BYTES,
            build_dir_min_free_bytes: crate::config::DEFAULT_BUILD_DIR_MIN_FREE_BYTES,
            fuse: false,
            verify_mode: crate::config::VerifyMode::GithubCi,
            switches: crate::config::Switches::default(),
            state_db: crate::state_db::StateDb::default(),
            trust_material: Arc::default(),
            registry_http: Arc::default(),
            artifact_cache_staging: Arc::default(),
            version_leases: crate::artifact_cache::SharedVersionLeases::default(),
            bucket: None,
            bucket_handles: crate::bucket_cache::BucketCacheHandles::default(),
            non_additive_cache: Arc::default(),
            stats_buffer: None,
            inflight_prefetches: crate::prefetch::InflightPrefetches::default(),
            exec_write_gate: crate::wrapper_shim::ExecWriteGate::default(),
        }
    }

    /// Facts over the test machine's own rustc whose outputs live under
    /// `target`, with a serve map that covers no crate the unit below
    /// names.
    async fn facts(target: &Path, config: Option<StowConfig>) -> SessionFacts {
        let toolchain = BuildToolchain::for_tests().await.facts();
        let mut facts = SessionFacts::for_tests(
            toolchain,
            OutputRoots::new(target.to_owned(), None),
            RefusalPolicy::FailBuild,
        );
        facts.build.config = config;
        facts.build.rustc_extra_args =
            vec!["--remap-path-prefix=/workspace=stow-ci://workspace".to_owned()];
        facts.driver.seed.serve_map = Some(crate::facade::ServeMap {
            target: vec![("covered".to_owned(), "*".to_owned())],
            host: Vec::new(),
            pending: false,
        });
        facts
    }

    /// One registry lib unit the serve map above does not cover, compiling
    /// into `out_dir`.
    fn uncovered_unit(out_dir: &Path) -> Vec<OsString> {
        uncovered_unit_hashed(out_dir, "abc123")
    }

    /// [`uncovered_unit`] whose `-C metadata` and `-C extra-filename` carry
    /// `hash`.
    fn uncovered_unit_hashed(out_dir: &Path, hash: &str) -> Vec<OsString> {
        let mut unit = ["--crate-name", "demo", "--crate-type", "lib"]
            .map(OsString::from)
            .to_vec();
        unit.extend([
            OsString::from("--emit"),
            OsString::from("dep-info,metadata,link"),
            OsString::from("--out-dir"),
            out_dir.as_os_str().to_owned(),
        ]);
        unit.extend(
            [
                "-C".to_owned(),
                format!("metadata={hash}"),
                "-C".to_owned(),
                format!("extra-filename=-{hash}"),
                "--target".to_owned(),
                HOST_TARGET.to_owned(),
                "/cargo/registry/src/index.crates.io-0123abcd/demo-1.0.0/src/lib.rs".to_owned(),
            ]
            .map(OsString::from),
        );
        unit
    }

    #[tokio::test]
    async fn only_portable_unpacked_rlibs_get_the_compiler_output_mapping() {
        use crate::daemon::wrapper::{Answer, Plan, Request};

        let sessions = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let mut built = facts(root.path(), None).await;
        let flag = "--cfg=from_session";
        built.build.rustc_extra_args.push(flag.into());
        let session = Session::open(
            SessionId::mint(),
            built,
            &CacheDirHandles::default(),
            sessions.path(),
        )
        .await
        .unwrap();
        let out = Path::new("deps");
        let env = InvocationEnv::in_dir(root.path());
        for (kind, incremental, named) in [
            ("lib", false, true),
            ("lib", false, false),
            ("lib", true, true),
            ("bin", false, true),
        ] {
            let mut args = uncovered_unit_hashed(out, "0123456789abcdef");
            if !named {
                let i = args
                    .iter()
                    .position(|a| a == "extra-filename=-0123456789abcdef")
                    .unwrap();
                args.drain(i - 1..=i);
            }
            let target = args.iter_mut().find(|arg| *arg == HOST_TARGET).unwrap();
            *target = "x86_64-unknown-linux-gnu".into();
            let ty = args.iter_mut().find(|arg| *arg == "lib").unwrap();
            *ty = kind.into();
            args.extend(
                [
                    "-Cdebuginfo=1",
                    "-Csplit-debuginfo=unpacked",
                    "--remap-path-prefix=/checkout=/src",
                ]
                .map(OsString::from),
            );
            if incremental {
                args.push("-Cincremental=incremental".into());
            }
            let request = Plan::new(
                session.env_cache.toolchain.rustc().as_os_str(),
                &args,
                env.clone(),
            );
            let answer = handler::answer_and_book(
                &session,
                session.in_flight(),
                session.reports(),
                &mut None,
                Request::Plan(request),
            )
            .await;
            let Answer::Compile(command) = answer else {
                panic!("expected a fresh compile, got {answer:?}");
            };
            let actual = command.args().unwrap();
            assert!(actual.starts_with(&args));
            assert!(actual.contains(&OsString::from(flag)));
            let parsed = classify_invocation(&actual, Some(root.path()), &env).unwrap();
            assert_eq!(parsed.out_dir, Some(root.path().join(out)));
            let portable = kind == "lib" && !incremental && named;
            assert_eq!(
                actual.contains(&stow_types::rustc::compiler_output_remap(out)),
                portable
            );
            assert_eq!(!parsed.virtual_path_remaps.is_empty(), portable);
        }
        session.end().await.unwrap();
    }

    /// A session with no cache policy still records the crates it
    /// compiles locally, so a dependent of one is kept off the cache: it
    /// would otherwise be served a CI copy built against another copy of
    /// its dependency (E0460).
    #[tokio::test]
    async fn a_session_without_a_policy_keeps_a_locally_built_crates_dependents_local() {
        const HASH: &str = "0123456789abcdef";
        let sessions = tempfile::tempdir().expect("sessions directory");
        let target = tempfile::tempdir().expect("target directory");
        let built = facts(target.path(), None).await;
        assert!(
            built.driver.seed.cache_policy_entries.is_none(),
            "the session has no cache policy"
        );
        let session = Session::open(
            SessionId::mint(),
            built,
            &CacheDirHandles::default(),
            sessions.path(),
        )
        .await
        .expect("open the session");
        let out_dir = session.build.roots.dirs()[0].join("deps");

        // The dependency: the serve map rules it out, so it compiles
        // locally and the session records it.
        let env = InvocationEnv::for_tests();
        let verified = VerifiedInvocation::verify(
            &session.env_cache.toolchain,
            Some(&session.build.roots),
            session.env_cache.toolchain.rustc().as_os_str().to_owned(),
            uncovered_unit_hashed(&out_dir, HASH),
            &env,
        )
        .await
        .expect("the session's own rustc passes verification");
        assert!(matches!(
            session.plan(verified, env).await,
            Decision::Compile(_)
        ));

        let mut dependent = uncovered_unit_hashed(&out_dir, "fedcba9876543210");
        let source = dependent.len() - 1;
        dependent.splice(
            source..source,
            [
                OsString::from("--extern"),
                OsString::from(format!(
                    "demo={}",
                    out_dir.join(format!("libdemo-{HASH}.rlib")).display()
                )),
            ],
        );
        let dependent = rustc_args::ParsedRustcArgs::parse(&dependent).expect("parse dependent");
        assert!(
            crate::must_build_locally(&dependent, HOST_TARGET, session.ctx.local_marks.as_deref()),
            "a dependent of a locally built crate must build locally"
        );
        session.end().await.expect("end the session");
    }

    /// What a session decided about the unit, compiling under the
    /// session's target directory: whether it compiles, the crate it
    /// parsed and whether it owes a miss, plus the arguments the wrapper
    /// would run rustc with.
    async fn decide(session: &Arc<Session>) -> (Option<(String, bool)>, Vec<OsString>) {
        let env = InvocationEnv::for_tests();
        let unit = uncovered_unit(&session.build.roots.dirs()[0].join("deps"));
        let args = session
            .plan_args(unit.clone(), &env)
            .expect("plan the arguments");
        let verified = VerifiedInvocation::verify(
            &session.env_cache.toolchain,
            Some(&session.build.roots),
            session.env_cache.toolchain.rustc().as_os_str().to_owned(),
            unit,
            &env,
        )
        .await
        .expect("the session's own rustc passes verification");
        let decision = match session.plan(verified, env).await {
            Decision::Compile(post) => Some((
                post.parsed
                    .as_ref()
                    .map(|parsed| parsed.crate_name.clone())
                    .expect("the unit parses"),
                post.owes_miss,
            )),
            Decision::Served(_) | Decision::NeedDepInfoProbe(_) => None,
        };
        (decision, args)
    }

    /// Facts cross a process boundary as JSON; a session opened from the
    /// received copy decides exactly as one opened from the facts the
    /// driver built.
    #[tokio::test]
    async fn a_session_from_round_tripped_facts_decides_like_the_driver_built_one() {
        let sessions = tempfile::tempdir().expect("sessions directory");
        let target = tempfile::tempdir().expect("target directory");
        let built = facts(target.path(), None).await;
        let received: SessionFacts =
            serde_json::from_slice(&serde_json::to_vec(&built).expect("encode the facts"))
                .expect("decode the facts");

        let handles = CacheDirHandles::default();
        let driver = Session::open(SessionId::mint(), built, &handles, sessions.path())
            .await
            .expect("open the driver-built session");
        let remote = Session::open(SessionId::mint(), received, &handles, sessions.path())
            .await
            .expect("open the session from the received facts");

        let driver_decision = decide(&driver).await;
        assert_eq!(
            driver_decision.0,
            Some(("demo".to_owned(), true)),
            "the serve map rules the unit out"
        );
        assert!(
            driver_decision
                .1
                .iter()
                .any(|arg| arg == "--remap-path-prefix=/workspace=stow-ci://workspace"),
            "the session appends the build's extra arguments: {:?}",
            driver_decision.1
        );
        assert_eq!(decide(&remote).await, driver_decision);
        driver.end().await.expect("end the driver-built session");
        remote.end().await.expect("end the received session");
    }

    /// A cargo's session has no driver to tell it the build's graph, ledger
    /// or fallback.
    #[tokio::test]
    async fn an_implicit_sessions_context_carries_no_graph_ledger_or_fallback() {
        let sessions = tempfile::tempdir().expect("sessions directory");
        let target = tempfile::tempdir().expect("target directory");
        let build = facts(target.path(), None).await.build;
        let session = Session::open_cargo(
            SessionId::mint(),
            CargoOwner { pid: 1, started: 1 },
            build,
            &CacheDirHandles::default(),
            sessions.path(),
        )
        .await
        .expect("open the cargo's session");
        assert!(session.ctx.unit_nodes().is_none());
        assert!(!session.ctx.semantic_fallback_enabled());
        assert!(
            session
                .ctx
                .prefetch_candidates()
                .expect("the facts cell is filled")
                .is_empty()
        );
        session.end().await.expect("end the session");
    }

    /// The daemon's pid is every session's; each session writes its
    /// identity records under a directory named by its own id.
    #[tokio::test]
    async fn two_sessions_write_identity_records_under_their_own_directories() {
        let sessions = tempfile::tempdir().expect("sessions directory");
        let cache = tempfile::tempdir().expect("cache dir");
        let target = tempfile::tempdir().expect("target directory");
        let trace = std::path::PathBuf::from("/trace");
        let handles = Resources::default().handles_for(cache.path());
        let mut traces = Vec::new();
        for _ in 0..2 {
            let mut config = config_in(cache.path());
            config.switches.identity_trace = Some(trace.clone());
            let id = SessionId::mint();
            let session = Session::open(
                id,
                facts(target.path(), Some(config)).await,
                &handles,
                sessions.path(),
            )
            .await
            .expect("open the session");
            let own = session
                .env_cache
                .config()
                .and_then(|config| config.switches.identity_trace.clone());
            assert_eq!(own, Some(trace.join(id.to_string())));
            traces.push(own);
        }
        assert_ne!(traces[0], traces[1]);
    }

    /// Two sessions whose configs name different cache directories each
    /// open the state database of their own.
    #[tokio::test]
    async fn two_sessions_with_different_cache_dirs_open_their_own_state_databases() {
        let sessions = tempfile::tempdir().expect("sessions directory");
        let first_dir = tempfile::tempdir().expect("first cache dir");
        let second_dir = tempfile::tempdir().expect("second cache dir");
        let target = tempfile::tempdir().expect("target directory");
        let mut resources = Resources::default();

        let mut opened = Vec::new();
        for cache_dir in [first_dir.path(), second_dir.path()] {
            let handles = resources.handles_for(cache_dir);
            let session = Session::open(
                SessionId::mint(),
                facts(target.path(), Some(config_in(cache_dir))).await,
                &handles,
                sessions.path(),
            )
            .await
            .expect("open the session");
            opened.push(session);
        }
        for session in &opened {
            session
                .env_cache
                .config()
                .expect("the session's config")
                .state_db_pool()
                .await
                .expect("open the session's state database");
        }
        assert!(crate::state_db::state_db_path(first_dir.path()).is_file());
        assert!(crate::state_db::state_db_path(second_dir.path()).is_file());
        for session in opened {
            session.end().await.expect("end the session");
        }
    }

    /// When a remote bucket syncs `local-crates-io/`, the serve map must not
    /// rule out uncovered crates.io units before the lookup chain checks the
    /// bucket (stow#1700).
    #[tokio::test]
    async fn serve_map_does_not_rule_out_crates_io_units_when_bucket_syncs_local_crates_io() {
        let sessions = tempfile::tempdir().expect("sessions directory");
        let cache = tempfile::tempdir().expect("cache dir");
        let target = tempfile::tempdir().expect("target directory");
        let handles = CacheDirHandles::default();

        let mut bucket_on = config_in(cache.path());
        bucket_on.bucket = Some(Box::new(crate::config::BucketCacheConfig::for_bucket(
            "team-bucket",
        )));
        let session_on = Session::open(
            SessionId::mint(),
            facts(target.path(), Some(bucket_on)).await,
            &handles,
            sessions.path(),
        )
        .await
        .expect("open session with bucket local_crates_io=true");

        let mut bucket_local_only = config_in(cache.path());
        let mut bucket_cfg = crate::config::BucketCacheConfig::for_bucket("team-bucket");
        bucket_cfg.local_crates_io = false;
        bucket_local_only.bucket = Some(Box::new(bucket_cfg));
        let session_off = Session::open(
            SessionId::mint(),
            facts(target.path(), Some(bucket_local_only)).await,
            &handles,
            sessions.path(),
        )
        .await
        .expect("open session with bucket local_crates_io=false");

        let out_dir = target.path().join("deps");
        let unit = rustc_args::ParsedRustcArgs::parse(&uncovered_unit(&out_dir))
            .expect("parse uncovered crates.io unit");

        assert!(
            !session_on.serve_map_rules_out(&unit).await,
            "serve_map must not rule out crates.io units when bucket syncs local-crates-io"
        );
        assert!(
            session_off.serve_map_rules_out(&unit).await,
            "serve_map still rules out uncovered crates.io units when bucket.local_crates_io is false"
        );

        session_on.end().await.expect("end session_on");
        session_off.end().await.expect("end session_off");
    }

    #[tokio::test]
    async fn public_cache_disabled_session_writes_no_miss_journal() {
        let sessions = tempfile::tempdir().expect("sessions directory");
        let cache = tempfile::tempdir().expect("cache dir");
        let target = tempfile::tempdir().expect("target directory");
        let handles = CacheDirHandles::default();

        let mut config = config_in(cache.path());
        config.cache.remote = true;
        let mut session_facts = facts(target.path(), Some(config)).await;
        session_facts.build.public_cache_disabled = true;
        session_facts.driver.project.rustc_version = "1.101.0-nightly".to_owned();
        let session = Session::open(SessionId::mint(), session_facts, &handles, sessions.path())
            .await
            .expect("open session");
        session
            .observations
            .lock()
            .expect("observations mutex")
            .push(artifact_cache::ObservedUnit {
                crate_name: "memchr".to_owned(),
                crate_version: "2.7.4".to_owned(),
                features: Vec::new(),
                target: HOST_TARGET.to_owned(),
                explicit_target: None,
                profile: stow_types::platform::Profile {
                    opt_level: "0".to_owned(),
                    debuginfo: 2,
                    debug_assertions: true,
                    overflow_checks: true,
                    panic: stow_types::platform::PanicStrategy::Unwind,
                    strip: stow_types::platform::StripLevel::None,
                },
                externs: Vec::new(),
            });

        let end = session.end().await.expect("end session");
        assert!(
            !end.journal_written,
            "a build with public cache disabled must not write a miss journal"
        );
        let journals: Vec<_> = std::fs::read_dir(target.path())
            .expect("read target dir")
            .filter_map(std::result::Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("stow-misses.")
            })
            .collect();
        assert!(
            journals.is_empty(),
            "no miss journal file should be created"
        );
    }

    #[tokio::test]
    async fn placed_build_directory_is_leased_until_end_or_abort() {
        let sessions = tempfile::tempdir().expect("sessions");
        let cache = tempfile::tempdir().expect("cache");
        let workspace = tempfile::tempdir().expect("workspace");
        let manifest = workspace.path().join("Cargo.toml");
        std::fs::write(
            &manifest,
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .expect("manifest");
        let handles = CacheDirHandles::default();
        let root = cache.path().join(crate::build_dirs::BUILD_DIR_PARENT);
        let dir = root.join("a0/11111111111111");
        let mut config = config_in(cache.path());
        config.build_dir_max_bytes = u64::MAX;
        config.build_dir_min_free_bytes = 0;
        for abort in [false, true] {
            let mut session_facts = facts(&dir, Some(config.clone())).await;
            session_facts.driver.project.workspace_root = workspace.path().to_path_buf();
            session_facts.driver.project.current_dir = workspace.path().to_path_buf();
            session_facts.driver.project.manifest_path = manifest.clone();
            let session =
                Session::open(SessionId::mint(), session_facts, &handles, sessions.path())
                    .await
                    .expect("open");
            assert!(crate::build_dirs::has_active_build_lock(&root).expect("leased"));
            if abort {
                session.abort().await.expect("abort");
            } else {
                session.end().await.expect("end");
            }
            assert!(!crate::build_dirs::has_active_build_lock(&root).expect("released"));
        }
    }

    #[tokio::test]
    async fn another_artifact_cache_still_protects_the_placed_workspace() {
        let sessions = tempfile::tempdir().unwrap();
        let owner = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        let handles = CacheDirHandles::default();
        let root = owner.path().join(crate::build_dirs::BUILD_DIR_PARENT);
        let dir = root.join("a0/11111111111111");
        let mut config = config_in(cache.path());
        config.fuse = true;
        let target = owner.path().join("target");
        for ordinary in [root.join("a0/project"), target.join("a0/11111111111111")] {
            let roots = OutputRoots::new(target.clone(), Some(ordinary));
            assert!(super::leased_build_dir(&config, &roots).is_none());
        }
        for abort in [false, true] {
            let mut build = facts(&target, Some(config.clone())).await;
            build.build.roots = OutputRoots::new(target.clone(), Some(dir.clone()));
            assert!(super::stow_build_dir(&config, &build.build.roots).is_none());
            let session = Session::open(SessionId::mint(), build, &handles, sessions.path())
                .await
                .unwrap();
            let executable = dir.join("test-program");
            std::fs::write(&executable, b"test").unwrap();
            assert_eq!(crate::build_dirs::clean_all(&root).unwrap(), 1);
            assert!(executable.is_file());
            if abort {
                session.abort().await.unwrap();
            } else {
                session.end().await.unwrap();
            }
            assert_eq!(crate::build_dirs::clean_all(&root).unwrap(), 0);
            assert!(!dir.exists());
        }
        assert!(
            !cache
                .path()
                .join(crate::build_dirs::BUILD_DIR_PARENT)
                .exists()
        );
        assert!(
            !cache
                .path()
                .join(crate::fuse_cow::BUILD_DIR_BACKING)
                .exists()
        );
    }

    #[tokio::test]
    async fn session_outside_stow_build_dir_leaves_build_dir_uncreated_even_with_fuse_enabled() {
        let sessions = tempfile::tempdir().expect("sessions directory");
        let cache = tempfile::tempdir().expect("cache dir");
        let target = tempfile::tempdir().expect("target directory");
        let handles = CacheDirHandles::default();

        let mut config = config_in(cache.path());
        config.fuse = true;
        let session = Session::open(
            SessionId::mint(),
            facts(target.path(), Some(config)).await,
            &handles,
            sessions.path(),
        )
        .await
        .expect("open session with target outside <cache_dir>/build-dir");
        session.end().await.expect("end session");

        assert!(
            !cache
                .path()
                .join(crate::build_dirs::BUILD_DIR_PARENT)
                .exists(),
            "a build targeting ./target/ (--no-build-dir) must never create <cache_dir>/build-dir"
        );
        assert!(
            !cache
                .path()
                .join(crate::fuse_cow::BUILD_DIR_BACKING)
                .exists(),
            "a build targeting ./target/ (--no-build-dir) must never create <cache_dir>/build-dir-backing"
        );
    }

    #[cfg(unix)]
    async fn cc_available() -> bool {
        match async_process::Command::new("cc")
            .arg("--version")
            .output()
            .await
        {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => panic!("spawn cc --version: {error}"),
        }
    }

    #[cfg(unix)]
    async fn plan_and_preprocess_cc(
        session: &Arc<Session>,
        in_flight: &crate::daemon::session::handler::InFlightUnits,
        flight: &mut Option<
            crate::daemon::session::handler::Flight<
                <Session as crate::daemon::session::handler::Handler>::Pending,
            >,
        >,
        compiler: &crate::cc::ResolvedCompiler,
        compile_args: &[OsString],
        work: &Path,
    ) -> (
        crate::cc::PreprocessedForDaemon,
        crate::daemon::wrapper::Answer,
    ) {
        use crate::daemon::session::handler::answer_request;
        use crate::daemon::wrapper::{Answer, CcPlanRequest, Request};

        let path_env = std::env::var_os("PATH");
        let (plan_answer, _) = answer_request(
            session,
            in_flight,
            flight,
            Request::CcPlan(CcPlanRequest::new(
                &compiler.program,
                &compiler.env,
                &[],
                path_env.as_deref(),
                compile_args,
                work,
                None,
            )),
        )
        .await
        .split();
        let Answer::CcPreprocess {
            compiler_fingerprint,
        } = plan_answer
        else {
            panic!("expected CcPreprocess, got {plan_answer:?}");
        };
        let prep = crate::cc::preprocess_for_daemon(
            compiler,
            &[],
            path_env.as_deref(),
            compile_args,
            work,
            None,
            compiler_fingerprint,
        )
        .await
        .expect("preprocess")
        .expect("cacheable");
        let (prep_answer, _) =
            answer_request(session, in_flight, flight, preprocessed_request(&prep))
                .await
                .split();
        (prep, prep_answer)
    }

    #[cfg(unix)]
    fn preprocessed_request(
        prep: &crate::cc::PreprocessedForDaemon,
    ) -> crate::daemon::wrapper::Request {
        use crate::daemon::wrapper::{CcPreprocessedRequest, Request};
        Request::CcPreprocessed(CcPreprocessedRequest {
            cache_key: prep.cache_key.clone(),
            learned_fingerprint: prep.learned_fingerprint.clone(),
            direct: prep.direct.clone(),
            included_paths: CcPreprocessedRequest::encode_included_paths(&prep.included_paths),
            start_of_compilation_ns: Some(prep.start_of_compilation_ns),
            source_sha256: Some(prep.source_sha256),
            bucket_portable: prep.bucket_portable,
        })
    }

    #[cfg(unix)]
    struct CcTestSession {
        _sessions: tempfile::TempDir,
        _cache: tempfile::TempDir,
        _target: tempfile::TempDir,
        config: StowConfig,
        session: Arc<Session>,
        work: PathBuf,
        compiler: crate::cc::ResolvedCompiler,
        in_flight: crate::daemon::session::handler::InFlightUnits,
    }

    #[cfg(unix)]
    impl CcTestSession {
        async fn open_with_work_setup(setup: impl FnOnce(&Path)) -> Option<Self> {
            if !cc_available().await {
                return None;
            }
            let sessions = tempfile::tempdir().expect("sessions directory");
            let cache = tempfile::tempdir().expect("cache dir");
            let target = tempfile::tempdir().expect("target directory");
            let work = target.path().join("work");
            std::fs::create_dir_all(&work).expect("mkdir work");
            setup(&work);

            let handles = CacheDirHandles::default();
            let config = config_in(cache.path());
            let session = Session::open(
                SessionId::mint(),
                facts(target.path(), Some(config.clone())).await,
                &handles,
                sessions.path(),
            )
            .await
            .expect("open session");

            Some(Self {
                _sessions: sessions,
                _cache: cache,
                _target: target,
                config,
                session,
                work,
                compiler: crate::cc::ResolvedCompiler::explicit(OsString::from("cc")),
                in_flight: crate::daemon::session::handler::InFlightUnits::default(),
            })
        }

        async fn plan_only(
            &self,
            flight: &mut Option<
                crate::daemon::session::handler::Flight<
                    <Session as crate::daemon::session::handler::Handler>::Pending,
                >,
            >,
            compile_args: &[OsString],
        ) -> crate::daemon::wrapper::Answer {
            use crate::daemon::session::handler::answer_request;
            use crate::daemon::wrapper::{CcPlanRequest, Request};
            let path_env = std::env::var_os("PATH");
            answer_request(
                &self.session,
                &self.in_flight,
                flight,
                Request::CcPlan(CcPlanRequest::new(
                    &self.compiler.program,
                    &self.compiler.env,
                    &[],
                    path_env.as_deref(),
                    compile_args,
                    &self.work,
                    None,
                )),
            )
            .await
            .split()
            .0
        }

        async fn assert_uncached_report(
            &self,
            flight: &mut Option<
                crate::daemon::session::handler::Flight<
                    <Session as crate::daemon::session::handler::Handler>::Pending,
                >,
            >,
            key: &str,
            path: &Path,
        ) {
            use crate::daemon::session::handler::answer_request;
            use crate::daemon::wrapper::Answer;
            let (reply, work) = answer_request(
                &self.session,
                &self.in_flight,
                flight,
                completed_cc(key, path),
            )
            .await
            .split();
            assert_eq!(reply, Answer::Received);
            assert!(work.is_none() && flight.is_none());
            let (repeat, work) = answer_request(
                &self.session,
                &self.in_flight,
                flight,
                completed_cc(key, path),
            )
            .await
            .split();
            assert!(
                matches!(repeat, Answer::Failed { message } if message.contains("no C/C++ miss"))
            );
            assert!(work.is_none());

            assert!(
                crate::cc::locate_cached_object(&self.config, key)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[cfg(unix)]
    fn completed_cc(key: &str, path: &Path) -> crate::daemon::wrapper::Request {
        use crate::daemon::wrapper::{CcCompiled, CcDiagnostics, Request};
        Request::CcCompiled(CcCompiled::new(
            key.to_owned(),
            path,
            true,
            CcDiagnostics::default(),
            false,
        ))
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cc_reports_reject_driver_changes_during_preprocessing_and_compilation() {
        use crate::daemon::session::handler::answer_request;
        use crate::daemon::wrapper::Answer;
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;

        let original = include_str!("../../../tests/fixtures/cc-replacement.sh");
        let Some(mut ctx) = CcTestSession::open_with_work_setup(|work| {
            fs::write(
                work.join("value.c"),
                "int value(void) { return STOW_TEST_VALUE; }",
            )
            .unwrap();
            let driver = work.join("cc");
            fs::write(&driver, original).unwrap();
            fs::set_permissions(driver, fs::Permissions::from_mode(0o755)).unwrap();
        })
        .await
        else {
            return;
        };
        let driver = ctx.work.join("cc");
        ctx.compiler = crate::cc::ResolvedCompiler::explicit(driver.clone().into_os_string());
        let mtime = driver.metadata().unwrap().modified().unwrap();
        let replace = |text: &str| {
            assert_eq!(text.len(), original.len());
            fs::write(&driver, text).unwrap();
            fs::File::options()
                .write(true)
                .open(&driver)
                .unwrap()
                .set_modified(mtime)
                .unwrap();
        };
        let changed = original.replace("VALUE=1", "VALUE=2");
        assert_ne!(changed, original);
        let args = ["-c", "value.c", "-o", "value.o"].map(OsString::from);
        let object = ctx.work.join("value.o");
        let mut flight = None;
        assert_eq!(
            ctx.plan_only(&mut flight, &args).await,
            Answer::CcPreprocess {
                compiler_fingerprint: None
            }
        );
        replace(&changed);
        let replaced = crate::cc::preprocess_for_daemon(
            &ctx.compiler,
            &[],
            std::env::var_os("PATH").as_deref(),
            &args,
            &ctx.work,
            None,
            None,
        )
        .await
        .unwrap()
        .unwrap();
        let (refusal, work) = answer_request(
            &ctx.session,
            &ctx.in_flight,
            &mut flight,
            preprocessed_request(&replaced),
        )
        .await
        .split();
        assert!(
            matches!(refusal, Answer::Failed { message } if message.contains("compiler or arguments changed"))
        );
        assert!(work.is_none() && flight.is_none());
        replace(original);
        let (prep, decision) = plan_and_preprocess_cc(
            &ctx.session,
            &ctx.in_flight,
            &mut flight,
            &ctx.compiler,
            &args,
            &ctx.work,
        )
        .await;
        assert_eq!(decision, Answer::CcMiss);
        assert!(prep.learned_fingerprint.is_some());
        assert_ne!(prep.cache_key, replaced.cache_key);
        replace(&changed);
        let status = async_process::Command::new(&driver)
            .args(&args)
            .current_dir(&ctx.work)
            .status()
            .await
            .unwrap();
        assert!(status.success() && object.is_file());
        // A digest-only recheck would accept the original driver again.
        replace(original);
        ctx.assert_uncached_report(&mut flight, &prep.cache_key, &object)
            .await;
        ctx.session.end().await.expect("end session");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cc_reports_require_the_planned_key_path_and_nested_response_files() {
        use crate::daemon::session::handler::answer_request;
        use crate::daemon::wrapper::Answer;
        use std::fs;

        let Some(ctx) = CcTestSession::open_with_work_setup(|work| {
            fs::write(work.join("value.c"), "int value(void) { return VALUE; }").unwrap();
            fs::write(work.join("outer.rsp"), "-c value.c -o value.o @inner.rsp").unwrap();
            fs::write(work.join("inner.rsp"), "-DVALUE=1").unwrap();
        })
        .await
        else {
            return;
        };
        let args = [OsString::from("@outer.rsp")];
        let object = ctx.work.join("value.o");
        let mut flight = None;
        let (prep, decision) = plan_and_preprocess_cc(
            &ctx.session,
            &ctx.in_flight,
            &mut flight,
            &ctx.compiler,
            &args,
            &ctx.work,
        )
        .await;
        assert_eq!(decision, Answer::CcMiss);
        fs::write(ctx.work.join("inner.rsp"), "-DVALUE=2").unwrap();
        let status = async_process::Command::new(&ctx.compiler.program)
            .args(&args)
            .current_dir(&ctx.work)
            .status()
            .await
            .unwrap();
        assert!(status.success() && object.is_file());
        ctx.assert_uncached_report(&mut flight, &prep.cache_key, &object)
            .await;
        fs::write(ctx.work.join("inner.rsp"), "-DVALUE=1").unwrap();
        let other = ctx.work.join("other.o");
        fs::copy(&object, &other).unwrap();
        let wrong_key = "0".repeat(prep.cache_key.len());
        for (key, path, reason) in [
            (&wrong_key, &object, "key"),
            (&prep.cache_key, &other, "output"),
        ] {
            let (pending, decision) = plan_and_preprocess_cc(
                &ctx.session,
                &ctx.in_flight,
                &mut flight,
                &ctx.compiler,
                &args,
                &ctx.work,
            )
            .await;
            assert_eq!(pending.cache_key, prep.cache_key);
            assert_eq!(decision, Answer::CcMiss);
            let (reply, work) = answer_request(
                &ctx.session,
                &ctx.in_flight,
                &mut flight,
                completed_cc(key, path),
            )
            .await
            .split();
            assert!(matches!(reply, Answer::Failed { message } if message.contains(reason)));
            assert!(work.is_none() && flight.is_none());
            assert!(
                crate::cc::locate_cached_object(&ctx.config, key)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        ctx.session.end().await.expect("end session");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cc_daemon_replays_stderr_warnings_on_direct_and_preprocessed_hits() {
        use crate::daemon::session::handler::{answer_request, finish_report};
        use crate::daemon::wrapper::{Answer, CcCompiled, CcDiagnostics, Request};

        let Some(ctx) = CcTestSession::open_with_work_setup(|work| {
            std::fs::write(work.join("warn.h"), "#define NUM 1\n").expect("write warn.h");
            std::fs::write(
                work.join("warn.c"),
                "#include \"warn.h\"\nint warn_fn(void) { int unused_var = NUM; return 0; }\n",
            )
            .expect("write warn.c");
        })
        .await
        else {
            return;
        };

        let object = ctx.work.join("warn.o");
        let compile_args = vec![
            OsString::from("-Wall"),
            OsString::from("-c"),
            ctx.work.join("warn.c").into_os_string(),
            OsString::from("-o"),
            object.clone().into_os_string(),
        ];

        // 1. Cold miss: compile and store object + captured stderr warning + stdout.
        let mut flight = None;
        let (prep, prep_answer) = plan_and_preprocess_cc(
            &ctx.session,
            &ctx.in_flight,
            &mut flight,
            &ctx.compiler,
            &compile_args,
            &ctx.work,
        )
        .await;
        assert_eq!(prep_answer, Answer::CcMiss);

        let output = async_process::Command::new(&ctx.compiler.program)
            .args(&compile_args)
            .current_dir(&ctx.work)
            .output()
            .await
            .expect("run cc");
        assert!(output.status.success());
        assert!(
            !output.stderr.is_empty(),
            "expected -Wall warning on stderr"
        );
        let expected_diag = CcDiagnostics {
            stdout: b"synthetic-stdout-note\n".to_vec(),
            stderr: output.stderr.clone(),
        };

        let (compiled_answer, compiled_work) = answer_request(
            &ctx.session,
            &ctx.in_flight,
            &mut flight,
            Request::CcCompiled(CcCompiled::new(
                prep.cache_key.clone(),
                &object,
                true,
                expected_diag.clone(),
                false,
            )),
        )
        .await
        .split();
        assert_eq!(compiled_answer, Answer::Received);
        if let Some(work_item) = compiled_work {
            finish_report(&ctx.session, work_item).await;
        }

        // 2. Warm direct hit replays exact diagnostics.
        let mut flight_direct = None;
        match ctx.plan_only(&mut flight_direct, &compile_args).await {
            Answer::CcDirectHit { diagnostics, .. } => assert_eq!(diagnostics, expected_diag),
            other => panic!("expected CcDirectHit with diagnostics, got {other:?}"),
        }

        // 3. Preprocessed hit (with direct manifests cleared) replays exact diagnostics.
        std::fs::remove_dir_all(crate::cc::cc_manifests_dir(&ctx.config)).expect("clear manifests");
        let mut flight_prep = None;
        let (_, hit_answer) = plan_and_preprocess_cc(
            &ctx.session,
            &ctx.in_flight,
            &mut flight_prep,
            &ctx.compiler,
            &compile_args,
            &ctx.work,
        )
        .await;
        match hit_answer {
            Answer::CcHit { diagnostics, .. } => assert_eq!(diagnostics, expected_diag),
            other => panic!("expected CcHit with diagnostics, got {other:?}"),
        }

        ctx.session.end().await.expect("end session");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cc_daemon_refuses_caching_on_header_toctou_race() {
        use crate::daemon::session::handler::answer_request;
        use crate::daemon::wrapper::{Answer, CcCompiled, CcDiagnostics, Request};

        let Some(ctx) = CcTestSession::open_with_work_setup(|work| {
            std::fs::write(work.join("race.h"), "#define RVAL 1\n").expect("write race.h");
            std::fs::write(
                work.join("race.c"),
                "#include \"race.h\"\nint r(void) { return RVAL; }\n",
            )
            .expect("write race.c");
        })
        .await
        else {
            return;
        };

        let race_hdr = ctx.work.join("race.h");
        let race_obj = ctx.work.join("race.o");
        let race_args = vec![
            OsString::from("-c"),
            ctx.work.join("race.c").into_os_string(),
            OsString::from("-o"),
            race_obj.clone().into_os_string(),
        ];
        let mut flight_race = None;
        let (race_prep, race_answer) = plan_and_preprocess_cc(
            &ctx.session,
            &ctx.in_flight,
            &mut flight_race,
            &ctx.compiler,
            &race_args,
            &ctx.work,
        )
        .await;
        assert_eq!(race_answer, Answer::CcMiss);

        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        std::fs::write(&race_hdr, "#define RVAL 999\n").expect("race edit header");
        let status = async_process::Command::new(&ctx.compiler.program)
            .args(&race_args)
            .current_dir(&ctx.work)
            .status()
            .await
            .expect("compile race");
        assert!(status.success());

        let (answer, work) = answer_request(
            &ctx.session,
            &ctx.in_flight,
            &mut flight_race,
            Request::CcCompiled(CcCompiled::new(
                race_prep.cache_key.clone(),
                &race_obj,
                true,
                CcDiagnostics::default(),
                false,
            )),
        )
        .await
        .split();
        assert_eq!(answer, Answer::Received);
        assert!(work.is_none());
        assert!(
            crate::cc::locate_cached_object(&ctx.config, &race_prep.cache_key)
                .await
                .expect("locate raced key")
                .is_none()
        );
        ctx.session.end().await.expect("end session");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cc_daemon_refuses_caching_on_truncated_diagnostics() {
        use crate::daemon::session::handler::answer_request;
        use crate::daemon::wrapper::{Answer, CcCompiled, CcDiagnostics, Request};

        let Some(ctx) = CcTestSession::open_with_work_setup(|work| {
            std::fs::write(work.join("trunc.c"), "int t(void) { return 7; }\n")
                .expect("write trunc.c");
        })
        .await
        else {
            return;
        };

        let trunc_obj = ctx.work.join("trunc.o");
        let trunc_args = vec![
            OsString::from("-c"),
            ctx.work.join("trunc.c").into_os_string(),
            OsString::from("-o"),
            trunc_obj.clone().into_os_string(),
        ];
        let mut flight_trunc = None;
        let (trunc_prep, _) = plan_and_preprocess_cc(
            &ctx.session,
            &ctx.in_flight,
            &mut flight_trunc,
            &ctx.compiler,
            &trunc_args,
            &ctx.work,
        )
        .await;
        std::fs::write(&trunc_obj, b"obj").expect("write trunc.o");
        let (answer, work) = answer_request(
            &ctx.session,
            &ctx.in_flight,
            &mut flight_trunc,
            Request::CcCompiled(CcCompiled::new(
                trunc_prep.cache_key.clone(),
                &trunc_obj,
                true,
                CcDiagnostics::default(),
                true,
            )),
        )
        .await
        .split();
        assert_eq!(answer, Answer::Received);
        assert!(work.is_none());
        assert!(
            crate::cc::locate_cached_object(&ctx.config, &trunc_prep.cache_key)
                .await
                .expect("locate trunc key")
                .is_none()
        );
        ctx.session.end().await.expect("end session");
    }

    fn local_probe_unit_args(
        crate_name: &str,
        out_dir: &Path,
        src_file: &Path,
        meta: &str,
    ) -> Vec<OsString> {
        vec![
            OsString::from("--crate-name"),
            OsString::from(crate_name),
            OsString::from("--crate-type"),
            OsString::from("lib"),
            OsString::from("--edition=2021"),
            OsString::from("--emit=dep-info,metadata,link"),
            OsString::from("-C"),
            OsString::from(format!("metadata={meta}")),
            OsString::from("-C"),
            OsString::from(format!("extra-filename=-{meta}")),
            OsString::from("--out-dir"),
            out_dir.as_os_str().to_owned(),
            src_file.as_os_str().to_owned(),
        ]
    }

    fn remove_dep_info_snapshots_under(cache_dir: &Path) -> usize {
        let mut removed = 0;
        for entry in walkdir::WalkDir::new(cache_dir)
            .into_iter()
            .filter_map(std::result::Result::ok)
        {
            if entry.file_type().is_file()
                && entry.file_name() == crate::dep_info::DEP_INFO_INPUTS_FILE_NAME
            {
                std::fs::remove_file(entry.path()).expect("remove dep-info snapshot");
                removed += 1;
            }
        }
        removed
    }

    fn test_temp_root(temp: &tempfile::TempDir) -> PathBuf {
        let canonical = std::fs::canonicalize(temp.path()).expect("canonicalize tempdir");
        #[cfg(windows)]
        if let Some(stripped) = canonical.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
            return PathBuf::from(stripped);
        }
        canonical
    }

    async fn probe_session_facts(
        target: &Path,
        cwd: &Path,
        cache: &Path,
        config: StowConfig,
    ) -> SessionFacts {
        let mut session_facts = facts(target, Some(config)).await;
        let mut environ: Vec<(OsString, OsString)> = std::env::vars_os()
            .filter(|(k, _)| {
                k.to_str()
                    .is_none_or(|name| !stow_types::env_name::eq(name, "STOW_CACHE_DIR"))
            })
            .collect();
        environ.push((
            OsString::from("STOW_CACHE_DIR"),
            cache.as_os_str().to_owned(),
        ));
        session_facts.build.environ = environ;
        session_facts.build.cwd = cwd.to_path_buf();
        session_facts
    }

    /// Issue #1927: when direct-mode snapshots cannot settle a unit, the
    /// daemon delegates `rustc --emit=dep-info` to the wrapper via
    /// `Answer::DepInfoProbe` / `Request::DepInfoProbed` (serving cache hits,
    /// failing closed on probe errors, and rejecting unexpected probe reports).
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn dep_info_probe_round_trip_serves_hit_and_fails_closed_on_probe_error() {
        use crate::daemon::session::handler::{answer_request, finish_report};
        use crate::daemon::wrapper::{Answer, Compiled, DepInfoProbed, Plan, Request};

        let temp = tempfile::tempdir().expect("tempdir");
        let root = test_temp_root(&temp);
        let sessions = root.join("sessions");
        let cache = root.join("cache");
        let target = root.join("target");
        let pkg_dir = root.join("demo_probe");
        let src_dir = pkg_dir.join("src");
        let cold_out = target.join("cold/debug/deps");
        let warm_hit_out = target.join("warm-hit/debug/deps");
        let warm_err_out = target.join("warm-err/debug/deps");
        for dir in [
            &sessions,
            &cache,
            &src_dir,
            &cold_out,
            &warm_hit_out,
            &warm_err_out,
        ] {
            std::fs::create_dir_all(dir).expect("mkdir");
        }
        let src_file = src_dir.join("lib.rs");
        std::fs::write(&src_file, "pub fn answer() -> u32 { 42 }\n").expect("write lib.rs");

        let handles = CacheDirHandles::default();
        let config = config_in(&cache);
        let session = Session::open(
            SessionId::mint(),
            probe_session_facts(&target, &pkg_dir, &cache, config).await,
            &handles,
            &sessions,
        )
        .await
        .expect("open session");
        let rustc = session.env_cache.toolchain.rustc().as_os_str().to_owned();
        let in_flight = InFlightUnits::default();
        let inv_env = InvocationEnv {
            manifest_dir: Some(os_bytes::encode(pkg_dir.as_os_str())),
            ..InvocationEnv::in_dir(&pkg_dir)
        };

        // 1. Cold build (empty cache, no bucket): fast-miss compiles directly without a probe.
        let mut cold_flight = None;
        let cold_args =
            local_probe_unit_args("demo_probe", &cold_out, &src_file, "1111111111111111");
        let (cold_answer, _) = answer_request(
            &session,
            &in_flight,
            &mut cold_flight,
            Request::Plan(Plan::new(&rustc, &cold_args, inv_env.clone())),
        )
        .await
        .split();
        let Answer::Compile(cmd) = cold_answer else {
            panic!("cold build with no bucket must compile directly, got {cold_answer:?}");
        };
        let status = std::process::Command::new(cmd.executable().expect("exe"))
            .args(cmd.args().expect("args"))
            .current_dir(&pkg_dir)
            .status()
            .expect("run cold rustc");
        assert!(status.success(), "cold rustc must succeed");
        let (receipt, work) = answer_request(
            &session,
            &in_flight,
            &mut cold_flight,
            Request::Compiled(Compiled {
                repeated_expansion: None,
                success: true,
                compile_millis: 10,
                diagnostics: RustcDiagnostics::default(),
                diagnostics_truncated: false,
            }),
        )
        .await
        .split();
        assert_eq!(receipt, Answer::Received);
        finish_report(&session, work.expect("cold compile bookkeeping")).await;

        // Drop the persisted direct-mode snapshot so the next lookup must request a probe.
        let removed = remove_dep_info_snapshots_under(&cache);
        assert!(
            removed >= 1,
            "expected at least one stored dep-info snapshot under {}",
            cache.display()
        );

        // 2. Warm lookup with missing snapshot delegates probe to wrapper, then serves cache hit.
        let mut hit_flight = None;
        let hit_args =
            local_probe_unit_args("demo_probe", &warm_hit_out, &src_file, "2222222222222222");
        let (probe_answer, _) = answer_request(
            &session,
            &in_flight,
            &mut hit_flight,
            Request::Plan(Plan::new(&rustc, &hit_args, inv_env.clone())),
        )
        .await
        .split();
        let Answer::DepInfoProbe {
            executable,
            args: probe_args,
            expansion: None,
            temp_dir,
        } = probe_answer
        else {
            panic!("missing snapshot must return Answer::DepInfoProbe, got {probe_answer:?}");
        };
        let probe_exe = PathBuf::from(os_bytes::decode(&executable).expect("decode probe exe"));
        let probe_args: Vec<OsString> = probe_args
            .iter()
            .map(|arg| os_bytes::decode(arg).expect("decode probe arg"))
            .collect();
        let probe_temp_dir =
            PathBuf::from(os_bytes::decode(&temp_dir).expect("decode probe temp_dir"));
        assert_eq!(probe_temp_dir, warm_hit_out);

        let dep_info_content = crate::dep_info::run_dep_info_probe_in_wrapper(
            &probe_exe,
            &probe_args,
            &probe_temp_dir,
        )
        .expect("wrapper dep-info probe must succeed");
        let (served_answer, _) = answer_request(
            &session,
            &in_flight,
            &mut hit_flight,
            Request::DepInfoProbed(DepInfoProbed {
                expansion_sha256: dep_info_content.1,
                dep_info: Some(dep_info_content.0),
                error: None,
            }),
        )
        .await
        .split();
        assert!(
            matches!(served_answer, Answer::Served(_)),
            "valid wrapper probe result must serve cached hit, got {served_answer:?}"
        );
        assert!(hit_flight.is_none());
        assert!(
            warm_hit_out
                .join("libdemo_probe-2222222222222222.rlib")
                .exists(),
            "served rlib must be materialized in warm hit out_dir"
        );

        // 3. Probe error fails closed cleanly into Answer::Compile -> Answer::Received.
        let mut err_flight = None;
        let err_args =
            local_probe_unit_args("demo_probe", &warm_err_out, &src_file, "3333333333333333");
        let (err_probe_answer, _) = answer_request(
            &session,
            &in_flight,
            &mut err_flight,
            Request::Plan(Plan::new(&rustc, &err_args, inv_env)),
        )
        .await
        .split();
        assert!(
            matches!(err_probe_answer, Answer::DepInfoProbe { .. }),
            "expected DepInfoProbe before error fallback, got {err_probe_answer:?}"
        );
        let (fallback_answer, _) = answer_request(
            &session,
            &in_flight,
            &mut err_flight,
            Request::DepInfoProbed(DepInfoProbed {
                expansion_sha256: None,
                dep_info: None,
                error: Some("sandbox denied probe".to_owned()),
            }),
        )
        .await
        .split();
        assert!(
            matches!(fallback_answer, Answer::Compile(_)),
            "probe error must fail closed to Compile, got {fallback_answer:?}"
        );
        let (err_receipt, _) = answer_request(
            &session,
            &in_flight,
            &mut err_flight,
            Request::Compiled(Compiled {
                repeated_expansion: None,
                success: false,
                compile_millis: 1,
                diagnostics: RustcDiagnostics::default(),
                diagnostics_truncated: false,
            }),
        )
        .await
        .split();
        assert_eq!(err_receipt, Answer::Received);

        // 4. Unexpected DepInfoProbed without an in-flight probe is refused, and never opens a session.
        let mut idle_flight = None;
        let unexpected = Request::DepInfoProbed(DepInfoProbed {
            expansion_sha256: None,
            dep_info: Some("demo.d: src/lib.rs\n".to_owned()),
            error: None,
        });
        assert!(
            Opener::of(&unexpected).is_err(),
            "DepInfoProbed must never open a cargo session"
        );
        let (refused, _) = answer_request(&session, &in_flight, &mut idle_flight, unexpected)
            .await
            .split();
        match refused {
            Answer::Failed { message } => {
                assert!(message.contains("dep-info probe"), "{message}");
            }
            other => panic!("expected Answer::Failed for unexpected DepInfoProbed, got {other:?}"),
        }

        session.end().await.expect("end session");
    }

    /// Issue #1927: with remote bucket L2 configured, a snapshot mismatch (or
    /// empty local cache) delegates the dep-info probe to the wrapper instead
    /// of fast-missing, then falls through cleanly to Compile on bucket miss.
    #[tokio::test]
    async fn dep_info_probe_delegates_when_bucket_l2_configured_and_snapshots_mismatch() {
        use crate::daemon::session::handler::answer_request;
        use crate::daemon::wrapper::{Answer, DepInfoProbed, Plan, Request};

        let temp = tempfile::tempdir().expect("tempdir");
        let root = test_temp_root(&temp);
        let sessions = root.join("sessions");
        let cache = root.join("cache");
        let target = root.join("target");
        let pkg_dir = root.join("bucket_probe");
        let src_dir = pkg_dir.join("src");
        let out_dir = target.join("debug/deps");
        for dir in [&sessions, &cache, &src_dir, &out_dir] {
            std::fs::create_dir_all(dir).expect("mkdir");
        }
        let src_file = src_dir.join("lib.rs");
        std::fs::write(&src_file, "pub fn v() -> u32 { 7 }\n").expect("write lib.rs");

        let mut config = config_in(&cache);
        let mut bucket = crate::config::BucketCacheConfig::for_bucket("test-bucket");
        bucket.endpoint = Some("http://127.0.0.1:9".to_owned());
        bucket.read_only = true;
        bucket.connect_timeout = Duration::from_millis(100);
        bucket.read_timeout = Duration::from_millis(100);
        bucket.operation_timeout = Duration::from_millis(200);
        config.bucket = Some(Box::new(bucket));

        let handles = CacheDirHandles::default();
        let session = Session::open(
            SessionId::mint(),
            probe_session_facts(&target, &pkg_dir, &cache, config).await,
            &handles,
            &sessions,
        )
        .await
        .expect("open session");
        let rustc = session.env_cache.toolchain.rustc().as_os_str().to_owned();
        let in_flight = InFlightUnits::default();
        let inv_env = InvocationEnv {
            manifest_dir: Some(os_bytes::encode(pkg_dir.as_os_str())),
            ..InvocationEnv::in_dir(&pkg_dir)
        };

        let mut flight = None;
        let args = local_probe_unit_args("bucket_probe", &out_dir, &src_file, "4444444444444444");
        let (probe_answer, _) = answer_request(
            &session,
            &in_flight,
            &mut flight,
            Request::Plan(Plan::new(&rustc, &args, inv_env)),
        )
        .await
        .split();
        let Answer::DepInfoProbe {
            executable,
            args: probe_args,
            expansion: None,
            temp_dir,
        } = probe_answer
        else {
            panic!(
                "bucket L2 with empty local cache must request DepInfoProbe, got {probe_answer:?}"
            );
        };
        let probe_exe = PathBuf::from(os_bytes::decode(&executable).expect("decode probe exe"));
        let probe_args: Vec<OsString> = probe_args
            .iter()
            .map(|arg| os_bytes::decode(arg).expect("decode probe arg"))
            .collect();
        let probe_temp_dir =
            PathBuf::from(os_bytes::decode(&temp_dir).expect("decode probe temp_dir"));
        let dep_info_content = crate::dep_info::run_dep_info_probe_in_wrapper(
            &probe_exe,
            &probe_args,
            &probe_temp_dir,
        )
        .expect("wrapper dep-info probe must succeed");

        let (final_answer, _) = answer_request(
            &session,
            &in_flight,
            &mut flight,
            Request::DepInfoProbed(DepInfoProbed {
                expansion_sha256: dep_info_content.1,
                dep_info: Some(dep_info_content.0),
                error: None,
            }),
        )
        .await
        .split();
        assert!(
            matches!(final_answer, Answer::Compile(_)),
            "bucket L2 miss after probe must fall through to Compile, got {final_answer:?}"
        );
        session.end().await.expect("end session");
    }
}
