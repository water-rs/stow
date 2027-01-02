//! What answers a wrapper: the handler a build's session implements, the
//! in-flight registry its bookkeeping orders dependents by, and the
//! request-to-answer step every transport shares.
//!
//! Transports are not here. A wrapper's conversation reaches a session
//! over the daemon's socket (see [`crate::daemon`]), directly or, for a
//! sandboxed build, through the driver's relay. The handler owns two
//! pieces of mutable state: the
//! units whose post-compile bookkeeping is still running — the in-flight
//! registry a dependent's bookkeeping waits on (stow#618) — and the
//! bookkeeping tasks themselves ([`Reports`]).

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use stow_types::rustc::ParsedRustcArgs;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tracing::Instrument as _;

use super::invocation::{Refusal, RefusalPolicy, VerifiedInvocation};
use crate::daemon::wrapper::{
    Answer, BuildScriptPlanRequest, CcCompiled, CcDepfileWrite, CcLookup, CcPlanRequest,
    CcPreprocessedRequest, CompileCommand, Compiled, DepInfoProbed, InvocationEnv, Plan, Request,
    RustcDiagnostics, ServedOutput,
};
use crate::toolchain::{BuildToolchain, InvocationDriver};

/// What a session does with the invocations its wrappers send.
///
/// Implemented by the build's own state, which owns the config, the index
/// slice, the local cache and the one edge connection the whole build
/// shares.
pub trait Handler: Send + Sync + 'static {
    /// Decide one invocation.
    fn plan(
        self: &Arc<Self>,
        invocation: VerifiedInvocation,
        env: InvocationEnv,
    ) -> impl Future<Output = Decision<Self::Pending>> + Send;

    /// Finish deciding one invocation after the wrapper ran the sandboxed
    /// `rustc --emit=dep-info` probe requested by
    /// [`Decision::NeedDepInfoProbe`] (`stow#1927`).
    fn plan_after_dep_info_probe(
        self: &Arc<Self>,
        _invocation: VerifiedInvocation,
        _env: InvocationEnv,
        _probed: DepInfoProbed,
    ) -> impl Future<Output = Decision<Self::Pending>> + Send {
        std::future::ready(Decision::Compile(Self::Pending::default()))
    }

    /// Finish the work that only exists after a real compile.
    fn compiled(
        self: &Arc<Self>,
        pending: Self::Pending,
        success: bool,
        compile_time: Duration,
        diagnostics: RustcDiagnostics,
        diagnostics_truncated: bool,
    ) -> impl Future<Output = ()> + Send;

    /// Whether the wrapper should capture `stdout` and `stderr` diagnostics
    /// for `pending` so they can be stored alongside the local cache entry.
    fn captures_diagnostics(self: &Arc<Self>, _pending: &Self::Pending) -> bool {
        false
    }

    /// The toolchain this build compiles with, resolved by the driver
    /// before cargo started: the only source of every rustc fact the
    /// session uses, and what a request's executable is checked against.
    fn toolchain(self: &Arc<Self>) -> &Arc<BuildToolchain>;

    /// What this build does with a refused request, fixed when the
    /// handler was built.
    fn refusal_policy(self: &Arc<Self>) -> RefusalPolicy;

    /// Record a request the session refused under
    /// [`RefusalPolicy::FailBuild`], so the build fails naming the field
    /// once cargo has exited — a one-way report has no answer to carry
    /// the refusal. Never called under [`RefusalPolicy::CompileUncached`].
    fn refused(self: &Arc<Self>, refusal: Refusal);

    /// The config whose C/C++ object cache and state database answer the
    /// C compiler wrapper — the build's own, so the wrappers never open
    /// the database themselves. `None` — the default — when the handler
    /// has no C/C++ cache to answer from.
    fn cc_config(self: &Arc<Self>) -> Option<&crate::config::StowConfig> {
        None
    }

    /// Daemon-shared in-memory C/C++ compiler fingerprint cache and
    /// settled-file hash memo for direct-mode lookups.
    fn cc_cache(self: &Arc<Self>) -> Option<&crate::cc::CcDaemonCache> {
        None
    }

    /// Daemon-shared build-script binary/header hash and `rustc -vV` memo.
    fn build_script_cache(
        self: &Arc<Self>,
    ) -> Option<&crate::build_script_cache::BuildScriptDaemonCache> {
        None
    }

    /// The session's authoritative crates.io source map for validating
    /// crates.io registry packages during build-script execution caching.
    fn registry_sources(self: &Arc<Self>) -> Option<&crate::RegistrySources> {
        None
    }

    /// Hook awaited right before `Answer::Received` for a completed rustc
    /// compile. Used to wrap freshly compiled crates.io build-script binaries
    /// before Cargo executes them without blocking async runtime workers on
    /// `ExecWriteGate` (`stow#1933`).
    fn before_compile_receipt(
        self: &Arc<Self>,
        _pending: &mut Self::Pending,
        _report: &Compiled,
    ) -> impl Future<Output = Result<(), String>> + Send {
        std::future::ready(Ok(()))
    }

    /// The build's output roots: the only places a compiler output a
    /// wrapper reports, or an `--out-dir` it names, may live. `None` — the
    /// default — when the handler does not know them, which refuses every
    /// report and every request that names an output directory.
    fn output_roots(self: &Arc<Self>) -> Option<&super::invocation::OutputRoots> {
        None
    }

    /// The arguments a request is decided and compiled with: the request's
    /// own, plus whatever the build adds to every unit. The default adds
    /// nothing.
    ///
    /// # Errors
    ///
    /// The request's environment cannot be decoded.
    fn plan_args(
        self: &Arc<Self>,
        args: Vec<std::ffi::OsString>,
        _env: &crate::daemon::wrapper::InvocationEnv,
    ) -> Result<Vec<std::ffi::OsString>, String> {
        Ok(args)
    }

    /// What the handler needs to remember between asking for a compile and
    /// hearing that it finished. Its default is the pending of a compile
    /// with no bookkeeping: what a refused plan is answered with under
    /// [`RefusalPolicy::CompileUncached`].
    type Pending: Default + Send + 'static;
}

/// What a handler hands back when a unit requires a wrapper-side sandboxed
/// `rustc --emit=dep-info` probe before planning can finish (`stow#1927`).
#[derive(Debug)]
pub struct DepInfoProbeDecision {
    /// The rustc executable the wrapper should invoke for the probe.
    pub executable: PathBuf,
    /// The output the probe must supply, if macros can affect this unit.
    pub expansion: Option<crate::daemon::wrapper::Expansion>,
    /// Reduced arguments for a sources-only probe.
    pub args: Vec<OsString>,
    /// Writable directory inside the build's target/build roots where the
    /// wrapper creates the temporary `.d` file.
    pub temp_dir: PathBuf,
    /// Verified invocation returned to [`Handler::plan_after_dep_info_probe`]
    /// once the wrapper replies.
    pub invocation: VerifiedInvocation,
    /// Invocation environment returned to
    /// [`Handler::plan_after_dep_info_probe`] once the wrapper replies.
    pub env: InvocationEnv,
}

/// A handler's decision about one invocation.
pub enum Decision<P> {
    /// The outputs are in place; the wrapper exits 0 after replaying the
    /// served `stdout` and `stderr` bytes (`stow#633`, `stow#1879`).
    Served(ServedOutput),
    /// The wrapper runs rustc and reports back with `pending` restored.
    Compile(P),
    /// The wrapper runs a sandboxed `rustc --emit=dep-info` probe inside its
    /// own environment and confinement boundary and replies with
    /// [`Request::DepInfoProbed`] (`stow#1927`).
    NeedDepInfoProbe(Box<DepInfoProbeDecision>),
}

/// How long a session's end waits for the bookkeeping its wrappers' reports
/// queued (stow#618). Every wrapper has exited by then, so only the
/// bookkeeping remains — sqlite writes and file copies that take
/// milliseconds. The bound exists for the bookkeeping that hangs instead:
/// a wedged store must not hang a build that is already over.
pub const CONNECTION_DRAIN_BUDGET: Duration = Duration::from_secs(30);

/// The bookkeeping tasks a session's reports spawned.
///
/// A report's receipt goes out before its bookkeeping runs, so the
/// bookkeeping outlives the exchange that carried it and the session's end
/// is what waits for it (stow#618, stow#1431).
#[derive(Debug, Default, Clone)]
pub struct Reports {
    tasks: Arc<std::sync::Mutex<ReportTasks>>,
}

#[derive(Debug, Default)]
struct ReportTasks {
    running: tokio::task::JoinSet<()>,
    /// Set when the session's end began draining: nothing more is taken.
    closed: tokio::sync::watch::Sender<bool>,
}

impl Reports {
    /// Run `work` as bookkeeping of the session, on the current runtime.
    /// Work offered after the session's end began is dropped unrun: the
    /// end has drained what it waits for, and bookkeeping that ran after
    /// it would write into a build that is over.
    pub fn spawn(&self, work: impl Future<Output = ()> + Send + 'static) {
        let mut tasks = self.tasks.lock().expect("reports mutex");
        if *tasks.closed.borrow() {
            return;
        }
        // Reap the bookkeeping that already ended so the set holds only
        // what still runs.
        while tasks.running.try_join_next().is_some() {}
        tasks.running.spawn(work);
    }

    /// Whether the session's end has begun, after which it answers no
    /// request.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        *self.tasks.lock().expect("reports mutex").closed.borrow()
    }

    /// A script wrapper can outlive Cargo while waiting for its decision.
    /// Observe the current state as well as transitions during the wait.
    pub(crate) async fn wait_closed(&self) {
        let mut closed = self.tasks.lock().expect("reports mutex").closed.subscribe();
        closed
            .wait_for(|ended| *ended)
            .await
            .expect("the reports own the sender");
    }

    /// Close the session to further bookkeeping, then wait for what is
    /// running, at most `budget`. Returns how many tasks were abandoned
    /// (and aborted) at the bound — `0` is a clean drain.
    pub async fn drain(&self, budget: Duration) -> usize {
        let mut tasks = {
            let mut tasks = self.tasks.lock().expect("reports mutex");
            tasks.closed.send_replace(true);
            std::mem::take(&mut tasks.running)
        };
        let drained = tokio::time::timeout(budget, async {
            while let Some(result) = tasks.join_next().await {
                if let Err(error) = result {
                    tracing::warn!(%error, "report bookkeeping task failed");
                }
            }
        })
        .await;
        if drained.is_err() {
            let abandoned = tasks.len();
            tracing::warn!(
                abandoned,
                "the session's end abandoned in-flight report bookkeeping"
            );
            return abandoned;
        }
        0
    }
}

/// The locally-compiled units of this build whose post-compile
/// bookkeeping has not finished, keyed by the output paths a dependent's
/// `--extern` arguments can name (stow#618).
///
/// A unit is in flight from the moment the session learns cargo is
/// compiling it — the `Compile` answer on the plan path — until its
/// bookkeeping ends one way or another: the report's store finished, the
/// report errored or skipped, or the wrapper's connection ended without a
/// report at all. A dependent's identity resolution reads the
/// `materialized_outputs` rows that bookkeeping writes, so its
/// post-compile waits on every in-flight unit its `--extern` set names
/// instead of racing the write.
///
/// The flight has two legs and the report frame's arrival is the boundary
/// between them. Until the frame arrives rustc is running; the wrapper
/// exits once the receipt for its report arrives — sent as soon as this
/// latch has fired, before the bookkeeping — so from the frame on only
/// the session's bookkeeping is left, and a dependent cargo starts
/// after the wrapper's exit always finds the latch fired (stow#1431). A
/// dependent's plan waits for a unit in its second leg — cargo starts a
/// dependent after a proc macro or a build script has fully finished, and
/// that dependent plans against the unit's rows — and never for one in
/// its first, which a pipelined dependent legitimately plans against
/// while it compiles.
///
/// `std::sync::Mutex` around a map rather than another actor: completing a
/// unit has to happen in `Drop` — an early return, an error and a dead
/// connection all end the flight the same way — and a drop cannot await a
/// channel send. Every critical section is a handful of map operations;
/// nothing awaits inside one.
#[derive(Debug, Default, Clone)]
pub struct InFlightUnits {
    units: Arc<std::sync::Mutex<HashMap<String, Arc<InFlightUnit>>>>,
}

impl InFlightUnits {
    /// Put the unit owning `paths` in flight; the returned guard is the
    /// flight's lifetime — dropping it completes the unit.
    fn register(&self, paths: Vec<String>) -> Completion {
        let unit = Arc::new(InFlightUnit {
            paths,
            exited: crate::Latch::pending(),
            done: crate::Latch::pending(),
        });
        {
            let mut units = self.units.lock().expect("in-flight units mutex");
            for path in &unit.paths {
                units.insert(path.clone(), Arc::clone(&unit));
            }
        }
        Completion {
            registry: self.clone(),
            unit,
        }
    }

    /// Resolve once `waits` dependents have parked on the in-flight unit
    /// registered under `path` — the test observation
    /// [`crate::Latch::parked`] carries, reached by an `--extern` path
    /// (stow#810).
    #[cfg(test)]
    pub(crate) async fn parked_on(&self, path: &str, waits: usize) {
        self.flight(path).done.parked(waits).await;
    }

    /// The unit in flight under `path`, for a test that observes its
    /// flight directly.
    #[cfg(test)]
    fn flight(&self, path: &str) -> Arc<InFlightUnit> {
        Arc::clone(
            self.units
                .lock()
                .expect("in-flight units mutex")
                .get(path)
                .unwrap_or_else(|| panic!("no unit in flight under {path}")),
        )
    }

    /// The in-flight units one of `parsed`'s `--extern` dependencies could
    /// be, deduplicated, that satisfy `keep`. The paths come from the same
    /// `extern_output_paths` derivation the identity resolution uses, so
    /// the set covers exactly the units whose `materialized_outputs` rows
    /// it reads (stow#618).
    fn externs_in_flight(
        &self,
        parsed: &ParsedRustcArgs,
        keep: impl Fn(&InFlightUnit) -> bool,
    ) -> Vec<Arc<InFlightUnit>> {
        let externs = crate::artifact_cache::extern_output_paths(parsed).unwrap_or_default();
        let units = self.units.lock().expect("in-flight units mutex");
        // One unit registers several paths and a dependent can name
        // more than one of them — dedupe on the unit itself.
        let mut seen = HashSet::new();
        externs
            .iter()
            .filter_map(|(_, path)| units.get(path))
            .filter(|unit| keep(unit))
            .filter(|unit| seen.insert(Arc::as_ptr(unit)))
            .cloned()
            .collect()
    }

    /// Wait for the bookkeeping of every in-flight unit one of `parsed`'s
    /// `--extern` dependencies could be, whichever leg it is in: the
    /// dependent's post-compile reads their rows once its own rustc has
    /// finished (stow#618).
    pub async fn wait_for_externs(&self, parsed: &ParsedRustcArgs) {
        for unit in self.externs_in_flight(parsed, |_| true) {
            unit.wait().await;
        }
    }

    /// Wait for the bookkeeping of every in-flight unit one of `parsed`'s
    /// `--extern` dependencies could be whose rustc has exited — the
    /// units whose rows are about to land. A dependency still compiling
    /// is not waited for: nothing recorded it yet and nothing will until
    /// it exits, so a pipelined dependent plans against it as it always
    /// did (stow#1431).
    pub async fn wait_for_exited_externs(&self, parsed: &ParsedRustcArgs) {
        for unit in self.externs_in_flight(parsed, |unit| unit.exited.has_completed()) {
            unit.wait().await;
        }
    }

    /// End a flight: lift the unit's registrations and release its
    /// waiters. A registration a different unit has since taken is left
    /// alone — the pointer check keeps one flight from completing
    /// another's.
    fn complete(&self, unit: &Arc<InFlightUnit>) {
        {
            let mut units = self.units.lock().expect("in-flight units mutex");
            for path in &unit.paths {
                if units
                    .get(path)
                    .is_some_and(|registered| Arc::ptr_eq(registered, unit))
                {
                    units.remove(path);
                }
            }
        }
        // A dependent waits on its dependencies one at a time, so this
        // flight can end before the dependent has subscribed to it: the
        // latch stores the end either way (stow#642). A flight that ends
        // without a report ends its first leg with it.
        unit.exited.complete();
        unit.done.complete();
    }
}

/// One in-flight unit: the paths it registered under and the signal its
/// bookkeeping's end sends.
#[derive(Debug)]
struct InFlightUnit {
    /// Every `--extern`-addressable output path this unit's bookkeeping
    /// records — normalized by the same `path_to_string` the
    /// `materialized_outputs` rows and the extern lookup use.
    paths: Vec<String>,
    /// Fired when the report frame arrives: rustc has exited and only the
    /// session's bookkeeping is left (stow#1431).
    exited: crate::Latch,
    /// Fired once the flight ends; a waiter that arrives late resolves
    /// at once.
    done: crate::Latch,
}

impl InFlightUnit {
    /// Resolve once this unit's bookkeeping has finished — immediately
    /// when it already has.
    async fn wait(&self) {
        self.done.wait().await;
    }
}

/// The guard a connection holds on one registered flight. Dropping it —
/// at the end of the report's bookkeeping, on an early return or an error
/// inside it, or with the connection's flight when the wrapper goes away
/// mid-flight — completes the unit (stow#618).
struct Completion {
    registry: InFlightUnits,
    unit: Arc<InFlightUnit>,
}

impl Completion {
    /// The report frame arrived: rustc has exited, the flight's second
    /// leg — the bookkeeping — begins (stow#1431).
    fn rustc_exited(&self) {
        self.unit.exited.complete();
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        self.registry.complete(&self.unit);
    }
}

/// The compile one connection was told to run and has not yet reported:
/// what the handler remembered for the report, and the guard that keeps
/// the unit in flight until the report's bookkeeping ends. A connection
/// that ends first drops it, completing the unit, so no dependent waits
/// on bookkeeping that will never run (stow#618).
pub struct Flight<P>(FlightKind<P>);

struct PendingRustcProbe {
    expects_expansion: bool,
    invocation: VerifiedInvocation,
    env: InvocationEnv,
    command: CompileCommand,
    recordable_paths: Option<Vec<String>>,
}

/// One compile owns its output directory entries. Only a verified hit
/// asks the wrapper to relinquish those files. A miss drops this sender.
#[derive(Debug)]
pub struct CompilerWriter(Option<oneshot::Sender<oneshot::Sender<()>>>);

impl CompilerWriter {
    fn channel() -> (Self, oneshot::Receiver<oneshot::Sender<()>>) {
        let (request, ready) = oneshot::channel();
        (Self(Some(request)), ready)
    }

    pub(crate) async fn acquire(&mut self) -> Option<()> {
        let (release, stopped) = oneshot::channel();
        self.0.take()?.send(release).ok()?;
        stopped.await.ok()
    }
}

/// The connection owns this single suspended lookup. Dropping it cancels
/// the work and drops the permit, so a disconnect never releases a write.
struct PendingRestore<P> {
    lookup: JoinSet<Decision<P>>,
    release: oneshot::Sender<()>,
    command: CompileCommand,
    recordable_paths: Option<Vec<String>>,
}

enum FlightKind<P> {
    Restoring(Box<PendingRestore<P>>),
    /// An in-flight rustc compile awaiting [`Request::Compiled`].
    Rustc {
        pending: P,
        /// `None` for a compile that records nothing — a refused request
        /// compiled uncached, or an invocation whose outputs cannot be named.
        completion: Option<Completion>,
    },
    /// An in-flight rustc plan awaiting [`Request::DepInfoProbed`] after the
    /// daemon delegated a sandboxed `rustc --emit=dep-info` probe to the
    /// wrapper (`stow#1927`).
    RustcProbe(Box<PendingRustcProbe>),
    /// A driver selected for preprocessing.
    CcPreprocess(Box<crate::cc::CcFlight>),
    /// Only a miss on a planned compile can populate the object cache.
    CcMiss {
        plan: Box<crate::cc::CcFlight>,
        cache_key: String,
    },
}

/// The output paths a locally-compiled unit's bookkeeping records in
/// `materialized_outputs` — the paths a dependent's `--extern` names,
/// whose platform naming follows `host`. `None` only when the paths
/// themselves cannot be derived: nothing records them, so nothing waits
/// on them.
fn recordable_output_paths(parsed: &ParsedRustcArgs, host: &str) -> Option<Vec<String>> {
    let paths = crate::artifact_cache::materialized_output_paths(parsed, host).ok()?;
    paths
        .iter()
        .map(|path| crate::artifact_cache::path_to_string(path))
        .collect::<Result<Vec<_>, _>>()
        .ok()
}

/// What a request earns: the answer the wrapper reads and the
/// bookkeeping the answer precedes.
pub struct Reply<P> {
    answer: Answer,
    /// The post-compile bookkeeping of a report, to run once the answer
    /// is out — the wrapper's wait ends at the receipt, never at this.
    work: Option<ReportWork<P>>,
}

impl<P> Reply<P> {
    const fn answer(answer: Answer) -> Self {
        Self { answer, work: None }
    }

    fn failed(message: impl Into<String>) -> Self {
        Self::answer(Answer::Failed {
            message: message.into(),
        })
    }

    /// The answer to write and the bookkeeping to run after it, for a
    /// transport that schedules the two itself.
    pub fn split(self) -> (Answer, Option<ReportWork<P>>) {
        (self.answer, self.work)
    }
}

/// A report's post-compile bookkeeping, with the guard that ends the
/// unit's flight: dropping it — when the bookkeeping ends, or unrun —
/// completes the unit (stow#618).
pub struct ReportWork<P> {
    completion: Option<Completion>,
    kind: ReportKind<P>,
}

enum ReportKind<P> {
    /// A `Compiled` report with the pending its plan left.
    Compiled {
        pending: P,
        success: bool,
        compile_time: Duration,
        diagnostics: RustcDiagnostics,
        diagnostics_truncated: bool,
    },
    /// The records a C compiler wrapper's answer precedes.
    Cc(crate::cc::CcRecord),
}

/// Run a report's bookkeeping; the flight ends when it does, succeeded
/// or not.
pub async fn finish_report<H: Handler>(handler: &Arc<H>, work: ReportWork<H::Pending>) {
    let ReportWork { completion, kind } = work;
    match kind {
        ReportKind::Compiled {
            pending,
            success,
            compile_time,
            diagnostics,
            diagnostics_truncated,
        } => {
            handler
                .compiled(
                    pending,
                    success,
                    compile_time,
                    diagnostics,
                    diagnostics_truncated,
                )
                .await;
        }
        ReportKind::Cc(record) => {
            if let Some(config) = handler.cc_config() {
                let fallback_cache = crate::cc::CcDaemonCache::default();
                let cc_cache = handler.cc_cache().unwrap_or(&fallback_cache);
                crate::cc::write_record(config, cc_cache, record).await;
            }
        }
    }
    drop(completion);
}

/// Answer one request and hand its bookkeeping to `reports`. The answer is
/// returned as soon as the bookkeeping is spawned: the wrapper's wait ends
/// at the receipt, never at the bookkeeping (stow#1431).
pub async fn answer_and_book<H: Handler>(
    handler: &Arc<H>,
    in_flight: &InFlightUnits,
    reports: &Reports,
    flight: &mut Option<Flight<H::Pending>>,
    request: Request,
) -> Answer {
    // A wrapper that outlived its cargo reaches a session that has ended:
    // answering it would run bookkeeping against a directory and a journal
    // that are gone.
    if reports.is_closed() {
        return Answer::Failed {
            message: "the build's session has ended".to_owned(),
        };
    }
    let (answer, work) = answer_request(handler, in_flight, flight, request)
        .await
        .split();
    if let Some(work) = work {
        let handler = Arc::clone(handler);
        // The bookkeeping is the session's work like the request that
        // earned it: it keeps the span the request ran under.
        reports.spawn(
            async move { finish_report(&handler, work).await }.instrument(tracing::Span::current()),
        );
    }
    answer
}

/// Answer the request. A report is answered with a receipt as soon as the
/// unit's `exited` latch has fired — before any bookkeeping is awaited,
/// which the reply carries for the transport to run after the answer is
/// out (stow#1431). `flight` is the connection's own: a plan answered
/// with a compile fills it and the report empties it.
pub async fn answer_request<H: Handler>(
    handler: &Arc<H>,
    in_flight: &InFlightUnits,
    flight: &mut Option<Flight<H::Pending>>,
    request: Request,
) -> Reply<H::Pending> {
    match request {
        Request::Plan(plan) => {
            Reply::answer(Box::pin(answer_plan(handler, in_flight, flight, plan)).await)
        }
        Request::DepInfoProbed(probed) => Reply::answer(
            Box::pin(answer_dep_info_probed(handler, in_flight, flight, probed)).await,
        ),
        Request::CompilerStopped => {
            Reply::answer(answer_compiler_stopped(handler, in_flight, flight).await)
        }
        Request::Compiled(report) => accept_report(handler, flight, &report).await,
        Request::CcPolicy => Reply::answer(Answer::CcPolicy {
            enabled: handler
                .cc_config()
                .is_some_and(|config| config.cache.uses_cc_cache()),
        }),
        Request::CcPlan(plan) => answer_cc_plan(handler, flight, plan).await,
        Request::CcPreprocessed(prep) => answer_cc_preprocessed(handler, flight, prep).await,
        Request::CcLookup(lookup) if flight.is_none() => answer_cc_lookup(handler, lookup).await,
        Request::CcLookup(_) => Reply::failed("a C/C++ lookup interrupted an unreported compile"),
        Request::CcCompiled(report) => answer_cc_compiled(handler, flight, report).await,
        Request::BuildScriptPlan(plan) => {
            Box::pin(answer_build_script_plan(handler, flight.is_some(), plan)).await
        }
        Request::Describe(_) => {
            Reply::failed("the build's session is open, so the daemon asked nothing to describe")
        }
    }
}

/// Locate a cached C/C++ object and its persisted diagnostics locally or via
/// the optional remote bucket.
async fn locate_or_pull_cc_object(
    config: &crate::config::StowConfig,
    cache_key: &str,
) -> stow_types::error::Result<Option<crate::cc::CachedCcObject>> {
    match crate::cc::locate_cached_object(config, cache_key).await {
        Ok(Some(object)) => Ok(Some(object)),
        Ok(None) => match Box::pin(crate::bucket_cache::pull_cc_object(config, cache_key)).await {
            Ok(found) => Ok(found),
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    cache_key = %cache_key,
                    "remote bucket C/C++ cache pull failed; falling back to local compile"
                );
                Ok(None)
            }
        },
        Err(error) => Err(error),
    }
}

/// Plan a C/C++ compile in the daemon: reuse a cached compiler fingerprint and
/// try a direct-mode header manifest lookup before asking the wrapper to run
/// `cc -E` (or `cc --version`).
async fn answer_cc_plan<H: Handler>(
    handler: &Arc<H>,
    flight: &mut Option<Flight<H::Pending>>,
    plan: CcPlanRequest,
) -> Reply<H::Pending> {
    if flight.is_some() {
        return Reply::failed("a C/C++ plan arrived on a connection whose compile is unreported");
    }
    let Some(config) = handler.cc_config() else {
        return Reply::answer(Answer::CcPassthrough);
    };
    if !config.cache.uses_cc_cache() {
        return Reply::answer(Answer::CcPassthrough);
    }
    let (compiler, compiler_env, ambient_env, path_env, args, cwd, out_dir) = match (
        plan.compiler(),
        plan.compiler_env(),
        plan.env(),
        plan.path_env(),
        plan.args(),
        plan.cwd(),
        plan.out_dir(),
    ) {
        (Ok(c), Ok(ce), Ok(ae), Ok(pe), Ok(a), Ok(cwd), Ok(od)) => (c, ce, ae, pe, a, cwd, od),
        (Err(e), _, _, _, _, _, _)
        | (_, Err(e), _, _, _, _, _)
        | (_, _, Err(e), _, _, _, _)
        | (_, _, _, Err(e), _, _, _)
        | (_, _, _, _, Err(e), _, _)
        | (_, _, _, _, _, Err(e), _)
        | (_, _, _, _, _, _, Err(e)) => return Reply::failed(e),
    };

    let config_owned = config.clone();
    let cc_cache = handler.cc_cache().cloned().unwrap_or_default();
    let decision = smol::unblock(move || {
        crate::cc::plan_cc_in_daemon_blocking(
            &config_owned,
            &cc_cache,
            &compiler,
            compiler_env,
            ambient_env,
            path_env.as_deref(),
            &args,
            cwd,
            out_dir,
        )
    })
    .await;

    match decision {
        crate::cc::DaemonCcPlan::Passthrough => Reply::answer(Answer::CcPassthrough),
        crate::cc::DaemonCcPlan::DirectCandidate {
            matched,
            flight: cc_flight,
        } => match locate_or_pull_cc_object(config, &matched.cache_key).await {
            Ok(Some(cached)) => {
                let Some(cc_flight) = cc_flight.recheck_invocation().await else {
                    return Reply::failed(
                        "C/C++ compiler or arguments changed during direct lookup",
                    );
                };
                let output_path = super::os_bytes::encode(cc_flight.parsed.output_path.as_os_str());
                let depfile = matched
                    .depfile
                    .map(|(path, contents)| CcDepfileWrite::new(&path, contents));
                Reply {
                    answer: Answer::CcDirectHit {
                        object: super::os_bytes::encode(cached.object_path.as_os_str()),
                        output_path,
                        depfile,
                        diagnostics: cached.diagnostics,
                    },
                    work: Some(ReportWork {
                        completion: None,
                        kind: ReportKind::Cc(crate::cc::CcRecord::Hit {
                            cache_key: matched.cache_key,
                            direct: true,
                            direct_manifest: None,
                        }),
                    }),
                }
            }
            Ok(None) => {
                // Object was evicted while the manifest remained: fall back to
                // `cc -E`, still reusing the cached compiler fingerprint.
                let compiler_fingerprint = cc_flight.compiler_fingerprint.clone();
                *flight = Some(Flight(FlightKind::CcPreprocess(cc_flight)));
                Reply::answer(Answer::CcPreprocess {
                    compiler_fingerprint,
                })
            }
            Err(error) => Reply::failed(format!("C/C++ direct cache lookup failed: {error}")),
        },
        crate::cc::DaemonCcPlan::NeedPreprocess { flight: cc_flight } => {
            let compiler_fingerprint = cc_flight.compiler_fingerprint.clone();
            *flight = Some(Flight(FlightKind::CcPreprocess(cc_flight)));
            Reply::answer(Answer::CcPreprocess {
                compiler_fingerprint,
            })
        }
    }
}

/// Finish the lookup half of a C/C++ compile after the wrapper ran `cc -E`
/// (and `cc --version` if needed). Caches any newly learned compiler
/// fingerprint and schedules direct-manifest recording on hit or after compile.
async fn answer_cc_preprocessed<H: Handler>(
    handler: &Arc<H>,
    flight: &mut Option<Flight<H::Pending>>,
    mut prep: CcPreprocessedRequest,
) -> Reply<H::Pending> {
    let Some(config) = handler.cc_config() else {
        return Reply::failed("the build has no config for the C/C++ cache");
    };
    if !config.cache.uses_cc_cache() {
        return Reply::failed("the C/C++ cache layer is off for this build");
    }
    if !crate::cc::is_cache_key(&prep.cache_key) {
        return Reply::failed("malformed C/C++ cache key");
    }
    let Some(Flight(FlightKind::CcPreprocess(cc_flight))) = flight.take() else {
        return Reply::failed("the connection has no C/C++ plan awaiting preprocessing");
    };
    if prep.start_of_compilation_ns.is_none() || prep.source_sha256.is_none() {
        return Reply::failed("C/C++ preprocessing omitted its source snapshot");
    }
    let mut included_paths = match prep.included_paths() {
        Ok(paths) => paths,
        Err(error) => return Reply::failed(error),
    };
    cc_flight.bind_codegen_inputs(&mut prep.cache_key);
    included_paths.extend(cc_flight.codegen_paths());
    if prep.learned_fingerprint.is_some() == cc_flight.compiler_fingerprint.is_some() {
        return Reply::failed("compiler probe does not match the C/C++ plan");
    }
    let lookup = locate_or_pull_cc_object(config, &prep.cache_key).await;
    let Some(mut cc_flight) = cc_flight.recheck_invocation().await else {
        return Reply::failed("C/C++ compiler or arguments changed during preprocessing");
    };
    if let Some(learned) = prep.learned_fingerprint {
        if let Some(cc_cache) = handler.cc_cache() {
            cc_cache.insert_fingerprint(cc_flight.driver.key.clone(), learned.clone());
        }
        cc_flight.compiler_fingerprint = Some(learned);
    }
    cc_flight.start_of_compilation_ns = prep.start_of_compilation_ns;
    cc_flight.source_sha256 = prep.source_sha256;
    cc_flight.included_paths.clone_from(&included_paths);
    cc_flight.bucket_portable = prep.bucket_portable;

    let pending_manifest = if cc_flight.parsed.direct_eligible
        && let Some(ref compiler_fingerprint) = cc_flight.compiler_fingerprint
        && let Some(direct) = prep.direct
        && let Some(start_of_compilation_ns) = prep.start_of_compilation_ns
    {
        Some(Box::new(crate::cc::PendingDirectManifest {
            cache_key: prep.cache_key.clone(),
            compiler_fingerprint: compiler_fingerprint.clone(),
            compiler_env: cc_flight.driver.env.clone(),
            ambient_env: cc_flight.ambient_env.clone(),
            parsed: cc_flight.parsed.clone(),
            cwd: cc_flight.cwd.clone(),
            out_dir: cc_flight.out_dir.clone(),
            out_dir_prefixes: cc_flight.out_dir_prefixes.clone(),
            included_paths,
            embeds_out_dir: direct.embeds_out_dir,
            depfile_bytes: direct.depfile_bytes,
            start_of_compilation_ns,
        }))
    } else {
        None
    };

    match lookup {
        Ok(Some(cached)) => Reply {
            answer: Answer::CcHit {
                object: super::os_bytes::encode(cached.object_path.as_os_str()),
                diagnostics: cached.diagnostics,
            },
            work: Some(ReportWork {
                completion: None,
                kind: ReportKind::Cc(crate::cc::CcRecord::Hit {
                    cache_key: prep.cache_key,
                    direct: false,
                    direct_manifest: pending_manifest,
                }),
            }),
        },
        Ok(None) => {
            cc_flight.pending_manifest = pending_manifest.map(|boxed| *boxed);
            *flight = Some(Flight(FlightKind::CcMiss {
                plan: cc_flight,
                cache_key: prep.cache_key,
            }));
            Reply::answer(Answer::CcMiss)
        }
        Err(error) => Reply::failed(format!("C/C++ cache lookup failed: {error}")),
    }
}

/// Look the object up in the build's C/C++ cache. A hit is answered at
/// once — the wrapper clones the object while the LRU stamp and the hit
/// statistic are written after the answer, like a rustc report's
/// bookkeeping (stow#1431).
async fn answer_cc_lookup<H: Handler>(handler: &Arc<H>, lookup: CcLookup) -> Reply<H::Pending> {
    let Some(config) = handler.cc_config() else {
        return Reply::failed("the build has no config for the C/C++ cache");
    };
    if !config.cache.uses_cc_cache() {
        return Reply::failed("the C/C++ cache layer is off for this build");
    }
    if !crate::cc::is_cache_key(&lookup.cache_key) {
        return Reply::failed("malformed C/C++ cache key");
    }
    match locate_or_pull_cc_object(config, &lookup.cache_key).await {
        Ok(Some(cached)) => Reply {
            answer: Answer::CcHit {
                object: super::os_bytes::encode(cached.object_path.as_os_str()),
                diagnostics: cached.diagnostics,
            },
            work: Some(ReportWork {
                completion: None,
                kind: ReportKind::Cc(crate::cc::CcRecord::Hit {
                    cache_key: lookup.cache_key,
                    direct: false,
                    direct_manifest: None,
                }),
            }),
        },
        Ok(None) => Reply::answer(Answer::CcMiss),
        Err(error) => Reply::failed(format!("C/C++ cache lookup failed: {error}")),
    }
}

/// Accept the report of a C compile a miss sent the wrapper to run. The
/// object is snapshotted into the cache directory before the receipt —
/// the wrapper's output file may be rewritten as soon as the compiler's
/// caller moves on — and the publish, the LRU row, the eviction pass and
/// the statistic follow it.
async fn answer_cc_compiled<H: Handler>(
    handler: &Arc<H>,
    flight: &mut Option<Flight<H::Pending>>,
    mut report: CcCompiled,
) -> Reply<H::Pending> {
    let Some(Flight(FlightKind::CcMiss {
        mut plan,
        cache_key,
    })) = flight.take()
    else {
        return Reply::failed("the connection has no C/C++ miss awaiting a report");
    };
    let Some(config) = handler.cc_config() else {
        return Reply::failed("the build has no config for the C/C++ cache");
    };
    if !crate::cc::is_cache_key(&report.cache_key) {
        return Reply::failed("malformed C/C++ cache key");
    }
    plan.bind_codegen_inputs(&mut report.cache_key);
    if report.cache_key != cache_key {
        return Reply::failed("reported C/C++ key does not match the cache miss");
    }
    let output_path = match report.output_path() {
        Ok(path) => path,
        Err(error) => return Reply::failed(error),
    };
    if !plan.matches_output(&output_path) {
        return Reply::failed("reported C/C++ output does not match the planned output");
    }
    let record = if report.success {
        if report.diagnostics_truncated {
            tracing::warn!(
                cache_key = %report.cache_key,
                output_path = %output_path.display(),
                "C/C++ compiler diagnostics exceeded capture limit; skipping cache store"
            );
            return Reply::answer(Answer::Received);
        }
        let direct_manifest = plan.pending_manifest.take().map(Box::new);
        let bucket_portable = plan.bucket_portable;
        if !smol::unblock(move || crate::cc::inputs_stable_after_compile(&plan)).await {
            tracing::warn!(
                cache_key = %report.cache_key,
                output_path = %output_path.display(),
                "C/C++ compiler or inputs changed during compilation; skipping cache store"
            );
            return Reply::answer(Answer::Received);
        }
        // The path is the wrapper's word and this process is not
        // sandboxed: the file is opened and checked as one descriptor,
        // and staged from it, so a refused path is never read.
        let Some(roots) = handler.output_roots().cloned() else {
            return refuse_cc_output(&output_path, "the build's target directory is unknown");
        };
        let opened = {
            let output_path = output_path.clone();
            smol::unblock(move || crate::cc::open_reported_output(&output_path, &roots)).await
        };
        let source = match opened {
            Ok(source) => source,
            Err(message) => return refuse_cc_output(&output_path, &message),
        };
        let cache_path = crate::cc::cached_object_path(config, &report.cache_key);
        let staged = match crate::cc::stage_opened_object(
            &cache_path,
            source,
            &output_path,
            report.diagnostics,
        )
        .await
        {
            Ok(staged) => Some(staged),
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    cache_key = %report.cache_key,
                    output_path = %output_path.display(),
                    "failed to stage C/C++ compilation for the local stow cache"
                );
                None
            }
        };
        crate::cc::CcRecord::Compiled {
            cache_key: report.cache_key,
            staged,
            direct_manifest,
            bucket_portable,
        }
    } else {
        crate::cc::CcRecord::Failed {
            cache_key: report.cache_key,
        }
    };
    Reply {
        answer: Answer::Received,
        work: Some(ReportWork {
            completion: None,
            kind: ReportKind::Cc(record),
        }),
    }
}

/// Refuse a reported C/C++ output: logged, answered `Failed`, nothing
/// staged. `message` already names the path unless the refusal is about
/// the build, so the path is named here too.
fn refuse_cc_output<P>(output_path: &std::path::Path, message: &str) -> Reply<P> {
    tracing::warn!(output_path = %output_path.display(), reason = %message, "refused a reported C/C++ output");
    Reply::failed(format!(
        "refused the C/C++ output {}: {message}",
        output_path.display()
    ))
}

async fn answer_plan<H: Handler>(
    handler: &Arc<H>,
    in_flight: &InFlightUnits,
    flight: &mut Option<Flight<H::Pending>>,
    plan: Plan,
) -> Answer {
    // A wrapper plans once and reports once per connection: a second plan
    // while the first compile is unreported is a wiring defect, refused
    // rather than left to overwrite the flight the report belongs to.
    if flight.is_some() {
        return Answer::Failed {
            message: "a plan arrived on a connection whose compile is unreported".to_owned(),
        };
    }
    let (executable, args) = match (plan.executable(), plan.args()) {
        (Ok(executable), Ok(args)) => (executable, args),
        (Err(error), _) | (_, Err(error)) => {
            return Answer::Failed { message: error };
        }
    };
    // The search paths of served closures are part of the request: without
    // them rustc cannot load what a served dependency needs (stow#1711).
    let args = match handler.output_roots().cloned() {
        Some(roots) => {
            let searched = smol::unblock(move || {
                let extra = crate::inject::closure_search_args(&args, roots.dirs());
                (args, extra)
            })
            .await;
            match searched {
                (mut args, Ok(extra)) => {
                    args.extend(extra);
                    args
                }
                (_, Err(error)) => {
                    return Answer::Failed {
                        message: format!("find the search paths of served closures: {error}"),
                    };
                }
            }
        }
        None => args,
    };
    // A refused request compiles as cargo asked, with nothing the build
    // adds to the arguments.
    let original = args.len();
    let as_requested = CompileCommand::new(&executable, &args);
    let args = match handler.plan_args(args, &plan.env) {
        Ok(args) => args,
        Err(message) => return Answer::Failed { message },
    };
    let mut invocation = match VerifiedInvocation::verify_plan(
        handler.toolchain(),
        handler.output_roots(),
        executable.clone(),
        original,
        args,
        &plan.env,
    )
    .await
    {
        Ok(invocation) => invocation,
        Err(refusal) => {
            return match settle_refusal(handler, refusal, "plan request") {
                Settled::Fail(message) => Answer::Failed { message },
                // The wrapper compiles and reports back: the report finds
                // a pending that does no bookkeeping, and no unit is
                // registered for a compile nothing recorded.
                Settled::CompileUncached => {
                    *flight = Some(Flight(FlightKind::Rustc {
                        pending: H::Pending::default(),
                        completion: None,
                    }));
                    Answer::Compile(as_requested)
                }
            };
        }
    };
    // The build's host names the unit's recordable outputs; an
    // invocation the parser cannot model (or a custom workspace wrapper,
    // which bypasses caching completely) records nothing (stow#618).
    let cwd = plan.env.cwd().ok().flatten();
    let recordable_paths = if matches!(
        invocation.driver(),
        InvocationDriver::CustomWorkspaceWrapper(_)
    ) {
        None
    } else {
        let host = handler.toolchain().host_target();
        let parsed =
            crate::classify_invocation(invocation.rustc_args(), cwd.as_deref(), &plan.env).ok();
        if parsed.as_ref().is_none_or(|parsed| {
            crate::inject::debug_files::linux_unpacked(parsed, host)
                && !crate::inject::debug_files::projectable(parsed, host)
        }) {
            invocation.keep_local_paths();
        }
        parsed.and_then(|parsed| recordable_output_paths(&parsed, host))
    };
    let command = CompileCommand::new(&executable, invocation.args());
    match handler.plan(invocation, plan.env).await {
        Decision::Served(output) => Answer::Served(output),
        Decision::Compile(pending) => settle_compile_decision(
            handler,
            in_flight,
            flight,
            pending,
            command,
            recordable_paths,
        ),
        Decision::NeedDepInfoProbe(probe) => {
            settle_probe_decision(flight, *probe, command, recordable_paths)
        }
    }
}

fn settle_probe_decision<P>(
    flight: &mut Option<Flight<P>>,
    probe: DepInfoProbeDecision,
    command: CompileCommand,
    recordable_paths: Option<Vec<String>>,
) -> Answer {
    // Forward the actual verified command for expansion, including remaps,
    // workspace driver and closure search paths. Changing an emit kind or
    // codegen option would change the crate hash we compare after compilation.
    let (executable, args) = if probe.expansion.is_some() {
        (command.executable.clone(), command.args.clone())
    } else {
        (
            super::os_bytes::encode(probe.executable.as_os_str()),
            probe
                .args
                .iter()
                .map(|arg| super::os_bytes::encode(arg))
                .collect(),
        )
    };
    let expects_expansion = probe.expansion.is_some();
    let answer = Answer::DepInfoProbe {
        executable,
        args,
        expansion: probe.expansion,
        temp_dir: super::os_bytes::encode(probe.temp_dir.as_os_str()),
    };
    *flight = Some(Flight(FlightKind::RustcProbe(Box::new(
        PendingRustcProbe {
            expects_expansion,
            invocation: probe.invocation,
            env: probe.env,
            command,
            recordable_paths,
        },
    ))));
    answer
}

fn settle_compile_decision<H: Handler>(
    handler: &Arc<H>,
    in_flight: &InFlightUnits,
    flight: &mut Option<Flight<H::Pending>>,
    pending: H::Pending,
    mut command: CompileCommand,
    recordable_paths: Option<Vec<String>>,
) -> Answer {
    command.capture_diagnostics = handler.captures_diagnostics(&pending);
    // The wrapper was told to compile: the unit is in flight
    // until the `Compiled` report's bookkeeping — or this
    // connection's end — completes it (stow#618).
    *flight = Some(Flight(FlightKind::Rustc {
        pending,
        completion: recordable_paths.map(|paths| in_flight.register(paths)),
    }));
    Answer::Compile(command)
}

/// Complete a rustc plan after the wrapper ran the sandboxed
/// `rustc --emit=dep-info` probe requested by [`Answer::DepInfoProbe`]
/// (`stow#1927`).
async fn answer_dep_info_probed<H: Handler>(
    handler: &Arc<H>,
    in_flight: &InFlightUnits,
    flight: &mut Option<Flight<H::Pending>>,
    probed: DepInfoProbed,
) -> Answer {
    let Some(Flight(FlightKind::RustcProbe(pending))) = flight.take() else {
        return Answer::Failed {
            message: "the connection has no rustc plan awaiting a dep-info probe".to_owned(),
        };
    };
    let PendingRustcProbe {
        expects_expansion,
        mut invocation,
        env,
        command,
        recordable_paths,
    } = *pending;
    let probed = probed.checked(expects_expansion);
    let supplied = probed.error.is_none() && probed.expansion_sha256.is_some();
    let decision = if expects_expansion {
        let (writer, ready) = CompilerWriter::channel();
        invocation.lookup.tally.writer = Some(writer);
        let session = Arc::clone(handler);
        let mut lookup = JoinSet::new();
        lookup.spawn(
            async move {
                session
                    .plan_after_dep_info_probe(invocation, env, probed)
                    .await
            }
            .in_current_span(),
        );
        let result = tokio::select! {
            result = lookup.join_next() => result,
            request = ready => match request {
                Ok(release) => {
                    *flight = Some(Flight(FlightKind::Restoring(Box::new(PendingRestore {
                        lookup, release, command, recordable_paths,
                    }))));
                    return Answer::StopCompiler;
                }
                Err(_) => lookup.join_next().await,
            },
        };
        match completed_lookup(result) {
            Ok(Decision::Served(_)) => {
                return Answer::Failed {
                    message: "restore did not acquire the compiler's outputs".to_owned(),
                };
            }
            Ok(decision) => decision,
            Err(message) => return Answer::Failed { message },
        }
    } else {
        handler
            .plan_after_dep_info_probe(invocation, env, probed)
            .await
    };
    let answer = finish_probe(
        handler,
        in_flight,
        flight,
        command,
        recordable_paths,
        decision,
    );
    match answer {
        Answer::Compile(command) if expects_expansion => Answer::ContinueCompiler {
            verify_expansion: supplied && command.capture_diagnostics,
        },
        other => other,
    }
}

fn completed_lookup<P>(
    result: Option<Result<Decision<P>, tokio::task::JoinError>>,
) -> Result<Decision<P>, String> {
    result
        .expect("one lookup per expansion")
        .map_err(|error| format!("expansion lookup did not complete: {error}"))
}

async fn answer_compiler_stopped<H: Handler>(
    handler: &Arc<H>,
    in_flight: &InFlightUnits,
    flight: &mut Option<Flight<H::Pending>>,
) -> Answer {
    let Some(Flight(FlightKind::Restoring(restore))) = flight.take() else {
        return Answer::Failed {
            message: "no restore awaits a stopped compiler".to_owned(),
        };
    };
    let PendingRestore {
        mut lookup,
        release,
        command,
        recordable_paths,
    } = *restore;
    if release.send(()).is_err() {
        return Answer::Failed {
            message: "the compiler's pending restore ended".to_owned(),
        };
    }
    match completed_lookup(lookup.join_next().await) {
        Ok(decision) => finish_probe(
            handler,
            in_flight,
            flight,
            command,
            recordable_paths,
            decision,
        ),
        Err(message) => Answer::Failed { message },
    }
}

fn finish_probe<H: Handler>(
    handler: &Arc<H>,
    in_flight: &InFlightUnits,
    flight: &mut Option<Flight<H::Pending>>,
    command: CompileCommand,
    recordable_paths: Option<Vec<String>>,
    decision: Decision<H::Pending>,
) -> Answer {
    match decision {
        Decision::Served(output) => Answer::Served(output),
        Decision::Compile(pending) => settle_compile_decision(
            handler,
            in_flight,
            flight,
            pending,
            command,
            recordable_paths,
        ),
        Decision::NeedDepInfoProbe(_) => Answer::Failed {
            message: "the session requested a second dep-info probe for the same invocation"
                .to_owned(),
        },
    }
}

/// What a refused request earns, decided in one place by the handler's
/// [`RefusalPolicy`].
enum Settled {
    /// Answer the request with this failure.
    Fail(String),
    /// Take no cache action: compile uncached, or drop a one-way frame.
    CompileUncached,
}

/// The one place a refusal is acted on: logged once at `warn` naming the
/// field and reason, then either recorded for the build to fail on or
/// left with no effect at all, per the handler's policy.
fn settle_refusal<H: Handler>(handler: &Arc<H>, refusal: Refusal, request: &str) -> Settled {
    let message = refusal.to_string();
    tracing::warn!(reason = %message, "refused a {request}");
    match handler.refusal_policy() {
        RefusalPolicy::FailBuild => {
            handler.refused(refusal);
            Settled::Fail(message)
        }
        RefusalPolicy::CompileUncached => Settled::CompileUncached,
    }
}

async fn answer_build_script_plan<H: Handler>(
    handler: &Arc<H>,
    has_flight: bool,
    plan: BuildScriptPlanRequest,
) -> Reply<H::Pending> {
    if has_flight {
        return Reply::failed(
            "a build-script plan arrived on a connection whose invocation is unreported",
        );
    }
    let (Some(config), Some(bs_cache), Some(registry_sources), Some(output_roots)) = (
        handler.cc_config(),
        handler.build_script_cache(),
        handler.registry_sources(),
        handler.output_roots(),
    ) else {
        return Reply::answer(Answer::BuildScriptPassthrough);
    };
    if !config.cache.local_crates_io {
        return Reply::answer(Answer::BuildScriptPassthrough);
    }
    let (real_executable, args, env, cwd) =
        match (plan.real_executable(), plan.args(), plan.env(), plan.cwd()) {
            (Ok(exe), Ok(args), Ok(env), Ok(cwd)) => (exe, args, env, cwd),
            (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
                return Reply::failed(e);
            }
        };

    let config_owned = config.clone();
    let cc_cache = handler.cc_cache().cloned().unwrap_or_default();
    let toolchain = Arc::clone(handler.toolchain());
    let registry_sources = registry_sources.clone();
    let output_roots = output_roots.clone();
    let decision = crate::build_script_cache::handle_build_script_plan(
        config_owned,
        bs_cache.clone(),
        cc_cache,
        toolchain,
        registry_sources,
        output_roots,
        real_executable,
        args,
        env,
        cwd,
    )
    .await;

    match decision {
        Err(error) => Reply::failed(error.to_string()),
        Ok(crate::build_script_cache::BuildScriptPlanDecision::Hit { stdout, stderr }) => {
            Reply::answer(Answer::BuildScriptHit { stdout, stderr })
        }
        Ok(crate::build_script_cache::BuildScriptPlanDecision::Passthrough) => {
            Reply::answer(Answer::BuildScriptPassthrough)
        }
    }
}

/// Accept the report of the compile the connection was told to run: fire
/// the unit's `exited` latch and answer with a receipt, carrying the
/// bookkeeping for the transport to run after it (stow#1431). A report
/// the session cannot use is refused — the wrapper is listening for the
/// receipt.
async fn accept_report<H: Handler>(
    handler: &Arc<H>,
    flight: &mut Option<Flight<H::Pending>>,
    report: &Compiled,
) -> Reply<H::Pending> {
    let Some(Flight(FlightKind::Rustc {
        mut pending,
        completion,
    })) = flight.take()
    else {
        return Reply::failed("the connection has no compile awaiting a report");
    };
    if let Err(error) = handler.before_compile_receipt(&mut pending, report).await {
        return Reply::failed(error);
    }
    if let Some(completion) = &completion {
        completion.rustc_exited();
    }
    Reply {
        answer: Answer::Received,
        work: Some(ReportWork {
            completion,
            kind: ReportKind::Compiled {
                pending,
                success: report.success,
                compile_time: Duration::from_millis(report.compile_millis),
                diagnostics: report.diagnostics.clone(),
                diagnostics_truncated: report.diagnostics_truncated,
            },
        }),
    }
}

#[cfg(test)]
mod restore_tests {
    use super::CompilerWriter;

    #[tokio::test]
    async fn a_restore_requires_the_wrappers_acknowledgment() {
        for stopped in [true, false] {
            let (mut writer, mut ready) = CompilerWriter::channel();
            {
                let mut acquiring = std::pin::pin!(writer.acquire());
                assert!(futures_util::poll!(&mut acquiring).is_pending());
                let release = ready.try_recv().unwrap();
                assert!(futures_util::poll!(&mut acquiring).is_pending());
                if stopped {
                    release.send(()).unwrap();
                } else {
                    drop(release);
                }
                assert_eq!(acquiring.await, stopped.then_some(()));
            }
            // A later candidate cannot turn a disconnect into permission.
            assert!(writer.acquire().await.is_none());
        }
    }

    #[tokio::test]
    async fn an_abandoned_lookup_never_acquires_the_output_paths() {
        let (mut writer, ready) = CompilerWriter::channel();
        drop(ready);
        assert!(writer.acquire().await.is_none());
        let (writer, mut ready) = CompilerWriter::channel();
        drop(writer);
        assert_eq!(
            ready.try_recv().unwrap_err(),
            tokio::sync::oneshot::error::TryRecvError::Closed
        );
    }
}
