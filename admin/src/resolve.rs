//! In-process resolves for the preheat lanes (#427) — the published
//! `cargo` crate (`stow-resolver`) drives each resolve where the edge
//! used to, so the lanes no longer call `/api/v1/admin/resolve/*`.
//!
//! ## Concurrency
//!
//! cargo's `GlobalContext` is not `Sync`, so a lane fans its resolves
//! out on worker threads sized by [`default_resolve_concurrency`] (the
//! host's `std::thread::available_parallelism`, overridable via
//! `STOW_RESOLVE_CONCURRENCY`); each `resolve` call builds its own
//! context on the calling thread. Every worker owns a `Resolver` on its
//! own `CARGO_HOME` shard under one root (`STOW_RESOLVE_CARGO_HOME`
//! when set, a per-process tempdir otherwise) and shares `<root>/git-cache`
//! for bare git mirrors (stow#884): a resolve holds cargo's
//! `CacheLockMode::DownloadExclusive` package-cache lock for its whole
//! selection phase, so workers on one shared home would serialize the
//! network-bound index work the pool exists to overlap. The cost is an
//! index/`.crate` body fetched up to once per worker instead of once
//! per lane — bounded by the worker count, and amortized to nothing
//! once the root survives across runs.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};

use stow_types::error::Context as _;
use stow_types::identity::{TargetTriple, WireRustcVersion};

/// Default worker count for resolve lanes: the host's available
/// parallelism (`std::thread::available_parallelism`), falling back to
/// `1` only if the OS cannot report it (stow#884).
/// `STOW_RESOLVE_CONCURRENCY` overrides this default.
#[must_use]
pub fn default_resolve_concurrency() -> usize {
    std::thread::available_parallelism().map_or(1, NonZeroUsize::get)
}

/// The env var naming the shared resolve root: every resolve
/// `CARGO_HOME` this process creates lives beneath it — `main` for the
/// pool's own resolver, `worker-N` per [`ResolvePool::run`] worker, and
/// `git-cache` for bare git mirrors shared across workers and runs.
/// Unset, the root is a per-process tempdir.
const RESOLVE_HOME_ENV: &str = "STOW_RESOLVE_CARGO_HOME";

/// The env var overriding [`default_resolve_concurrency`].
const RESOLVE_CONCURRENCY_ENV: &str = "STOW_RESOLVE_CONCURRENCY";

/// Where the pool's resolve `CARGO_HOME`s live: a caller-owned
/// directory (`STOW_RESOLVE_CARGO_HOME`), persistent across runs so
/// the sparse-index and `.crate` caches amortize over a wave — the
/// `resolve-request.yml` `--cargo-home` pattern grown to a lane — or a
/// per-process tempdir when the variable is unset.
enum ResolveRoot {
    /// `STOW_RESOLVE_CARGO_HOME`; the caller owns its lifecycle.
    Persistent(PathBuf),
    /// Per-process scratch — the default isolation.
    Temp(tempfile::TempDir),
}

impl ResolveRoot {
    fn path(&self) -> &Path {
        match self {
            Self::Persistent(path) => path,
            Self::Temp(dir) => dir.path(),
        }
    }
}

/// The resolver one lane run holds: the pool's own resolver plus the
/// facts each [`Self::run`] worker needs to build its own, and the
/// runtime handle workers drive the fetch half of a crates.io resolve
/// through — a pool thread carries no executor context of its own.
pub struct ResolvePool {
    /// The lane's own resolver on `<root>/main` — the single-shot
    /// `binary`/`plan`/`submit` resolves drive it through
    /// `resolver()`/`shared()`.
    resolver: Arc<stow_resolver::Resolver>,
    /// Initialized once per worker home, retained across batches in this lane.
    workers: Vec<stow_resolver::Resolver>,
    /// The pinned toolchain version a worker's resolver probes.
    rustc_version: WireRustcVersion,
    /// The executable a worker's resolver copies per family host as
    /// `rustc-shim-<host>`.
    shim_source: PathBuf,
    /// The root every resolve home this process creates lives under.
    root: ResolveRoot,
    runtime: tokio::runtime::Handle,
}

impl ResolvePool {
    /// Build the session pinned to `rustc_version`'s rustup toolchain —
    /// `rustup which --toolchain` for its real rustc and `-vV` to prove
    /// the release — then write the per-runner-family rustc shims.
    ///
    /// # Errors
    /// `rustc_version` is not an installed toolchain, or probing failed.
    pub(crate) fn new(rustc_version: &WireRustcVersion) -> stow_types::error::Result<Self> {
        let shim = std::env::current_exe().wrap_err("current executable path")?;
        let root = match std::env::var_os(RESOLVE_HOME_ENV) {
            Some(root) => ResolveRoot::Persistent(PathBuf::from(root)),
            None => ResolveRoot::Temp(tempfile::tempdir().wrap_err("resolve root tempdir")?),
        };
        let git_cache = root.path().join("git-cache");
        let resolver = Self::resolver_at(
            &root.path().join("main"),
            &git_cache,
            rustc_version,
            shim.clone(),
        )?;
        Ok(Self {
            resolver: Arc::new(resolver),
            workers: Vec::new(),
            rustc_version: rustc_version.clone(),
            shim_source: shim,
            root,
            runtime: tokio::runtime::Handle::current(),
        })
    }

    /// A resolver whose `CARGO_HOME` is `home` and whose git mirror
    /// cache is `git_cache` — the one constructor both the pool's own
    /// resolver and every worker's go through.
    fn resolver_at(
        home: &Path,
        git_cache: &Path,
        rustc_version: &WireRustcVersion,
        shim_source: PathBuf,
    ) -> stow_types::error::Result<stow_resolver::Resolver> {
        stow_resolver::Resolver::with_cargo_home(home.to_path_buf(), rustc_version, shim_source)
            .map(|resolver| resolver.with_git_cache(git_cache.to_path_buf()))
            .wrap_err(format!("resolver session for rustc {rustc_version}"))
    }

    /// The runtime handle workers hand to [`resolve_crate`]'s fetch
    /// half — pool threads have no executor context of their own.
    pub(crate) const fn runtime(&self) -> &tokio::runtime::Handle {
        &self.runtime
    }

    /// The session's `Resolver`, for lanes that resolve on the calling
    /// thread (single-shot `binary`/`plan` runs need no pool).
    pub(crate) fn resolver(&self) -> &stow_resolver::Resolver {
        &self.resolver
    }

    /// A shared handle — workers clone it so every thread's resolves
    /// draw on the same `CARGO_HOME`.
    pub(crate) fn shared(&self) -> Arc<stow_resolver::Resolver> {
        self.resolver.clone()
    }

    /// Fan `items` across worker threads, each with its own resolver on
    /// `<root>/worker-N`. A resolve holds cargo's
    /// `CacheLockMode::DownloadExclusive` package-cache lock for its
    /// whole selection phase (`stow-resolver`'s `resolve_with_previous`),
    /// so workers sharing one `CARGO_HOME` would serialize exactly the
    /// phase the pool exists to overlap (stow#884) — separate homes are
    /// what make the workers parallel. Each result reaches `on_item` on
    /// the calling thread in completion order — the projects lane
    /// submits a repo's batch the moment its resolve returns, so a
    /// mid-lane failure costs only the repositories still queued. A
    /// per-item failure lands at its own index; it never stops the wave.
    ///
    /// # Errors
    /// `STOW_RESOLVE_CONCURRENCY` fails to parse, or a worker's resolver
    /// session fails to probe its toolchain — deterministic failures
    /// reported before any item runs rather than as N identical item
    /// failures.
    pub(crate) fn run<T, R, F, G>(
        &mut self,
        items: &[T],
        work: F,
        mut on_item: G,
    ) -> stow_types::error::Result<()>
    where
        T: Send + Sync,
        R: Send,
        F: Fn(&stow_resolver::Resolver, &tokio::runtime::Handle, &T) -> Result<R, String>
            + Send
            + Sync,
        G: FnMut(usize, &T, Result<R, String>),
    {
        if items.is_empty() {
            return Ok(());
        }
        let workers = resolve_concurrency()?.min(items.len());
        let git_cache = self.root.path().join("git-cache");
        let resolvers = worker_sessions(&mut self.workers, workers, |worker| {
            Self::resolver_at(
                &self.root.path().join(format!("worker-{worker}")),
                &git_cache,
                &self.rustc_version,
                self.shim_source.clone(),
            )
        })?;
        let next = AtomicUsize::new(0);
        let (tx, rx) = mpsc::channel::<Result<(usize, Result<R, String>), String>>();
        let mut cleanup_error = None;
        let work = &work;
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for resolver in resolvers {
                let tx = tx.clone();
                let next = &next;
                let runtime = &self.runtime;
                handles.push(scope.spawn(move || {
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        if index >= items.len() {
                            break;
                        }
                        // A panic is a bug, not an item failure:
                        // The explicit join preserves its original payload.
                        let result = work(resolver, runtime, &items[index]);
                        let message = resolver
                            .reclaim_sources()
                            .map(|()| (index, result))
                            .map_err(|error| {
                                format!("reclaim resolver sources after input {index}: {error:#}")
                            });
                        let failed = message.is_err();
                        if tx.send(message).is_err() || failed {
                            break;
                        }
                    }
                }));
            }
            drop(tx);
            // `rx` ends when every worker's sender dropped — that is the
            // whole run.
            for message in rx {
                match message {
                    Ok((index, result)) => on_item(index, &items[index], result),
                    Err(error) => {
                        cleanup_error = Some(error);
                        break;
                    }
                }
            }
            join_workers(handles);
        });
        if let Some(error) = cleanup_error {
            return Err(stow_types::stow_error!("{error}"));
        }
        Ok(())
    }
}

// Each scoped thread borrows one session exclusively. A smaller batch leaves
// surplus sessions idle, keeping their toolchain probes and shims for later.
fn worker_sessions<T, E>(
    sessions: &mut Vec<T>,
    count: usize,
    mut start: impl FnMut(usize) -> Result<T, E>,
) -> Result<&mut [T], E> {
    while sessions.len() < count {
        sessions.push(start(sessions.len())?);
    }
    Ok(&mut sessions[..count])
}

/// The worker bound: [`default_resolve_concurrency`], or
/// `STOW_RESOLVE_CONCURRENCY` when set (must be a positive whole number).
fn resolve_concurrency() -> stow_types::error::Result<usize> {
    match std::env::var(RESOLVE_CONCURRENCY_ENV) {
        Ok(raw) => resolve_concurrency_from(Some(&raw)),
        Err(std::env::VarError::NotPresent) => resolve_concurrency_from(None),
        Err(error) => Err(error).wrap_err(format!("read {RESOLVE_CONCURRENCY_ENV}")),
    }
}

/// Pure half of [`resolve_concurrency`], separated so unit tests verify
/// parsing and default sizing without mutating process environment.
fn resolve_concurrency_from(raw: Option<&str>) -> stow_types::error::Result<usize> {
    raw.map_or_else(
        || Ok(default_resolve_concurrency()),
        |raw| {
            raw.parse::<NonZeroUsize>()
                .map(NonZeroUsize::get)
                .wrap_err(format!(
                    "{RESOLVE_CONCURRENCY_ENV}={raw}: not a positive worker count"
                ))
        },
    )
}

/// The target list as plain strings — the resolver's wire shape.
pub fn target_strings(targets: &[TargetTriple]) -> Vec<String> {
    targets
        .iter()
        .map(|target| target.as_str().to_owned())
        .collect()
}

/// Resolve one published `.crate` into its task batch plus publish
/// flags — the edge's `resolve_crate` contract. The tarball's bundled
/// `Cargo.lock` is dropped like every other lane's — the resolve lands
/// on the latest semver-compatible versions.
/// Sync: callers run it on a pool worker, which carries no executor
/// context — `runtime` drives the tarball fetch half.
pub fn resolve_crate(
    resolver: &stow_resolver::Resolver,
    runtime: &tokio::runtime::Handle,
    crate_name: &str,
    version: &semver::Version,
    targets: &[TargetTriple],
    rustc_version: &WireRustcVersion,
    downloads: u64,
) -> Result<stow_resolver::SourceResolve, String> {
    let targets = target_strings(targets);
    let rustc_version = rustc_version.clone();
    let crate_name = crate_name.to_owned();
    let version = version.clone();
    runtime
        .block_on(resolver.resolve_crate(
            &crate_name,
            &version,
            &targets,
            &rustc_version,
            downloads,
        ))
        .map_err(|error| format!("resolve {crate_name} {version}: {error:#}"))
}

/// Join every worker before propagating the first original panic.
fn join_workers(handles: Vec<std::thread::ScopedJoinHandle<'_, ()>>) {
    let mut failure = None;
    for handle in handles {
        if let Err(payload) = handle.join()
            && failure.is_none()
        {
            failure = Some(payload);
        }
    }
    if let Some(payload) = failure {
        std::panic::resume_unwind(payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_batches_only_start_missing_workers() {
        let mut sessions = Vec::new();
        let mut started = Vec::new();
        for count in [0, 1, 3, 2, 0, 3] {
            let active = worker_sessions(&mut sessions, count, |i| {
                started.push(i);
                Ok::<_, ()>(i)
            })
            .unwrap();
            assert!(active.iter().copied().eq(0..count));
        }
        assert_eq!(started, [0, 1, 2]);
        assert_eq!(worker_sessions(&mut sessions, 4, Err), Err(3));
        assert_eq!(sessions, [0, 1, 2]);
    }

    #[test]
    fn default_concurrency_uses_available_parallelism() {
        let expected = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        assert_eq!(default_resolve_concurrency(), expected);
        assert_eq!(resolve_concurrency_from(None).unwrap(), expected);
    }

    #[test]
    fn concurrency_override_accepts_positive_and_rejects_zero_or_invalid() {
        assert_eq!(resolve_concurrency_from(Some("8")).unwrap(), 8);
        assert_eq!(resolve_concurrency_from(Some("1")).unwrap(), 1);
        assert!(resolve_concurrency_from(Some("0")).is_err());
        assert!(resolve_concurrency_from(Some("abc")).is_err());
        assert!(resolve_concurrency_from(Some("-2")).is_err());
    }

    #[test]
    fn worker_panic_payload_survives_scope() {
        let completed = std::sync::atomic::AtomicBool::new(false);
        let failure = std::panic::catch_unwind(|| {
            std::thread::scope(|scope| {
                let handles = vec![
                    scope.spawn(|| std::panic::panic_any(73_u32)),
                    scope.spawn(|| completed.store(true, std::sync::atomic::Ordering::Relaxed)),
                    scope.spawn(|| std::panic::panic_any(91_u32)),
                ];
                super::join_workers(handles);
            });
        })
        .expect_err("worker panic must remain fatal");
        assert_eq!(failure.downcast_ref::<u32>(), Some(&73));
        assert!(completed.load(std::sync::atomic::Ordering::Relaxed));
    }
}
