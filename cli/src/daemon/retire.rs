//! A daemon giving way to another stow.
//!
//! A [`Retirement`] begins when the daemon learns that another stow must
//! serve from here on: it then answers every request that would open a
//! session with [`Response::Retiring`] — acting on none of it, so the
//! client replays it — and keeps serving what is already under way. A
//! daemon is *busy* ([`Busy`]) while it holds a build's session, a
//! connection that has not been answered yet, or a probe; the drain ends
//! when it is idle or when the bound runs out, whichever is first. At the
//! bound the sessions of drivers are cut: their control connections are
//! refused naming the restart. A cargo's session is not cut; its owner
//! record survives the restart and the successor refuses the cargo's
//! wrappers from then on, naming the restart.
//!
//! On Unix the daemon then replaces its own image ([`exec_into`]): the pid,
//! the lock and the listening socket carry over, so the endpoint never
//! stops existing. On Windows it releases the pipe and the lock and exits,
//! and the Task Scheduler's task starts the successor.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::sync::watch;
use tokio::time::Instant;

use super::protocol::Response;

/// What a daemon has under way that an exit would cut.
#[derive(Debug, Clone, Copy)]
enum Work {
    /// A connection that has been accepted but whose first request has not
    /// been handled, or a probe's conversation.
    Request,
    /// A driver's session, held by its control connection.
    Driver,
    /// A cargo's session, from its opening until its end has concluded.
    Cargo,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Counts {
    requests: usize,
    drivers: usize,
    cargos: usize,
}

impl Counts {
    const fn slot(&mut self, work: Work) -> &mut usize {
        match work {
            Work::Request => &mut self.requests,
            Work::Driver => &mut self.drivers,
            Work::Cargo => &mut self.cargos,
        }
    }

    const fn idle(self) -> bool {
        self.requests == 0 && self.drivers == 0 && self.cargos == 0
    }

    /// Nothing that must finish after the drivers were cut is left.
    const fn settled(self) -> bool {
        self.requests == 0 && self.drivers == 0
    }
}

/// What the daemon holds that a restart would cut. Clones share the count.
#[derive(Debug, Clone)]
pub struct Busy(Arc<watch::Sender<Counts>>);

impl Default for Busy {
    fn default() -> Self {
        Self(Arc::new(watch::channel(Counts::default()).0))
    }
}

/// One unit of [`Busy`] work, released when dropped.
#[derive(Debug)]
pub struct Held {
    counts: Arc<watch::Sender<Counts>>,
    work: Work,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.counts
            .send_modify(|counts| *counts.slot(self.work) -= 1);
    }
}

impl Busy {
    fn hold(&self, work: Work) -> Held {
        self.0.send_modify(|counts| *counts.slot(work) += 1);
        Held {
            counts: Arc::clone(&self.0),
            work,
        }
    }

    /// A connection that has to be answered, or a probe.
    #[must_use]
    pub fn request(&self) -> Held {
        self.hold(Work::Request)
    }

    /// A driver's session.
    #[must_use]
    pub fn driver(&self) -> Held {
        self.hold(Work::Driver)
    }

    /// A cargo's session.
    #[must_use]
    pub fn cargo(&self) -> Held {
        self.hold(Work::Cargo)
    }

    async fn until(&self, done: fn(&Counts) -> bool) {
        let mut counts = self.0.subscribe();
        counts
            .wait_for(done)
            .await
            .expect("the sender lives as long as the busy handle");
    }

    /// Resolves when nothing is held.
    pub async fn idle(&self) {
        self.until(|counts| counts.idle()).await;
    }

    /// Resolves when no request and no driver's session is held: what must
    /// still finish once the drivers have been cut.
    pub(super) async fn settled(&self) {
        self.until(|counts| counts.settled()).await;
    }
}

/// What a retiring daemon does once its drain completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetirementTarget {
    /// Replace the daemon's image with `successor` (or exit on Windows so
    /// the Task Scheduler starts it).
    Successor(PathBuf),
    /// Checkpoint and close all state databases, release the endpoint and
    /// lock, and exit cleanly with no successor.
    Exit,
}

/// A retirement under way: onto what, and by when the drain ends.
#[derive(Debug, Clone)]
pub struct Pending {
    /// What happens once the drain completes.
    pub target: RetirementTarget,
    /// When the drain ends and the open builds are cut.
    pub deadline: Instant,
}

impl Pending {
    /// The time left before the drain ends.
    #[must_use]
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub(super) fn reply(&self) -> Response {
        Response::Retiring {
            stow_version: env!("CARGO_PKG_VERSION").to_owned(),
            until_millis: u64::try_from(self.remaining().as_millis()).unwrap_or(u64::MAX),
        }
    }
}

/// Whether, and onto what, this daemon is retiring. Clones share the state.
#[derive(Debug, Clone)]
pub struct Retirement {
    state: Arc<watch::Sender<Option<Pending>>>,
    /// How long a drain lasts.
    drain: Duration,
}

impl Retirement {
    /// A daemon that is not retiring, whose drains last `drain`.
    #[must_use]
    pub fn new(drain: Duration) -> Self {
        Self {
            state: Arc::new(watch::channel(None).0),
            drain,
        }
    }

    /// Begin retiring onto `successor`, unless a retirement is under way:
    /// the first one's target and deadline stand. Returns what stands.
    pub fn begin(&self, successor: PathBuf) -> Pending {
        self.begin_target(RetirementTarget::Successor(successor))
    }

    /// Begin draining to exit without starting a successor.
    pub fn stop(&self) -> Pending {
        self.begin_target(RetirementTarget::Exit)
    }

    fn begin_target(&self, target: RetirementTarget) -> Pending {
        let deadline = Instant::now() + self.drain;
        let mut began = false;
        self.state.send_if_modified(|state| {
            began = state.is_none();
            if began {
                *state = Some(Pending { target, deadline });
            }
            began
        });
        let pending = self.pending().expect("a retirement stands once begun");
        if began {
            match &pending.target {
                RetirementTarget::Successor(successor) => {
                    tracing::info!(
                        successor = %successor.display(),
                        drain_secs = self.drain.as_secs(),
                        "retiring: draining before the successor takes over"
                    );
                }
                RetirementTarget::Exit => {
                    tracing::info!(
                        drain_secs = self.drain.as_secs(),
                        "stopping: draining before exiting"
                    );
                }
            }
        }
        pending
    }

    /// The retirement under way, if any.
    #[must_use]
    pub fn pending(&self) -> Option<Pending> {
        self.state.borrow().clone()
    }

    /// The answer to a request that would open a session, when the daemon
    /// is retiring: nothing of the request was acted on.
    #[must_use]
    pub fn reply(&self) -> Option<Response> {
        self.state.borrow().as_ref().map(Pending::reply)
    }

    /// Resolves, with what stands, once a retirement has begun.
    pub async fn begun(&self) -> Pending {
        let mut state = self.state.subscribe();
        let pending = state
            .wait_for(Option::is_some)
            .await
            .expect("the sender lives as long as the retirement handle")
            .clone();
        pending.expect("waited for a retirement")
    }

    /// Resolves when a retirement's drain bound has run out.
    pub async fn cut(&self) {
        let pending = self.begun().await;
        tokio::time::sleep_until(pending.deadline).await;
    }

    /// Resolves, with what stands, when a retirement has begun and the
    /// daemon is done: nothing is left to wait for, or the drain bound ran
    /// out and the builds it cut have finished within `answer`.
    pub async fn drained(&self, busy: &Busy, answer: Duration) -> Pending {
        let pending = self.begun().await;
        tokio::select! {
            () = busy.idle() => tracing::info!("drained: no build is open"),
            () = tokio::time::sleep_until(pending.deadline) => {
                tracing::warn!("the drain bound ran out with builds open; cutting them");
                if tokio::time::timeout(answer, busy.settled()).await.is_err() {
                    tracing::warn!("a request or driver's session outlasted its cut");
                }
            }
        }
        pending
    }
}

/// Whether a client of stow `client` is newer than this daemon of stow
/// `own`, by semantic versioning.
///
/// # Errors
///
/// Either version is not a semantic version; the message names it.
pub fn is_newer(own: &str, client: &str) -> Result<bool, String> {
    let parse = |version: &str| {
        semver::Version::parse(version).map_err(|error| {
            format!("the stow version {version:?} is not a semantic version: {error}")
        })
    };
    Ok(parse(client)? > parse(own)?)
}

/// A file's identity: the file the path named and when it was last
/// written. Installing a new binary replaces the file (a different
/// identity) or rewrites it (a different time).
#[derive(Debug, PartialEq, Eq)]
struct ExecutableKey {
    file: same_file::Handle,
    modified: SystemTime,
}

impl ExecutableKey {
    fn of(path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            file: same_file::Handle::from_path(path)?,
            modified: std::fs::metadata(path)?.modified()?,
        })
    }
}

/// The executable this daemon started from, as it was when it started.
#[derive(Debug)]
pub struct Installed {
    path: PathBuf,
    key: ExecutableKey,
}

impl Installed {
    /// Record the executable of the running process.
    ///
    /// # Errors
    ///
    /// The process's executable cannot be found or read.
    pub fn of_current() -> std::io::Result<Self> {
        Self::of(std::env::current_exe()?)
    }

    /// Record the executable at `path`.
    ///
    /// # Errors
    ///
    /// The file cannot be read.
    pub fn of(path: PathBuf) -> std::io::Result<Self> {
        let key = ExecutableKey::of(&path)?;
        Ok(Self { path, key })
    }

    /// The path, when a different file is there now: stow was installed
    /// over the one this daemon runs. `None` when it is the same file, and
    /// while no file is there, as between the removal and the arrival of an
    /// installer's replacement.
    ///
    /// # Errors
    ///
    /// The path cannot be read for a reason other than being absent.
    pub fn replaced(&self) -> std::io::Result<Option<&Path>> {
        match ExecutableKey::of(&self.path) {
            Ok(now) if now == self.key => Ok(None),
            Ok(_) => Ok(Some(&self.path)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// Replace this process's image with `successor`'s, keeping the lock and
/// the listening socket: the successor adopts both as `--inherit-lock` and
/// `--inherit-listener`. Returns only when the exec failed.
///
/// A multi-threaded process replaces every thread, and nothing is dropped,
/// so the lock is never released.
#[cfg(unix)]
pub fn exec_into(
    successor: &Path,
    run_dir: &Path,
    lock: std::os::fd::RawFd,
    listener: std::os::fd::RawFd,
) -> std::io::Error {
    use std::os::unix::process::CommandExt as _;

    if let Err(error) = super::descriptors::clear_close_on_exec(&[lock, listener]) {
        return error;
    }
    std::process::Command::new(successor)
        .arg("daemon")
        .arg(crate::cli_args::RUN_DIR_FLAG)
        .arg(run_dir)
        .arg(crate::cli_args::INHERIT_LOCK_FLAG)
        .arg(lock.to_string())
        .arg(crate::cli_args::INHERIT_LISTENER_FLAG)
        .arg(listener.to_string())
        .exec()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{Busy, Installed, Retirement, is_newer};
    use crate::daemon::protocol::Response;

    const DRAIN: Duration = Duration::from_secs(10);

    #[test]
    fn a_client_is_newer_by_semantic_versioning() {
        assert_eq!(is_newer("0.17.0", "0.17.1"), Ok(true));
        assert_eq!(is_newer("0.17.0", "0.17.0"), Ok(false));
        assert_eq!(is_newer("0.17.1", "0.17.0"), Ok(false));
        assert_eq!(is_newer("0.9.0", "0.10.0"), Ok(true), "not a string order");
        assert_eq!(is_newer("1.0.0-rc.1", "1.0.0"), Ok(true));
        assert!(
            is_newer("0.17.0", "newest")
                .expect_err("not a version")
                .contains("newest")
        );
    }

    #[test]
    fn an_installed_executable_is_replaced_by_another_file_at_its_path() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("stow");
        std::fs::write(&path, b"one").expect("write");
        let installed = Installed::of(path.clone()).expect("record");
        assert_eq!(installed.replaced().expect("look"), None);

        // An installer that renames a new file over the old one.
        let next = dir.path().join("next");
        std::fs::write(&next, b"two").expect("write");
        std::fs::rename(&next, &path).expect("rename");
        assert_eq!(installed.replaced().expect("look"), Some(path.as_path()));
    }

    #[test]
    fn an_installed_executable_is_replaced_by_a_rewrite_in_place() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("stow");
        std::fs::write(&path, b"one").expect("write");
        let installed = Installed::of(path.clone()).expect("record");
        let written = std::fs::File::options()
            .write(true)
            .open(&path)
            .expect("open");
        written
            .set_modified(
                std::fs::metadata(&path)
                    .expect("stat")
                    .modified()
                    .expect("mtime")
                    + Duration::from_secs(5),
            )
            .expect("touch");
        assert_eq!(installed.replaced().expect("look"), Some(path.as_path()));
    }

    #[test]
    fn a_path_with_no_file_is_not_a_replacement() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("stow");
        std::fs::write(&path, b"one").expect("write");
        let installed = Installed::of(path.clone()).expect("record");
        std::fs::remove_file(&path).expect("remove");
        assert_eq!(
            installed
                .replaced()
                .expect("an absent file is no replacement"),
            None
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_daemon_that_is_not_retiring_answers_nothing_special() {
        let retirement = Retirement::new(DRAIN);
        assert!(retirement.pending().is_none() && retirement.reply().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_retirement_stands() {
        let retirement = Retirement::new(DRAIN);
        let first = retirement.begin(PathBuf::from("/first"));
        tokio::time::advance(Duration::from_secs(4)).await;
        let second = retirement.begin(PathBuf::from("/second"));
        assert_eq!(
            second.target,
            super::RetirementTarget::Successor(PathBuf::from("/first"))
        );
        assert_eq!(second.deadline, first.deadline);
        let Some(Response::Retiring { until_millis, .. }) = retirement.reply() else {
            panic!("a retiring daemon says so");
        };
        assert_eq!(until_millis, 6_000, "the time left, not the whole bound");
    }

    #[tokio::test(start_paused = true)]
    async fn the_drain_ends_when_the_last_build_ends() {
        let (retirement, busy) = (Retirement::new(DRAIN), Busy::default());
        let driver = busy.driver();
        let cargo = busy.cargo();
        retirement.begin(PathBuf::from("/next"));
        let drained = retirement.drained(&busy, Duration::from_secs(1));
        tokio::pin!(drained);
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(futures_util::poll!(&mut drained).is_pending());
        drop(driver);
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(
            futures_util::poll!(&mut drained).is_pending(),
            "a cargo's session is open"
        );
        drop(cargo);
        let started = tokio::time::Instant::now();
        let pending = drained.await;
        assert_eq!(
            pending.target,
            super::RetirementTarget::Successor(PathBuf::from("/next"))
        );
        assert_eq!(
            started,
            tokio::time::Instant::now(),
            "it ended with the build, not at the bound"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_drain_is_cut_at_the_bound_and_waits_for_the_drivers_it_cut() {
        let (retirement, busy) = (Retirement::new(DRAIN), Busy::default());
        let _cargo = busy.cargo();
        let driver = busy.driver();
        retirement.begin(PathBuf::from("/next"));
        let began = tokio::time::Instant::now();
        // What a driver's session does: it ends when the bound runs out.
        let cut = retirement.clone();
        let session = tokio::spawn(async move {
            cut.cut().await;
            drop(driver);
        });
        let pending = retirement.drained(&busy, Duration::from_secs(1)).await;
        session.await.expect("the driver's session");
        assert_eq!(tokio::time::Instant::now() - began, DRAIN);
        assert_eq!(
            pending.target,
            super::RetirementTarget::Successor(PathBuf::from("/next"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stuck_request_does_not_hold_the_restart_past_the_answer_bound() {
        let (retirement, busy) = (Retirement::new(DRAIN), Busy::default());
        let _stuck = busy.request();
        retirement.begin(PathBuf::from("/next"));
        let began = tokio::time::Instant::now();
        retirement.drained(&busy, Duration::from_secs(2)).await;
        assert_eq!(
            tokio::time::Instant::now() - began,
            DRAIN + Duration::from_secs(2)
        );
    }
}
