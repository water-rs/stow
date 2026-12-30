//! The one path every client takes to reach the daemon.
//!
//! Connect; when nothing listens, take `start.lock`, connect again, and
//! otherwise start the daemon, wait for its readiness notification within
//! the configured bound, and connect. A daemon that does not come up is an
//! error naming the daemon: there is no fallback.
//!
//! On Unix the path spawns the daemon detached and never asks a service
//! manager anything. On Windows, when the current user has an interactive
//! logon session, it asks the Task Scheduler to run the per-user task `stow
//! setup` registered (`scheduled_task`), so the daemon lives outside the job
//! object of the cargo whose wrapper called it. When the current user has no
//! interactive logon session (for example `Start-Process -Credential`,
//! OpenSSH, `WinRM`, or a CI service account), an `InteractiveToken` task
//! cannot launch, so the path spawns the daemon directly via [`detached`]
//! with `CREATE_BREAKAWAY_FROM_JOB` (falling back to the caller's job object
//! on `ERROR_ACCESS_DENIED`).
//!
//! The whole path is synchronous and std-only: no async runtime and no
//! configuration load, because the clients that call it run once per
//! compiled unit.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use stow_types::error::{Context, Result};

use super::STOW_DAEMON_DIR_ENV;
use super::detached::{self, Detached};
use super::notify::{Notification, ReadyListener};
use super::protocol::{self, ControlRequest, Hello, Response, Role};
use super::{RunDir, Settings};
use crate::file_lock::FileLock;

#[cfg(unix)]
pub type SyncStream = std::os::unix::net::UnixStream;
#[cfg(windows)]
pub type SyncStream = std::fs::File;

type Stream = SyncStream;

/// The first pause between connection attempts to a daemon that holds the
/// lock but is not listening yet. A daemon binds within milliseconds of
/// taking the lock, so the first retry is short.
const FIRST_RECONNECT_PAUSE: Duration = Duration::from_millis(5);
/// The longest pause between those attempts: the pause doubles up to here,
/// which keeps a slow starter from being polled hard.
const LONGEST_RECONNECT_PAUSE: Duration = Duration::from_millis(200);

/// What a daemon reports about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusReply {
    /// The daemon's stow version.
    pub stow_version: String,
    /// The newest protocol number the daemon speaks.
    pub protocol: u16,
    /// The oldest protocol number the daemon speaks.
    pub floor: u16,
}

/// Outcome of a quick, non-spawning daemon status probe (`stow status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonProbe {
    /// A running daemon answered a status request.
    Running(StatusReply),
    /// A running daemon is retiring onto a successor.
    Retiring {
        /// The retiring daemon's stow version.
        stow_version: String,
    },
    /// No daemon is listening at the runtime endpoint.
    NotRunning,
    /// Probing failed (e.g., timeout, permission issue, or older protocol).
    Unavailable(String),
}

/// Timeout for [`probe_if_running`]: a live daemon responds in milliseconds,
/// so half a second separates a healthy daemon from a wedged one without
/// stalling `stow status`.
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// Probe a running daemon without creating directories or starting one.
#[must_use]
pub fn probe_if_running(exe: &Path) -> DaemonProbe {
    let dir = match RunDir::locate() {
        Ok(dir) if dir.exists() => dir,
        Ok(_) => return DaemonProbe::NotRunning,
        Err(error) => return DaemonProbe::Unavailable(error.to_string()),
    };
    let endpoint = RunDir(dir).endpoint();
    let stream = match try_connect(&endpoint, PROBE_TIMEOUT) {
        Ok(Attempt::Connected(stream)) => stream,
        Ok(Attempt::Down) => return DaemonProbe::NotRunning,
        Err(error) => return DaemonProbe::Unavailable(error.to_string()),
    };
    #[cfg(unix)]
    let reply = exchange(&stream, exe);
    #[cfg(windows)]
    let reply = {
        let exe = exe.to_owned();
        with_deadline(PROBE_TIMEOUT, move || exchange(stream, &exe))
    };
    match reply {
        Ok(Reply::Status(status)) => DaemonProbe::Running(status),
        Ok(Reply::Retiring { stow_version, .. }) => DaemonProbe::Retiring { stow_version },
        Ok(Reply::TooOld { protocol, .. }) => {
            DaemonProbe::Unavailable(format!("older protocol {protocol}"))
        }
        Err(error) => DaemonProbe::Unavailable(error.to_string()),
    }
}

/// A connection to the daemon that has not yet said hello.
#[derive(Debug)]
pub struct Connection {
    stream: Stream,
    answer: Duration,
    /// The daemon's log, which an error names with the daemon's pid.
    log: PathBuf,
    /// The stow runtime executable the hello names.
    exe: PathBuf,
}

/// What a daemon answered to a request that would open a session.
#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Status(StatusReply),
    /// The daemon gives way to another stow and acted on nothing.
    Retiring {
        stow_version: String,
        until: Duration,
    },
    /// The daemon speaks a protocol too old to ask to retire and refused
    /// this stow's hello.
    TooOld {
        /// The protocol stamped on its refusal.
        protocol: u16,
        /// Why it refused.
        reason: String,
        /// The process that serves the connection, when the platform says.
        pid: Option<u32>,
    },
}

/// Waiting for the successor of a daemon that answered
/// [`Response::Retiring`]: the pauses between replays and the bound on
/// them.
///
/// The bound counts from the first answer: the time the daemon said it had
/// left to drain, then a start and an answer. A second daemon that gives
/// way, and is older than this stow, means the replacement did not run this
/// stow.
#[derive(Debug)]
pub struct Succession {
    pub(super) settings: Settings,
    pub(super) exe: PathBuf,
    first: Option<(Instant, Instant)>,
    until: Option<Duration>,
    pause: Duration,
}

impl Succession {
    /// A client running `exe` that waits as `settings` bound.
    #[must_use]
    pub fn new(settings: Settings, exe: &Path) -> Self {
        Self {
            settings,
            exe: exe.to_owned(),
            first: None,
            until: None,
            pause: FIRST_RECONNECT_PAUSE,
        }
    }

    /// Account for a daemon of stow `stow_version` that answered `now` that
    /// it retires within `until`, and return how long to wait before
    /// replaying the request.
    ///
    /// # Errors
    ///
    /// The bound ran out, or the replacement is still older than this stow.
    pub fn retiring(
        &mut self,
        now: Instant,
        stow_version: &str,
        until: Duration,
    ) -> Result<Duration> {
        let (_, deadline) = *self.first.get_or_insert_with(|| {
            (
                now,
                now + until + self.settings.start + self.settings.answer,
            )
        });
        // A drain that begins later than another's ends is a daemon
        // that took over and gave way again.
        let renewed = self.until.is_some_and(|before| until > before);
        self.until = Some(until);
        let own = env!("CARGO_PKG_VERSION");
        if renewed && super::retire::is_newer(stow_version, own).unwrap_or(false) {
            return Err(stow_types::stow_error!(
                "the stow daemon was replaced and still runs stow {stow_version}, older than this stow {own} ({}); the executable that starts the daemon is not this stow's{}",
                self.exe.display(),
                if cfg!(windows) {
                    ": run `stow setup` from this stow to register its task"
                } else {
                    ""
                }
            ));
        }
        self.limits(now)?;
        let pause = self.pause;
        self.pause = (pause * 2).min(LONGEST_RECONNECT_PAUSE);
        Ok(pause.min(deadline - now))
    }

    /// The first retirement reply also bounds later status exchanges, even
    /// if starting a replacement is necessary between requests.
    pub fn limits(&self, now: Instant) -> Result<Settings> {
        let Some((began, deadline)) = self.first else {
            return Ok(self.settings);
        };
        if now >= deadline {
            return Err(stow_types::stow_error!(
                "the stow daemon did not hand over to its successor within {} s of its first answer that it is retiring",
                (deadline - began).as_secs()
            ));
        }
        let left = deadline - now;
        Ok(Settings {
            start: self.settings.start.min(left),
            answer: self.settings.answer.min(left),
            ..self.settings
        })
    }

    pub(super) const fn replaying(&self) -> bool {
        self.first.is_some()
    }

    /// A later request can meet a different replacement. Only the first
    /// response to the replay is still waiting for this handoff.
    pub(super) const fn served(&mut self) {
        self.first = None;
        self.until = None;
        self.pause = FIRST_RECONNECT_PAUSE;
    }

    pub fn status(&mut self) -> Result<StatusReply> {
        status_of_with(self, Started::begin)
    }
}

impl Connection {
    /// Say hello and ask for the daemon's status, in one write.
    ///
    /// # Errors
    ///
    /// The daemon does not answer within the answer bound, answers
    /// something else, or refuses the connection.
    fn status_once(self) -> Result<Reply> {
        let answer = self.answer;
        let log = &self.log;
        #[cfg(unix)]
        let reply = exchange(&self.stream, &self.exe);
        #[cfg(windows)]
        let reply = {
            let stream = self
                .stream
                .try_clone()
                .wrap_err("share the daemon connection with the exchange thread")?;
            let exe = self.exe.clone();
            with_deadline(answer, move || exchange(stream, &exe))
        };
        let reply = reply.wrap_err_with(|| {
            format!(
                "the running stow daemon ({}) did not complete a status exchange within {} s",
                describe_daemon(log),
                answer.as_secs()
            )
        })?;
        Ok(match reply {
            // The process that refused is the one this connection reaches.
            Reply::TooOld {
                protocol, reason, ..
            } => Reply::TooOld {
                protocol,
                reason,
                pid: super::peer::server_pid(&self.stream).ok(),
            },
            reply => reply,
        })
    }
}

/// Which daemon a failure is about: its pid, from the line it logged when
/// it bound the endpoint, and its log.
#[must_use]
pub fn describe_daemon(log: &Path) -> String {
    let pid = std::fs::read_to_string(log).ok().and_then(|text| {
        text.lines()
            .rev()
            .find(|line| line.contains("stow daemon serving"))
            .and_then(|line| line.split("pid=").nth(1))
            .and_then(|rest| rest.split_whitespace().next().map(str::to_owned))
    });
    let pid = pid.unwrap_or_else(|| "unknown".to_owned());
    format!("pid {pid}, log {}", log.display())
}

/// Report the daemon's status, replaying the request while the daemon
/// gives way to a successor: a daemon that answers
/// [`Response::Retiring`] acted on nothing, so the request is made again to
/// whichever daemon serves next.
///
/// # Errors
///
/// The daemon cannot be started or does not answer, refuses this stow, or
/// does not hand over within the bound ([`Succession`]).
pub fn status_of(exe: &Path, settings: Settings) -> Result<StatusReply> {
    Succession::new(settings, exe).status()
}

/// Reach the daemon on Windows by spawning it directly via [`Detached`]
/// instead of through the Task Scheduler, matching the non-interactive
/// logon path.
///
/// # Errors
///
/// The daemon cannot be started or does not answer, refuses this stow, or
/// does not hand over within the bound ([`Succession`]).
#[cfg(windows)]
pub fn status_of_direct(exe: &Path, settings: Settings) -> Result<StatusReply> {
    status_of_with(&mut Succession::new(settings, exe), Started::begin_detached)
}

fn status_of_with(
    succession: &mut Succession,
    begin: fn(&Path, &RunDir, &ReadyListener) -> Result<Started>,
) -> Result<StatusReply> {
    let mut ended = None;
    loop {
        let settings = succession.limits(Instant::now())?;
        let reply = connect_or_start_with(succession, begin)?.status_once()?;
        succession.limits(Instant::now())?;
        match reply {
            Reply::Status(status) => return Ok(status),
            Reply::TooOld {
                protocol,
                reason,
                pid,
            } => {
                ended = end_too_old(ended, protocol, &reason, pid, settings)?;
            }
            Reply::Retiring {
                stow_version,
                until,
            } => {
                let pause = succession.retiring(Instant::now(), &stow_version, until)?;
                std::thread::sleep(pause);
            }
        }
    }
}

/// Drain and stop a running daemon if one is serving `RunDir::locate()`,
/// waiting until `daemon.lock` is released. Returns `Ok(false)` without
/// starting a daemon when none is running.
pub fn stop_if_running(exe: &Path, settings: Settings) -> Result<bool> {
    let run_dir = match RunDir::locate() {
        Ok(dir) if dir.exists() => RunDir::prepare(dir)?,
        Ok(_) => return Ok(false),
        Err(error) => return Err(error),
    };
    let endpoint = run_dir.endpoint();
    let lock_path = run_dir.daemon_lock();
    let mut succession = Succession::new(settings, exe);
    // The drain can wait up to `drain + answer`. Allow a further answer
    // for checkpointing and releasing the lock after the last build.
    let release_bound = settings.drain + settings.answer * 2;
    loop {
        let settings = succession.limits(Instant::now())?;
        match try_connect(&endpoint, settings.answer)? {
            Attempt::Down => {
                return wait_for_daemon_lock_release(&lock_path, release_bound)
                    .map(|()| succession.first.is_some());
            }
            Attempt::Connected(stream) => {
                #[cfg(unix)]
                let outcome = send_stop(&stream, exe);
                #[cfg(windows)]
                let outcome = {
                    let stream = stream
                        .try_clone()
                        .wrap_err("share the daemon connection with the stop thread")?;
                    let exe = exe.to_owned();
                    with_deadline(settings.answer, move || send_stop(stream, &exe))
                };
                match outcome? {
                    StopOutcome::Draining => {
                        wait_for_daemon_lock_release(&lock_path, release_bound)?;
                        return Ok(true);
                    }
                    StopOutcome::Retiring {
                        stow_version,
                        until,
                    } => {
                        let pause = succession.retiring(Instant::now(), &stow_version, until)?;
                        std::thread::sleep(pause);
                    }
                    StopOutcome::Unsupported { pid } => {
                        let pid = pid
                            .or_else(|| super::peer::server_pid(&stream).ok())
                            .ok_or_else(|| {
                                stow_types::stow_error!(
                                    "the running stow daemon speaks an older protocol without Stop and its pid could not be determined"
                                )
                            })?;
                        drop(stream);
                        super::peer::end(pid, settings.start)?;
                        return Ok(true);
                    }
                }
            }
        }
    }
}

enum StopOutcome {
    Draining,
    Retiring {
        stow_version: String,
        until: Duration,
    },
    Unsupported {
        pid: Option<u32>,
    },
}

fn send_stop<S: Read + Write>(mut stream: S, exe: &Path) -> Result<StopOutcome> {
    let mut request = protocol::encode(&Hello::new(Role::Control, exe))?;
    request.extend(protocol::encode(&ControlRequest::Stop)?);
    stream
        .write_all(&request)
        .and_then(|()| stream.flush())
        .wrap_err("send Hello and Stop to the daemon")?;
    let frame = protocol::read_frame(&mut stream)?;
    match protocol::read_response(&frame)? {
        Response::Stopped => Ok(StopOutcome::Draining),
        Response::Retiring {
            stow_version,
            until_millis,
        } => Ok(StopOutcome::Retiring {
            stow_version,
            until: Duration::from_millis(until_millis),
        }),
        Response::Rejected { .. } if frame.protocol < 5 => {
            Ok(StopOutcome::Unsupported { pid: None })
        }
        Response::Rejected { reason } => {
            Err(stow_types::stow_error!("the daemon refused Stop: {reason}"))
        }
        other => Err(stow_types::stow_error!(
            "the daemon answered Stop with {other:?}"
        )),
    }
}

fn wait_for_daemon_lock_release(lock_path: &Path, bound: Duration) -> Result<()> {
    if !lock_path
        .try_exists()
        .wrap_err_with(|| format!("stat {}", lock_path.display()))?
    {
        return Ok(());
    }
    lock_within(lock_path, bound).map(drop)
}

fn lock_within(lock_path: &Path, bound: Duration) -> Result<FileLock> {
    let deadline = Instant::now() + bound;
    let mut pause = FIRST_RECONNECT_PAUSE;
    loop {
        if let Some(lock) = FileLock::try_exclusive(open_lock(lock_path)?)
            .wrap_err_with(|| format!("lock {}", lock_path.display()))?
        {
            return Ok(lock);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(stow_types::stow_error!(
                "could not acquire {} within {bound:?}",
                lock_path.display(),
            ));
        }
        std::thread::sleep(pause.min(deadline - now));
        pause = (pause * 2).min(LONGEST_RECONNECT_PAUSE);
    }
}

/// End the daemon at the other end of a connection that refused this
/// stow's hello in a protocol too old to be asked to retire, so that the
/// start path starts one of this stow's. A daemon that is ended once and is
/// found again is not ended a second time: whatever starts it starts an old
/// stow, and that is the failure.
///
/// `ended` is the protocol of the daemon already ended, if any; the result
/// is what it is now.
///
/// # Errors
///
/// One was already ended, the platform does not say which process it is,
/// or it does not exit within the start bound.
pub fn end_too_old(
    ended: Option<u16>,
    protocol: u16,
    reason: &str,
    pid: Option<u32>,
    settings: Settings,
) -> Result<Option<u16>> {
    if let Some(first) = ended {
        return Err(stow_types::stow_error!(
            "the stow daemon (protocol {protocol}) that started after one of protocol {first} was ended still cannot be asked to retire: {reason}; \
             what starts the daemon runs a stow older than this one{}",
            if cfg!(windows) {
                " (run `stow setup` from this stow to register its task)"
            } else {
                ""
            }
        ));
    }
    let pid = pid.ok_or_else(|| {
        stow_types::stow_error!(
            "the stow daemon speaks protocol {protocol}, which cannot be asked to retire ({reason}), and the platform does not say which process it is"
        )
    })?;
    tracing::warn!(
        pid,
        protocol,
        %reason,
        "the stow daemon is too old to retire; ending it so that this stow starts one"
    );
    super::peer::end(pid, settings.start)
        .wrap_err_with(|| format!("end the stow daemon (pid {pid}, protocol {protocol})"))?;
    Ok(Some(protocol))
}

fn exchange<S: Read + Write>(mut stream: S, exe: &Path) -> Result<Reply> {
    let mut request = protocol::encode(&Hello::new(Role::Control, exe))?;
    request.extend(protocol::encode(&ControlRequest::Status)?);
    stream
        .write_all(&request)
        .and_then(|()| stream.flush())
        .wrap_err("send Hello and Status to the daemon")?;
    let frame = protocol::read_frame(&mut stream)?;
    match protocol::read_response(&frame)? {
        Response::Rejected { reason } if !protocol::can_retire(frame.protocol) => {
            Ok(Reply::TooOld {
                protocol: frame.protocol,
                reason,
                pid: None,
            })
        }
        Response::Status {
            stow_version,
            protocol,
            floor,
        } => Ok(Reply::Status(StatusReply {
            stow_version,
            protocol,
            floor,
        })),
        Response::Retiring {
            stow_version,
            until_millis,
        } => Ok(Reply::Retiring {
            stow_version,
            until: Duration::from_millis(until_millis),
        }),
        Response::Rejected { reason } => Err(stow_types::stow_error!(
            "the daemon refused the connection: {reason}"
        )),
        other => Err(stow_types::stow_error!(
            "the daemon answered a status request with {other:?}"
        )),
    }
}

/// A named pipe has no read timeout, so the exchange runs on a thread the
/// caller stops waiting for.
#[cfg(windows)]
pub fn with_deadline<T: Send + 'static>(
    bound: Duration,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("stow-daemon-exchange".to_owned())
        .spawn(move || {
            let _ = sender.send(work());
        })
        .wrap_err("spawn the daemon exchange thread")?;
    receiver
        .recv_timeout(bound)
        .map_err(|_| stow_types::stow_error!("no answer within {} s", bound.as_secs_f64()))?
}

enum Attempt {
    Connected(Stream),
    Down,
}

#[cfg(unix)]
pub(super) fn bound_stream(stream: &SyncStream, answer: Duration) -> Result<()> {
    stream
        .set_read_timeout(Some(answer))
        .and_then(|()| stream.set_write_timeout(Some(answer)))
        .wrap_err("bound the daemon connection")
}

/// Connect once. A missing endpoint or a refused connection means the
/// daemon is down; any other failure is an error.
#[cfg(unix)]
fn try_connect(endpoint: &Path, answer: Duration) -> Result<Attempt> {
    use std::io::ErrorKind;
    match Stream::connect(endpoint) {
        Ok(stream) => {
            bound_stream(&stream, answer)?;
            Ok(Attempt::Connected(stream))
        }
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(Attempt::Down)
        }
        Err(error) => Err(error)
            .wrap_err_with(|| format!("connect to the stow daemon at {}", endpoint.display())),
    }
}

/// Connect once. A missing pipe means the daemon is down; a pipe whose
/// instances are all busy is retried within the answer bound.
#[cfg(windows)]
fn try_connect(endpoint: &Path, answer: Duration) -> Result<Attempt> {
    /// `ERROR_PIPE_BUSY`: every instance of the pipe is serving a client.
    const PIPE_BUSY: i32 = 231;
    /// The pause before asking a busy pipe again.
    const BUSY_PAUSE: Duration = Duration::from_millis(10);
    let deadline = Instant::now() + answer;
    loop {
        match OpenOptions::new().read(true).write(true).open(endpoint) {
            Ok(pipe) => return Ok(Attempt::Connected(pipe)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Attempt::Down),
            Err(error) if error.raw_os_error() == Some(PIPE_BUSY) && Instant::now() < deadline => {
                std::thread::sleep(BUSY_PAUSE);
            }
            Err(error) => {
                return Err(error).wrap_err_with(|| {
                    format!("connect to the stow daemon at {}", endpoint.display())
                });
            }
        }
    }
}

/// Reach the daemon and connect synchronously, starting it when it is down:
/// a live daemon is one blocking connect, and only a down one pays the start
/// path. Used by the thin-client wrapper fast path (stow#610).
///
/// # Errors
///
/// The daemon cannot be started, does not answer, or refuses this stow.
pub fn connect_sync(succession: &mut Succession) -> Result<SyncStream> {
    let run_dir = RunDir::prepare(RunDir::locate()?)?;
    let endpoint = run_dir.endpoint();
    let settings = succession.limits(Instant::now())?;
    if let Attempt::Connected(stream) = try_connect(&endpoint, settings.answer)? {
        return Ok(stream);
    }
    succession.status()?;
    match try_connect(&endpoint, succession.limits(Instant::now())?.answer)? {
        Attempt::Connected(stream) => Ok(stream),
        Attempt::Down => Err(stow_types::stow_error!(
            "the stow daemon answered a status request but nothing listens at {}",
            endpoint.display()
        )),
    }
}

/// Reach the daemon, starting it when it is down.
///
/// `exe` is the executable the daemon is started from: the stow runtime
/// executable, never a wrapper shim.
///
/// # Errors
///
/// The daemon cannot be started, does not report ready within
/// [`Settings::start`], or does not accept the connection.
fn connect_or_start_with(
    succession: &Succession,
    begin: fn(&Path, &RunDir, &ReadyListener) -> Result<Started>,
) -> Result<Connection> {
    let run_dir = RunDir::prepare(RunDir::locate()?)?;
    let endpoint = run_dir.endpoint();
    let connected = |stream, answer| Connection {
        stream,
        answer,
        log: run_dir.log(),
        exe: succession.exe.clone(),
    };
    let connect = || -> Result<Option<Connection>> {
        let answer = succession.limits(Instant::now())?.answer;
        match try_connect(&endpoint, answer)? {
            Attempt::Connected(stream) => Ok(Some(connected(stream, answer))),
            Attempt::Down => Ok(None),
        }
    };
    if let Some(connection) = connect()? {
        return Ok(connection);
    }
    // One client starts the daemon at a time; the rest wait here and find
    // it running when they get the lock. Contention counts against startup.
    let started = Instant::now();
    let settings = succession.limits(started)?;
    let start_lock = lock_within(&run_dir.start_lock(), settings.start)?;
    if let Some(connection) = connect()? {
        return Ok(connection);
    }
    if started.elapsed() >= settings.start {
        return Err(stow_types::stow_error!(
            "the start bound elapsed waiting for another stow to start the daemon"
        ));
    }
    let listener = ReadyListener::bind(&run_dir)?;
    let mut child = begin(&succession.exe, &run_dir, &listener)?;
    let log = run_dir.log();
    let notification = listener.wait(
        settings.start.saturating_sub(started.elapsed()),
        || child.check(&log),
        || Started::serving(&endpoint, settings.answer),
    );
    let notification = match notification {
        Ok(notification) => notification,
        Err(error) => {
            // The daemon this path started never reported ready: it does
            // not outlive the failure.
            child.abandon();
            return Err(error.wrap_err(format!(
                "start the stow daemon (start bound {} s, log {})",
                settings.start.as_secs(),
                log.display()
            )));
        }
    };
    let connection = match notification {
        Notification::Ready => connect()?.ok_or_else(|| {
            stow_types::stow_error!(
                "the stow daemon reported ready but nothing listens at {}",
                endpoint.display()
            )
        })?,
        Notification::LockHeld => {
            // The daemon this path spawned found another one holding the
            // lock and exits; reap it, and wait for the holder to listen.
            child.reap();
            reconnect(connect, &endpoint, settings.start, started)?
        }
    };
    drop(start_lock);
    Ok(connection)
}

/// Connect to a daemon that holds the lock but is not listening yet,
/// backing off until the start bound, counted from `started`, runs out.
fn reconnect(
    connect: impl Fn() -> Result<Option<Connection>>,
    endpoint: &Path,
    bound: Duration,
    started: Instant,
) -> Result<Connection> {
    let deadline = started + bound;
    let mut pause = FIRST_RECONNECT_PAUSE;
    loop {
        if let Some(connection) = connect()? {
            return Ok(connection);
        }
        if Instant::now() + pause > deadline {
            return Err(stow_types::stow_error!(
                "another stow daemon holds the lock but does not listen at {} within {} s",
                endpoint.display(),
                bound.as_secs()
            ));
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(LONGEST_RECONNECT_PAUSE);
    }
}

fn open_lock(path: &Path) -> Result<std::fs::File> {
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .wrap_err_with(|| format!("open {}", path.display()))
}

/// The daemon this path started, as far as the path watches it.
///
/// On Unix it is the child the path spawned. On Windows it is either the
/// scheduled task run (`scheduled_task`) when an interactive logon session
/// exists — where the Task Scheduler owns the process, so this path never
/// ends the run and polls `Last Result` only if readiness does not arrive —
/// or a directly spawned detached child when no interactive logon session
/// exists for the current user.
#[cfg(unix)]
struct Started(detached::Child);

fn check_child_exited(child: &mut detached::Child, log: &Path) -> Result<()> {
    let exited = child.try_wait().wrap_err("watch the stow daemon")?;
    exited.map_or(Ok(()), |status| {
        Err(stow_types::stow_error!(
            "the stow daemon exited with {status} before it was ready; its log is {}",
            log.display()
        ))
    })
}

#[cfg(unix)]
impl Started {
    /// Spawn the daemon with the readiness endpoint of `listener`.
    fn begin(exe: &Path, run_dir: &RunDir, listener: &ReadyListener) -> Result<Self> {
        spawn_daemon(exe, run_dir, listener.endpoint()).map(Self)
    }

    /// Fails once the daemon has exited.
    fn check(&mut self, log: &Path) -> Result<()> {
        check_child_exited(&mut self.0, log)
    }

    /// Whether a daemon already answers: never asked on Unix, where the
    /// daemon this path spawned is the one that notifies it.
    #[allow(
        clippy::unnecessary_wraps,
        reason = "the one interface of the start path on both platforms"
    )]
    const fn serving(_endpoint: &Path, _answer: Duration) -> Result<bool> {
        Ok(false)
    }

    /// End a daemon that never reported ready.
    fn abandon(mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }

    /// Collect a daemon that exited because another one holds the lock.
    fn reap(mut self) {
        let _ = self.0.wait();
    }
}

/// Grace period after `schtasks /Run` before polling Task Scheduler's
/// `Last Result`. Healthy startups finish well inside this window so the
/// happy path never spawns `schtasks /Query`, while a task that fails to
/// launch (for example `ERROR_FILE_NOT_FOUND` or `ERROR_NO_SUCH_LOGON_SESSION`)
/// is reported within ~2 s instead of waiting out the 30 s start bound.
#[cfg(windows)]
const TASK_FAILURE_INITIAL_DELAY: Duration = Duration::from_secs(2);
/// Interval between subsequent `schtasks /Query` launch-failure checks.
#[cfg(windows)]
const TASK_FAILURE_CHECK_INTERVAL: Duration = Duration::from_secs(1);

#[cfg(windows)]
enum Started {
    ScheduledTask {
        run_dir: PathBuf,
        next_check: Instant,
    },
    Detached(detached::Child),
}

#[cfg(windows)]
impl Started {
    /// Start the daemon on Windows: through the registered Task Scheduler
    /// task when the current user owns an interactive WTS logon session, or
    /// directly via [`Detached`] when running in a non-interactive logon
    /// session where an `InteractiveToken` task cannot launch.
    fn begin(exe: &Path, run_dir: &RunDir, listener: &ReadyListener) -> Result<Self> {
        if super::windows::has_interactive_logon_session() {
            Self::begin_scheduled_task(run_dir)
        } else {
            tracing::debug!(
                run_dir = %run_dir.path().display(),
                "no interactive Windows logon session for current user; starting stow daemon directly"
            );
            Self::begin_detached(exe, run_dir, listener)
        }
    }

    /// Ask the Task Scheduler to run the task that starts the daemon for
    /// `run_dir`. The daemon finds the address of `listener` in the run
    /// directory ([`ReadyListener::bind`] published it). Without the task
    /// registered the build fails naming `stow setup`.
    ///
    /// The task's instance policy queues a run requested while one is
    /// live, and the queued run exits at once on the daemon's lock, so a
    /// daemon already starting (the logon trigger's, say) never hears of
    /// this client. The wait therefore also asks the endpoint
    /// ([`Started::serving`]). A daemon that is retiring is such a run: it
    /// has released the pipe and exits, and the queued run is its
    /// successor.
    fn begin_scheduled_task(run_dir: &RunDir) -> Result<Self> {
        super::scheduled_task::run(run_dir.path())
            .wrap_err("start the stow daemon through the Task Scheduler")?;
        Ok(Self::ScheduledTask {
            run_dir: run_dir.path().to_owned(),
            next_check: Instant::now() + TASK_FAILURE_INITIAL_DELAY,
        })
    }

    /// Spawn the daemon directly via [`Detached`], attempting
    /// `CREATE_BREAKAWAY_FROM_JOB` and falling back to the caller's job on
    /// `ERROR_ACCESS_DENIED`.
    fn begin_detached(exe: &Path, run_dir: &RunDir, listener: &ReadyListener) -> Result<Self> {
        spawn_daemon(exe, run_dir, listener.endpoint()).map(Self::Detached)
    }

    /// Fails immediately if a directly spawned daemon exited early, or if
    /// Task Scheduler recorded a launch-failure HRESULT after the initial
    /// grace period.
    fn check(&mut self, log: &Path) -> Result<()> {
        match self {
            Self::Detached(child) => check_child_exited(child, log),
            Self::ScheduledTask {
                run_dir,
                next_check,
            } => {
                let now = Instant::now();
                if now < *next_check {
                    return Ok(());
                }
                *next_check = now + TASK_FAILURE_CHECK_INTERVAL;
                if let Some(reason) = super::scheduled_task::launch_failure(run_dir) {
                    return Err(stow_types::stow_error!(
                        "the Task Scheduler failed to start the stow daemon task {}: {reason} (log {})",
                        super::scheduled_task::task_name(run_dir),
                        log.display()
                    ));
                }
                Ok(())
            }
        }
    }

    /// Whether a daemon answers at `endpoint`: it has bound its pipe,
    /// whichever start brought it up and whether or not it knew this
    /// client was waiting.
    fn serving(endpoint: &Path, answer: Duration) -> Result<bool> {
        Ok(matches!(
            try_connect(endpoint, answer)?,
            Attempt::Connected(_)
        ))
    }

    /// End a directly spawned daemon that never reported ready. A Task
    /// Scheduler run is left alone: the task is shared by every client and
    /// the logon trigger, so a run this path cannot tell from another's may
    /// be a daemon another client is waiting for.
    fn abandon(self) {
        match self {
            Self::ScheduledTask { .. } => {}
            Self::Detached(mut child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    /// Collect a directly spawned daemon that exited because another one
    /// holds the lock.
    fn reap(self) {
        match self {
            Self::ScheduledTask { .. } => {}
            Self::Detached(mut child) => {
                let _ = child.wait();
            }
        }
    }
}

/// What a daemon keeps of its starter's environment: what it needs to find
/// the user's directories (and Windows system roots) and nothing else of the
/// starter's.
#[cfg(unix)]
const KEPT_ENVIRONMENT: [&str; 4] = ["HOME", "USER", "LOGNAME", "TMPDIR"];

/// What a directly spawned Windows daemon keeps of its starter's environment:
/// system roots required by Win32/Winsock plus per-user directory variables.
#[cfg(windows)]
const KEPT_ENVIRONMENT: [&str; 14] = [
    "SystemRoot",
    "WINDIR",
    "SystemDrive",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "HOMEDRIVE",
    "HOMEPATH",
    "TEMP",
    "TMP",
    "USERNAME",
    "USERDOMAIN",
    "COMPUTERNAME",
    "ProgramData",
];

/// Spawn the daemon detached so that it keeps nothing of this process
/// ([`super::detached`]): a cleared environment, null stdio, no inherited
/// descriptor or handle, and the runtime directory as its working
/// directory.
fn spawn_daemon(exe: &Path, run_dir: &RunDir, notify: &Path) -> Result<detached::Child> {
    let kept = KEPT_ENVIRONMENT
        .into_iter()
        // The settings the daemon itself reads.
        .chain([
            super::STOW_DAEMON_LOG_BYTES_ENV,
            super::STOW_DAEMON_ANSWER_SECS_ENV,
            super::STOW_DAEMON_DRAIN_SECS_ENV,
        ])
        .filter_map(|key| std::env::var_os(key).map(|value| (OsString::from(key), value)));
    let command = Detached::new(exe)
        .arg("daemon")
        .arg("--run-dir")
        .arg(run_dir.path())
        .arg("--ready")
        .arg(notify)
        .envs(kept)
        // The daemon is told where its directory is instead of deriving
        // it from an environment it no longer has (`XDG_CACHE_HOME`).
        .env(STOW_DAEMON_DIR_ENV, run_dir.path())
        .current_dir(run_dir.path());
    #[cfg(windows)]
    let command = command.breakaway_from_job();
    command
        .spawn()
        .wrap_err_with(|| format!("spawn the stow daemon {}", exe.display()))
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, Instant};

    use super::{LONGEST_RECONNECT_PAUSE, Settings, Succession};

    fn settings() -> Settings {
        Settings {
            answer: Duration::from_secs(2),
            start: Duration::from_secs(8),
            log_bytes: 1 << 20,
            drain: Duration::from_secs(5),
        }
    }

    fn succession() -> Succession {
        Succession::new(settings(), Path::new("/stow"))
    }

    #[test]
    fn a_stalled_starter_cannot_hold_the_next_client_indefinitely() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("start.lock");
        let held = super::lock_within(&path, Duration::ZERO).unwrap();
        let error = super::lock_within(&path, super::FIRST_RECONNECT_PAUSE).unwrap_err();
        assert!(error.to_string().contains("start.lock"), "{error}");
        drop(held);
        super::lock_within(&path, Duration::ZERO).expect("the starter released its lock");
    }

    #[test]
    fn replays_back_off_from_the_first_pause_to_the_longest() {
        let (mut succession, now) = (succession(), Instant::now());
        let pauses: Vec<Duration> = (0..8)
            .map(|_| {
                succession
                    .retiring(now, "0.1.0", Duration::from_secs(5))
                    .expect("within the bound")
            })
            .collect();
        assert_eq!(
            pauses,
            [5, 10, 20, 40, 80, 160, 200, 200].map(Duration::from_millis)
        );
        assert_eq!(pauses[7], LONGEST_RECONNECT_PAUSE);
    }

    #[test]
    fn the_bound_is_the_drain_then_a_start_and_an_answer_from_the_first_answer() {
        let (mut succession, began) = (succession(), Instant::now());
        succession
            .retiring(began, "0.1.0", Duration::from_secs(5))
            .expect("the first answer");
        // 5 s of drain, 8 s to start and 2 s to answer.
        succession
            .retiring(
                began + Duration::from_secs(14),
                "0.1.0",
                Duration::from_secs(1),
            )
            .expect("inside the bound");
        let error = succession
            .retiring(
                began + Duration::from_secs(15),
                "0.1.0",
                Duration::from_secs(1),
            )
            .expect_err("the bound ran out");
        assert!(error.to_string().contains("did not hand over"), "{error}");
    }

    #[test]
    fn a_retire_reply_bounds_reconnection_before_the_first_status() {
        let (mut succession, now) = (succession(), Instant::now());
        assert_eq!(succession.limits(now).unwrap(), settings());
        succession
            .retiring(now, "0.1.0", Duration::from_secs(1))
            .unwrap();
        let last = now + Duration::from_secs(10);
        let limits = succession.limits(last).expect("one second left");
        assert_eq!(limits.start, Duration::from_secs(1));
        assert_eq!(limits.answer, Duration::from_secs(1));
        assert!(succession.limits(last + Duration::from_secs(1)).is_err());
    }

    #[test]
    fn a_pause_never_outlasts_the_bound() {
        let (mut succession, began) = (succession(), Instant::now());
        succession
            .retiring(began, "0.1.0", Duration::from_secs(5))
            .expect("the first answer");
        let pause = succession
            .retiring(
                began + Duration::from_millis(14_999),
                "0.1.0",
                Duration::from_secs(1),
            )
            .expect("inside the bound");
        assert_eq!(pause, Duration::from_millis(1));
    }

    #[test]
    fn a_replacement_that_is_still_older_is_named() {
        let (mut succession, began) = (succession(), Instant::now());
        succession
            .retiring(began, "0.1.0", Duration::from_secs(1))
            .expect("the first answer");
        let error = succession
            .retiring(
                began + Duration::from_secs(1),
                "0.1.0",
                Duration::from_secs(5),
            )
            .expect_err("a new drain began under an older stow");
        let error = error.to_string();
        assert!(
            error.contains("0.1.0") && error.contains(env!("CARGO_PKG_VERSION")),
            "{error}"
        );
        assert!(error.contains("/stow"), "{error}");
    }

    #[test]
    fn a_daemon_too_old_to_retire_is_ended_once_and_only_by_a_known_pid() {
        use super::end_too_old;

        let error = end_too_old(None, 1, "old", None, settings())
            .expect_err("no process to end")
            .to_string();
        assert!(error.contains("protocol 1"), "{error}");

        let error = end_too_old(Some(1), 1, "old", Some(1), settings())
            .expect_err("a second daemon of the same kind")
            .to_string();
        assert!(
            error.contains("still cannot be asked to retire") && error.contains("older"),
            "{error}"
        );
    }

    #[test]
    fn only_protocols_that_read_retire_can_be_asked() {
        use crate::daemon::protocol::{RETIRE_SINCE, can_retire};

        assert!(!can_retire(RETIRE_SINCE - 1));
        assert!(can_retire(RETIRE_SINCE) && can_retire(RETIRE_SINCE + 1));
    }

    #[test]
    fn the_time_left_shrinking_is_the_same_daemon_draining() {
        let (mut succession, began) = (succession(), Instant::now());
        for left in [5, 4, 3] {
            succession
                .retiring(began, "0.1.0", Duration::from_secs(left))
                .expect("one daemon draining");
        }
    }
}
