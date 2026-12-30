//! The async side of the daemon connection: a driver's control connection
//! and a wrapper's conversation.
//!
//! Reaching the daemon is [`super::start`]'s job; what is here speaks the
//! session protocol over a stream that path made sure exists.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use stow_types::error::{Context, Result};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, WriteHalf};
use tokio::sync::{oneshot, watch};

use super::events::SpanMirror;
use super::peer::server_pid;
use super::protocol::{
    ControlRequest, Event, Frame, Hello, Response, Role, SessionRef, SyncReadError, WrapperRequest,
    can_retire, encode, read_frame_async, read_frame_sync, read_response,
};
use super::relay::{RELAY_METHOD, RelayBody, RelayCall, mint_connection_id};
use super::session::{SessionEnd, SessionFacts, SessionId};
use super::start::{Succession, SyncStream, connect_sync, describe_daemon, end_too_old};
use super::{RunDir, Settings};
use crate::daemon::session::handler::CONNECTION_DRAIN_BUDGET;
use crate::daemon::session::os_bytes;
use crate::daemon::wrapper::{
    Answer, BuildEnvironment, BuildScriptPlanRequest, CcCompiled, CcDiagnostics, CcPlanRequest,
    CcPreprocessedRequest, Compiled, DepInfoProbed, Plan, RustcDiagnostics, ServedOutput,
};

/// The variable a build's driver exports so its wrappers find the build's
/// session.
pub const STOW_SESSION_ENV: &str = "STOW_SESSION";

/// The spelling of [`STOW_SESSION_ENV`] a sandboxed build's wrappers read:
/// the relay's IPC socket follows it.
const RELAY_PREFIX: &str = "relay:";

#[cfg(unix)]
pub type Stream = tokio::net::UnixStream;
#[cfg(windows)]
pub type Stream = tokio::net::windows::named_pipe::NamedPipeClient;

/// How a wrapper reaches its build's session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionLink {
    /// Straight to the daemon, naming the session the driver opened.
    Direct(SessionId),
    /// Through the driver's relay at this IPC socket: a sandboxed wrapper
    /// holds neither the daemon's endpoint nor a session id.
    Relay(PathBuf),
    /// Straight to the daemon, which finds the cargo that started this
    /// wrapper and serves it a session of its own: no driver opened one.
    Cargo,
}

impl SessionLink {
    /// The link this process's environment names. Unset or empty means the
    /// wrapper runs under no driver, so its cargo owns the session.
    ///
    /// # Errors
    ///
    /// The variable is set but is neither a session id nor a relay.
    pub fn from_env() -> std::result::Result<Self, String> {
        let Some(raw) = std::env::var_os(STOW_SESSION_ENV) else {
            return Ok(Self::Cargo);
        };
        let raw = raw
            .to_str()
            .ok_or_else(|| format!("{STOW_SESSION_ENV} is not valid Unicode"))?;
        Self::parse(raw)
    }

    fn parse(raw: &str) -> std::result::Result<Self, String> {
        if raw.is_empty() {
            return Ok(Self::Cargo);
        }
        match raw.strip_prefix(RELAY_PREFIX) {
            Some(path) if !path.is_empty() => Ok(Self::Relay(PathBuf::from(path))),
            Some(_) => Err(format!("{STOW_SESSION_ENV} names a relay without a socket")),
            None => raw
                .parse()
                .map(Self::Direct)
                .map_err(|error| format!("{STOW_SESSION_ENV}: {error}")),
        }
    }

    /// The spelling [`Self::from_env`] reads.
    #[must_use]
    pub fn encode(&self) -> OsString {
        match self {
            Self::Cargo => OsString::new(),
            Self::Direct(id) => OsString::from(id.to_string()),
            Self::Relay(path) => {
                let mut value = OsString::from(RELAY_PREFIX);
                value.push(path);
                value
            }
        }
    }
}

/// Connect once. A missing endpoint or a refused connection means the
/// daemon is down: `None`.
#[cfg(unix)]
async fn try_open(endpoint: &Path, answer: Duration) -> Result<Option<Stream>> {
    use std::io::ErrorKind;
    match tokio::time::timeout(answer, Stream::connect(endpoint))
        .await
        .wrap_err_with(|| {
            format!(
                "connect to the stow daemon at {} within {answer:?}",
                endpoint.display()
            )
        })? {
        Ok(stream) => Ok(Some(stream)),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error)
            .wrap_err_with(|| format!("connect to the stow daemon at {}", endpoint.display())),
    }
}

/// Connect once. A missing pipe means the daemon is down; a pipe whose
/// instances are all busy is retried within the answer bound.
#[cfg(windows)]
async fn try_open(endpoint: &Path, answer: Duration) -> Result<Option<Stream>> {
    use tokio::net::windows::named_pipe::ClientOptions;
    /// `ERROR_PIPE_BUSY`: every instance of the pipe is serving a client.
    const PIPE_BUSY: i32 = 231;
    /// The pause before asking a busy pipe again.
    const BUSY_PAUSE: Duration = Duration::from_millis(10);
    let deadline = tokio::time::Instant::now() + answer;
    loop {
        match ClientOptions::new().open(endpoint) {
            Ok(pipe) => return Ok(Some(pipe)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error)
                if error.raw_os_error() == Some(PIPE_BUSY)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(BUSY_PAUSE).await;
            }
            Err(error) => {
                return Err(error).wrap_err_with(|| {
                    format!("connect to the stow daemon at {}", endpoint.display())
                });
            }
        }
    }
}

async fn run_dir() -> Result<RunDir> {
    smol::unblock(|| RunDir::prepare(RunDir::locate()?)).await
}

/// A connected daemon can stop reading before the whole request fits in
/// the socket. The answer bound covers both directions of the exchange.
async fn control_reply<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: &mut S,
    bytes: &[u8],
    answer: Duration,
) -> Result<Frame> {
    tokio::time::timeout(answer, async {
        stream
            .write_all(bytes)
            .await
            .wrap_err("send the control request")?;
        stream.flush().await.wrap_err("flush the control request")?;
        read_frame_async(stream).await?.ok_or_else(|| {
            stow_types::stow_error!("the daemon closed the connection without answering")
        })
    })
    .await
    .map_err(|_| stow_types::stow_error!("no answer within {answer:?}"))?
}

/// Reach the daemon and connect, starting it when it is down: a live
/// daemon is one connect, and only a down one pays the start path.
///
/// # Errors
///
/// The daemon cannot be started, does not answer, or speaks a protocol
/// this stow does not.
pub async fn connect(exe: PathBuf, settings: Settings) -> Result<Stream> {
    let run_dir = run_dir().await?;
    if let Some(stream) = try_open(&run_dir.endpoint(), settings.answer).await? {
        return Ok(stream);
    }
    let (stream, _) = connect_starting(Succession::new(settings, &exe)).await?;
    Ok(stream)
}

/// Reach the daemon through the start path — which verifies it answers and
/// admits this stow's protocol — and connect.
///
/// # Errors
///
/// The daemon cannot be started, does not answer, or refuses this stow.
async fn connect_starting(mut succession: Succession) -> Result<(Stream, Succession)> {
    let run_dir = run_dir().await?;
    let succession = smol::unblock(move || succession.status().map(|_| succession)).await?;
    let settings = succession.limits(std::time::Instant::now())?;
    let stream = try_open(&run_dir.endpoint(), settings.answer)
        .await?
        .ok_or_else(|| {
            stow_types::stow_error!(
                "the stow daemon answered a status request but nothing listens at {}",
                run_dir.endpoint().display()
            )
        })?;
    Ok((stream, succession))
}

/// A daemon that gave way to the stow installed at its successor's path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restarted {
    /// The version of the daemon that left.
    pub left: String,
    /// The version the daemon that took over reports.
    pub now: String,
}

/// Replace the running daemon, if there is one, with `exe`.
///
/// An installer just put `exe` in place: the daemon drains and starts it in
/// its place (on Windows its task does), and this returns once the
/// successor answers. A daemon that is not running is not started: `None`.
///
/// # Errors
///
/// The daemon refuses to retire, does not answer, or does not hand over to
/// a successor within the bound.
pub async fn retire_onto(exe: &Path) -> Result<Option<Restarted>> {
    let settings = Settings::from_env()?;
    let run_dir = run_dir().await?;
    let log = run_dir.log();
    let Some(mut stream) = try_open(&run_dir.endpoint(), settings.answer).await? else {
        return Ok(None);
    };
    let mut bytes = encode(&Hello::new(Role::Control, exe))?;
    bytes.extend(encode(&ControlRequest::Retire {
        executable: os_bytes::encode(exe.as_os_str()),
    })?);
    let describe = || {
        format!(
            "ask the stow daemon ({}) to retire onto {}",
            describe_daemon(&log),
            exe.display()
        )
    };
    let frame = control_reply(&mut stream, &bytes, settings.answer)
        .await
        .wrap_err_with(describe)?;
    let (left, until) = match read_response(&frame)? {
        Response::Retiring {
            stow_version,
            until_millis,
        } => (stow_version, Duration::from_millis(until_millis)),
        Response::Rejected { reason } => {
            return Err(stow_types::stow_error!(
                "the stow daemon ({}) refused to retire onto {}: {reason}",
                describe_daemon(&log),
                exe.display()
            ));
        }
        other => {
            return Err(stow_types::stow_error!(
                "the stow daemon ({}) answered Retire with {other:?}",
                describe_daemon(&log)
            ));
        }
    };
    drop(stream);
    // The Retire reply starts the same clock as any subsequent Status.
    let mut succession = Succession::new(settings, exe);
    let pause = succession.retiring(std::time::Instant::now(), &left, until)?;
    tokio::time::sleep(pause).await;
    let status = smol::unblock(move || succession.status()).await?;
    Ok(Some(Restarted {
        left,
        now: status.stow_version,
    }))
}

/// What a daemon made of a wrapper's request.
#[derive(Debug, PartialEq, Eq)]
pub enum Exchanged {
    /// The daemon answered.
    Answer(Answer),
    /// The daemon is giving way to another stow and acted on nothing.
    Retiring {
        /// The version of the daemon that is leaving.
        stow_version: String,
        /// The time it has left to drain.
        until: Duration,
    },
    /// The daemon speaks a protocol too old to ask to retire and refused
    /// the wrapper's hello.
    TooOld {
        /// The protocol stamped on its refusal.
        protocol: u16,
        /// Why it refused.
        reason: String,
    },
}

/// A wrapper's async conversation with its session (used by the sandbox
/// relay): its first request carries the `Hello`, and every request is
/// answered with one answer, however long the decision takes — the daemon
/// says it is still working.
#[derive(Debug)]
pub struct WrapperStream<S> {
    stream: S,
    greeting: Option<Hello>,
    answer: Duration,
}

/// Where the daemon a wrapper talks to lives: what every failure to get an
/// answer from it names, so one message serves every way the daemon can be
/// out of reach.
#[derive(Debug, Clone)]
pub struct Reach {
    endpoint: PathBuf,
    run_dir: PathBuf,
    log: PathBuf,
}

/// What every failure to reach the daemon says about the build: no wrapper
/// decides anything on its own.
const NO_BUILD_WITHOUT_DAEMON: &str = "every compile of a cargo build through stow's wrapper is answered by the stow daemon, so the build cannot run where the daemon cannot be reached";

impl Reach {
    /// The daemon of this user's run directory, located synchronously for the
    /// thin-client wrapper fast path (stow#610).
    ///
    /// # Errors
    ///
    /// The run directory cannot be located or created.
    pub fn locate_sync() -> Result<Self> {
        let run_dir = RunDir::prepare(RunDir::locate()?)?;
        Ok(Self {
            endpoint: run_dir.endpoint(),
            run_dir: run_dir.path().to_owned(),
            log: run_dir.log(),
        })
    }

    /// `failure` with what a person needs to find the daemon: the endpoint
    /// and run directory it serves from, its pid and its log, and that no
    /// compile of the build runs without it.
    #[must_use]
    pub fn explain(&self, failure: &str) -> String {
        format!(
            "{failure} ({NO_BUILD_WITHOUT_DAEMON}; endpoint {}, run directory {}, daemon {})",
            self.endpoint.display(),
            self.run_dir.display(),
            describe_daemon(&self.log)
        )
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> WrapperStream<S> {
    /// A conversation over `stream` for `session`, whose daemon answers
    /// within `answer` or says it is working. `executable` is the stow
    /// runtime executable of this process, which a daemon that must give
    /// way to it starts.
    pub fn new(stream: S, session: SessionRef, answer: Duration, executable: &Path) -> Self {
        Self {
            stream,
            greeting: Some(Hello::new(Role::Wrapper { session }, executable)),
            answer,
        }
    }

    /// Send `request` and read its answer. A daemon that has no session
    /// for the wrapper's cargo asks for the wrapper's environment, which is
    /// sent before the answer is waited for.
    ///
    /// # Errors
    ///
    /// The daemon closes the connection, goes quiet for longer than the
    /// answer bound, refuses the request, or is giving way to another
    /// stow: a caller that can reconnect uses [`Self::exchange_replayable`].
    pub async fn exchange(
        &mut self,
        request: &WrapperRequest,
    ) -> std::result::Result<Answer, String> {
        match self.exchange_replayable(request).await? {
            Exchanged::Answer(answer) => Ok(answer),
            Exchanged::Retiring { stow_version, .. } => Err(format!(
                "the stow daemon (stow {stow_version}) is giving way to another stow and did not serve the request"
            )),
            Exchanged::TooOld { reason, .. } => {
                Err(format!("the stow daemon refused the request: {reason}"))
            }
        }
    }

    /// [`Self::exchange`], except that a daemon giving way to another stow
    /// is reported, not failed: it acted on nothing, so the caller makes
    /// the same request again on a new connection.
    ///
    /// # Errors
    ///
    /// The daemon closes the connection, goes quiet for longer than the
    /// answer bound, or refuses the request.
    pub async fn exchange_replayable(
        &mut self,
        request: &WrapperRequest,
    ) -> std::result::Result<Exchanged, String> {
        self.converse(request).await
    }

    fn encode_outbound(
        &mut self,
        request: &WrapperRequest,
    ) -> std::result::Result<Vec<u8>, String> {
        // The `Hello` and the first request go out in one write.
        let mut bytes = match self.greeting.take() {
            Some(hello) => encode(&hello).map_err(|error| error.to_string())?,
            None => Vec::new(),
        };
        bytes.extend(encode(request).map_err(|error| error.to_string())?);
        Ok(bytes)
    }

    /// Write `request` while concurrently reading the first reply frame so an
    /// early rejection or retirement on `Hello` is observed even when the
    /// pipelined request exceeds the kernel socket buffer.
    async fn send_and_read_first(
        &mut self,
        request: &WrapperRequest,
    ) -> std::result::Result<Frame, String> {
        let bytes = self.encode_outbound(request)?;
        let (mut read_half, mut write_half) = tokio::io::split(&mut self.stream);
        let write_fut = async {
            write_half.write_all(&bytes).await?;
            write_half.flush().await
        };
        tokio::pin!(write_fut);
        let read_fut = read_frame_async(&mut read_half);
        tokio::pin!(read_fut);

        let mut pending_write_error = None;
        let read_result = tokio::select! {
            write_outcome = &mut write_fut => {
                if let Err(error) = write_outcome {
                    pending_write_error =
                        Some(format!("send a request to the stow daemon: {error}"));
                }
                // Keep awaiting the same pinned `read_fut` so partial header
                // bytes are never dropped.
                tokio::time::timeout(self.answer, &mut read_fut).await
            }
            early = tokio::time::timeout(self.answer, &mut read_fut) => early,
        };
        match read_result {
            Ok(Ok(Some(frame))) => Ok(frame),
            Ok(Ok(None)) => Err(pending_write_error.unwrap_or_else(|| {
                "the stow daemon closed the connection without answering".to_owned()
            })),
            Ok(Err(error)) => Err(pending_write_error.unwrap_or_else(|| error.to_string())),
            Err(_) => Err(pending_write_error.unwrap_or_else(|| {
                format!(
                    "the stow daemon did not answer or report progress within {} s",
                    self.answer.as_secs()
                )
            })),
        }
    }

    async fn converse(
        &mut self,
        request: &WrapperRequest,
    ) -> std::result::Result<Exchanged, String> {
        let mut next_frame = Some(self.send_and_read_first(request).await?);
        loop {
            let frame = match next_frame.take() {
                Some(frame) => frame,
                None => tokio::time::timeout(self.answer, read_frame_async(&mut self.stream))
                    .await
                    .map_err(|_| {
                        format!(
                            "the stow daemon did not answer or report progress within {} s",
                            self.answer.as_secs()
                        )
                    })?
                    .map_err(|error| error.to_string())?
                    .ok_or_else(|| {
                        "the stow daemon closed the connection without answering".to_owned()
                    })?,
            };
            match read_response(&frame).map_err(|error| error.to_string())? {
                // What the daemon logged while deciding this wrapper's
                // request, which it carries ahead of the answer.
                Response::Event(Event::Log(record)) => record_log(&record),
                // A wrapper keeps no spans of the daemon's and waits on no
                // resolution.
                Response::Working | Response::Event(_) => {}
                Response::Answer(Answer::Describe) => {
                    let environment = BuildEnvironment::current()?;
                    next_frame = Some(
                        self.send_and_read_first(&WrapperRequest::Describe(environment))
                            .await?,
                    );
                }
                Response::Answer(answer) => return Ok(Exchanged::Answer(answer)),
                Response::Retiring {
                    stow_version,
                    until_millis,
                } => {
                    return Ok(Exchanged::Retiring {
                        stow_version,
                        until: Duration::from_millis(until_millis),
                    });
                }
                Response::Rejected { reason } if !can_retire(frame.protocol) => {
                    return Ok(Exchanged::TooOld {
                        protocol: frame.protocol,
                        reason,
                    });
                }
                Response::Rejected { reason } => {
                    return Err(format!("the stow daemon refused the request: {reason}"));
                }
                other => {
                    return Err(format!("the stow daemon answered a request with {other:?}"));
                }
            }
        }
    }
}

/// What the daemon decided for a keyed C/C++ invocation.
#[derive(Debug)]
pub enum CcDecision {
    /// The cache holds the object at this path: clone it to the output and
    /// replay `diagnostics`.
    Hit {
        object: PathBuf,
        diagnostics: CcDiagnostics,
    },
    /// Run the compiler, then call [`WrapperConnection::cc_report`].
    Miss,
    /// The daemon could not consult the cache (the message says why): run
    /// the compiler and report nothing.
    Bypass(String),
}

/// What the daemon decided for an unpreprocessed C/C++ invocation.
#[derive(Debug)]
pub enum CcPlanDecision {
    /// Direct-mode hit: write any depfile, clone `object` to `output_path`,
    /// replay `diagnostics`, and exit 0 without spawning the compiler.
    DirectHit {
        object: PathBuf,
        output_path: PathBuf,
        depfile: Option<(PathBuf, Vec<u8>)>,
        diagnostics: CcDiagnostics,
    },
    /// Run `cc -E` (and `cc --version` only when `compiler_fingerprint` is
    /// `None`), then send [`WrapperConnection::cc_preprocessed`].
    Preprocess {
        compiler_fingerprint: Option<Vec<u8>>,
    },
    /// Not cacheable or CC cache disabled: run the real compiler directly.
    Passthrough,
    /// The daemon could not consult the cache (the message says why): run
    /// the compiler and report nothing.
    Bypass(String),
}

/// What the daemon answered to an initial [`Plan`] request for a rustc
/// invocation.
#[derive(Debug)]
pub enum PlanDecision {
    /// The outputs are already in place; exit 0 after writing the replayed
    /// `stdout` and `stderr` bytes (including synthesized artifact
    /// notifications) cargo is owed (`stow#633`, `stow#1879`).
    Served(ServedOutput),
    /// Run exactly this command — the build's own arguments are already in
    /// it — then call [`Conversation::report`] with its outcome on this
    /// connection.
    Compile {
        /// The executable to run.
        executable: OsString,
        /// Its arguments.
        args: Vec<OsString>,
        /// Whether to pipe and tee `stdout` and `stderr` live and return
        /// captured diagnostics in the report (`stow#1879`).
        capture_diagnostics: bool,
    },
    /// Run a sandboxed `rustc --emit=dep-info` probe inside this wrapper
    /// process, creating the temporary `.d` file inside `temp_dir`, then
    /// report the result via [`Conversation::dep_info_probed`] on the same
    /// connection (`stow#1927`).
    DepInfoProbe {
        /// The rustc executable to run.
        executable: PathBuf,
        /// Base probe arguments (without `--emit=dep-info=...`).
        args: Vec<OsString>,
        /// Writable directory inside the build's target/build roots for the
        /// temporary `.d` file.
        temp_dir: PathBuf,
    },
}

/// What the daemon decided for a rustc invocation.
#[derive(Debug)]
pub enum Decision {
    /// The outputs are already in place; exit 0 after writing the replayed
    /// `stdout` and `stderr` bytes (including synthesized artifact
    /// notifications) cargo is owed (`stow#633`, `stow#1879`).
    Served(ServedOutput),
    /// Run exactly this command — the build's own arguments are already in
    /// it — then call [`WrapperConnection::report`] with its outcome on
    /// this connection.
    Compile {
        /// The executable to run.
        executable: OsString,
        /// Its arguments.
        args: Vec<OsString>,
        /// Whether to pipe and tee `stdout` and `stderr` live and return
        /// captured diagnostics in the report (`stow#1879`).
        capture_diagnostics: bool,
    },
}

/// Outcome of writing a pipelined request to a blocking stream.
#[derive(Debug)]
pub enum WriteOutcome {
    /// Every byte was written and flushed.
    Sent,
    /// The peer already wrote an early reply or closed before draining the
    /// full request; read any buffered response frame before surfacing this
    /// transport error.
    PeerRespondedOrClosed(String),
}

/// The first reply to a replay is bounded by the handoff as well as
/// the per-frame idle timeout. Progress starts a normal idle interval.
#[derive(Clone, Copy)]
pub struct ReplyWait<'a> {
    answer: Duration,
    handoff: Option<&'a Succession>,
}

impl ReplyWait<'_> {
    fn remaining(&self) -> std::result::Result<Duration, String> {
        self.handoff.map_or(Ok(self.answer), |succession| {
            succession
                .limits(std::time::Instant::now())
                .map(|settings| settings.answer)
                .map_err(|error| format!("{error:#}"))
        })
    }
}

/// Blocking transport used by [`SyncWrapperStream`] on the wrapper fast path
/// (stow#610): a Unix domain socket on Unix, a named pipe on Windows, or a
/// loopback TCP stream in tests.
pub trait BlockingFrameStream: Sized {
    /// Send a request, if any, and read one frame. A daemon may reply
    /// without draining the entire request.
    ///
    /// # Errors
    ///
    /// A transport failure, a malformed frame or an expired deadline.
    fn next_frame(
        &mut self,
        request: Option<Vec<u8>>,
        wait: ReplyWait<'_>,
    ) -> std::result::Result<Frame, String>;

    /// Close the underlying stream cleanly.
    ///
    /// # Errors
    ///
    /// Any shutdown failure.
    fn close_stream(self) -> std::result::Result<(), String>;
}

#[cfg(unix)]
fn write_all_or_early_reply_unix<S: std::os::fd::AsRawFd + std::io::Write>(
    stream: &mut S,
    set_nonblocking: impl Fn(&S, bool) -> std::io::Result<()>,
    bytes: &[u8],
    timeout: Duration,
) -> std::result::Result<WriteOutcome, String> {
    set_nonblocking(stream, true)
        .map_err(|error| format!("configure non-blocking daemon write: {error}"))?;
    let outcome = write_loop_nonblocking_unix(stream, bytes, timeout);
    let _ = set_nonblocking(stream, false);
    outcome
}

#[cfg(unix)]
fn write_loop_nonblocking_unix<S: std::os::fd::AsRawFd + std::io::Write>(
    stream: &mut S,
    bytes: &[u8],
    timeout: Duration,
) -> std::result::Result<WriteOutcome, String> {
    let deadline = std::time::Instant::now() + timeout;
    let mut offset = 0;
    while offset < bytes.len() {
        match stream.write(&bytes[offset..]) {
            Ok(0) => {
                return Ok(WriteOutcome::PeerRespondedOrClosed(
                    "send a request to the stow daemon: unexpected EOF".to_owned(),
                ));
            }
            Ok(written) => offset += written,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(WriteOutcome::PeerRespondedOrClosed(format!(
                    "send a request to the stow daemon: {error}"
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err("send a request to the stow daemon: timed out".to_owned());
                }
                let timeout_ms = i32::try_from(remaining.as_millis())
                    .unwrap_or(i32::MAX)
                    .max(1);
                let mut pfd = libc::pollfd {
                    fd: stream.as_raw_fd(),
                    events: libc::POLLIN | libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: `pfd` points to a single valid `pollfd` for the duration of the call.
                let ready = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
                if ready < 0 {
                    let poll_error = std::io::Error::last_os_error();
                    if poll_error.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(format!("send a request to the stow daemon: {poll_error}"));
                }
                if ready == 0 {
                    return Err("send a request to the stow daemon: timed out".to_owned());
                }
                if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                    return Ok(WriteOutcome::PeerRespondedOrClosed(
                        "send a request to the stow daemon: peer responded before draining request"
                            .to_owned(),
                    ));
                }
            }
            Err(error) => return Err(format!("send a request to the stow daemon: {error}")),
        }
    }
    Ok(WriteOutcome::Sent)
}

#[cfg(not(unix))]
fn write_all_or_closed<W: std::io::Write>(
    writer: &mut W,
    bytes: &[u8],
) -> std::result::Result<WriteOutcome, String> {
    match writer.write_all(bytes).and_then(|()| writer.flush()) {
        Ok(()) => Ok(WriteOutcome::Sent),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(WriteOutcome::PeerRespondedOrClosed(format!(
                "send a request to the stow daemon: {error}"
            )))
        }
        Err(error) => Err(format!("send a request to the stow daemon: {error}")),
    }
}

fn read_reply(
    stream: &mut impl std::io::Read,
    answer: Duration,
    write: WriteOutcome,
) -> std::result::Result<Frame, String> {
    match (read_frame_sync(stream), write) {
        (Ok(Some(frame)), _) => Ok(frame),
        (_, WriteOutcome::PeerRespondedOrClosed(error))
        | (Err(SyncReadError::Failed(error)), WriteOutcome::Sent) => Err(error),
        (Ok(None), _) => Err("the stow daemon closed the connection without answering".to_owned()),
        (Err(SyncReadError::TimedOut), _) => Err(format!(
            "the stow daemon did not answer or report progress within {} s",
            answer.as_secs_f64()
        )),
    }
}

#[cfg(unix)]
fn socket_frame<S: std::os::fd::AsRawFd + std::io::Read + std::io::Write>(
    stream: &mut S,
    request: Option<Vec<u8>>,
    wait: ReplyWait<'_>,
    nonblocking: impl Fn(&S, bool) -> std::io::Result<()>,
    bound: impl Fn(&S, Duration) -> Result<()>,
) -> std::result::Result<Frame, String> {
    let write = match request {
        Some(bytes) => {
            write_all_or_early_reply_unix(stream, nonblocking, &bytes, wait.remaining()?)?
        }
        None => WriteOutcome::Sent,
    };
    let remaining = wait.remaining()?;
    if remaining == wait.answer {
        return read_reply(stream, remaining, write);
    }
    bound(stream, remaining).map_err(|error| format!("{error:#}"))?;
    let frame = read_reply(stream, remaining, write)?;
    bound(stream, wait.answer).map_err(|error| format!("{error:#}"))?;
    Ok(frame)
}

#[cfg(unix)]
impl BlockingFrameStream for std::os::unix::net::UnixStream {
    fn next_frame(
        &mut self,
        request: Option<Vec<u8>>,
        wait: ReplyWait<'_>,
    ) -> std::result::Result<Frame, String> {
        socket_frame(
            self,
            request,
            wait,
            Self::set_nonblocking,
            super::start::bound_stream,
        )
    }

    fn close_stream(self) -> std::result::Result<(), String> {
        match self.shutdown(std::net::Shutdown::Both) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotConnected => Ok(()),
            Err(error) => Err(format!("close the stow daemon connection: {error}")),
        }
    }
}

/// Named pipes have no socket timeout. Move the buffer into the same
/// bounded exchange as the read so a peer that stops reading cannot
/// hold a wrapper in a synchronous write or flush.
#[cfg(windows)]
fn pipe_frame(
    stream: std::io::Result<impl std::io::Read + std::io::Write + Send + 'static>,
    request: Option<Vec<u8>>,
    wait: ReplyWait<'_>,
) -> std::result::Result<Frame, String> {
    let mut stream = stream.map_err(|error| format!("clone daemon connection: {error}"))?;
    let answer = wait.remaining()?;
    super::start::with_deadline(answer, move || {
        let write = match request {
            Some(bytes) => write_all_or_closed(&mut stream, &bytes),
            None => Ok(WriteOutcome::Sent),
        };
        Ok(write.and_then(|outcome| read_reply(&mut stream, answer, outcome)))
    })
    .map_err(|error| format!("{error:#}"))?
}

#[cfg(windows)]
impl BlockingFrameStream for std::fs::File {
    fn next_frame(
        &mut self,
        request: Option<Vec<u8>>,
        wait: ReplyWait<'_>,
    ) -> std::result::Result<Frame, String> {
        pipe_frame(self.try_clone(), request, wait)
    }

    fn close_stream(self) -> std::result::Result<(), String> {
        drop(self);
        Ok(())
    }
}

impl BlockingFrameStream for std::net::TcpStream {
    fn next_frame(
        &mut self,
        request: Option<Vec<u8>>,
        wait: ReplyWait<'_>,
    ) -> std::result::Result<Frame, String> {
        #[cfg(unix)]
        {
            socket_frame(
                self,
                request,
                wait,
                Self::set_nonblocking,
                |stream, answer| {
                    stream
                        .set_read_timeout(Some(answer))
                        .wrap_err("bound the daemon reply")
                },
            )
        }
        #[cfg(windows)]
        {
            pipe_frame(self.try_clone(), request, wait)
        }
    }

    fn close_stream(self) -> std::result::Result<(), String> {
        match self.shutdown(std::net::Shutdown::Both) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotConnected => Ok(()),
            Err(error) => Err(format!("close the stow daemon connection: {error}")),
        }
    }
}

/// Synchronous wrapper conversation over a blocking stream: zero async
/// runtime, zero extra threads on Unix (stow#610).
#[derive(Debug)]
pub struct SyncWrapperStream<S> {
    stream: S,
    greeting: Option<Hello>,
    answer: Duration,
    reach: Option<Reach>,
}

impl<S: BlockingFrameStream> SyncWrapperStream<S> {
    /// Start a synchronous wrapper conversation over `stream`.
    pub fn new(stream: S, session: SessionRef, answer: Duration, executable: &Path) -> Self {
        Self {
            stream,
            greeting: Some(Hello::new(Role::Wrapper { session }, executable)),
            answer,
            reach: None,
        }
    }

    /// Name the daemon in every failure of this conversation.
    #[must_use]
    pub fn reaching(mut self, reach: Reach) -> Self {
        self.reach = Some(reach);
        self
    }

    /// Send `request` and read its answer synchronously.
    ///
    /// # Errors
    ///
    /// The daemon closes the connection, goes quiet for longer than the
    /// answer bound, refuses the request, or is giving way to another stow.
    pub fn exchange(&mut self, request: &WrapperRequest) -> std::result::Result<Answer, String> {
        match self.exchange_replayable(request)? {
            Exchanged::Answer(answer) => Ok(answer),
            Exchanged::Retiring { stow_version, .. } => Err(self.explain(&format!(
                "the stow daemon (stow {stow_version}) is giving way to another stow and did not serve the request"
            ))),
            Exchanged::TooOld { reason, .. } => Err(self.explain(&format!(
                "the stow daemon refused the request: {reason}"
            ))),
        }
    }

    /// [`Self::exchange`], reporting retiring/too-old daemons so a caller
    /// that can reconnect replays the request.
    ///
    /// # Errors
    ///
    /// The daemon closes the connection, times out, or refuses the request.
    pub fn exchange_replayable(
        &mut self,
        request: &WrapperRequest,
    ) -> std::result::Result<Exchanged, String> {
        self.exchange_with(request, None)
    }

    fn exchange_with(
        &mut self,
        request: &WrapperRequest,
        handoff: Option<&Succession>,
    ) -> std::result::Result<Exchanged, String> {
        self.next_frame(Some(request), handoff)
            .and_then(|frame| self.responses(frame))
            .map_err(|failure| self.explain(&failure))
    }

    fn explain(&self, failure: &str) -> String {
        self.reach
            .as_ref()
            .map_or_else(|| failure.to_owned(), |reach| reach.explain(failure))
    }

    fn next_frame(
        &mut self,
        request: Option<&WrapperRequest>,
        handoff: Option<&Succession>,
    ) -> std::result::Result<Frame, String> {
        let bytes = if let Some(request) = request {
            let mut bytes = match self.greeting.take() {
                Some(hello) => encode(&hello).map_err(|error| error.to_string())?,
                None => Vec::new(),
            };
            bytes.extend(encode(request).map_err(|error| error.to_string())?);
            Some(bytes)
        } else {
            None
        };
        self.stream.next_frame(
            bytes,
            ReplyWait {
                answer: self.answer,
                handoff,
            },
        )
    }

    fn responses(&mut self, mut frame: Frame) -> std::result::Result<Exchanged, String> {
        loop {
            match read_response(&frame).map_err(|error| error.to_string())? {
                Response::Event(Event::Log(record)) => record_wrapper_log(&record),
                Response::Working | Response::Event(_) => {}
                Response::Answer(Answer::Describe) => {
                    let environment = BuildEnvironment::current()?;
                    frame = self.next_frame(Some(&WrapperRequest::Describe(environment)), None)?;
                    continue;
                }
                Response::Answer(answer) => return Ok(Exchanged::Answer(answer)),
                Response::Retiring {
                    stow_version,
                    until_millis,
                } => {
                    return Ok(Exchanged::Retiring {
                        stow_version,
                        until: Duration::from_millis(until_millis),
                    });
                }
                Response::Rejected { reason } if !can_retire(frame.protocol) => {
                    return Ok(Exchanged::TooOld {
                        protocol: frame.protocol,
                        reason,
                    });
                }
                Response::Rejected { reason } => {
                    return Err(format!("the stow daemon refused the request: {reason}"));
                }
                other => {
                    return Err(format!("the stow daemon answered a request with {other:?}"));
                }
            }
            frame = self.next_frame(None, None)?;
        }
    }

    /// End the synchronous conversation.
    ///
    /// # Errors
    ///
    /// The stream cannot be shut down.
    pub fn close(self) -> std::result::Result<(), String> {
        self.stream.close_stream()
    }
}

/// A conversation with the daemon, with what it takes to start it again
/// on a new connection: a daemon that gives way to another stow answers
/// the first request with nothing done, and the wrapper makes it again.
pub struct DirectConnection {
    stream: SyncWrapperStream<SyncStream>,
    session: SessionRef,
    succession: Succession,
    reach: Reach,
}

impl DirectConnection {
    fn exchange(&mut self, request: &WrapperRequest) -> std::result::Result<Answer, String> {
        let mut ended = None;
        loop {
            let replay = self.succession.replaying().then_some(&self.succession);
            let (stow_version, until) = match self.stream.exchange_with(request, replay)? {
                Exchanged::Answer(answer) => {
                    if replay.is_some() {
                        self.succession.served();
                    }
                    return Ok(answer);
                }
                Exchanged::Retiring {
                    stow_version,
                    until,
                } => (stow_version, until),
                Exchanged::TooOld { protocol, reason } => {
                    let pid = server_pid(&self.stream.stream).ok();
                    ended = end_too_old(ended, protocol, &reason, pid, self.succession.settings)
                        .map_err(|error| self.reach.explain(&format!("{error:#}")))?;
                    self.reconnect()?;
                    continue;
                }
            };
            let pause = self
                .succession
                .retiring(std::time::Instant::now(), &stow_version, until)
                .map_err(|error| self.reach.explain(&format!("{error:#}")))?;
            std::thread::sleep(pause);
            self.reconnect()?;
        }
    }

    /// A new conversation with whichever daemon serves now, which says
    /// hello again: the request that follows is the one made before,
    /// byte for byte.
    fn reconnect(&mut self) -> std::result::Result<(), String> {
        let stream = connect_sync(&mut self.succession)
            .map_err(|error| self.reach.explain(&format!("{error:#}")))?;
        self.stream = SyncWrapperStream::new(
            stream,
            self.session.clone(),
            self.succession.settings.answer,
            &self.succession.exe,
        )
        .reaching(self.reach.clone());
        Ok(())
    }
}

/// A wrapper's synchronous connection to its build's session, kept open
/// across the plan and the report so the compile's outcome reaches the same
/// conversation — pure std, zero async runtime (stow#610).
pub enum WrapperConnection {
    /// Straight to the daemon.
    Direct(Box<DirectConnection>),
    /// Through the driver's relay inside a sandbox.
    Relay {
        client: heel::IpcClient,
        connection: u64,
    },
}

impl WrapperConnection {
    /// Connect to the session `link` names synchronously.
    ///
    /// # Errors
    ///
    /// Any connection failure. The caller fails the build: a session the
    /// environment names that cannot be reached means the daemon is gone,
    /// and a build that quietly stops using the cache is the failure that
    /// hides.
    pub fn open(link: &SessionLink) -> std::result::Result<Self, String> {
        match link {
            SessionLink::Direct(id) => Self::open_direct(SessionRef::Id(*id)),
            SessionLink::Cargo => Self::open_direct(SessionRef::Cargo {
                cargo: std::env::var_os("CARGO").map(|cargo| os_bytes::encode(&cargo)),
                // A wrapper that does not trace takes the warnings the
                // daemon returns to it and nothing more.
                rust_log: crate::wrapper_tracing_requested(
                    std::env::var_os(crate::STOW_TRACE_WRAPPED_COMPILERS_ENV).as_deref(),
                )
                .then(|| std::env::var("RUST_LOG").ok())
                .flatten(),
            }),
            SessionLink::Relay(path) => {
                let client = heel::IpcClient::connect(path.clone()).map_err(|error| {
                    format!("connect to the build's relay over heel IPC: {error}")
                })?;
                Ok(Self::Relay {
                    client,
                    connection: mint_connection_id(),
                })
            }
        }
    }

    /// A conversation with the daemon, started from the runtime executable
    /// when it is down.
    fn open_direct(session: SessionRef) -> std::result::Result<Self, String> {
        let exe = runtime_executable()?;
        let settings = Settings::from_env().map_err(|error| error.to_string())?;
        // With no run directory there is no endpoint, log or pid to name.
        let reach = Reach::locate_sync()
            .map_err(|error| format!("{error:#} ({NO_BUILD_WITHOUT_DAEMON})"))?;
        let mut succession = Succession::new(settings, &exe);
        let stream =
            connect_sync(&mut succession).map_err(|error| reach.explain(&format!("{error:#}")))?;
        Ok(Self::Direct(Box::new(DirectConnection {
            stream: SyncWrapperStream::new(stream, session.clone(), settings.answer, &exe)
                .reaching(reach.clone()),
            session,
            succession,
            reach,
        })))
    }

    /// Ask the daemon to plan a C/C++ compile via its cached compiler
    /// fingerprint and direct-mode header manifests before the wrapper spawns
    /// `--version` or `-E`.
    ///
    /// # Errors
    ///
    /// Transport failures and unexpected response variants.
    pub fn cc_plan(
        &mut self,
        request: CcPlanRequest,
    ) -> std::result::Result<CcPlanDecision, String> {
        match self
            .exchange(&WrapperRequest::CcPlan(request))?
            .ok_or_else(no_answer)?
        {
            Answer::CcDirectHit {
                object,
                output_path,
                depfile,
                diagnostics,
            } => {
                let object = os_bytes::decode(&object)
                    .map(PathBuf::from)
                    .map_err(|error| {
                        format!("the daemon named an undecodable object path: {error}")
                    })?;
                let output_path =
                    os_bytes::decode(&output_path)
                        .map(PathBuf::from)
                        .map_err(|error| {
                            format!("the daemon named an undecodable output path: {error}")
                        })?;
                let depfile = depfile
                    .map(|write| {
                        let path = write.path().map_err(|error| {
                            format!("the daemon named an undecodable depfile path: {error}")
                        })?;
                        Ok::<_, String>((path, write.contents))
                    })
                    .transpose()?;
                Ok(CcPlanDecision::DirectHit {
                    object,
                    output_path,
                    depfile,
                    diagnostics,
                })
            }
            Answer::CcPreprocess {
                compiler_fingerprint,
            } => Ok(CcPlanDecision::Preprocess {
                compiler_fingerprint,
            }),
            Answer::CcPassthrough => Ok(CcPlanDecision::Passthrough),
            Answer::Failed { message } => Ok(CcPlanDecision::Bypass(message)),
            other => Err(format!(
                "the daemon answered a C/C++ plan with {other:?}, which is not a C/C++ plan decision"
            )),
        }
    }

    /// Report preprocessed C/C++ cache-key and direct-mode header metadata
    /// after [`CcPlanDecision::Preprocess`].
    ///
    /// # Errors
    ///
    /// Transport failures and unexpected response variants.
    pub fn cc_preprocessed(
        &mut self,
        request: CcPreprocessedRequest,
    ) -> std::result::Result<CcDecision, String> {
        match self
            .exchange(&WrapperRequest::CcPreprocessed(request))?
            .ok_or_else(no_answer)?
        {
            Answer::CcHit {
                object,
                diagnostics,
            } => os_bytes::decode(&object)
                .map(|object| CcDecision::Hit {
                    object: PathBuf::from(object),
                    diagnostics,
                })
                .map_err(|error| format!("the daemon named an undecodable object path: {error}")),
            Answer::CcMiss => Ok(CcDecision::Miss),
            Answer::Failed { message } => Ok(CcDecision::Bypass(message)),
            other => Err(format!(
                "the daemon answered a preprocessed C/C++ lookup with {other:?}, which is not a cache decision"
            )),
        }
    }

    /// Report the compile a [`CcDecision::Miss`] sent the wrapper to run and
    /// wait for the receipt. The receipt follows the object's snapshot and
    /// precedes its store, so the wrapper exits with the compiler.
    ///
    /// # Errors
    ///
    /// Transport failures and an answer that is not a receipt. A report the
    /// daemon refuses — an output outside the build's target directory — is
    /// `Ok(Some(reason))`: the compile succeeded and only the cache did not
    /// take it.
    pub fn cc_report(
        &mut self,
        cache_key: &str,
        output_path: &Path,
        success: bool,
        diagnostics: CcDiagnostics,
        diagnostics_truncated: bool,
    ) -> std::result::Result<Option<String>, String> {
        let report = CcCompiled::new(
            cache_key.to_owned(),
            output_path,
            success,
            diagnostics,
            diagnostics_truncated,
        );
        match self
            .exchange(&WrapperRequest::CcCompiled(report))?
            .ok_or_else(no_answer)?
        {
            Answer::Received => Ok(None),
            Answer::Failed { message } => Ok(Some(message)),
            other => Err(format!("the daemon answered a C/C++ report with {other:?}")),
        }
    }

    /// Ask the daemon whether a crates.io build-script execution can be served
    /// from cache or should run locally.
    ///
    /// # Errors
    ///
    /// Transport failures and unexpected answer variants.
    pub fn build_script_plan(
        &mut self,
        request: BuildScriptPlanRequest,
    ) -> std::result::Result<BuildScriptDecision, String> {
        match self
            .exchange(&WrapperRequest::BuildScriptPlan(request))?
            .ok_or_else(no_answer)?
        {
            Answer::BuildScriptHit { stdout, stderr } => {
                Ok(BuildScriptDecision::Hit { stdout, stderr })
            }
            Answer::BuildScriptPassthrough | Answer::Failed { .. } => {
                Ok(BuildScriptDecision::Passthrough)
            }
            other => Err(format!(
                "the daemon answered a build-script plan with {other:?}"
            )),
        }
    }

    /// End the conversation, which ends the connection's flight on the
    /// daemon.
    ///
    /// # Errors
    ///
    /// A stream that cannot be shut down, or a close the relay could not
    /// deliver.
    pub fn close(self) -> std::result::Result<(), String> {
        match self {
            Self::Direct(direct) => direct.stream.close(),
            Self::Relay {
                mut client,
                connection,
            } => {
                let call = RelayCall {
                    connection,
                    body: RelayBody::Close,
                };
                client
                    .call::<_, Option<Answer>>(RELAY_METHOD, &call)
                    .map(|_| ())
                    .map_err(|error| format!("close the relay conversation: {error}"))
            }
        }
    }

    fn exchange(
        &mut self,
        request: &WrapperRequest,
    ) -> std::result::Result<Option<Answer>, String> {
        match self {
            Self::Direct(direct) => direct.exchange(request).map(Some),
            Self::Relay { client, connection } => {
                let call = RelayCall {
                    connection: *connection,
                    body: RelayBody::Request(request.clone()),
                };
                client
                    .call::<_, Option<Answer>>(RELAY_METHOD, &call)
                    .map_err(|error| format!("relay IPC call: {error}"))
            }
        }
    }
}

/// A wrapper's synchronous conversation with its session on the daemon, as a
/// rustc wrapper has it: ask what to do with an invocation, and report the
/// compile the answer sent it to run.
pub trait Conversation {
    /// Send `request` and wait for the daemon's answer.
    ///
    /// # Errors
    ///
    /// The daemon closes the connection, goes quiet for longer than the
    /// answer bound, or refuses the request.
    fn exchange(&mut self, request: &WrapperRequest) -> std::result::Result<Answer, String>;

    /// Ask what to do with one rustc invocation.
    ///
    /// # Errors
    ///
    /// Transport failures, and a daemon that answers with a failure of its
    /// own.
    fn plan(
        &mut self,
        executable: &std::ffi::OsStr,
        args: &[OsString],
    ) -> std::result::Result<PlanDecision, String> {
        let plan = Plan::new(
            executable,
            args,
            crate::daemon::wrapper::InvocationEnv::current(),
        );
        match Conversation::exchange(self, &WrapperRequest::Plan(plan))? {
            Answer::Served(output) => Ok(PlanDecision::Served(output)),
            Answer::Compile(command) => Ok(PlanDecision::Compile {
                executable: command.executable()?,
                args: command.args()?,
                capture_diagnostics: command.capture_diagnostics,
            }),
            Answer::DepInfoProbe {
                executable,
                args,
                temp_dir,
            } => Ok(PlanDecision::DepInfoProbe {
                executable: os_bytes::decode(&executable).map(PathBuf::from)?,
                args: args
                    .iter()
                    .map(|arg| os_bytes::decode(arg))
                    .collect::<std::result::Result<Vec<_>, _>>()?,
                temp_dir: os_bytes::decode(&temp_dir).map(PathBuf::from)?,
            }),
            Answer::Failed { message } => Err(message),
            other => Err(format!(
                "the daemon answered a plan with {other:?}, which is not a decision"
            )),
        }
    }

    /// Report the result of a wrapper-executed sandboxed
    /// `rustc --emit=dep-info` probe requested by [`PlanDecision::DepInfoProbe`]
    /// and wait for the final decision on the same connection (`stow#1927`).
    ///
    /// # Errors
    ///
    /// Transport failures, a daemon failure, or a non-final answer variant.
    fn dep_info_probed(
        &mut self,
        mut probe: impl FnMut() -> DepInfoProbed,
    ) -> std::result::Result<Decision, String> {
        let mut answer = Conversation::exchange(self, &WrapperRequest::DepInfoProbed(probe()))?;
        if matches!(answer, Answer::RepeatExpansion) {
            answer = Conversation::exchange(self, &WrapperRequest::DepInfoProbed(probe()))?;
        }
        match answer {
            Answer::Served(output) => Ok(Decision::Served(output)),
            Answer::Compile(command) => Ok(Decision::Compile {
                executable: command.executable()?,
                args: command.args()?,
                capture_diagnostics: command.capture_diagnostics,
            }),
            Answer::Failed { message } => Err(message),
            other => Err(format!(
                "the daemon answered a dep-info probe report with {other:?}, which is not a final decision"
            )),
        }
    }

    /// Report the compile the daemon asked for and wait for its receipt.
    /// The receipt precedes the daemon's bookkeeping, so the wrapper exits
    /// as soon as rustc has and its unit is already recorded as exited
    /// (stow#1431).
    ///
    /// # Errors
    ///
    /// Transport failures, and a daemon that refuses the report.
    fn report(
        &mut self,
        success: bool,
        compile_time: Duration,
        diagnostics: RustcDiagnostics,
        diagnostics_truncated: bool,
    ) -> std::result::Result<(), String> {
        let report = Compiled {
            success,
            compile_millis: crate::duration_millis(compile_time),
            diagnostics,
            diagnostics_truncated,
        };
        match Conversation::exchange(self, &WrapperRequest::Compiled(report))? {
            Answer::Received => Ok(()),
            Answer::Failed { message } => Err(message),
            other => Err(format!("the daemon answered a report with {other:?}")),
        }
    }
}

impl<S: BlockingFrameStream> Conversation for SyncWrapperStream<S> {
    fn exchange(&mut self, request: &WrapperRequest) -> std::result::Result<Answer, String> {
        Self::exchange(self, request)
    }
}

impl Conversation for WrapperConnection {
    fn exchange(&mut self, request: &WrapperRequest) -> std::result::Result<Answer, String> {
        Self::exchange(self, request)?.ok_or_else(no_answer)
    }
}

/// What the daemon told a build-script thin-client wrapper to do.
#[derive(Debug, PartialEq, Eq)]
pub enum BuildScriptDecision {
    /// Cached (or sandbox-verified) `OUT_DIR` has already been materialized;
    /// write `stdout` and `stderr` and exit 0.
    Hit { stdout: Vec<u8>, stderr: Vec<u8> },
    /// Ineligible, caching disabled, or confined execution fell back; run real
    /// binary directly without reporting.
    Passthrough,
}

/// The executable that starts the daemon: the runtime. A wrapper is the
/// runtime under a wrapper's name, which would play that wrapper's role
/// again, so the `stow-runtime` link beside it is used instead.
fn runtime_executable() -> std::result::Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|error| format!("resolve this wrapper's own executable: {error}"))?;
    Ok(if stow_shim::WrapperRole::from_program(&exe).is_some() {
        stow_shim::runtime_executable_beside(&exe)
    } else {
        exe
    })
}

fn no_answer() -> String {
    "the relay answered a two-way request with nothing".to_owned()
}

/// A build's session on the daemon, as its driver holds it.
///
/// The control connection's lifetime is the session's: dropping this
/// closes it, and the daemon ends the session without journaling.
#[derive(Debug)]
pub struct DaemonSession {
    id: SessionId,
    writer: WriteHalf<Stream>,
    resolution_done: crate::ResolutionDone,
    ended: oneshot::Receiver<SessionEnd>,
    lost: watch::Receiver<Option<String>>,
    reader: tokio::task::JoinHandle<()>,
    settings: Settings,
    log: PathBuf,
}

impl DaemonSession {
    /// Open the session `facts` describe on the daemon, starting the
    /// daemon from `exe` when it is down.
    ///
    /// # Errors
    ///
    /// The daemon cannot be reached, refuses the session or does not
    /// answer within the answer bound.
    pub async fn open(exe: PathBuf, facts: SessionFacts, settings: Settings) -> Result<Self> {
        let run_dir = run_dir().await?;
        let log = run_dir.log();
        let mut bytes = encode(&Hello::new(Role::Control, &exe))?;
        bytes.extend(encode(&ControlRequest::OpenSession(Box::new(facts)))?);
        let mut succession = Succession::new(settings, &exe);
        let (stream, id) = loop {
            let mut stream;
            (stream, succession) = connect_starting(succession).await?;
            let settings = succession.limits(std::time::Instant::now())?;
            let opened = control_reply(&mut stream, &bytes, settings.answer)
                .await
                .wrap_err_with(|| {
                    format!(
                        "open a session on the stow daemon ({})",
                        describe_daemon(&log)
                    )
                })?;
            match read_response(&opened)? {
                Response::SessionOpened { session } => break (stream, session),
                // The daemon is giving way to another stow and acted on
                // nothing: the same facts go to whichever daemon serves
                // next.
                Response::Retiring {
                    stow_version,
                    until_millis,
                } => {
                    let pause = succession
                        .retiring(
                            std::time::Instant::now(),
                            &stow_version,
                            Duration::from_millis(until_millis),
                        )
                        .wrap_err_with(|| {
                            format!(
                                "open a session on the stow daemon ({})",
                                describe_daemon(&log)
                            )
                        })?;
                    tokio::time::sleep(pause).await;
                }
                Response::Rejected { reason } => {
                    return Err(stow_types::stow_error!(
                        "the stow daemon ({}) refused the session: {reason}",
                        describe_daemon(&log)
                    ));
                }
                other => {
                    return Err(stow_types::stow_error!(
                        "the stow daemon ({}) answered OpenSession with {other:?}",
                        describe_daemon(&log)
                    ));
                }
            }
        };
        let (read, writer) = tokio::io::split(stream);
        let resolution_done = crate::ResolutionDone::pending();
        let (ended_sender, ended) = oneshot::channel();
        let (lost_sender, lost) = watch::channel(None);
        let reader = tokio::spawn(read_events(
            read,
            resolution_done.clone(),
            ended_sender,
            lost_sender,
            log.clone(),
            // The session's spans hang under the span the driver opened
            // it in.
            SpanMirror::under(tracing::Span::current()),
        ));
        Ok(Self {
            id,
            writer,
            resolution_done,
            ended,
            lost,
            reader,
            settings,
            log,
        })
    }

    /// The session's id, which every wrapper of the build names.
    #[must_use]
    pub const fn id(&self) -> SessionId {
        self.id
    }

    /// The signal that cargo's resolution is over.
    #[must_use]
    pub fn resolution_done(&self) -> crate::ResolutionDone {
        self.resolution_done.clone()
    }

    /// Resolves, with why, if the control connection ends before the
    /// session was ended: the daemon died or dropped the session. Never
    /// resolves otherwise.
    pub async fn lost(&self) -> String {
        let mut lost = self.lost.clone();
        // The borrow the wait returns is not `Send`: the verdict is copied
        // out before anything else is awaited.
        let verdict = lost
            .wait_for(Option::is_some)
            .await
            .map(|reason| reason.clone().unwrap_or_default());
        match verdict {
            Ok(reason) => reason,
            // The reader ended without a verdict only after the session
            // ended, which `lost`'s callers have stopped listening for.
            Err(_) => std::future::pending().await,
        }
    }

    /// End the session: the daemon drains the build's bookkeeping, writes
    /// its miss journal and answers with what it found.
    ///
    /// # Errors
    ///
    /// The daemon is gone, or does not answer within the drain budget and
    /// the answer bound.
    pub async fn end(mut self) -> Result<SessionEnd> {
        let outcome = async {
            let frame = encode(&ControlRequest::EndSession)?;
            self.writer
                .write_all(&frame)
                .await
                .wrap_err("send EndSession to the daemon")?;
            self.writer.flush().await.wrap_err("send EndSession")?;
            let bound = CONNECTION_DRAIN_BUDGET + self.settings.answer;
            match tokio::time::timeout(bound, &mut self.ended).await {
                Ok(Ok(end)) => Ok(end),
                Ok(Err(_)) => Err(stow_types::stow_error!(
                    "the connection closed before the session ended: {}",
                    self.lost.borrow().clone().unwrap_or_default()
                )),
                Err(_) => Err(stow_types::stow_error!(
                    "no answer within {} s",
                    bound.as_secs()
                )),
            }
        }
        .await
        .wrap_err_with(|| {
            format!(
                "end the build's session on the stow daemon ({})",
                describe_daemon(&self.log)
            )
        });
        self.reader.abort();
        outcome
    }
}

impl Drop for DaemonSession {
    fn drop(&mut self) {
        // The reader owns the read half: stopping it and dropping the
        // write half closes the connection, which ends the session.
        self.reader.abort();
    }
}

/// Read the control connection until it ends: complete the resolution
/// latch, record the session's events and hand the end over.
async fn read_events(
    mut read: tokio::io::ReadHalf<Stream>,
    resolution_done: crate::ResolutionDone,
    ended: oneshot::Sender<SessionEnd>,
    lost: watch::Sender<Option<String>>,
    log: PathBuf,
    mut spans: SpanMirror,
) {
    let reason = loop {
        let frame = match read_frame_async(&mut read).await {
            Ok(Some(frame)) => frame,
            Ok(None) => break "the daemon closed the control connection".to_owned(),
            Err(error) => break format!("the control connection failed: {error}"),
        };
        match read_response(&frame) {
            Ok(Response::Event(Event::ResolutionDone)) => resolution_done.complete(),
            Ok(Response::Event(Event::Log(record))) => record_log(&record),
            Ok(Response::Event(Event::SpanOpened(record))) => spans.opened(&record),
            Ok(Response::Event(Event::SpanClosed { id })) => spans.closed(id),
            Ok(Response::SessionEnded(end)) => {
                // `end` is waiting; a driver that dropped the session has
                // no one to tell.
                let _ = ended.send(end);
                return;
            }
            Ok(Response::Rejected { reason }) => break format!("the daemon refused: {reason}"),
            Ok(other) => break format!("the daemon sent an unexpected {other:?}"),
            Err(error) => break format!("an undecodable control frame: {error}"),
        }
    };
    let _ = lost.send(Some(format!(
        "the stow daemon ({}) ended this build's session: {reason}",
        describe_daemon(&log)
    )));
}

/// Record an event the daemon sent back to a wrapper. When tracing was not
/// initialized (the default wrapper fast path, stow#610), warnings and errors
/// still reach stderr directly without constructing a tracing subscriber.
fn record_wrapper_log(record: &super::events::LogRecord) {
    use super::events::LogLevel;

    if tracing::dispatcher::has_been_set() {
        record_log(record);
        return;
    }
    match record.level {
        LogLevel::Error => eprintln!("ERROR {} daemon_target={}", record.text, record.target),
        LogLevel::Warn => eprintln!("WARN {} daemon_target={}", record.text, record.target),
        LogLevel::Info | LogLevel::Debug | LogLevel::Trace => {}
    }
}

/// Record an event the daemon's session task logged, at the level it was
/// logged at. The module that logged it rides as a field: a target is a
/// compile-time constant of the call site.
fn record_log(record: &super::events::LogRecord) {
    use super::events::LogLevel;
    let (target, text) = (&record.target, &record.text);
    match record.level {
        LogLevel::Error => tracing::error!(daemon_target = %target, "{text}"),
        LogLevel::Warn => tracing::warn!(daemon_target = %target, "{text}"),
        LogLevel::Info => tracing::info!(daemon_target = %target, "{text}"),
        LogLevel::Debug => tracing::debug!(daemon_target = %target, "{text}"),
        LogLevel::Trace => tracing::trace!(daemon_target = %target, "{text}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{STOW_SESSION_ENV, SessionLink};
    use crate::daemon::session::SessionId;

    #[tokio::test]
    async fn a_stalled_control_write_obeys_the_answer_bound() {
        use std::time::Duration;
        let (mut client, _stalled) = tokio::io::duplex(1);
        let bytes = super::encode(&super::ControlRequest::Status).unwrap();
        assert!(bytes.len() > 1);
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            super::control_reply(&mut client, &bytes, Duration::from_millis(5)),
        )
        .await
        .expect("a stalled write must time out");
        let Err(error) = result else {
            panic!("the peer never read the request")
        };
        assert!(error.to_string().contains("no answer within"), "{error}");
    }

    #[test]
    fn a_session_link_round_trips_through_its_spelling() {
        let id = SessionId::mint();
        for link in [
            SessionLink::Direct(id),
            SessionLink::Relay("/tmp/heel/ipc.sock".into()),
            SessionLink::Cargo,
        ] {
            let spelled = link.encode();
            assert_eq!(
                SessionLink::parse(spelled.to_str().expect("utf8")),
                Ok(link)
            );
        }
    }

    fn reach(dir: &std::path::Path) -> super::Reach {
        let log = dir.join("daemon.log");
        std::fs::write(&log, "INFO stow daemon serving pid=4242 endpoint=x\n").expect("log");
        super::Reach {
            endpoint: dir.join("daemon.sock"),
            run_dir: dir.to_owned(),
            log,
        }
    }

    #[test]
    fn an_unreachable_daemon_is_named_by_endpoint_run_directory_pid_and_log() {
        let dir = tempfile::tempdir().expect("dir");
        let message = reach(dir.path()).explain("connect failed");
        for part in [
            "connect failed",
            "daemon.sock",
            "pid 4242",
            "daemon.log",
            &dir.path().display().to_string(),
            "cannot run where the daemon cannot be reached",
        ] {
            assert!(message.contains(part), "{part}: {message}");
        }
    }

    fn loopback_pair() -> (std::net::TcpStream, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        let client = std::net::TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("read timeout");
        (client, server)
    }

    #[test]
    fn a_refused_request_names_the_daemon() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().expect("dir");
        let (client, mut daemon_end) = loopback_pair();
        let mut stream = super::SyncWrapperStream::new(
            client,
            super::SessionRef::Cargo {
                cargo: None,
                rust_log: None,
            },
            std::time::Duration::from_secs(5),
            std::path::Path::new("/stow"),
        )
        .reaching(reach(dir.path()));
        let refusal = super::encode(&super::Response::Rejected {
            reason: "no such cargo".to_owned(),
        })
        .expect("encode");
        daemon_end.write_all(&refusal).expect("write");
        let error = stream
            .exchange(&super::WrapperRequest::CcPolicy)
            .expect_err("refused");
        assert!(
            error.contains("no such cargo") && error.contains("pid 4242"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_daemon_that_asks_for_the_environment_is_sent_it_before_the_answer() {
        let (client, mut daemon_end) = tokio::io::duplex(1 << 20);
        let mut stream = super::WrapperStream::new(
            client,
            super::SessionRef::Cargo {
                cargo: None,
                rust_log: None,
            },
            std::time::Duration::from_secs(5),
            std::path::Path::new("/stow"),
        );
        let daemon = async move {
            // The hello and the held request arrive together.
            for _ in 0..2 {
                super::read_frame_async(&mut daemon_end)
                    .await
                    .expect("read")
                    .expect("a frame");
            }
            let describe =
                super::encode(&super::Response::Answer(super::Answer::Describe)).expect("encode");
            tokio::io::AsyncWriteExt::write_all(&mut daemon_end, &describe)
                .await
                .expect("write");
            let environment = super::read_frame_async(&mut daemon_end)
                .await
                .expect("read")
                .expect("the environment")
                .decode::<super::WrapperRequest>()
                .expect("request");
            assert!(
                matches!(environment, super::WrapperRequest::Describe(_)),
                "{environment:?}"
            );
            let answer =
                super::encode(&super::Response::Answer(super::Answer::CcMiss)).expect("encode");
            tokio::io::AsyncWriteExt::write_all(&mut daemon_end, &answer)
                .await
                .expect("write");
        };
        let (answer, ()) = tokio::join!(stream.exchange(&super::WrapperRequest::CcPolicy), daemon);
        assert_eq!(answer, Ok(super::Answer::CcMiss));
    }

    #[test]
    fn only_a_complete_early_reply_supersedes_the_request_write_error() {
        let frame = super::encode(&super::Response::Working).unwrap();
        let read = |mut input: &[u8]| {
            super::read_reply(
                &mut input,
                std::time::Duration::from_secs(1),
                super::WriteOutcome::PeerRespondedOrClosed("request failed".to_owned()),
            )
        };
        let full = read(&frame).unwrap();
        assert!(matches!(
            super::read_response(&full).unwrap(),
            super::Response::Working
        ));
        for end in 0..frame.len() {
            assert_eq!(read(&frame[..end]).err().as_deref(), Some("request failed"));
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_pipe_that_never_reads_cannot_block_a_wrapper_write() {
        use super::BlockingFrameStream as _;
        use std::time::Duration;

        let path = std::path::PathBuf::from(format!(
            r"\\.\pipe\stow-stalled-wrapper-{}-{}",
            std::process::id(),
            super::mint_connection_id()
        ));
        let server = super::super::windows::create_server(&path, true).unwrap();
        let mut client = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), server.connect())
            .await
            .unwrap()
            .unwrap();
        let exchange = tokio::task::spawn_blocking(move || {
            let wait = super::ReplyWait {
                answer: Duration::from_millis(250),
                handoff: None,
            };
            // Larger than the server's buffer. The peer never consumes it.
            client
                .next_frame(Some(vec![0; 1 << 20]), wait)
                .err()
                .expect("stalled pipe")
        });
        let error = tokio::time::timeout(Duration::from_secs(5), exchange)
            .await
            .expect("blocked in write")
            .unwrap();
        assert!(error.contains("no answer within"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_successor_restores_the_wrapper_timeout_on_its_first_reply() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        use std::path::Path;
        use std::time::{Duration, Instant};

        let settings = super::Settings {
            start: Duration::from_secs(1),
            answer: Duration::from_secs(10),
            drain: Duration::from_secs(2),
            log_bytes: 1 << 20,
        };
        let exe = Path::new("/stow");
        let mut succession = super::Succession::new(settings, exe);
        let now = Instant::now();
        let began = now.checked_sub(settings.answer).unwrap();
        let first_pause = succession
            .retiring(began, env!("CARGO_PKG_VERSION"), Duration::ZERO)
            .unwrap();
        let remaining = succession.limits(now).unwrap().answer;
        assert_eq!(remaining, settings.start);
        let (stream, mut daemon) = UnixStream::pair().unwrap();
        super::super::start::bound_stream(&stream, remaining).unwrap();
        let session = super::SessionRef::Cargo {
            cargo: None,
            rust_log: None,
        };
        let dir = tempfile::tempdir().unwrap();
        let reach = reach(dir.path());
        let mut direct = super::DirectConnection {
            stream: super::SyncWrapperStream::new(stream, session.clone(), settings.answer, exe),
            session,
            succession,
            reach,
        };
        for reply in [
            super::Response::Working,
            super::Response::Answer(super::Answer::CcMiss),
        ] {
            daemon.write_all(&super::encode(&reply).unwrap()).unwrap();
        }
        assert_eq!(
            direct.exchange(&super::WrapperRequest::CcPolicy),
            Ok(super::Answer::CcMiss)
        );
        let sock = &direct.stream.stream;
        assert_eq!(sock.read_timeout().unwrap(), Some(settings.answer));
        assert_eq!(sock.write_timeout().unwrap(), Some(settings.answer));
        let later = now + settings.answer;
        assert_eq!(
            direct
                .succession
                .retiring(later, env!("CARGO_PKG_VERSION"), Duration::ZERO)
                .unwrap(),
            first_pause
        );
    }

    /// A daemon that gives way acted on nothing: the wrapper that can
    /// reconnect is told so, and one that cannot fails naming the daemon.
    #[test]
    fn a_daemon_that_gives_way_is_reported_to_the_caller_that_can_replay() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().expect("dir");
        let retiring = super::encode(&super::Response::Retiring {
            stow_version: "0.1.0".to_owned(),
            until_millis: 2_500,
        })
        .expect("encode");
        for replayable in [true, false] {
            let (client, mut daemon_end) = loopback_pair();
            let mut stream = super::SyncWrapperStream::new(
                client,
                super::SessionRef::Cargo {
                    cargo: None,
                    rust_log: None,
                },
                std::time::Duration::from_secs(5),
                std::path::Path::new("/stow"),
            )
            .reaching(reach(dir.path()));
            daemon_end.write_all(&retiring).expect("write");
            if replayable {
                assert_eq!(
                    stream.exchange_replayable(&super::WrapperRequest::CcPolicy),
                    Ok(super::Exchanged::Retiring {
                        stow_version: "0.1.0".to_owned(),
                        until: std::time::Duration::from_millis(2_500),
                    })
                );
            } else {
                let error = stream
                    .exchange(&super::WrapperRequest::CcPolicy)
                    .expect_err("this caller cannot replay");
                assert!(
                    error.contains("giving way") && error.contains("pid 4242"),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn text_that_names_no_session_is_refused() {
        for bad in ["relay:", "nonsense", "ABCDEF"] {
            let error = SessionLink::parse(bad).expect_err("refused");
            assert!(
                error.contains(STOW_SESSION_ENV) || error.contains("hex"),
                "{error}"
            );
        }
    }

    /// A daemon that rejects `Hello` and either closes or holds the socket
    /// without draining a pipelined request larger than `SO_SNDBUF` (8 KiB on
    /// macOS Unix sockets) must still deliver its refusal frame immediately.
    #[cfg(unix)]
    #[test]
    fn sync_oversized_pipelined_request_reads_early_rejection_without_blocking() {
        use std::io::Write as _;
        use std::os::unix::net::UnixStream;

        let large_args: Vec<std::ffi::OsString> = (0..512)
            .map(|i| {
                std::ffi::OsString::from(format!(
                    "-Ldependency=/very/long/search/path/entry_{i:04}/deps"
                ))
            })
            .collect();
        let request = super::WrapperRequest::Plan(super::Plan::new(
            std::ffi::OsStr::new("rustc"),
            &large_args,
            crate::daemon::wrapper::InvocationEnv::for_tests(),
        ));

        for close_after_reject in [true, false] {
            let (client, mut daemon_end) = UnixStream::pair().expect("unix pair");
            let server = std::thread::spawn(move || {
                super::super::protocol::read_frame(&mut daemon_end).expect("hello");
                let refusal = super::super::protocol::encode_at(
                    1,
                    &super::Response::Rejected {
                        reason: "old daemon protocol".to_owned(),
                    },
                )
                .expect("encode refusal");
                daemon_end.write_all(&refusal).expect("write refusal");
                if close_after_reject {
                    drop(daemon_end);
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                }
            });

            let mut stream = super::SyncWrapperStream::new(
                client,
                super::SessionRef::Cargo {
                    cargo: None,
                    rust_log: None,
                },
                std::time::Duration::from_secs(5),
                std::path::Path::new("/stow"),
            );
            let exchanged = stream
                .exchange_replayable(&request)
                .expect("early rejection decoded cleanly");
            assert_eq!(
                exchanged,
                super::Exchanged::TooOld {
                    protocol: 1,
                    reason: "old daemon protocol".to_owned(),
                }
            );
            server.join().expect("server thread");
        }
    }

    /// Async [`super::WrapperStream`] counterpart: an early rejection on
    /// `Hello` over a small-buffer duplex must not deadlock waiting to finish
    /// writing an oversized pipelined request.
    #[tokio::test]
    async fn async_oversized_pipelined_request_reads_early_rejection_without_blocking() {
        let large_args: Vec<std::ffi::OsString> = (0..512)
            .map(|i| {
                std::ffi::OsString::from(format!(
                    "-Ldependency=/very/long/search/path/entry_{i:04}/deps"
                ))
            })
            .collect();
        let request = super::WrapperRequest::Plan(super::Plan::new(
            std::ffi::OsStr::new("rustc"),
            &large_args,
            crate::daemon::wrapper::InvocationEnv::for_tests(),
        ));
        let (client, mut daemon_end) = tokio::io::duplex(1024);
        let mut stream = super::WrapperStream::new(
            client,
            super::SessionRef::Cargo {
                cargo: None,
                rust_log: None,
            },
            std::time::Duration::from_secs(5),
            std::path::Path::new("/stow"),
        );
        let daemon = async move {
            super::read_frame_async(&mut daemon_end)
                .await
                .expect("read hello")
                .expect("hello frame");
            let refusal = super::super::protocol::encode_at(
                1,
                &super::Response::Rejected {
                    reason: "old daemon protocol".to_owned(),
                },
            )
            .expect("encode refusal");
            tokio::io::AsyncWriteExt::write_all(&mut daemon_end, &refusal)
                .await
                .expect("write refusal");
            // Keep `daemon_end` open without draining the oversized `Plan`.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        };
        let (exchanged, ()) = tokio::join!(stream.exchange_replayable(&request), daemon);
        assert_eq!(
            exchanged,
            Ok(super::Exchanged::TooOld {
                protocol: 1,
                reason: "old daemon protocol".to_owned(),
            })
        );
    }

    #[test]
    fn conversation_allows_one_expansion_repeat() {
        use std::ffi::{OsStr, OsString};
        use std::io::Write as _;
        use std::path::PathBuf;

        use super::Conversation as _;

        let (client, mut daemon_end) = loopback_pair();
        let server = std::thread::spawn(move || {
            let _hello = super::super::protocol::read_frame(&mut daemon_end).expect("hello");
            let read = |stream: &mut _| {
                super::super::protocol::read_frame(stream)
                    .unwrap()
                    .decode::<super::WrapperRequest>()
                    .unwrap()
            };
            let plan = read(&mut daemon_end);
            assert!(matches!(plan, super::WrapperRequest::Plan(_)));

            let probe_reply =
                super::encode(&super::Response::Answer(super::Answer::DepInfoProbe {
                    executable: super::os_bytes::encode(OsStr::new("/toolchain/bin/rustc")),
                    args: vec![
                        super::os_bytes::encode(OsStr::new("--crate-name")),
                        super::os_bytes::encode(OsStr::new("demo")),
                    ],
                    temp_dir: super::os_bytes::encode(OsStr::new("/workspace/target/debug/deps")),
                }))
                .expect("encode probe");
            daemon_end.write_all(&probe_reply).expect("write probe");

            let probed = read(&mut daemon_end);
            assert_eq!(
                probed,
                super::WrapperRequest::DepInfoProbed(super::DepInfoProbed {
                    mir_digest: None,
                    dep_info: Some("demo.d: src/lib.rs\n".to_owned()),
                    error: None,
                })
            );

            let served = super::encode(&super::Response::Answer(super::Answer::Served(
                super::ServedOutput {
                    stdout: Vec::new(),
                    stderr: b"replayed\n".to_vec(),
                },
            )))
            .expect("encode served");
            daemon_end.write_all(&served).expect("write served");

            // A second probe reply to `DepInfoProbed` must be rejected by the client.
            let repeat =
                super::encode(&super::Response::Answer(super::Answer::RepeatExpansion)).unwrap();
            for _ in 0..2 {
                let report = read(&mut daemon_end);
                assert!(matches!(report, super::WrapperRequest::DepInfoProbed(_)));
                daemon_end.write_all(&repeat).unwrap();
            }
        });

        let mut stream = super::SyncWrapperStream::new(
            client,
            super::SessionRef::Cargo {
                cargo: None,
                rust_log: None,
            },
            std::time::Duration::from_secs(5),
            std::path::Path::new("/stow"),
        );

        let first = stream
            .plan(OsStr::new("rustc"), &[OsString::from("--crate-name")])
            .expect("plan");
        match first {
            super::PlanDecision::DepInfoProbe {
                executable,
                args,
                temp_dir,
            } => {
                assert_eq!(executable, PathBuf::from("/toolchain/bin/rustc"));
                assert_eq!(
                    args,
                    vec![OsString::from("--crate-name"), OsString::from("demo")]
                );
                assert_eq!(temp_dir, PathBuf::from("/workspace/target/debug/deps"));
            }
            other => panic!("expected DepInfoProbe, got {other:?}"),
        }

        let second = stream
            .dep_info_probed(|| super::DepInfoProbed {
                mir_digest: None,
                dep_info: Some("demo.d: src/lib.rs\n".to_owned()),
                error: None,
            })
            .expect("dep_info_probed");
        match second {
            super::Decision::Served(output) => assert_eq!(output.stderr, b"replayed\n"),
            other @ super::Decision::Compile { .. } => panic!("expected Served, got {other:?}"),
        }

        let rejected = stream
            .dep_info_probed(|| super::DepInfoProbed {
                mir_digest: None,
                dep_info: None,
                error: Some("err".to_owned()),
            })
            .expect_err("second probe must be rejected");
        assert!(rejected.contains("final decision"), "{rejected}");
        server.join().expect("server thread");
    }
}
