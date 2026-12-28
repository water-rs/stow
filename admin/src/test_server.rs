//! A loopback HTTP/1.1 server each test owns outright — scripted
//! per-connection behavior on a maintained Hyper connection, requests
//! returned by the joined task, no locks or shared state. The
//! server stays up until `join` shuts it down and answers a success
//! sentinel once the script runs out, so a client retrying where the
//! contract forbids it is answered — and the test fails — rather than
//! being refused by a closed listener.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::HeaderValue;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;

/// One connection's service may not stall the server forever, and the
/// shutdown join may not wait forever — a stuck server fails the test
/// inside the bound instead of hanging the suite.
const CONNECTION_BOUND: Duration = Duration::from_secs(15);
const JOIN_BOUND: Duration = Duration::from_secs(10);

/// How long a [`Step::Stall`] holds its incomplete body open — long
/// enough for the client's own deadline to fire first, short enough
/// that `join` still finishes inside [`JOIN_BOUND`].
const HOLD_BOUND: Duration = Duration::from_secs(2);

/// The answer every request past the scripted steps gets: a success
/// the test did not ask for, so an out-of-contract retry succeeds
/// where the assertion expected failure.
const SENTINEL: Step = Step::Respond {
    status: 200,
    retry_after: None,
    body: r#"{"ok":true}"#,
};

/// What one accepted connection's requests do.
#[derive(Debug, Clone)]
pub enum Step {
    /// A complete response with independently delayed headers and body.
    Delayed {
        header_delay: Duration,
        body_started: Arc<Notify>,
        body_delay: Duration,
        body: &'static str,
    },
    /// Read the request, then fail the connection without a response —
    /// the server-side drop the local CI poll met. The request is
    /// captured first: a replay of an unsent message would never reach
    /// this arm, so a retry here is the real bounded-read policy.
    Drop,
    /// Answer `status` with `body`, carrying `Retry-After` seconds
    /// when a hint is scripted.
    Respond {
        /// The status code.
        status: u16,
        /// `Retry-After` delta-seconds to answer with.
        retry_after: Option<u64>,
        /// The response body.
        body: &'static str,
    },
    /// Answer `status` with `body` plus scripted response headers —
    /// `Respond` cannot emit an `ETag` or a `Link`, and the header
    /// values are runtime strings because a `Link` target embeds the
    /// loopback port.
    RespondWith {
        /// The status code.
        status: u16,
        /// `Retry-After` delta-seconds to answer with.
        retry_after: Option<u64>,
        /// Extra response headers, in answer order.
        headers: Vec<(String, String)>,
        /// The response body.
        body: &'static str,
    },
    /// Answer `status` in GitHub's primary-rate-limit shape —
    /// `x-ratelimit-remaining: 0` and `x-ratelimit-reset` `reset_in`
    /// seconds ahead of when the response is built, so the client sees
    /// a near reset the test can afford to wait out.
    RateLimited {
        /// The status code — GitHub answers 403 or 429.
        status: u16,
        /// Seconds past the response the `x-ratelimit-reset` epoch lands.
        reset_in: u64,
        /// The response body.
        body: &'static str,
    },
    /// Answer `status` headers declaring `content_length`, send `body`
    /// once, then hold the connection open — the rest of the declared
    /// body never arrives, so a read that trusted the headers stalls
    /// until the client's own deadline ends it. `content_length` must
    /// exceed `body`'s length. The hold ends at [`HOLD_BOUND`] so the
    /// serial accept loop still reaches the next scripted step.
    Stall {
        /// The status code.
        status: u16,
        /// The body bytes actually sent — strictly less than
        /// `content_length`.
        body: &'static str,
        /// The declared `Content-Length`.
        content_length: u64,
    },
}

/// A captured request's head — method, URI, and the typed headers.
pub type RequestHead = http::request::Parts;

/// One captured request — head plus the collected body, so a test can
/// assert what a retry actually sent (the index report's 409 →
/// full-report resync differs from the delta only in the body).
#[derive(Debug)]
pub struct CapturedRequest {
    /// The request's method, URI and headers.
    pub head: RequestHead,
    /// The request body, collected whole.
    pub body: Bytes,
}

/// One scripted loopback server — accepts connections until `join`
/// shuts it down.
#[derive(Debug)]
pub struct Loopback {
    /// Base URL — `http://127.0.0.1:<port>`.
    pub url: String,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<Vec<CapturedRequest>>>,
}

impl Loopback {
    /// Bind a free loopback port and serve `steps` in order, one per
    /// accepted connection; requests past the script get `SENTINEL`.
    pub async fn start(steps: Vec<Step>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback binds");
        let addr: SocketAddr = listener.local_addr().expect("bound address");
        Self::start_on(listener, format!("http://{addr}"), steps)
    }

    /// Serve `steps` on a listener the test bound itself — for scripts
    /// that must know the base URL they serve, like a `Link` target
    /// carrying the port.
    pub fn start_on(listener: TcpListener, base: String, steps: Vec<Step>) -> Self {
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(run(listener, steps.into(), shutdown_rx));
        Self {
            url: base,
            shutdown: Some(shutdown_tx),
            task: Some(task),
        }
    }

    /// Shut the listener down and reap the task, returning every
    /// request the server accepted, in order. A server panic or a
    /// shutdown that misses `JOIN_BOUND` propagates as a panic. The
    /// handle stays owned through the timeout: a join that gives up
    /// still leaves `Drop` an abort-able task, and only a completed
    /// task is taken.
    pub async fn join(mut self) -> Vec<CapturedRequest> {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        let heads = tokio::time::timeout(JOIN_BOUND, self.task.as_mut().expect("server task"))
            .await
            .map_or_else(
                |_| panic!("loopback server did not stop inside {JOIN_BOUND:?}"),
                |joined| joined.expect("loopback task panicked"),
            );
        self.task.take();
        heads
    }
}

impl Drop for Loopback {
    /// A test that panics or is cancelled before `join` still drops the
    /// server — abort its task rather than leave a listener behind.
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// The accept loop: one connection at a time, each answered by the
/// next scripted step or `SENTINEL`, until shutdown. Requests come
/// back through the bounded channel and leave with the task —
/// the single producer and the single consumer share no lock.
async fn run(
    listener: TcpListener,
    mut steps: VecDeque<Step>,
    mut shutdown: oneshot::Receiver<()>,
) -> Vec<CapturedRequest> {
    // One request per connection and the receiver drains after each —
    // a single slot is the whole bound; a full channel is a bug.
    let (head_tx, mut head_rx) = mpsc::channel::<CapturedRequest>(1);
    let mut requests = Vec::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted.expect("the loopback listener accepts");
                let step = steps.pop_front().unwrap_or(SENTINEL);
                let service_step = step.clone();
                let tx = head_tx.clone();
                let service = service_fn(move |request: Request<Incoming>| {
                    let tx = tx.clone();
                    let step = service_step.clone();
                    async move {
                        let (head, body) = request.into_parts();
                        let body = http_body_util::BodyExt::collect(body)
                            .await
                            .map_err(io::Error::other)?
                            .to_bytes();
                        tx.try_send(CapturedRequest { head, body })
                            .expect("the request slot drains each connection");
                        match step {
                            Step::Delayed { header_delay, body_started, body_delay, body } => {
                                tokio::time::sleep(header_delay).await;
                                delayed_body(body_started, body_delay, body)
                            }
                            Step::Drop => Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "loopback drop",
                            )),
                            Step::Respond {
                                status,
                                retry_after,
                                body,
                            } => respond(status, retry_after, body),
                            Step::RespondWith {
                                status,
                                retry_after,
                                headers,
                                body,
                            } => respond_with(status, retry_after, &headers, body),
                            Step::RateLimited {
                                status,
                                reset_in,
                                body,
                            } => rate_limited(status, reset_in, body),
                            Step::Stall {
                                status,
                                body,
                                content_length,
                            } => stall(status, body, content_length),
                        }
                    }
                });
                let io = TokioIo::new(stream);
                // keep-alive off: one request per connection, so the
                // script advances per request and the loop keeps
                // accepting instead of holding an idle conn. A stall
                // holds under its own short bound so the loop reaches
                // the next step (and `join`'s shutdown) on time.
                let serve_bound = match step {
                    Step::Stall { .. } => HOLD_BOUND,
                    _ => CONNECTION_BOUND,
                };
                let served = tokio::time::timeout(
                    serve_bound,
                    http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(io, service),
                )
                .await;
                match step {
                    // The scripted drop is the only connection error a
                    // step may produce — raised after request capture.
                    Step::Drop => {
                        served
                            .expect("each connection serves inside the bound")
                            .expect_err("the drop step must fail the connection");
                    }
                    // The stall's body never completes: the hold bound
                    // ends the serve or the walking-away client does —
                    // either way the step played out as scripted.
                    Step::Stall { .. } => {
                        let _ = served;
                    }
                    // Every response step must serve cleanly; anything
                    // else is a server bug, not a scripted outcome.
                    Step::Delayed { .. }
                    | Step::Respond { .. }
                    | Step::RespondWith { .. }
                    | Step::RateLimited { .. } => {
                        served
                            .expect("each connection serves inside the bound")
                            .expect("a respond step serves the request");
                    }
                }
                while let Ok(captured) = head_rx.try_recv() {
                    requests.push(captured);
                }
            }
        }
    }
    while let Ok(captured) = head_rx.try_recv() {
        requests.push(captured);
    }
    requests
}

/// The body every served response shares — boxed so `respond` and
/// `stall` agree on one response type.
type ServedBody = http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>;

fn delayed_body(
    body_started: Arc<Notify>,
    delay: Duration,
    body: &'static str,
) -> io::Result<Response<ServedBody>> {
    use http_body_util::BodyExt as _;
    let frames = futures_util::stream::once(async move {
        // Hyper may poll the body before flushing headers. Let the client
        // start its body timer before counting any of the scripted delay.
        body_started.notified().await;
        tokio::time::sleep(delay).await;
        Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(Bytes::from_static(
            body.as_bytes(),
        )))
    });
    Response::builder()
        .status(200)
        .header(http::header::CONTENT_LENGTH, body.len())
        .body(http_body_util::StreamBody::new(frames).boxed())
        .map_err(io::Error::other)
}

/// A typed h1 response for the scripted status, with `Retry-After`
/// when the step carries a hint.
fn respond(
    status: u16,
    retry_after: Option<u64>,
    body: &'static str,
) -> io::Result<Response<ServedBody>> {
    use http_body_util::BodyExt as _;
    let mut response = Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(body.as_bytes())).boxed())
        .map_err(io::Error::other)?;
    if let Some(hint) = retry_after {
        response
            .headers_mut()
            .insert(http::header::RETRY_AFTER, HeaderValue::from(hint));
    }
    Ok(response)
}

/// [`respond`] plus the scripted extra headers — the `ETag`/`Link`
/// carriers conditional-request tests read back.
fn respond_with(
    status: u16,
    retry_after: Option<u64>,
    headers: &[(String, String)],
    body: &'static str,
) -> io::Result<Response<ServedBody>> {
    let mut response = respond(status, retry_after, body)?;
    for (name, value) in headers {
        response.headers_mut().append(
            name.parse::<http::header::HeaderName>()
                .map_err(io::Error::other)?,
            HeaderValue::try_from(value.as_str()).map_err(io::Error::other)?,
        );
    }
    Ok(response)
}

/// A typed h1 response in GitHub's primary-rate-limit shape:
/// `x-ratelimit-remaining: 0` and `x-ratelimit-reset` `reset_in`
/// seconds ahead of now.
fn rate_limited(
    status: u16,
    reset_in: u64,
    body: &'static str,
) -> io::Result<Response<ServedBody>> {
    use http_body_util::BodyExt as _;
    let reset = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
        + reset_in;
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("x-ratelimit-remaining", "0")
        .header("x-ratelimit-reset", reset.to_string())
        .body(Full::new(Bytes::from_static(body.as_bytes())).boxed())
        .map_err(io::Error::other)
}

/// A body that emits its bytes once, then pends forever — the
/// response's declared `content-length` stays unmet and the client's
/// body read is what stalls, not the header read.
struct StallBody(Option<Bytes>);

impl hyper::body::Body for StallBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        // Never `Ready(None)` — that would end the body cleanly;
        // pending is what makes the client's body read stall.
        self.get_mut().0.take().map_or_else(
            || std::task::Poll::Pending,
            |bytes| std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(bytes)))),
        )
    }
}

/// A typed h1 response whose headers promise a `content_length` the
/// body never delivers: `body` goes out once, then the stream holds
/// open with the rest undeclared — [`HOLD_BOUND`] ends the hold.
fn stall(status: u16, body: &'static str, content_length: u64) -> io::Result<Response<ServedBody>> {
    use http_body_util::BodyExt as _;
    assert!(
        (body.len() as u64) < content_length,
        "a stall must declare more than it sends"
    );
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(
            http::header::CONTENT_LENGTH,
            HeaderValue::from(content_length),
        )
        .body(StallBody(Some(Bytes::from_static(body.as_bytes()))).boxed())
        .map_err(io::Error::other)
}
