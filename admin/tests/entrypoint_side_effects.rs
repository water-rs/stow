//! Real-binary side-effect proofs for the workflow entrypoints
//! (stow#593): the stub-PATH harness asserts the scripts' argv; these
//! runs drive the compiled `stow-admin` against loopback fixtures so
//! the pieces the scripts only name are themselves proven — Analytics
//! Engine query substitution, per-request OIDC minting, malformed
//! entry fail-fast, and invalid-input rejection before any network
//! call. Nothing here can reach Cloudflare, crates.io, the edge, or
//! GitHub: every URL is a bound `127.0.0.1` listener.

#![allow(clippy::missing_panics_doc)]

use std::collections::VecDeque;
use std::net::TcpListener as StdListener;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, patch, post};
use serde_json::{Value, json};

/// One inbound request the loopback server recorded.
#[derive(Debug)]
struct Recorded {
    /// Path the request hit.
    path: String,
    /// Raw `Authorization` header value.
    auth: Option<String>,
    /// Request body as text (SQL or JSON).
    body: String,
}

/// What the analytics route answers — a scripted `FORMAT JSON`
/// envelope.
#[derive(Debug)]
struct Fixture {
    /// `top_missed` entries for the scripted row.
    entries: Vec<String>,
    /// `target` on the scripted row.
    target: String,
}

#[derive(Debug)]
struct App {
    requests: Mutex<Vec<Recorded>>,
    fixture: Mutex<Fixture>,
    /// Sequential OIDC answers — `jwt-1`, `jwt-2`, … so the test can
    /// tell which request carried which minted token.
    minted: Mutex<VecDeque<String>>,
}

async fn analytics(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: String,
) -> impl IntoResponse {
    app.requests.lock().expect("requests").push(Recorded {
        path: uri.path().to_owned(),
        auth: headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        body,
    });
    let fixture = app.fixture.lock().expect("fixture");
    let response = json!({
        "data": [{
            "target": fixture.target,
            "top_missed": fixture.entries,
        }],
        "meta": {},
        "rows": 1,
        "rows_before_limit_at_least": 1,
    });
    drop(fixture);
    Json(response)
}

async fn submit_ids(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    let tasks =
        serde_json::from_str::<Value>(&body).expect("submit-ids body is a JSON object")["tasks"]
            .as_array()
            .expect("tasks is a JSON array")
            .clone();
    let n = u32::try_from(tasks.len()).expect("submit body fits u32");
    app.requests.lock().expect("requests").push(Recorded {
        path: "/api/v1/scheduler/tasks/submit-ids".to_owned(),
        auth: headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        body,
    });
    // The DO reports ids its node store does not hold — the fixture
    // marks them with a `nomatch` tag — never re-minting them.
    let unknown: Vec<&str> = tasks
        .iter()
        .filter_map(|task| task["task_id"].as_str())
        .filter(|id| id.contains("nomatch"))
        .collect();
    Json(
        json!({"submitted": n, "inserted": n - u32::try_from(unknown.len()).unwrap(), "unknown": unknown}),
    )
}

async fn oidc(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(q): Query<std::collections::BTreeMap<String, String>>,
) -> Result<impl IntoResponse, StatusCode> {
    app.requests.lock().expect("requests").push(Recorded {
        path: format!(
            "/oidc?audience={}",
            q.get("audience").map_or("?", String::as_str)
        ),
        auth: headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        body: String::new(),
    });
    let mut minted = app.minted.lock().expect("minted");
    let value = minted
        .pop_front()
        .unwrap_or_else(|| format!("jwt-{}", minted.len() + 1));
    drop(minted);
    Ok(Json(json!({"value": value})))
}

/// Bound loopback server + its address; serves until dropped.
struct Server {
    addr: std::net::SocketAddr,
    app: Arc<App>,
    _thread: std::thread::JoinHandle<()>,
}

impl Server {
    fn spawn(fixture: Fixture, minted: VecDeque<String>) -> Self {
        let app = Arc::new(App {
            requests: Mutex::new(Vec::new()),
            fixture: Mutex::new(fixture),
            minted: Mutex::new(minted),
        });
        let router = Router::new()
            .route("/accounts/{account}/analytics_engine/sql", post(analytics))
            .route("/api/v1/scheduler/tasks/submit-ids", post(submit_ids))
            .route("/oidc", get(oidc))
            .with_state(app.clone());
        let std_listener = StdListener::bind("127.0.0.1:0").expect("bind loopback");
        std_listener.set_nonblocking(true).expect("nonblocking");
        let addr = std_listener.local_addr().expect("addr");
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                let listener =
                    tokio::net::TcpListener::from_std(std_listener).expect("tokio listener");
                axum::serve(listener, router).await.expect("serve");
            });
        });
        Self {
            addr,
            app,
            _thread: thread,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// All requests recorded, in arrival order.
    fn requests(&self) -> Vec<Recorded> {
        self.app
            .requests
            .lock()
            .expect("requests")
            .drain(..)
            .collect()
    }

    fn requests_on(&self, path_prefix: &str) -> Vec<Recorded> {
        self.app
            .requests
            .lock()
            .expect("requests")
            .iter()
            .filter(|r| r.path.starts_with(path_prefix))
            .map(|r| Recorded {
                path: r.path.clone(),
                auth: r.auth.clone(),
                body: r.body.clone(),
            })
            .collect()
    }
}

/// `stow-admin preheat missed` with the workflow's own env contract —
/// loopback edge, loopback analytics base (the `STOW_CF_ANALYTICS_SQL_BASE`
/// test seam), Actions OIDC variables.
fn missed_command(server: &Server, extra_args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_stow-admin"));
    cmd.args(["preheat", "missed"])
        .args(extra_args)
        .env("STOW_EDGE_URL", server.url())
        .env("STOW_CF_ANALYTICS_SQL_BASE", server.url())
        .env("CF_ACCOUNT_ID", "test-account")
        .env("CF_ANALYTICS_TOKEN", "test-cf-token")
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            format!("{}/oidc", server.url()),
        )
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "test-request-token")
        .env("STOW_OIDC_AUDIENCE", "test-audience");
    cmd
}

fn run(mut cmd: Command) -> Output {
    cmd.output().expect("spawn stow-admin")
}

/// `task_id;misses` — the Analytics Engine element shape
/// `missed_task_id_entry` parses (stow#588). The lane promotes by the
/// id alone; the scheduler re-derives the subgraph from its node store.
fn entry(task_id: &str, misses: u64) -> String {
    format!("{task_id};{misses}")
}

#[test]
fn missed_lane_end_to_end() {
    // 1001 entries → SUBMIT_CHUNK=1000 splits the submit into exactly
    // two edge POSTs, which is what proves the OIDC mint is per request.
    // The id one slot carries a `nomatch` tag — the mock edge reports it
    // as unknown, exercising the report-never-remint path (stow#588).
    let entries: Vec<String> = (0..1001)
        .map(|i| {
            let tag = if i == 500 { "-nomatch" } else { "" };
            entry(
                &format!("serde-1.0.228--x86_64-unknown-linux-gnu-r1.98.1-d{i:016x}{tag}"),
                40 + u64::try_from(i % 3).expect("small i"),
            )
        })
        .collect();
    let server = Server::spawn(
        Fixture {
            entries,
            target: "x86_64-unknown-linux-gnu".to_owned(),
        },
        VecDeque::from(["jwt-first".to_owned(), "jwt-second".to_owned()]),
    );

    let out = run(missed_command(
        &server,
        &[
            "--rustc-version",
            "1.98.1",
            "--limit",
            "7",
            "--since-days",
            "2",
            "--targets",
            "x86_64-unknown-linux-gnu",
            "--yes",
        ],
    ));
    assert!(
        out.status.success(),
        "exit {}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // The analytics call: POST to the loopback base's
    // `/accounts/{id}/analytics_engine/sql` with the env token as
    // bearer and the rendered query — placeholders gone, values in.
    let analytics = server.requests_on("/accounts/");
    assert_eq!(analytics.len(), 1, "{analytics:?}");
    let req = &analytics[0];
    assert!(
        req.path
            .contains("/accounts/test-account/analytics_engine/sql"),
        "{}",
        req.path
    );
    assert_eq!(req.auth.as_deref(), Some("Bearer test-cf-token"));
    for needle in [
        "topKWeighted(7)",
        "INTERVAL '2' DAY",
        "blob5 IN ('x86_64-unknown-linux-gnu')",
        "FORMAT JSON",
    ] {
        assert!(
            req.body.contains(needle),
            "query missing {needle}:\n{}",
            req.body
        );
    }
    assert!(
        !req.body.contains("__LIMIT__") && !req.body.contains("__TARGETS__"),
        "placeholder leaked into the query:\n{}",
        req.body
    );

    // Two submit chunks of 1000+1 — and each POST minted its own OIDC
    // token rather than reusing the first.
    let submits = server.requests_on("/api/v1/scheduler/tasks/submit-ids");
    assert_eq!(submits.len(), 2, "{submits:?}");
    assert_eq!(submits[0].auth.as_deref(), Some("Bearer jwt-first"));
    assert_eq!(submits[1].auth.as_deref(), Some("Bearer jwt-second"));
    let mints = server.requests_on("/oidc");
    assert_eq!(mints.len(), 2, "{mints:?}");
    for m in &mints {
        assert_eq!(m.path, "/oidc?audience=test-audience");
        assert_eq!(m.auth.as_deref(), Some("bearer test-request-token"));
    }

    // The submitted payloads are the fixture task ids verbatim — the
    // lane promotes by id and never re-mints or reshapes them.
    let mut seen = 0usize;
    for s in &submits {
        let body: Value = serde_json::from_str(&s.body).expect("submit-ids body");
        let tasks = body["tasks"].as_array().expect("tasks array");
        for t in tasks {
            let task_id = t["task_id"].as_str().expect("task_id");
            assert!(
                task_id.starts_with("serde-1.0.228--x86_64-unknown-linux-gnu-r1.98.1-d"),
                "{t}"
            );
            assert!(t["downloads"].as_u64().expect("downloads") >= 40, "{t}");
            seen += 1;
        }
    }
    assert_eq!(seen, 1001);

    // The unknown id the edge reported surfaces in the lane's output —
    // reported, never re-minted.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("unknown 1"),
        "stdout:
{stdout}"
    );
    assert!(
        stdout.contains("nomatch"),
        "the unknown id is named:
{stdout}"
    );
}

#[test]
fn missed_malformed_entry_fails_before_submit() {
    // Four `;` fields — the dataset diverged from miss_logger's layout;
    // the lane must fail loudly rather than skip or submit a guess.
    let server = Server::spawn(
        Fixture {
            entries: vec!["serde;1.0.228;[\"default\"];42".to_owned()],
            target: "x86_64-unknown-linux-gnu".to_owned(),
        },
        VecDeque::new(),
    );
    let out = run(missed_command(
        &server,
        &["--rustc-version", "1.98.1", "--yes"],
    ));
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("malformed top_missed"), "stderr:\n{stderr}");
    assert!(
        server
            .requests_on("/api/v1/scheduler/tasks/submit-ids")
            .is_empty(),
        "submit ran after a malformed entry: {:?}",
        server.requests()
    );
}

#[test]
fn missed_invalid_inputs_fail_without_network() {
    let server = Server::spawn(
        Fixture {
            entries: vec![],
            target: "x86_64-unknown-linux-gnu".to_owned(),
        },
        VecDeque::new(),
    );
    for (args, needle) in [
        (
            vec!["--rustc-version", "1.98.1", "--limit", "0", "--yes"],
            "--limit must be at least 1",
        ),
        (
            vec!["--rustc-version", "1.98.1", "--since-days", "0", "--yes"],
            "--since-days must be at least 1",
        ),
        (
            vec![
                "--rustc-version",
                "1.98.1",
                "--targets",
                "not-a-triple",
                "--yes",
            ],
            "is not a CI target",
        ),
    ] {
        let out = run(missed_command(&server, &args));
        assert!(!out.status.success(), "{args:?} unexpectedly succeeded");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(needle), "{args:?} stderr:\n{stderr}");
    }
    assert!(
        server.requests().is_empty(),
        "an invalid input still reached the network: {:?}",
        server.requests()
    );
}

/// No operator credentials or edge configuration.
fn without_edge(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_stow-admin"));
    cmd.args(args)
        .env_remove("STOW_EDGE_URL")
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN");
    cmd
}

fn preheat_without_edge(args: &[&str]) -> Command {
    let mut cmd = without_edge(&["preheat"]);
    cmd.args(args);
    cmd
}

fn requires_edge(cmd: Command) {
    let out = run(cmd);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("missing STOW_EDGE_URL"),
        "{stderr}"
    );
}

fn requires_edge_to_apply(args: &[&str]) {
    let mut cmd = without_edge(args);
    // Exercise direct execution inside Actions. No token is minted before
    // the required edge URL has been checked.
    cmd.arg("--yes")
        .env("ACTIONS_ID_TOKEN_REQUEST_URL", "http://127.0.0.1/oidc")
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "test-request");
    requires_edge(cmd);
}

#[test]
fn setting_previews_are_local_but_status_and_writes_require_the_edge() {
    for args in [
        &["dispatch-freeze", "engage"][..],
        &["dispatch-freeze", "clear"],
        &["dispatch-cap", "set", "--jobs", "30"],
        &["dispatch-rate", "set", "--per-minute", "12"],
        &["release-priority", "set", "--percent", "25"],
        &["min-cli-version", "set", "--version", "0.30.1"],
        &["cost-budget", "set", "--multiplier", "2"],
        &[
            "memory-line",
            "set",
            "--normal",
            "100",
            "--small",
            "120",
            "--small-increment",
            "5",
        ],
    ] {
        let mut cmd = without_edge(args);
        cmd.arg("--json");
        let out = run(cmd);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let preview: Value = serde_json::from_slice(&out.stdout).expect("setting preview");
        assert_eq!(preview["dry_run"], true);
        assert!(preview["plan"].is_object() && preview.get("result").is_none());
        requires_edge(without_edge(&[args[0], "status"]));
        requires_edge_to_apply(args);
    }
}

#[test]
fn submit_validates_without_login_and_checks_the_edge_before_resolving_a_write() {
    let args = [
        "submit",
        "--crate-name",
        "serde",
        "--version",
        "invalid",
        "--features-json",
        "[]",
        "--target",
        "x86_64-unknown-linux-gnu",
        "--rustc-version",
        "1.98.1",
    ];
    let plan = run(without_edge(&args));
    assert!(!plan.status.success());
    let stderr = String::from_utf8_lossy(&plan.stderr);
    assert!(
        stderr.contains("version") && !stderr.contains("STOW_EDGE_URL"),
        "{stderr}"
    );
    requires_edge_to_apply(&args);
}

#[test]
fn plan_only_lanes_need_no_edge() {
    // A plan reaches no edge: `missed` without `--yes` fetches its
    // analytics from the loopback seam and prints the plan with neither
    // `STOW_EDGE_URL` nor a credential, and posts nothing.
    let server = Server::spawn(
        Fixture {
            entries: vec![entry(
                "serde-1.0.228--x86_64-unknown-linux-gnu-r1.98.1-d0000000000000000",
                42,
            )],
            target: "x86_64-unknown-linux-gnu".to_owned(),
        },
        VecDeque::new(),
    );
    let mut cmd = preheat_without_edge(&[
        "missed",
        "--rustc-version",
        "1.98.1",
        "--targets",
        "x86_64-unknown-linux-gnu",
    ]);
    cmd.env("STOW_CF_ANALYTICS_SQL_BASE", server.url())
        .env("CF_ACCOUNT_ID", "test-account")
        .env("CF_ANALYTICS_TOKEN", "test-cf-token");
    let out = run(cmd);
    assert!(
        out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("dry run"));
    assert_eq!(server.requests_on("/accounts/").len(), 1);
    assert!(
        server
            .requests_on("/api/v1/scheduler/tasks/submit-ids")
            .is_empty()
    );
}

#[test]
fn a_submit_without_an_edge_fails_before_it_resolves() {
    // `--targets not-a-triple` is refused by every lane's own
    // validation, so which error surfaces says whether the edge was
    // connected first: the plan-only run reaches the validation, the
    // `--yes` run stops at the missing edge before any crates.io or
    // resolver work.
    for lane in [
        vec!["top-binaries", "--rustc-version", "1.98.1"],
        vec!["binary", "serde"],
        vec![
            "projects",
            "submit",
            "--file",
            "projects.toml",
            "--rustc-version",
            "1.98.1",
        ],
    ] {
        let plan_only = run(preheat_without_edge(
            &[lane.as_slice(), &["--targets", "not-a-triple"]].concat(),
        ));
        assert!(!plan_only.status.success());
        let stderr = String::from_utf8_lossy(&plan_only.stderr);
        assert!(
            stderr.contains("is not a CI target") && !stderr.contains("STOW_EDGE_URL"),
            "{lane:?} plan-only stderr:\n{stderr}"
        );

        let submit = run(preheat_without_edge(
            &[lane.as_slice(), &["--targets", "not-a-triple", "--yes"]].concat(),
        ));
        assert!(!submit.status.success());
        let stderr = String::from_utf8_lossy(&submit.stderr);
        assert!(
            stderr.contains("missing STOW_EDGE_URL"),
            "{lane:?} --yes stderr:\n{stderr}"
        );
    }
}

// ---------------------------------------------------------------------------
// deploy rollback (stow#1532)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct RollbackRecorded {
    method: String,
    path: String,
    auth: Option<String>,
    body: String,
}

#[derive(Debug)]
struct RollbackMock {
    requests: Mutex<Vec<RollbackRecorded>>,
}

struct RollbackServer {
    addr: std::net::SocketAddr,
    state: Arc<RollbackMock>,
    _thread: std::thread::JoinHandle<()>,
}

impl RollbackMock {
    fn record(&self, method: &str, path: String, headers: &HeaderMap, body: String) {
        self.requests.lock().unwrap().push(RollbackRecorded {
            method: method.to_owned(),
            path,
            auth: headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            body,
        });
    }
}

async fn rb_versions(
    State(st): State<Arc<RollbackMock>>,
    Path((acct, script)): Path<(String, String)>,
    headers: HeaderMap,
) -> impl IntoResponse {
    st.record(
        "GET",
        format!("/accounts/{acct}/workers/scripts/{script}/versions"),
        &headers,
        String::new(),
    );
    Json(json!({
        "success": true,
        "errors": [],
        "result": {
            "items": [
                { "id": "ver-217", "annotations": {} },
                { "id": "ver-216", "annotations": {} }
            ]
        }
    }))
}

async fn rb_deployments_get(
    State(st): State<Arc<RollbackMock>>,
    Path((acct, script)): Path<(String, String)>,
    headers: HeaderMap,
) -> impl IntoResponse {
    st.record(
        "GET",
        format!("/accounts/{acct}/workers/scripts/{script}/deployments"),
        &headers,
        String::new(),
    );
    Json(json!({
        "success": true,
        "errors": [],
        "result": {
            "deployments": [
                {
                    "id": "dep-217",
                    "versions": [{ "version_id": "ver-217", "percentage": 100.0 }],
                    "annotations": { "workers/message": "deploy-edge: v0.21.7" }
                },
                {
                    "id": "dep-216",
                    "versions": [{ "version_id": "ver-216", "percentage": 100.0 }],
                    "annotations": { "workers/message": "deploy-edge: v0.21.6" }
                }
            ]
        }
    }))
}

async fn rb_deployments_post(
    State(st): State<Arc<RollbackMock>>,
    Path((acct, script)): Path<(String, String)>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    st.record(
        "POST",
        format!("/accounts/{acct}/workers/scripts/{script}/deployments"),
        &headers,
        body,
    );
    Json(json!({
        "success": true,
        "errors": [],
        "result": {
            "id": "dep-rollback-42",
            "versions": [{ "version_id": "ver-216", "percentage": 100.0 }],
            "annotations": { "workers/message": "rollback: v0.21.6" }
        }
    }))
}

async fn rb_release_latest(
    State(st): State<Arc<RollbackMock>>,
    Path((owner, repo)): Path<(String, String)>,
    headers: HeaderMap,
) -> impl IntoResponse {
    st.record(
        "GET",
        format!("/repos/{owner}/{repo}/releases/latest"),
        &headers,
        String::new(),
    );
    Json(json!({
        "id": 700,
        "tag_name": "stow-cli/v0.21.7",
        "draft": false,
        "prerelease": false
    }))
}

async fn rb_release_by_tag(
    State(st): State<Arc<RollbackMock>>,
    Path((owner, repo, tag)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> impl IntoResponse {
    st.record(
        "GET",
        format!("/repos/{owner}/{repo}/releases/tags/{tag}"),
        &headers,
        String::new(),
    );
    let id = match tag.as_str() {
        "stow-cli/v0.21.7" => 700,
        "stow-cli/v0.21.6" => 600,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    Json(json!({
        "id": id,
        "tag_name": tag,
        "draft": false,
        "prerelease": false
    }))
    .into_response()
}

async fn rb_release_patch(
    State(st): State<Arc<RollbackMock>>,
    Path((owner, repo, id)): Path<(String, String, u64)>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    st.record(
        "PATCH",
        format!("/repos/{owner}/{repo}/releases/{id}"),
        &headers,
        body,
    );
    Json(json!({
        "id": id,
        "tag_name": if id == 700 { "stow-cli/v0.21.7" } else { "stow-cli/v0.21.6" },
        "draft": false,
        "prerelease": id == 700
    }))
}

impl RollbackServer {
    fn spawn() -> Self {
        let state = Arc::new(RollbackMock {
            requests: Mutex::new(Vec::new()),
        });
        let router = Router::new()
            .route(
                "/accounts/{acct}/workers/scripts/{script}/versions",
                get(rb_versions),
            )
            .route(
                "/accounts/{acct}/workers/scripts/{script}/deployments",
                get(rb_deployments_get).post(rb_deployments_post),
            )
            .route(
                "/repos/{owner}/{repo}/releases/latest",
                get(rb_release_latest),
            )
            .route(
                "/repos/{owner}/{repo}/releases/tags/{*tag}",
                get(rb_release_by_tag),
            )
            .route(
                "/repos/{owner}/{repo}/releases/{id}",
                patch(rb_release_patch),
            )
            .with_state(state.clone());

        let std_listener = StdListener::bind("127.0.0.1:0").expect("bind loopback");
        std_listener.set_nonblocking(true).expect("nonblocking");
        let addr = std_listener.local_addr().expect("addr");
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                let listener =
                    tokio::net::TcpListener::from_std(std_listener).expect("tokio listener");
                axum::serve(listener, router).await.expect("serve");
            });
        });
        Self {
            addr,
            state,
            _thread: thread,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn requests(&self) -> Vec<RollbackRecorded> {
        self.state.requests.lock().unwrap().drain(..).collect()
    }
}

fn rollback_cmd(server: &RollbackServer, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_stow-admin"));
    cmd.args(["deploy", "rollback"])
        .args(args)
        .env("STOW_CF_API_BASE", server.url())
        .env("STOW_GITHUB_API_BASE", server.url())
        .env("CLOUDFLARE_API_TOKEN", "test-cf-token")
        .env("CLOUDFLARE_ACCOUNT_ID", "test-acct")
        .env("GH_TOKEN", "test-gh-token");
    cmd
}

#[test]
fn rollback_both_halves_end_to_end() {
    let server = RollbackServer::spawn();
    let out = run(rollback_cmd(
        &server,
        &[
            "--json",
            "--edge",
            "--cli",
            "--target-tag",
            "v0.21.6",
            "--cli-target-tag",
            "stow-cli/v0.21.6",
            "--yes",
        ],
    ));
    assert!(
        out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("json report");
    assert_eq!(report["execute"], true);
    assert_eq!(report["edge"]["target_version_id"], "ver-216");
    assert_eq!(report["edge"]["applied"], true);
    assert_eq!(report["edge"]["deployment_id"], "dep-rollback-42");
    assert_eq!(report["cli"]["bad_tag"], "stow-cli/v0.21.7");
    assert_eq!(report["cli"]["target_tag"], "stow-cli/v0.21.6");
    assert_eq!(report["cli"]["applied"], true);

    let reqs = server.requests();
    let cf_post = reqs
        .iter()
        .find(|r| r.method == "POST")
        .expect("Cloudflare deployment POST");
    assert_eq!(
        cf_post.path,
        "/accounts/test-acct/workers/scripts/stow-edge/deployments"
    );
    assert_eq!(cf_post.auth.as_deref(), Some("Bearer test-cf-token"));
    let cf_body: Value = serde_json::from_str(&cf_post.body).expect("cf body");
    assert_eq!(cf_body["strategy"], "percentage");
    assert_eq!(cf_body["versions"][0]["version_id"], "ver-216");
    assert_eq!(cf_body["versions"][0]["percentage"], 100.0);

    let gh_patches: Vec<_> = reqs.iter().filter(|r| r.method == "PATCH").collect();
    assert_eq!(gh_patches.len(), 2, "{gh_patches:?}");
    assert_eq!(gh_patches[0].path, "/repos/water-rs/stow/releases/700");
    assert_eq!(gh_patches[0].auth.as_deref(), Some("Bearer test-gh-token"));
    assert_eq!(
        serde_json::from_str::<Value>(&gh_patches[0].body).unwrap(),
        json!({ "prerelease": true, "make_latest": "false" })
    );
    assert_eq!(gh_patches[1].path, "/repos/water-rs/stow/releases/600");
    assert_eq!(
        serde_json::from_str::<Value>(&gh_patches[1].body).unwrap(),
        json!({ "prerelease": false, "make_latest": "true" })
    );
}

#[test]
fn rollback_each_half_independently_and_dry_run() {
    let server = RollbackServer::spawn();

    // Edge-only works without GH_TOKEN and touches only Cloudflare.
    let mut edge_only = rollback_cmd(&server, &["--edge", "--target-tag", "v0.21.6", "--yes"]);
    edge_only.env_remove("GH_TOKEN").env_remove("GITHUB_TOKEN");
    let out = run(edge_only);
    assert!(
        out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reqs = server.requests();
    assert!(reqs.iter().any(|r| r.method == "POST"));
    assert!(reqs.iter().all(|r| r.path.starts_with("/accounts/")));

    // CLI-only works without CLOUDFLARE_API_TOKEN and touches only GitHub.
    let mut cli_only = rollback_cmd(
        &server,
        &["--cli", "--cli-target-tag", "stow-cli/v0.21.6", "--yes"],
    );
    cli_only
        .env_remove("CLOUDFLARE_API_TOKEN")
        .env_remove("CLOUDFLARE_ACCOUNT_ID")
        .env_remove("CF_ACCOUNT_ID");
    let out = run(cli_only);
    assert!(
        out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reqs = server.requests();
    assert_eq!(reqs.iter().filter(|r| r.method == "PATCH").count(), 2);
    assert!(reqs.iter().all(|r| r.path.starts_with("/repos/")));

    // Dry run (omitting `--yes`) plans both halves with zero mutations.
    let out = run(rollback_cmd(
        &server,
        &[
            "--edge",
            "--cli",
            "--target-tag",
            "v0.21.6",
            "--cli-target-tag",
            "stow-cli/v0.21.6",
        ],
    ));
    assert!(
        out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("dry run"));
    let reqs = server.requests();
    assert!(!reqs.is_empty());
    assert!(reqs.iter().all(|r| r.method == "GET"), "{reqs:?}");
}

#[test]
fn rollback_invalid_inputs_and_remote_base_fail_before_network() {
    let server = RollbackServer::spawn();
    for (args, needle) in [
        (vec!["--target-tag", "v0.21.6"], "nothing to roll back"),
        (
            vec![
                "--cli",
                "--cli-target-tag",
                "stow-cli/v0.21.6",
                "--bad-tag",
                "stow-cli/v0.21.6",
            ],
            "must differ",
        ),
        (
            vec!["--edge", "--target-tag", "not-a-tag"],
            "not a release tag",
        ),
    ] {
        let out = run(rollback_cmd(&server, &args));
        assert!(!out.status.success(), "{args:?} unexpectedly succeeded");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(needle), "{args:?} stderr:\n{stderr}");
    }

    let mut remote_cf = rollback_cmd(&server, &["--edge", "--target-tag", "v0.21.6"]);
    remote_cf.env("STOW_CF_API_BASE", "https://evil.example");
    let out = run(remote_cf);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("must name a loopback host"));

    let mut remote_gh = rollback_cmd(&server, &["--cli", "--cli-target-tag", "stow-cli/v0.21.6"]);
    remote_gh.env("STOW_GITHUB_API_BASE", "https://evil.example");
    let out = run(remote_gh);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("must name a loopback host"));

    assert!(server.requests().is_empty());
}
