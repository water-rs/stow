//! Host-independent tests for the pre-release toolchain preheat & release-day
//! promotion/discard workflows (stow#282).
//!
//! Runs on macOS and Linux alike: verifies `.github/actions/build-environment/
//! resolve-toolchain-source.py` against a local loopback HTTP server and
//! checks the workflow YAML declarations for `build-environment`,
//! `build-crate.yml`, `preheat-admin.yml`, `preheat-cron.yml`, and
//! `index-publish.yml`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use axum::Router;
use axum::extract::Path as AxumPath;
use axum::http::StatusCode;
use axum::routing::get;
use serde_yml::Value;

const STABLE_MANIFEST: &str = concat!(
    "[pkg.rustc]\n",
    "version = \"1.98.1 (111111111 2026-07-01)\"\n",
    "git_commit_hash = \"1111111110123456789abcdef0123456789abcde\"\n",
);

const DEV_MANIFEST: &str = concat!(
    "[pkg.rustc]\n",
    "version = \"1.99.0 (a1b2c3d4e 2026-08-17)\"\n",
    "git_commit_hash = \"a1b2c3d4e0123456789abcdef0123456789abcde\"\n",
);

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .canonicalize()
        .expect("repo root")
}

fn load_yaml(rel: &str) -> Value {
    let path = repo_root().join(rel);
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_yml::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn at<'v>(value: &'v Value, path: &str) -> Option<&'v Value> {
    let mut cur = value;
    for seg in path.split('.') {
        cur = cur.as_mapping()?.get(seg)?;
    }
    Some(cur)
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Null => String::new(),
        other => panic!("expected scalar, found {other:?}"),
    }
}

fn python3_with_tomllib() -> PathBuf {
    for candidate in ["python3", "python"] {
        let ok = Command::new(candidate)
            .args(["-c", "import tomllib"])
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return PathBuf::from(candidate);
        }
    }
    panic!("python3 >= 3.11 with tomllib is required for workflow tests")
}

#[test]
fn withdrawal_install_only_exports_verified_downloads() {
    let result = Command::new(python3_with_tomllib())
        .current_dir(repo_root())
        .arg("admin/tests/fixtures/withdrawals.py")
        .status()
        .expect("run withdrawal installation tests");
    assert!(result.success());
}

async fn serve_manifests(files: BTreeMap<String, String>) -> (String, tokio::task::JoinHandle<()>) {
    let state = std::sync::Arc::new(files);
    let app = Router::new().route(
        "/dist/{name}",
        get({
            let state = std::sync::Arc::clone(&state);
            move |AxumPath(name): AxumPath<String>| {
                let state = std::sync::Arc::clone(&state);
                async move {
                    state.get(&name).cloned().map_or_else(
                        || (StatusCode::NOT_FOUND, String::new()),
                        |body| (StatusCode::OK, body),
                    )
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

async fn run_resolver(static_url: &str, dev_url: &str, extra_args: &[&str]) -> Output {
    let script = repo_root().join(".github/actions/build-environment/resolve-toolchain-source.py");
    tokio::process::Command::new(python3_with_tomllib())
        .arg(&script)
        .args(extra_args)
        .args([
            "--static-dist-server",
            static_url,
            "--dev-dist-server",
            dev_url,
        ])
        .output()
        .await
        .expect("run resolver")
}

fn parse_env_file(path: &Path) -> BTreeMap<String, String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

#[tokio::test]
async fn resolve_toolchain_source_handles_shipped_releases() {
    let (static_url, static_handle) = serve_manifests(BTreeMap::from([
        (
            "channel-rust-stable.toml".to_owned(),
            STABLE_MANIFEST.to_owned(),
        ),
        (
            "channel-rust-1.98.1.toml".to_owned(),
            STABLE_MANIFEST.to_owned(),
        ),
    ]))
    .await;
    let (dev_url, dev_handle) = serve_manifests(BTreeMap::from([(
        "channel-rust-stable.toml".to_owned(),
        DEV_MANIFEST.to_owned(),
    )]))
    .await;

    let tmp = tempfile::tempdir().expect("tempdir");
    let env_shipped = tmp.path().join("env-shipped");
    let out = run_resolver(
        &static_url,
        &dev_url,
        &[
            "--rustc-version",
            "1.98.1",
            "--github-env",
            env_shipped.to_str().expect("utf8"),
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "shipped failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let vars = parse_env_file(&env_shipped);
    assert_eq!(
        vars.get("STOW_PROVISIONAL_BUILD").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        vars.get("IS_PROVISIONAL").map(String::as_str),
        Some("false")
    );
    assert!(!vars.contains_key("RUSTUP_DIST_SERVER"));
    assert_eq!(
        vars.get("STOW_EXPECTED_RUSTC_FULL_VERSION")
            .map(String::as_str),
        Some("rustc 1.98.1 (111111111 2026-07-01)")
    );

    let current = tmp.path().join("env-current");
    let out = run_resolver(
        &static_url,
        &dev_url,
        &[
            "--current-stable",
            "--github-env",
            current.to_str().expect("utf8"),
        ],
    )
    .await;
    assert!(out.status.success());
    assert_eq!(parse_env_file(&current), vars);
    let ambiguous = run_resolver(
        &static_url,
        &dev_url,
        &["--current-stable", "--rustc-version", "1.99.0"],
    )
    .await;
    assert!(!ambiguous.status.success());

    let (empty_url, empty) = serve_manifests(BTreeMap::new()).await;
    let missing = run_resolver(&empty_url, &dev_url, &["--current-stable"]).await;
    empty.abort();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("returned unexpected HTTP 404"));

    // Shipped release refuses explicit dist_server override.
    let bad = run_resolver(
        &static_url,
        &dev_url,
        &[
            "--rustc-version",
            "1.98.1",
            "--dist-server",
            "https://dev-static.rust-lang.org",
        ],
    )
    .await;
    assert!(!bad.status.success());

    static_handle.abort();
    dev_handle.abort();
}

#[tokio::test]
async fn resolve_toolchain_source_handles_prerelease_and_respin() {
    let (static_url, static_handle) = serve_manifests(BTreeMap::from([
        (
            "channel-rust-stable.toml".to_owned(),
            STABLE_MANIFEST.to_owned(),
        ),
        (
            "channel-rust-1.98.1.toml".to_owned(),
            STABLE_MANIFEST.to_owned(),
        ),
    ]))
    .await;
    let (dev_url, dev_handle) = serve_manifests(BTreeMap::from([(
        "channel-rust-stable.toml".to_owned(),
        DEV_MANIFEST.to_owned(),
    )]))
    .await;

    let tmp = tempfile::tempdir().expect("tempdir");
    let env_pre = tmp.path().join("env-pre");
    let out_pre = run_resolver(
        &static_url,
        &dev_url,
        &[
            "--rustc-version",
            "1.99.0",
            "--dist-server",
            "https://dev-static.rust-lang.org",
            "--expected-rustc-full-version",
            "rustc 1.99.0 (a1b2c3d4e 2026-08-17)",
            "--github-env",
            env_pre.to_str().expect("utf8"),
        ],
    )
    .await;
    assert!(
        out_pre.status.success(),
        "pre-release failed: {}",
        String::from_utf8_lossy(&out_pre.stderr)
    );
    let pre_vars = parse_env_file(&env_pre);
    assert_eq!(
        pre_vars.get("RUSTUP_DIST_SERVER").map(String::as_str),
        Some("https://dev-static.rust-lang.org")
    );
    assert_eq!(
        pre_vars.get("STOW_PROVISIONAL_BUILD").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        pre_vars.get("IS_PROVISIONAL").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        pre_vars
            .get("STOW_EXPECTED_RUSTC_FULL_VERSION")
            .map(String::as_str),
        Some("rustc 1.99.0 (a1b2c3d4e 2026-08-17)")
    );

    // Respin mismatch, untrusted dist_server, and unserved version all fail fast.
    for args in [
        &[
            "--rustc-version",
            "1.99.0",
            "--expected-rustc-full-version",
            "rustc 1.99.0 (deadbeef0 2026-08-16)",
        ][..],
        &[
            "--rustc-version",
            "1.99.0",
            "--dist-server",
            "https://evil.example",
        ][..],
        &["--rustc-version", "1.101.0"][..],
    ] {
        let out = run_resolver(&static_url, &dev_url, args).await;
        assert!(!out.status.success(), "{args:?} must fail fast");
    }

    static_handle.abort();
    dev_handle.abort();
}

#[test]
fn index_publish_workflow_guards_provisional_promotion_and_respin() {
    let ip = load_yaml(".github/workflows/index-publish.yml");
    assert_eq!(
        at(&ip, "permissions.actions").map(scalar).as_deref(),
        Some("write"),
        "index-publish needs actions:write to dispatch post-release preheat after a respin discard"
    );
    let steps = at(&ip, "jobs.publish.steps")
        .and_then(Value::as_sequence)
        .expect("publish steps");
    let step_idx = |name: &str| {
        steps
            .iter()
            .position(|s| at(s, "name").map(scalar).as_deref() == Some(name))
            .unwrap_or_else(|| panic!("missing step {name:?}"))
    };
    let resolve_i = step_idx("Resolve the rustc the export scopes to");
    let promote_i = step_idx("Promote or discard provisional pre-release slices");
    let export_i = step_idx("Export every index slice in one pass");
    let publish_i = step_idx("Publish and sign each changed slice");
    assert!(resolve_i < promote_i && promote_i < export_i && export_i < publish_i);

    let promote_run = at(&steps[promote_i], "run")
        .map(scalar)
        .expect("promote run");
    assert!(promote_run.contains("stow-admin index promote"));
    assert!(promote_run.contains("preheat-admin.yml/dispatches"));

    let reconcile_runs: Vec<(usize, String, String)> = steps
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            let run = at(s, "run").map(scalar)?;
            run.contains("stow-admin index reconcile")
                .then(|| (i, at(s, "if").map_or_default(scalar), run))
        })
        .collect();
    let (refresh, reconcile_runs) = reconcile_runs.split_first().expect("local macro refresh");
    assert_eq!(refresh.1, "inputs.refresh_local_programs");
    assert!(refresh.2.contains("--refresh-local-programs"));
    assert!(!refresh.2.contains("--provisional"));
    assert_eq!(reconcile_runs.len(), 2);
    assert!(reconcile_runs[0].0 < export_i);
    assert!(reconcile_runs[1].0 > publish_i);
    assert_eq!(reconcile_runs[0].2, reconcile_runs[1].2);
    assert!(reconcile_runs[0].2.contains("--provisional"));

    let export_run = at(&steps[export_i], "run").map(scalar).expect("export run");
    assert!(export_run.contains("--provisional"));
    assert!(export_run.contains("--promote-provisional"));
    assert!(export_run.contains("--rustc-full-version"));

    let publish_run = at(&steps[publish_i], "run")
        .map(scalar)
        .expect("publish run");
    assert!(
        publish_run.contains("IS_PROVISIONAL"),
        "publish step must guard R2 lookup uploads against provisional slices"
    );
}

#[test]
fn build_and_preheat_workflows_support_dev_static_prerelease() {
    let bc = load_yaml(".github/workflows/build-crate.yml");
    for trigger in ["workflow_dispatch", "workflow_call"] {
        for input in ["dist_server", "expected_rustc_full_version"] {
            assert_eq!(
                at(&bc, &format!("on.{trigger}.inputs.{input}.required"))
                    .map(scalar)
                    .as_deref(),
                Some("false"),
                "build-crate {trigger}.{input} must be optional"
            );
        }
    }
    let publish_steps = at(&bc, "jobs.publish.steps")
        .and_then(Value::as_sequence)
        .expect("build-crate publish steps");
    let pub_resolve = publish_steps
        .iter()
        .position(|s| {
            at(s, "run")
                .map(scalar)
                .is_some_and(|r| r.contains("resolve-toolchain-source.py"))
        })
        .expect("publish resolves toolchain source");
    let pub_toolchain = publish_steps
        .iter()
        .position(|s| {
            at(s, "uses")
                .map(scalar)
                .is_some_and(|u| u.starts_with("dtolnay/rust-toolchain"))
        })
        .expect("publish installs rust-toolchain");
    assert!(pub_resolve < pub_toolchain);

    let be = load_yaml(".github/actions/build-environment/action.yml");
    let be_steps = at(&be, "runs.steps")
        .and_then(Value::as_sequence)
        .expect("build-environment steps");
    let be_resolve = be_steps
        .iter()
        .position(|s| {
            at(s, "run")
                .map(scalar)
                .is_some_and(|r| r.contains("resolve-toolchain-source.py"))
        })
        .expect("build-environment resolves toolchain source");
    let be_toolchain = be_steps
        .iter()
        .position(|s| {
            at(s, "uses")
                .map(scalar)
                .is_some_and(|u| u.starts_with("dtolnay/rust-toolchain"))
        })
        .expect("build-environment installs rust-toolchain");
    assert!(be_resolve < be_toolchain);

    let pa = load_yaml(".github/workflows/preheat-admin.yml");
    assert_eq!(
        at(&pa, "on.workflow_dispatch.inputs.prerelease.default")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
    assert_eq!(
        at(&pa, "on.workflow_dispatch.inputs.dist_server.default")
            .map(scalar)
            .as_deref(),
        Some("")
    );
    assert_eq!(
        at(
            &pa,
            "on.workflow_dispatch.inputs.expected_rustc_full_version.default"
        )
        .map(scalar)
        .as_deref(),
        Some("")
    );

    let pc = load_yaml(".github/workflows/preheat-cron.yml");
    let pc_steps = at(&pc, "jobs.preheat.steps")
        .and_then(Value::as_sequence)
        .expect("preheat-cron steps");
    assert!(pc_steps.iter().any(|s| {
        at(s, "run")
            .map(scalar)
            .is_some_and(|r| r.contains("dev-static.rust-lang.org/dist/channel-rust-stable.toml"))
    }));
    assert!(pc_steps.iter().any(|s| {
        at(s, "run")
            .map(scalar)
            .is_some_and(|r| r.contains("inputs[prerelease]=true"))
    }));
}
