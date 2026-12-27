//! Isolation regressions for the five `disabled_manually` workflow
//! entrypoints (stow#593): `preheat-cron.yml`, `preheat-admin.yml`,
//! `preheat-missed.yml`, `preheat-projects.yml`, `index-publish-cron.yml`
//! — and for `operations.yml`, the traced operator path (stow#955).
//!
//! Every test parses the real YAML, runs its `run:` steps under bash
//! against a PATH of recording stubs, and asserts the recorded
//! invocations; Actions-side machinery (cache keys, concurrency,
//! `if:`, permissions, `uses:` actions) is asserted as declarations
//! parsed from the same file. No GitHub API, crates.io, Cloudflare, or
//! edge request leaves the machine — there is no network stub for any
//! of them to reach.
//!
//! The steps run under bash with the tools of their runner (GNU
//! userland, a `python3` with `tomllib`), exactly as their Linux runners
//! execute them; every job of the five entrypoints runs on
//! `ubuntu-latest` (`entrypoints_run_on_linux_runners`), so the suite
//! runs on Linux hosts only.
#![cfg(target_os = "linux")]

mod support;

use std::collections::BTreeMap;
use std::path::PathBuf;

use support::{
    Call, Outcome, Scenario, Status, Val, at, dispatch_inputs, field, job_steps, load_workflow,
    scalar, set_path, step_output, substitute,
};

/// The release tag a dispatched run executes on (`GITHUB_REF_NAME`).
const RUN_TAG: &str = "v0.20.0";

/// The release tag of the `workflow_run` a follow-up lane reacts to
/// (`workflow_run.head_branch`), different from [`RUN_TAG`] so a dispatch
/// that reads the wrong source is caught.
const TRIGGER_TAG: &str = "v0.19.0";

/// The channel fixture `preheat-cron`/`preheat-missed` resolve —
/// `edge/tests/fixtures` carries the real manifest shape (decorated
/// `version = "1.98.1 (hash date)"` reduced to `1.98.1`).
const CHANNEL_FIXTURE_VERSION: &str = "1.98.1";
const CHANNEL_FIXTURE_DAY: &str = "2026-10-08";

fn channel_fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../edge/tests/fixtures/channel-rust-stable.toml")
        .canonicalize()
        .expect("channel fixture exists")
}

/// Context an Actions run would carry — repo identity, a token, the
/// org `vars`/`secrets` the steps reference — with fake values only.
fn actions_ctx() -> Val {
    let mut ctx = Val::context();
    let pairs = [
        ("github.repository", "water-rs/stow"),
        ("github.token", "test-github-token"),
        ("vars.STOW_EDGE_URL", "https://edge.invalid"),
        ("vars.STOW_OIDC_AUDIENCE", "test-audience"),
        ("vars.CF_ACCOUNT_ID", "test-account"),
        ("secrets.CF_ANALYTICS_TOKEN", "test-cf-token"),
    ];
    for (k, v) in pairs {
        set_path(&mut ctx, k, Val::Str(v.to_owned()));
    }
    // An edge-dispatched/manual run has no `workflow_run` payload; the
    // dispatch scenario sets one explicitly.
    set_path(
        &mut ctx,
        "github.event_name",
        Val::Str("workflow_dispatch".to_owned()),
    );
    set_path(
        &mut ctx,
        "github.event.workflow_run.display_title",
        Val::Null,
    );
    ctx
}

fn with_inputs(mut ctx: Val, inputs: &[(&str, Val)]) -> Val {
    for (k, v) in inputs {
        set_path(&mut ctx, &format!("inputs.{k}"), v.clone());
    }
    ctx
}

/// Declared `workflow_dispatch` defaults poured into `ctx.inputs` —
/// what Actions hands a manual run when the operator leaves a field at
/// its default.
fn apply_dispatch_defaults(ctx: &mut Val, wf: &serde_yml::Value) {
    for (name, default) in dispatch_inputs(wf) {
        // A provided input wins over the declared default.
        if let Some(v) = default
            && !support::ctx_has(ctx, &format!("inputs.{name}"))
        {
            set_path(ctx, &format!("inputs.{name}"), v);
        }
    }
}

/// The `STUB_*` plan plus runner-level env every scenario needs.
fn base_env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    let mut env = BTreeMap::from([
        ("GITHUB_REPOSITORY".to_owned(), "water-rs/stow".to_owned()),
        // A dispatched run's own ref name: the release tag it runs on.
        ("GITHUB_REF_NAME".to_owned(), RUN_TAG.to_owned()),
        ("STUB_DATE".to_owned(), CHANNEL_FIXTURE_DAY.to_owned()),
        (
            "STUB_CHANNEL_TOML".to_owned(),
            channel_fixture().display().to_string(),
        ),
    ]);
    for (k, v) in pairs {
        env.insert((*k).to_owned(), (*v).to_owned());
    }
    env
}

fn run_job<'a>(
    scn: &'a Scenario,
    wf: &serde_yml::Value,
    job: &str,
    ctx: Val,
    env: BTreeMap<String, String>,
) -> support::Runner<'a> {
    let mut runner = support::Runner::new(scn, ctx, env);
    runner.run_job(wf, job);
    runner
}

struct Dispatch {
    workflow: String,
    reference: String,
    inputs: BTreeMap<String, String>,
}

fn is_dispatch(call: &Call) -> bool {
    call.argv.iter().any(|arg| arg.ends_with("/dispatches"))
}

fn gh_dispatch(call: &Call) -> Dispatch {
    assert_eq!(call.tool, "gh");
    assert_eq!(call.argv.first().map(String::as_str), Some("api"));
    let method = call
        .argv
        .iter()
        .position(|arg| arg == "--method")
        .expect("method");
    assert_eq!(call.argv[method + 1], "POST");
    let endpoint = call
        .argv
        .iter()
        .find(|arg| arg.ends_with("/dispatches"))
        .expect("dispatch endpoint");
    let workflow = endpoint
        .strip_prefix("repos/water-rs/stow/actions/workflows/")
        .and_then(|path| path.strip_suffix("/dispatches"))
        .expect("repository workflow endpoint")
        .to_owned();
    let mut reference = None;
    let mut inputs = BTreeMap::new();
    let mut args = call.argv.iter();
    while let Some(arg) = args.next() {
        if arg == "-f" {
            let (key, value) = args
                .next()
                .expect("field")
                .split_once('=')
                .expect("field value");
            if key == "ref" {
                assert!(reference.replace(value.to_owned()).is_none());
            } else {
                let key = key
                    .strip_prefix("inputs[")
                    .and_then(|key| key.strip_suffix(']'))
                    .expect("nested input");
                assert!(inputs.insert(key.to_owned(), value.to_owned()).is_none());
            }
        }
    }
    Dispatch {
        workflow,
        reference: reference.expect("dispatch ref"),
        inputs,
    }
}

// ---------------------------------------------------------------------------
// preheat-cron.yml
// ---------------------------------------------------------------------------

fn preheat_cron() -> serde_yml::Value {
    load_workflow("preheat-cron.yml")
}

#[test]
fn cron_declarations() {
    let wf = preheat_cron();
    // The cadence is the edge Cron Trigger's (stow#1100), pinned by
    // `periodic_schedule.rs`; the workflow carries no `schedule`.
    assert!(at(&wf, "on.schedule").is_none());
    // The edge's Cron Trigger and an operator both dispatch it.
    assert!(at(&wf, "on.workflow_dispatch").is_some());
    // Workflow dispatch needs actions:write; nothing else is granted.
    assert_eq!(
        at(&wf, "permissions.contents").map(scalar).as_deref(),
        Some("read")
    );
    assert_eq!(
        at(&wf, "permissions.actions").map(scalar).as_deref(),
        Some("write")
    );
    // Ticks serialize — a group with no cancel-in-progress queues them.
    assert_eq!(
        at(&wf, "concurrency.group").map(scalar).as_deref(),
        Some("preheat-cron")
    );
    let cancel = at(&wf, "concurrency.cancel-in-progress");
    assert!(
        cancel.is_none()
            || matches!(cancel, Some(serde_yml::Value::Bool(false)))
            || cancel.map(scalar).as_deref() == Some("false"),
        "preheat-cron cancels in progress — concurrent ticks possible: {cancel:?}"
    );

    // The once-per-day marker is the runs list of this workflow across
    // refs, not an `actions/cache` entry: a cache saved on one release
    // tag is not readable from another tag's runs.
    let steps = job_steps(&wf, "preheat");
    assert!(
        steps.iter().all(|s| !s
            .uses
            .as_deref()
            .is_some_and(|u| u.starts_with("actions/cache"))),
        "preheat-cron keeps a marker in actions/cache"
    );
    let marker = steps
        .iter()
        .find(|s| s.id.as_deref() == Some("marker"))
        .expect("marker step");
    assert!(marker.uses.is_none(), "the marker step runs a command");
}

/// What `gh api .../preheat-cron.yml/runs` answers: the count of successful
/// runs created today.
const NO_RUN_TODAY: &str = r#"{"total_count":0,"workflow_runs":[]}"#;
const RUN_TODAY: &str = r#"{"total_count":1,"workflow_runs":[{"id":1}]}"#;

#[test]
fn cron_without_a_run_today_dispatches_admin_once() {
    let wf = preheat_cron();
    let scn = Scenario::new();
    let mut runner = support::Runner::new(
        &scn,
        actions_ctx(),
        base_env(&[("STUB_GH_RUNS", NO_RUN_TODAY)]),
    );
    runner.run_job(&wf, "preheat");

    assert_eq!(
        runner.outcome_of("Check whether a preheat already succeeded today"),
        &Outcome::Ran(0)
    );
    assert_eq!(runner.outcome_of("Already preheated"), &Outcome::Skipped);
    assert_eq!(
        runner.outcome_of("Dispatch the preheat wave"),
        &Outcome::Ran(0)
    );
    assert_eq!(runner.status(), Status::Ok);

    // The channel step really ran: curl served the fixture, python
    // reduced `1.98.1 (hash date)` → `1.98.1`, and `date` was stubbed.
    assert_eq!(
        step_output(&runner.ctx, "channel", "version"),
        CHANNEL_FIXTURE_VERSION
    );
    assert_eq!(
        step_output(&runner.ctx, "channel", "day"),
        CHANNEL_FIXTURE_DAY
    );
    let curl = scn.calls_of("curl");
    assert_eq!(curl.len(), 2, "{curl:?}");
    assert!(
        curl[0]
            .argv
            .iter()
            .any(|a| a.contains("static.rust-lang.org/dist/channel-rust-stable.toml")),
        "{:?}",
        curl[0]
    );
    assert!(
        curl[1]
            .argv
            .iter()
            .any(|a| a.contains("dev-static.rust-lang.org/dist/channel-rust-stable.toml")),
        "{:?}",
        curl[1]
    );

    // Exactly one dispatch: preheat-admin.yml with the same rustc and
    // the projects lane enabled.
    let gh = scn.calls_of("gh");
    assert_eq!(gh.len(), 2, "{gh:?}");
    // The query reads this workflow's successful runs created today,
    // across refs.
    let query = &gh[0].argv;
    assert!(
        query
            .iter()
            .any(|a| a == "repos/water-rs/stow/actions/workflows/preheat-cron.yml/runs"),
        "{query:?}"
    );
    assert!(query.iter().any(|a| a == "status=success"), "{query:?}");
    assert!(
        query
            .iter()
            .any(|a| a == &format!("created=>={CHANNEL_FIXTURE_DAY}")),
        "{query:?}"
    );
    let (query, dispatch_call) = (&gh[0], &gh[1]);
    assert_eq!(query.env.get("GH_TOKEN").map(String::as_str), Some("<set>"));
    let dispatch = gh_dispatch(dispatch_call);
    assert_eq!(dispatch.workflow, "preheat-admin.yml");
    assert_eq!(
        dispatch.reference, RUN_TAG,
        "the wave runs on this release tag"
    );
    let fields = dispatch.inputs;
    assert_eq!(
        fields,
        BTreeMap::from([
            (
                "rustc_version".to_owned(),
                CHANNEL_FIXTURE_VERSION.to_owned()
            ),
            ("projects".to_owned(), "true".to_owned()),
        ])
    );
    assert_eq!(
        dispatch_call.env.get("GH_REPO").map(String::as_str),
        Some("water-rs/stow")
    );
    assert_eq!(
        dispatch_call.env.get("GH_TOKEN").map(String::as_str),
        Some("<set>")
    );
}

#[test]
fn cron_a_run_today_skips_the_dispatch() {
    let wf = preheat_cron();
    let scn = Scenario::new();
    let mut runner = support::Runner::new(
        &scn,
        actions_ctx(),
        base_env(&[("STUB_GH_RUNS", RUN_TODAY)]),
    );
    runner.run_job(&wf, "preheat");

    assert_eq!(runner.outcome_of("Already preheated"), &Outcome::Ran(0));
    assert_eq!(
        runner.outcome_of("Dispatch the preheat wave"),
        &Outcome::Skipped
    );
    assert_eq!(runner.status(), Status::Ok);
    // Only the query: nothing is dispatched.
    let gh = scn.calls_of("gh");
    assert_eq!(gh.len(), 1, "{gh:?}");
    assert!(!is_dispatch(&gh[0]), "{gh:?}");
}

/// `refresh` (a scheduler reset's refill) dispatches although a run
/// already succeeded today.
#[test]
fn cron_refresh_dispatches_after_a_run_today() {
    let wf = preheat_cron();
    let scn = Scenario::new();
    let ctx = with_inputs(actions_ctx(), &[("refresh", Val::Bool(true))]);
    let mut runner = support::Runner::new(&scn, ctx, base_env(&[("STUB_GH_RUNS", RUN_TODAY)]));
    runner.run_job(&wf, "preheat");

    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);
    assert_eq!(runner.outcome_of("Already preheated"), &Outcome::Skipped);
    assert_eq!(
        runner.outcome_of("Dispatch the preheat wave"),
        &Outcome::Ran(0)
    );
    let gh = scn.calls_of("gh");
    assert_eq!(gh.len(), 2, "{gh:?}");
    assert_eq!(gh_dispatch(&gh[1]).workflow, "preheat-admin.yml");
}

/// A failed dispatch fails the run, so no successful run exists for the
/// day's next tick to find.
#[test]
fn cron_failed_dispatch_fails_the_run() {
    let wf = preheat_cron();
    let scn = Scenario::new();
    let mut runner = support::Runner::new(
        &scn,
        actions_ctx(),
        base_env(&[
            ("STUB_GH_RUNS", NO_RUN_TODAY),
            ("STUB_FAIL_RE", "/dispatches"),
        ]),
    );
    runner.run_job(&wf, "preheat");

    let outcome = runner.outcome_of("Dispatch the preheat wave");
    assert!(
        matches!(outcome, Outcome::Ran(code) if *code != 0),
        "{outcome:?}"
    );
    assert_eq!(runner.status(), Status::Failed);
    assert_eq!(scn.calls_of("gh").len(), 2);
}

#[test]
fn cron_with_newer_prerelease_dispatches_prerelease_admin() {
    let wf = preheat_cron();
    let scn = Scenario::new();
    let dev_toml = scn.workdir().join("dev-channel-rust-stable.toml");
    std::fs::write(
        &dev_toml,
        "[pkg.rustc]\nversion = \"1.99.0 (a1b2c3d4e 2026-08-17)\"\n",
    )
    .expect("write dev channel toml");
    let mut runner = support::Runner::new(
        &scn,
        actions_ctx(),
        base_env(&[
            ("STUB_GH_RUNS", NO_RUN_TODAY),
            ("STUB_DEV_CHANNEL_TOML", dev_toml.to_str().expect("utf8")),
        ]),
    );
    runner.run_job(&wf, "preheat");

    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);
    assert_eq!(step_output(&runner.ctx, "prerelease", "version"), "1.99.0");
    assert_eq!(
        step_output(&runner.ctx, "prerelease", "full_version"),
        "rustc 1.99.0 (a1b2c3d4e 2026-08-17)"
    );
    let gh = scn.calls_of("gh");
    assert_eq!(gh.len(), 3, "{gh:?}");
    let pre = gh_dispatch(&gh[2]);
    assert_eq!(pre.workflow, "preheat-admin.yml");
    assert_eq!(pre.reference, RUN_TAG);
    assert_eq!(
        pre.inputs,
        BTreeMap::from([
            (
                "dist_server".to_owned(),
                "https://dev-static.rust-lang.org".to_owned()
            ),
            (
                "expected_rustc_full_version".to_owned(),
                "rustc 1.99.0 (a1b2c3d4e 2026-08-17)".to_owned()
            ),
            ("prerelease".to_owned(), "true".to_owned()),
            ("projects".to_owned(), "true".to_owned()),
            ("rustc_version".to_owned(), "1.99.0".to_owned()),
        ])
    );
}

// ---------------------------------------------------------------------------
// preheat-admin.yml
// ---------------------------------------------------------------------------

fn preheat_admin() -> serde_yml::Value {
    load_workflow("preheat-admin.yml")
}

fn admin_ctx(rustc: &str, extra: &[(&str, Val)]) -> Val {
    let mut ctx = actions_ctx();
    set_path(
        &mut ctx,
        "github.event_name",
        Val::Str("workflow_dispatch".to_owned()),
    );
    set_path(&mut ctx, "inputs.rustc_version", Val::Str(rustc.to_owned()));
    with_inputs(ctx, extra)
}

fn admin_runner(scn: &Scenario, ctx: Val, env: BTreeMap<String, String>) -> support::Runner<'_> {
    let wf = preheat_admin();
    let mut ctx = ctx;
    apply_dispatch_defaults(&mut ctx, &wf);
    run_job(scn, &wf, "preheat", ctx, env)
}

/// The admin lane's `preheat top-binaries`/`projects submit` argv
/// tails, grouped by subcommand.
fn admin_calls(scn: &Scenario, sub: &str) -> Vec<Vec<String>> {
    scn.calls_of("stow-admin")
        .into_iter()
        .filter(|c| {
            c.argv.first().map(String::as_str) == Some("preheat")
                && c.argv.get(1).map(String::as_str) == Some(sub)
        })
        .map(|c| c.argv[2..].to_vec())
        .collect()
}

fn flag_value(argv: &[String], flag: &str) -> Option<String> {
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        if a == flag {
            return it.next().cloned();
        }
    }
    None
}

/// The nine `CI_TARGET_TRIPLES`, space- then comma-joined the way the
/// step's `${TARGETS// /,}` produces.
fn expected_targets() -> String {
    stow_types::api::CI_TARGET_TRIPLES.join(",")
}

#[test]
fn admin_declarations() {
    let wf = preheat_admin();
    // workflow_dispatch-only — it never fires on its own.
    assert!(at(&wf, "on.workflow_dispatch.inputs").is_some());
    assert!(at(&wf, "on.schedule").is_none());
    // OIDC: the lane mints a token per edge request, so the job needs
    // id-token:write and nothing else privileged.
    assert_eq!(
        at(&wf, "permissions.contents").map(scalar).as_deref(),
        Some("read")
    );
    assert_eq!(
        at(&wf, "permissions.id-token").map(scalar).as_deref(),
        Some("write")
    );

    let inputs = dispatch_inputs(&wf);
    assert_eq!(inputs.get("limit"), Some(&Some(Val::Str("100".to_owned()))));
    assert_eq!(inputs.get("rustc_version"), Some(&None));
    assert_eq!(inputs.get("projects"), Some(&Some(Val::Bool(true))));
    let targets_default = match inputs.get("targets") {
        Some(Some(Val::Str(s))) => s.clone(),
        other => panic!("targets default: {other:?}"),
    };
    // The declared default IS CI_TARGET_TRIPLES — all nine, no filter.
    let mut declared: Vec<_> = targets_default.split_whitespace().collect();
    declared.sort_unstable();
    let mut canonical: Vec<_> = stow_types::api::CI_TARGET_TRIPLES.to_vec();
    canonical.sort_unstable();
    assert_eq!(declared, canonical);

    // The toolchain installs the exact rustc the dispatch named — the
    // resolver probes this toolchain's `rustc -vV`, so a mismatch would
    // key every task wrong.
    let steps = job_steps(&wf, "preheat");
    let toolchain = steps
        .iter()
        .find(|s| {
            s.uses
                .as_deref()
                .is_some_and(|u| u.starts_with("dtolnay/rust-toolchain"))
        })
        .expect("toolchain step");
    assert_eq!(
        toolchain.with.get("toolchain").map(String::as_str),
        Some("${{ inputs.rustc_version }}")
    );
    let mut ctx = admin_ctx("1.98.1", &[]);
    apply_dispatch_defaults(&mut ctx, &wf);
    assert_eq!(
        substitute(
            toolchain.with.get("toolchain").expect("toolchain"),
            &ctx,
            Status::Ok
        ),
        "1.98.1"
    );
}

#[test]
fn admin_all_nine_targets_every_lane() {
    let scn = Scenario::new();
    let runner = admin_runner(&scn, admin_ctx("1.98.1", &[]), base_env(&[]));
    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);

    let want = expected_targets();
    let calls = admin_calls(&scn, "top-binaries");
    assert_eq!(calls.len(), 1, "{calls:?}");
    let argv = &calls[0];
    assert_eq!(
        flag_value(argv, "--targets").as_deref(),
        Some(want.as_str())
    );
    assert_eq!(
        flag_value(argv, "--rustc-version").as_deref(),
        Some("1.98.1")
    );
    assert_eq!(flag_value(argv, "--limit").as_deref(), Some("100"));
    assert!(argv.iter().any(|a| a == "--yes"));
    let submits = admin_calls(&scn, "projects");
    assert_eq!(submits.len(), 1, "{submits:?}");
    assert_eq!(submits[0][0], "submit");
    assert_eq!(
        flag_value(&submits[0], "--file").as_deref(),
        Some("preheat/projects.toml")
    );
    assert_eq!(
        flag_value(&submits[0], "--targets").as_deref(),
        Some(want.as_str())
    );
    assert_eq!(
        flag_value(&submits[0], "--rustc-version").as_deref(),
        Some("1.98.1")
    );
}

#[test]
fn admin_prerelease_exports_dev_static_and_pins_commit() {
    let scn = Scenario::new();
    let dev_toml = scn.workdir().join("dev-channel-rust-stable.toml");
    std::fs::write(
        &dev_toml,
        "[pkg.rustc]\nversion = \"1.99.0 (a1b2c3d4e 2026-08-17)\"\n",
    )
    .expect("write dev channel toml");
    let ctx = admin_ctx(
        "1.99.0",
        &[
            ("prerelease", Val::Bool(true)),
            (
                "dist_server",
                Val::Str("https://dev-static.rust-lang.org".to_owned()),
            ),
            (
                "expected_rustc_full_version",
                Val::Str("rustc 1.99.0 (a1b2c3d4e 2026-08-17)".to_owned()),
            ),
        ],
    );
    let env = base_env(&[
        ("STUB_DEV_CHANNEL_TOML", dev_toml.to_str().expect("utf8")),
        ("STUB_RUSTC_VERSION", "rustc 1.99.0 (a1b2c3d4e 2026-08-17)"),
    ]);
    let runner = admin_runner(&scn, ctx, env);
    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);
    let admin_calls = scn.calls_of("stow-admin");
    assert!(!admin_calls.is_empty());
    assert_eq!(
        admin_calls[0]
            .env
            .get("RUSTUP_DIST_SERVER")
            .map(String::as_str),
        Some("https://dev-static.rust-lang.org")
    );
    assert_eq!(
        admin_calls[0]
            .env
            .get("STOW_EXPECTED_RUSTC_FULL_VERSION")
            .map(String::as_str),
        Some("rustc 1.99.0 (a1b2c3d4e 2026-08-17)")
    );
}

#[test]
fn admin_prerelease_refuses_non_newer_version_or_bad_dist_server() {
    let scn = Scenario::new();
    let ctx = admin_ctx(
        "1.98.1",
        &[
            ("prerelease", Val::Bool(true)),
            (
                "dist_server",
                Val::Str("https://dev-static.rust-lang.org".to_owned()),
            ),
        ],
    );
    let runner = admin_runner(&scn, ctx, base_env(&[]));
    assert_eq!(
        runner.status(),
        Status::Failed,
        "pre-release version equal to live stable must be rejected"
    );

    let scn2 = Scenario::new();
    let ctx2 = admin_ctx(
        "1.99.0",
        &[
            ("prerelease", Val::Bool(true)),
            ("dist_server", Val::Str("https://evil.example".to_owned())),
        ],
    );
    let runner2 = admin_runner(&scn2, ctx2, base_env(&[]));
    assert_eq!(
        runner2.status(),
        Status::Failed,
        "non-dev-static dist_server must be rejected"
    );
}

#[test]
fn admin_explicit_target_override() {
    let scn = Scenario::new();
    let ctx = admin_ctx(
        "1.98.1",
        &[(
            "targets",
            Val::Str("x86_64-unknown-linux-gnu aarch64-apple-darwin".to_owned()),
        )],
    );
    let runner = admin_runner(&scn, ctx, base_env(&[]));
    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);
    for argv in admin_calls(&scn, "top-binaries") {
        assert_eq!(
            flag_value(&argv, "--targets").as_deref(),
            Some("x86_64-unknown-linux-gnu,aarch64-apple-darwin")
        );
    }
}

#[test]
fn admin_binary_lane_failure_still_runs_projects() {
    let scn = Scenario::new();
    // A top-binaries failure fails its step, but is not a reason to
    // drop the projects lane — only a real cancellation is
    // (`!cancelled() && inputs.projects`).
    let env = base_env(&[("STUB_FAIL_RE", "preheat top-binaries")]);
    let runner = admin_runner(&scn, admin_ctx("1.98.1", &[]), env);

    let outcome = runner.outcome_of("Enqueue the top binary crates");
    assert!(
        matches!(outcome, Outcome::Ran(code) if *code != 0),
        "{outcome:?}"
    );
    assert_eq!(runner.status(), Status::Failed);
    assert_eq!(admin_calls(&scn, "top-binaries").len(), 1);
    assert_eq!(
        runner.outcome_of("Enqueue the projects lane"),
        &Outcome::Ran(0)
    );
    assert_eq!(admin_calls(&scn, "projects").len(), 1);
}

#[test]
fn admin_projects_off_deselects_the_lane() {
    let scn = Scenario::new();
    let runner = admin_runner(
        &scn,
        admin_ctx("1.98.1", &[("projects", Val::Bool(false))]),
        base_env(&[]),
    );
    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);
    assert_eq!(
        runner.outcome_of("Enqueue the projects lane"),
        &Outcome::Skipped
    );
    assert_eq!(admin_calls(&scn, "projects"), Vec::<Vec<String>>::new());
}

// ---------------------------------------------------------------------------
// preheat-missed.yml
// ---------------------------------------------------------------------------

fn preheat_missed() -> serde_yml::Value {
    load_workflow("preheat-missed.yml")
}

#[test]
fn missed_declarations() {
    let wf = preheat_missed();
    // The cadence is the edge Cron Trigger's (stow#1121), pinned by
    // `periodic_schedule.rs`; the workflow carries no `schedule`.
    assert!(at(&wf, "on.schedule").is_none());
    assert!(at(&wf, "on.workflow_dispatch").is_some());
    assert_eq!(
        at(&wf, "concurrency.group").map(scalar).as_deref(),
        Some("preheat-missed")
    );
    assert_eq!(
        at(&wf, "permissions.id-token").map(scalar).as_deref(),
        Some("write")
    );
    assert_eq!(
        at(&wf, "permissions.contents").map(scalar).as_deref(),
        Some("read")
    );
    let steps = job_steps(&wf, "preheat-missed");
    let toolchain = steps
        .iter()
        .find(|s| {
            s.uses
                .as_deref()
                .is_some_and(|u| u.starts_with("dtolnay/rust-toolchain"))
        })
        .expect("toolchain step");
    assert_eq!(
        toolchain.with.get("toolchain").map(String::as_str),
        Some("stable")
    );
}

fn missed_runner(scn: &Scenario, ctx: Val) -> support::Runner<'_> {
    let wf = preheat_missed();
    run_job(scn, &wf, "preheat-missed", ctx, base_env(&[]))
}

fn missed_calls(scn: &Scenario) -> Vec<Vec<String>> {
    scn.calls_of("stow-admin")
        .into_iter()
        .filter(|c| {
            c.argv.first().map(String::as_str) == Some("preheat")
                && c.argv.get(1).map(String::as_str) == Some("missed")
        })
        .map(|c| c.argv[2..].to_vec())
        .collect()
}

#[test]
fn missed_scheduled_run_uses_declared_defaults() {
    // A dispatched run carries an empty `inputs` context — the `||`
    // fallbacks in the step env are what produce 50/7/"".
    let scn = Scenario::new();
    let ctx = actions_ctx(); // dispatch; no inputs set
    let runner = missed_runner(&scn, ctx);
    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);

    let calls = missed_calls(&scn);
    assert_eq!(calls.len(), 1, "{calls:?}");
    let argv = &calls[0];
    assert_eq!(
        flag_value(argv, "--rustc-version").as_deref(),
        Some(CHANNEL_FIXTURE_VERSION),
        "the channel step's resolved rustc must reach the lane"
    );
    assert_eq!(flag_value(argv, "--limit").as_deref(), Some("50"));
    assert_eq!(flag_value(argv, "--since-days").as_deref(), Some("7"));
    assert!(flag_value(argv, "--targets").is_none(), "{argv:?}");
    assert!(argv.iter().any(|a| a == "--yes"));

    let call = scn.calls_of("stow-admin").pop().expect("call");
    assert_eq!(
        call.env.get("CF_ACCOUNT_ID").map(String::as_str),
        Some("test-account")
    );
    assert_eq!(
        call.env.get("CF_ANALYTICS_TOKEN").map(String::as_str),
        Some("<set>")
    );
    assert_eq!(
        call.env.get("STOW_EDGE_URL").map(String::as_str),
        Some("https://edge.invalid")
    );
    assert_eq!(
        call.env.get("STOW_OIDC_AUDIENCE").map(String::as_str),
        Some("test-audience")
    );
}

#[test]
fn missed_dispatch_forwards_explicit_inputs() {
    let scn = Scenario::new();
    let mut ctx = actions_ctx();
    set_path(
        &mut ctx,
        "github.event_name",
        Val::Str("workflow_dispatch".to_owned()),
    );
    let ctx = with_inputs(
        ctx,
        &[
            ("limit", Val::Str("5".to_owned())),
            ("since_days", Val::Str("2".to_owned())),
            (
                "targets",
                Val::Str("x86_64-unknown-linux-gnu,aarch64-apple-darwin".to_owned()),
            ),
        ],
    );
    let runner = missed_runner(&scn, ctx);
    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);
    let calls = missed_calls(&scn);
    assert_eq!(calls.len(), 1);
    assert_eq!(flag_value(&calls[0], "--limit").as_deref(), Some("5"));
    assert_eq!(flag_value(&calls[0], "--since-days").as_deref(), Some("2"));
    assert_eq!(
        flag_value(&calls[0], "--targets").as_deref(),
        Some("x86_64-unknown-linux-gnu,aarch64-apple-darwin")
    );
}

// ---------------------------------------------------------------------------
// preheat-projects.yml
// ---------------------------------------------------------------------------

fn preheat_projects() -> serde_yml::Value {
    load_workflow("preheat-projects.yml")
}

/// The `run:` steps of preheat-projects never speak git directly — the
/// signed commit + PR go through the declared create-pull-request
/// action, and no step may add an unsigned `git commit`/`git push`/`gh
/// pr`/`--force` path around it.
#[test]
fn projects_delegates_to_signed_action_only() {
    let wf = preheat_projects();
    // The cadence is the edge Cron Trigger's (stow#1121), pinned by
    // `periodic_schedule.rs`; the workflow carries no `schedule`.
    assert!(at(&wf, "on.schedule").is_none());
    assert!(at(&wf, "on.workflow_dispatch").is_some());
    assert_eq!(
        at(&wf, "concurrency.group").map(scalar).as_deref(),
        Some("preheat-projects")
    );
    // The regeneration branch needs both grants — but only the action
    // uses them.
    assert_eq!(
        at(&wf, "permissions.contents").map(scalar).as_deref(),
        Some("write")
    );
    assert_eq!(
        at(&wf, "permissions.pull-requests").map(scalar).as_deref(),
        Some("write")
    );

    let steps = job_steps(&wf, "regenerate");
    let create = steps
        .iter()
        .find(|s| {
            s.uses
                .as_deref()
                .is_some_and(|u| u.starts_with("peter-evans/create-pull-request@"))
        })
        .expect("create-pull-request step");
    // Pin + sign-commits:true — `createCommitOnBranch` is signed by
    // GitHub itself, satisfying the signed-commits ruleset a
    // `github-actions[bot]` commit could not.
    assert_eq!(
        create.uses.as_deref(),
        Some("peter-evans/create-pull-request@5f6978faf089d4d20b00c7766989d076bb2fc7f1")
    );
    assert_eq!(
        create.with.get("sign-commits").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        create.with.get("branch").map(String::as_str),
        Some("preheat/projects-list")
    );
    assert_eq!(
        create.with.get("body-path").map(String::as_str),
        Some("/tmp/pr-body.md")
    );
    assert!(create.with.contains_key("commit-message"));
    // An empty diff no-ops inside the action (the declaration replaces
    // any hand-rolled "changed?" gate), so "no change → no PR" follows
    // the declared mechanism — and no second path may exist.
    for step in &steps {
        if let Some(run) = &step.run {
            for forbidden in [
                "git commit",
                "git push",
                "git config",
                "gh pr",
                "gh api",
                "--force",
                "-f ",
            ] {
                assert!(
                    !run.contains(forbidden),
                    "step {:?} bypasses the declared action with `{forbidden}`:\n{run}",
                    step.name
                );
            }
        }
    }
}

#[test]
fn projects_generate_feeds_the_pr_body() {
    let wf = preheat_projects();
    let scn = Scenario::new();
    // The generate lane's report is the PR's body; the project file is
    // written under --output inside the scenario workdir, never in the
    // checkout.
    let report = "accepted: water-rs/stow\nrejected: example/no-lockfile (no Cargo.lock)\n";
    let projects_toml = "[[projects]]\nrepo = \"water-rs/stow\"\n";
    let env = base_env(&[
        ("STUB_STDOUT", report),
        ("STUB_OUTPUT_CONTENT", projects_toml),
    ]);
    let mut runner = support::Runner::new(&scn, actions_ctx(), env);
    runner.run_job(&wf, "regenerate");
    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);

    let generate = scn
        .calls_of("stow-admin")
        .into_iter()
        .find(|c| {
            c.argv.first().map(String::as_str) == Some("preheat")
                && c.argv.get(1).map(String::as_str) == Some("projects")
                && c.argv.get(2).map(String::as_str) == Some("generate")
        })
        .expect("generate call");
    assert_eq!(
        flag_value(&generate.argv[3..], "--output").as_deref(),
        Some("preheat/projects.toml")
    );
    // GH_TOKEN authenticates the search/git-trees reads — present, and
    // masked in the log.
    assert_eq!(
        generate.env.get("GH_TOKEN").map(String::as_str),
        Some("<set>")
    );

    // The generated file landed in the workdir; the checked-out
    // `preheat/projects.toml` and the source tree are untouched.
    assert_eq!(
        std::fs::read_to_string(scn.workdir().join("preheat/projects.toml"))
            .expect("generated projects.toml"),
        projects_toml
    );

    // tee captured the stdout report; the body step embedded it
    // verbatim between the fences.
    let body = std::fs::read_to_string("/tmp/pr-body.md").expect("pr-body.md");
    assert!(body.contains(report.trim()), "{body}");
    assert!(body.contains("```"), "{body}");
    assert!(
        body.contains("_Regenerated by preheat-projects.yml"),
        "{body}"
    );
}

// ---------------------------------------------------------------------------
// index-publish-cron.yml
// ---------------------------------------------------------------------------

fn index_publish_cron() -> serde_yml::Value {
    load_workflow("index-publish-cron.yml")
}

#[test]
fn index_publish_declarations() {
    let wf = index_publish_cron();
    // Driven exclusively by the edge Cron Trigger (`*/10 * * * *`) and manual
    // dispatch — no `workflow_run` trigger on `build-crate` (which would fire
    // thousands of superseded runs and ignored webhooks per hour during preheat)
    // and no GitHub `schedule` (stow#1121, pinned by `periodic_schedule.rs`).
    assert!(at(&wf, "on.workflow_run").is_none());
    assert!(at(&wf, "on.schedule").is_none());
    assert!(at(&wf, "on.workflow_dispatch").is_some());
    // Tick/publisher concurrency: one active tick at a time.
    assert_eq!(
        at(&wf, "concurrency.group").map(scalar).as_deref(),
        Some("index-publish-cron")
    );
    assert_eq!(
        at(&wf, "concurrency.cancel-in-progress")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
    assert_eq!(
        at(&wf, "permissions.actions").map(scalar).as_deref(),
        Some("write")
    );
    assert_eq!(
        at(&wf, "permissions.contents").map(scalar).as_deref(),
        Some("read")
    );
    assert_eq!(
        at(&wf, "jobs.dispatch.timeout-minutes")
            .map(scalar)
            .as_deref(),
        Some("5")
    );
}

fn index_runner<'a>(scn: &'a Scenario, stub_runs: &str) -> support::Runner<'a> {
    let wf = index_publish_cron();
    run_job(
        scn,
        &wf,
        "dispatch",
        actions_ctx(),
        base_env(&[("STUB_GH_RUNS", stub_runs)]),
    )
}

fn utc_rfc3339(offset: time::Duration) -> String {
    (time::OffsetDateTime::now_utc() + offset)
        .replace_nanosecond(0)
        .expect("zero nanos")
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339")
}

#[test]
fn index_publish_cron_dispatches_stable_when_no_recent_builds() {
    let scn = Scenario::new();
    let runner = index_runner(&scn, r#"{"workflow_runs":[]}"#);
    assert_eq!(
        runner.outcome_of("Dispatch index-publish on the release tag"),
        &Outcome::Ran(0)
    );
    let dispatches: Vec<_> = scn
        .calls_of("gh")
        .into_iter()
        .filter(is_dispatch)
        .map(|call| {
            assert_eq!(call.env.get("GH_TOKEN").map(String::as_str), Some("<set>"));
            gh_dispatch(&call)
        })
        .collect();
    assert_eq!(dispatches.len(), 1);
    assert_eq!(dispatches[0].workflow, "index-publish.yml");
    assert_eq!(dispatches[0].reference, RUN_TAG);
    assert_eq!(
        dispatches[0].inputs,
        BTreeMap::from([
            ("report".to_owned(), "true".to_owned()),
            (
                "rustc_version".to_owned(),
                CHANNEL_FIXTURE_VERSION.to_owned()
            ),
        ])
    );
    // Only the stable channel manifest is fetched — the edge URL is never probed.
    let curl = scn.calls_of("curl");
    assert_eq!(curl.len(), 1, "{curl:?}");
    assert!(
        curl[0]
            .argv
            .iter()
            .any(|a| a.contains("static.rust-lang.org/dist/channel-rust-stable.toml")),
        "{:?}",
        curl[0]
    );
}

#[test]
fn index_publish_cron_forwards_recent_successful_rustcs_and_deduplicates() {
    let recent = utc_rfc3339(-time::Duration::minutes(5));
    let stale = utc_rfc3339(-time::Duration::hours(2));
    let runs = serde_json::json!({
        "workflow_runs": [
            {
                "display_title": format!("{CHANNEL_FIXTURE_VERSION}-a1b2c3d4e5f6"),
                "conclusion": "success",
                "updated_at": recent,
            },
            {
                "display_title": "1.99.0-task-9f8e7d-extra",
                "conclusion": "success",
                "updated_at": recent,
            },
            {
                "display_title": "1.97.0-stale-run",
                "conclusion": "success",
                "updated_at": stale,
            },
            {
                "display_title": "1.96.0-failed-run",
                "conclusion": "failure",
                "updated_at": recent,
            },
            {
                "display_title": "not-a-semver-title",
                "conclusion": "success",
                "updated_at": recent,
            },
        ]
    })
    .to_string();

    let scn = Scenario::new();
    let runner = index_runner(&scn, &runs);
    assert_eq!(
        runner.outcome_of("Dispatch index-publish on the release tag"),
        &Outcome::Ran(0)
    );
    let dispatches: Vec<_> = scn
        .calls_of("gh")
        .into_iter()
        .filter(is_dispatch)
        .map(|call| gh_dispatch(&call))
        .collect();
    let rustcs: Vec<_> = dispatches
        .iter()
        .map(|d| {
            assert_eq!(d.workflow, "index-publish.yml");
            assert_eq!(d.reference, RUN_TAG);
            assert_eq!(d.inputs.get("report").map(String::as_str), Some("true"));
            d.inputs["rustc_version"].as_str()
        })
        .collect();
    assert_eq!(rustcs, vec![CHANNEL_FIXTURE_VERSION, "1.99.0"]);
}

fn index_runner_with_env<'a>(scn: &'a Scenario, extra: &[(&str, &str)]) -> support::Runner<'a> {
    let wf = index_publish_cron();
    run_job(scn, &wf, "dispatch", actions_ctx(), base_env(extra))
}

fn run_listing_calls(scn: &Scenario) -> Vec<Call> {
    scn.calls_of("gh")
        .into_iter()
        .filter(|call| {
            call.argv
                .iter()
                .any(|arg| arg.contains("/build-crate.yml/runs"))
        })
        .collect()
}

fn run_row(title: &str, conclusion: &str, created_at: &str, updated_at: &str) -> serde_json::Value {
    serde_json::json!({
        "display_title": title,
        "conclusion": conclusion,
        "created_at": created_at,
        "updated_at": updated_at,
    })
}

#[test]
fn index_publish_cron_paginates_past_first_page_and_stops_on_short_page() {
    let recent = utc_rfc3339(-time::Duration::minutes(5));
    let page1_runs: Vec<_> = (0..100)
        .map(|i| {
            run_row(
                &format!("{CHANNEL_FIXTURE_VERSION}-task-{i}"),
                "success",
                &recent,
                &recent,
            )
        })
        .collect();
    let page1 = serde_json::json!({ "workflow_runs": page1_runs }).to_string();
    let page2 = serde_json::json!({
        "workflow_runs": [
            run_row("1.99.0-page2-task", "success", &recent, &recent),
        ]
    })
    .to_string();

    let scn = Scenario::new();
    let runner = index_runner_with_env(
        &scn,
        &[
            ("STUB_GH_RUNS_PAGE_1", &page1),
            ("STUB_GH_RUNS_PAGE_2", &page2),
        ],
    );
    assert_eq!(
        runner.outcome_of("Dispatch index-publish on the release tag"),
        &Outcome::Ran(0)
    );
    let listings = run_listing_calls(&scn);
    assert_eq!(listings.len(), 2, "{listings:?}");
    assert!(
        listings[0].argv.iter().any(|a| a.contains("page=1")),
        "{:?}",
        listings[0]
    );
    assert!(
        listings[1].argv.iter().any(|a| a.contains("page=2")),
        "{:?}",
        listings[1]
    );
    let rustcs: Vec<_> = scn
        .calls_of("gh")
        .into_iter()
        .filter(is_dispatch)
        .map(|call| gh_dispatch(&call).inputs["rustc_version"].clone())
        .collect();
    assert_eq!(rustcs, vec![CHANNEL_FIXTURE_VERSION, "1.99.0"]);
}

#[test]
fn index_publish_cron_keeps_paging_when_created_is_within_cutoff_even_if_updated_is_stale() {
    let created_recent = utc_rfc3339(-time::Duration::hours(1));
    let updated_stale = utc_rfc3339(-time::Duration::minutes(45));
    let created_older = utc_rfc3339(-time::Duration::hours(2));
    let updated_recent = utc_rfc3339(-time::Duration::minutes(5));
    let page1_runs: Vec<_> = (0..100)
        .map(|i| {
            run_row(
                &format!("{CHANNEL_FIXTURE_VERSION}-fast-{i}"),
                "success",
                &created_recent,
                &updated_stale,
            )
        })
        .collect();
    let page1 = serde_json::json!({ "workflow_runs": page1_runs }).to_string();
    let page2 = serde_json::json!({
        "workflow_runs": [
            run_row("1.99.0-slow-finish", "success", &created_older, &updated_recent),
        ]
    })
    .to_string();

    let scn = Scenario::new();
    let runner = index_runner_with_env(
        &scn,
        &[
            ("STUB_GH_RUNS_PAGE_1", &page1),
            ("STUB_GH_RUNS_PAGE_2", &page2),
        ],
    );
    assert_eq!(
        runner.outcome_of("Dispatch index-publish on the release tag"),
        &Outcome::Ran(0)
    );
    assert_eq!(run_listing_calls(&scn).len(), 2);
    let rustcs: Vec<_> = scn
        .calls_of("gh")
        .into_iter()
        .filter(is_dispatch)
        .map(|call| gh_dispatch(&call).inputs["rustc_version"].clone())
        .collect();
    assert_eq!(rustcs, vec![CHANNEL_FIXTURE_VERSION, "1.99.0"]);
}

#[test]
fn index_publish_cron_stops_early_once_page_predates_created_and_updated_cutoffs() {
    let old_created = utc_rfc3339(-time::Duration::hours(7));
    let old_updated = utc_rfc3339(-time::Duration::hours(6));
    let recent = utc_rfc3339(-time::Duration::minutes(5));
    let page1_runs: Vec<_> = (0..100)
        .map(|i| {
            run_row(
                &format!("1.95.0-old-{i}"),
                "success",
                &old_created,
                &old_updated,
            )
        })
        .collect();
    let page1 = serde_json::json!({ "workflow_runs": page1_runs }).to_string();
    let page2 = serde_json::json!({
        "workflow_runs": [
            run_row("1.99.0-unreachable", "success", &recent, &recent),
        ]
    })
    .to_string();

    let scn = Scenario::new();
    let runner = index_runner_with_env(
        &scn,
        &[
            ("STUB_GH_RUNS_PAGE_1", &page1),
            ("STUB_GH_RUNS_PAGE_2", &page2),
        ],
    );
    assert_eq!(
        runner.outcome_of("Dispatch index-publish on the release tag"),
        &Outcome::Ran(0)
    );
    assert_eq!(run_listing_calls(&scn).len(), 1);
    let rustcs: Vec<_> = scn
        .calls_of("gh")
        .into_iter()
        .filter(is_dispatch)
        .map(|call| gh_dispatch(&call).inputs["rustc_version"].clone())
        .collect();
    assert_eq!(rustcs, vec![CHANNEL_FIXTURE_VERSION]);
}

#[test]
fn index_publish_cron_caps_pagination_at_ten_pages() {
    let recent = utc_rfc3339(-time::Duration::minutes(5));
    let full_runs: Vec<_> = (0..100)
        .map(|i| {
            run_row(
                &format!("{CHANNEL_FIXTURE_VERSION}-wave-{i}"),
                "success",
                &recent,
                &recent,
            )
        })
        .collect();
    let full_page = serde_json::json!({ "workflow_runs": full_runs }).to_string();

    let scn = Scenario::new();
    let runner = index_runner(&scn, &full_page);
    assert_eq!(
        runner.outcome_of("Dispatch index-publish on the release tag"),
        &Outcome::Ran(0)
    );
    assert_eq!(run_listing_calls(&scn).len(), 10);
}

// ---------------------------------------------------------------------------
// build-crate.yml — the dispatched per-task build
// ---------------------------------------------------------------------------

/// `build-crate.yml` is the dispatched per-task build: one
/// `workflow_dispatch` input `task` carries the whole `BuildTaskPayload`,
/// the run's `run-name` stamps `<rustc>-<task_id>` for the completion
/// webhook's `display_title`, and a per-task concurrency group keeps the
/// same task's re-dispatch from racing an earlier one (no cancel).
#[test]
fn build_crate_declarations() {
    let wf = load_workflow("build-crate.yml");
    let triggers: Vec<String> = field(&wf, "on")
        .and_then(serde_yml::Value::as_mapping)
        .expect("on mapping")
        .keys()
        .map(scalar)
        .collect();
    assert_eq!(
        triggers,
        ["workflow_dispatch", "workflow_call"],
        "build-crate.yml is dispatched, or called by repack.yml: {triggers:?}"
    );
    // A task run carries the payload in `task`. Only a call names a
    // rustc to repack: a dispatch cannot start a repack run, which would
    // be a `build-crate` run `repack-followup.yml` triggers on.
    assert_eq!(
        at(&wf, "on.workflow_dispatch.inputs.task.required")
            .map(scalar)
            .as_deref(),
        Some("true")
    );
    assert!(at(&wf, "on.workflow_dispatch.inputs.repack_rustc").is_none());
    assert!(at(&wf, "on.workflow_dispatch.inputs.repack_concurrency").is_none());
    assert_eq!(
        at(&wf, "on.workflow_call.inputs.task.default")
            .map(scalar)
            .as_deref(),
        Some("{}")
    );
    for input in ["repack_rustc", "repack_concurrency"] {
        assert_eq!(
            at(&wf, &format!("on.workflow_call.inputs.{input}.required"))
                .map(scalar)
                .as_deref(),
            Some("false"),
            "{input}"
        );
    }
    assert_eq!(
        at(&wf, "on.workflow_call.inputs.repack_rustc.default")
            .map(scalar)
            .as_deref(),
        Some("")
    );
}

/// `build-crate.yml`'s per-task `run-name`, concurrency group and the
/// untrusted build / trusted publish jobs.
#[test]
fn build_crate_run_name_concurrency_and_jobs() {
    let wf = load_workflow("build-crate.yml");
    // Per-task run-name binds the `workflow_run` completion: the
    // scheduler's webhook parses `<rustc>-<task_id>` off `display_title`.
    assert_eq!(
        at(&wf, "run-name").map(scalar).as_deref(),
        Some(
            "${{ format('{0}-{1}', fromJSON(inputs.task).rustc_version, fromJSON(inputs.task).task_id) }}"
        )
    );
    // Per-task concurrency, never cancelling an earlier run; a repack
    // call's group differs from `repack.yml`'s, which would block it.
    assert_eq!(
        at(&wf, "concurrency.group").map(scalar).as_deref(),
        Some(
            "${{ inputs.repack_rustc != '' && format('repack-call-{0}', inputs.repack_rustc) || format('build-crate-{0}', fromJSON(inputs.task).task_id) }}"
        )
    );
    assert_eq!(
        at(&wf, "concurrency.cancel-in-progress")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
    // The untrusted build job and the trusted publish job.
    assert_eq!(
        at(&wf, "jobs.build.name").map(scalar).as_deref(),
        Some(
            "build ${{ fromJSON(inputs.task).crate_name || 'signed' }} ${{ fromJSON(inputs.task).version || 'rebuild' }} (${{ fromJSON(inputs.task).target }})"
        )
    );
    assert_eq!(
        at(&wf, "jobs.publish.name").map(scalar).as_deref(),
        Some("publish")
    );
    assert_eq!(
        at(&wf, "jobs.build.permissions.contents")
            .map(scalar)
            .as_deref(),
        Some("read")
    );
    assert_eq!(
        at(&wf, "jobs.build.permissions.packages")
            .map(scalar)
            .as_deref(),
        Some("read")
    );
    assert_eq!(
        at(&wf, "jobs.publish.permissions.contents")
            .map(scalar)
            .as_deref(),
        Some("read")
    );
    assert_eq!(
        at(&wf, "jobs.publish.permissions.packages")
            .map(scalar)
            .as_deref(),
        Some("write")
    );
    assert_eq!(
        at(&wf, "jobs.publish.permissions.id-token")
            .map(scalar)
            .as_deref(),
        Some("write")
    );
    assert_eq!(
        at(&wf, "jobs.publish.needs").map(scalar).as_deref(),
        Some("build")
    );
    assert_eq!(
        at(&wf, "jobs.publish.if").map(scalar).as_deref(),
        Some("always() && inputs.repack_rustc == '' && needs.build.result == 'success'")
    );
}

/// The replay job runs only for a failed build that uploaded a candidate
/// source failure: any other failed build has nothing to replay, and the job
/// would take a runner only to fail on the missing artifact.
#[test]
fn build_crate_verifies_only_a_candidate_failure() {
    let wf = load_workflow("build-crate.yml");
    assert_eq!(
        at(&wf, "jobs.build.outputs.failure-candidate")
            .map(scalar)
            .as_deref(),
        Some("${{ steps.failure-candidate.outputs.artifact-id }}")
    );
    let upload = at(&wf, "jobs.build.steps")
        .and_then(serde_yml::Value::as_sequence)
        .and_then(|steps| {
            steps
                .iter()
                .find(|step| field(step, "id").map(scalar).as_deref() == Some("failure-candidate"))
        })
        .expect("the build job's failure-candidate step");
    assert_eq!(
        at(upload, "with.name").map(scalar).as_deref(),
        Some("failure-candidate-${{ github.run_attempt }}")
    );
    assert_eq!(
        at(&wf, "jobs.verify-failure.if").map(scalar).as_deref(),
        Some(
            "always() && inputs.repack_rustc == '' && needs.build.result == 'failure' && needs.build.outputs.failure-candidate != ''"
        )
    );
}

/// `repack.yml` is the only entry to the repack job: dispatched with the
/// rustc, it calls `build-crate.yml`'s `repack` job (the certificate
/// identity clients trust is that file), titles itself `<rustc>-repack`,
/// and serializes per rustc. `repack-followup.yml` triggers on this
/// workflow alone, so a build run creates no follow-up run.
#[test]
fn repack_workflow_calls_the_trusted_builder() {
    let wf = load_workflow("repack.yml");
    assert_eq!(at(&wf, "name").map(scalar).as_deref(), Some("repack"));
    let triggers: Vec<String> = field(&wf, "on")
        .and_then(serde_yml::Value::as_mapping)
        .expect("on mapping")
        .keys()
        .map(scalar)
        .collect();
    assert_eq!(triggers, ["workflow_dispatch"]);
    assert_eq!(
        at(&wf, "run-name").map(scalar).as_deref(),
        Some("${{ format('{0}-repack', inputs.repack_rustc) }}")
    );
    assert_eq!(
        at(&wf, "concurrency.group").map(scalar).as_deref(),
        Some("${{ format('repack-{0}', inputs.repack_rustc) }}")
    );
    assert_eq!(
        at(&wf, "concurrency.cancel-in-progress")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
    assert_eq!(
        at(&wf, "jobs.repack.uses").map(scalar).as_deref(),
        Some("./.github/workflows/build-crate.yml")
    );
    // The caller grants exactly the called job's rights.
    let build = load_workflow("build-crate.yml");
    for permission in ["contents", "packages", "id-token"] {
        assert_eq!(
            at(&wf, &format!("jobs.repack.permissions.{permission}")).map(scalar),
            at(&build, &format!("jobs.repack.permissions.{permission}")).map(scalar),
            "repack permission {permission}"
        );
    }
    for input in ["repack_rustc", "repack_concurrency"] {
        assert_eq!(
            at(&wf, &format!("jobs.repack.with.{input}"))
                .map(scalar)
                .as_deref(),
            Some(format!("${{{{ inputs.{input} }}}}").as_str())
        );
    }
}

/// The repack job runs only in a repack call and republishes under the
/// builder identity, so it holds the publish job's rights.
#[test]
fn build_crate_repack_job() {
    let wf = load_workflow("build-crate.yml");
    assert_eq!(
        at(&wf, "jobs.repack.if").map(scalar).as_deref(),
        Some("inputs.repack_rustc != ''")
    );
    for (permission, level) in [
        ("contents", "read"),
        ("packages", "write"),
        ("id-token", "write"),
    ] {
        assert_eq!(
            at(&wf, &format!("jobs.repack.permissions.{permission}"))
                .map(scalar)
                .as_deref(),
            Some(level),
            "repack job permission {permission}"
        );
    }
}

/// The five entrypoints' every job runs on a Linux runner — the
/// premise that confines this bash-driven suite to Linux hosts.
#[test]
fn entrypoints_run_on_linux_runners() {
    for file in [
        "preheat-cron.yml",
        "preheat-admin.yml",
        "preheat-missed.yml",
        "preheat-projects.yml",
        "index-publish-cron.yml",
        "operations.yml",
        "repack-followup.yml",
    ] {
        let workflow = load_workflow(file);
        let jobs = field(&workflow, "jobs")
            .and_then(serde_yml::Value::as_mapping)
            .unwrap_or_else(|| panic!("{file} declares no jobs"));
        for (name, job) in jobs {
            let runner = field(job, "runs-on").map(scalar);
            assert_eq!(
                runner.as_deref(),
                Some("ubuntu-latest"),
                "{file} job {} runs on {runner:?}",
                scalar(name)
            );
        }
    }
}

// ===========================================================================
// deploy-edge.yml (stow#1100)
// ===========================================================================

/// `wrangler versions upload` applies no triggers, so the crons declared in
/// `edge/Skyzen.toml` reach production only through `wrangler triggers
/// deploy`, which must follow the 100% promotion in the `promote` job and
/// read the same generated config `prepare` produced.
#[test]
fn deploy_edge_applies_triggers_after_promotion() {
    let wf = load_workflow("deploy-edge.yml");
    let config = at(&wf, "env.WRANGLER_CONFIG")
        .map(scalar)
        .expect("WRANGLER_CONFIG");
    let steps = at(&wf, "jobs.promote.steps")
        .and_then(serde_yml::Value::as_sequence)
        .expect("promote steps");
    let run_of = |s: &serde_yml::Value| field(s, "run").map_or_default(scalar);
    let position = |needle: &str| {
        steps
            .iter()
            .position(|s| run_of(s).contains(needle))
            .unwrap_or_else(|| panic!("promote has no step running `{needle}`"))
    };
    let promote = position(
        "versions deploy --name stow-edge --message \"deploy-edge: ${{ github.ref_name }}\" --yes \"$CANDIDATE_VERSION@100%\"",
    );
    let triggers = position("wrangler triggers deploy");
    assert!(
        triggers > promote,
        "triggers deploy (step {triggers}) must follow the 100% promotion (step {promote})"
    );
    assert!(
        run_of(&steps[triggers]).contains("--config \"$WRANGLER_CONFIG\""),
        "triggers deploy must use the shared generated config"
    );
    assert!(
        !run_of(&steps[triggers]).contains("--triggers"),
        "triggers come from the config, not a hardcoded list"
    );
    // The config the step reads is the artifact `prepare` generated.
    let download = steps[promote + 1..triggers]
        .iter()
        .find(|s| {
            field(s, "uses")
                .map(scalar)
                .is_some_and(|u| u.starts_with("actions/download-artifact@"))
        })
        .expect("a download of the generated config between promotion and triggers deploy");
    assert_eq!(
        at(download, "with.name").map(scalar).as_deref(),
        Some("wrangler-config")
    );
    assert_eq!(
        at(download, "with.path").map(scalar).as_deref(),
        Some("edge/.skyzen/gen")
    );
    assert_eq!(config, ".skyzen/gen/wrangler.toml");
    let prepare = at(&wf, "jobs.prepare.steps")
        .and_then(serde_yml::Value::as_sequence)
        .expect("prepare steps");
    assert!(
        prepare.iter().any(|s| {
            field(s, "uses")
                .map(scalar)
                .is_some_and(|u| u.starts_with("actions/upload-artifact@"))
                && at(s, "with.name").map(scalar).as_deref() == Some("wrangler-config")
                && at(s, "with.path").map(scalar).as_deref()
                    == Some("edge/${{ env.WRANGLER_CONFIG }}")
        }),
        "prepare must upload the generated config as `wrangler-config`"
    );
}

#[test]
fn deploy_edge_recovers_when_live_baseline_scheduler_500s() {
    let wf = load_workflow("deploy-edge.yml");
    assert_eq!(
        at(&wf, "jobs.prepare.outputs.baseline_healthy")
            .map(scalar)
            .as_deref(),
        Some("${{ steps.baseline_health.outputs.baseline_healthy }}"),
    );
    assert_eq!(
        at(&wf, "jobs.canary-verdict.if").map(scalar).as_deref(),
        Some("needs.prepare.outputs.baseline_healthy == 'true'"),
    );
    assert_eq!(
        at(&wf, "jobs.promoted-verdict.if").map(scalar).as_deref(),
        Some("needs.prepare.outputs.baseline_healthy == 'true'"),
    );
    let promote_if = at(&wf, "jobs.promote.if").map(scalar).expect("promote if");
    assert!(promote_if.contains("needs.prepare.result == 'success'"));
    assert!(promote_if.contains("needs.canary-verdict.result == 'success'"));
    assert!(promote_if.contains("needs.prepare.outputs.baseline_healthy == 'false'"));
    let promote_steps = at(&wf, "jobs.promote.steps")
        .and_then(serde_yml::Value::as_sequence)
        .expect("promote steps");
    let candidate_workload = promote_steps
        .iter()
        .find(|s| {
            field(s, "run")
                .map(scalar)
                .is_some_and(|r| r.contains("scripts/deploy-do-workload.sh candidate"))
        })
        .expect("promote runs candidate DO workload");
    assert!(
        field(candidate_workload, "if").is_none(),
        "candidate DO workload must verify the promoted Scheduler unconditionally"
    );
}

// ===========================================================================
// operations.yml (stow#955)
// ===========================================================================

fn operations() -> serde_yml::Value {
    load_workflow("operations.yml")
}

/// A dispatch of `operations.yml` with `argv` (and `files` when given),
/// carrying every secret and variable the workflow may hand a step.
fn operations_runner<'a>(
    scn: &'a Scenario,
    argv: &str,
    files: Option<&str>,
) -> support::Runner<'a> {
    operations_runner_env(scn, argv, files, &[])
}

fn operations_runner_with<'a>(
    scn: &'a Scenario,
    argv: &str,
    env: &[(&str, &str)],
) -> support::Runner<'a> {
    operations_runner_env(scn, argv, None, env)
}

fn operations_runner_env<'a>(
    scn: &'a Scenario,
    argv: &str,
    files: Option<&str>,
    env: &[(&str, &str)],
) -> support::Runner<'a> {
    let action = scn.workdir().join(".github/actions/build-environment");
    std::fs::create_dir_all(&action).unwrap();
    std::fs::write(
        action.join("resolve-toolchain-source.py"),
        include_bytes!("support/operations_channel.py"),
    )
    .unwrap();
    let mut ctx = actions_ctx();
    set_path(
        &mut ctx,
        "github.event_name",
        Val::Str("workflow_dispatch".to_owned()),
    );
    for (key, value) in [
        ("github.actor", "octo-dispatcher"),
        ("secrets.GITHUB_TOKEN", "test-github-token"),
        ("secrets.CLOUDFLARE_API_TOKEN", "test-cloudflare-token"),
        ("vars.CF_ZONE_ID", "test-zone"),
    ] {
        set_path(&mut ctx, key, Val::Str(value.to_owned()));
    }
    let mut inputs = vec![("argv", Val::Str(argv.to_owned()))];
    if let Some(files) = files {
        inputs.push(("files", Val::Str(files.to_owned())));
    }
    let mut ctx = with_inputs(ctx, &inputs);
    let wf = operations();
    apply_dispatch_defaults(&mut ctx, &wf);
    run_job(scn, &wf, "run", ctx, base_env(env))
}

/// The `stow-admin` invocations of the run step (the toolchain step is a
/// declared `uses:`).
fn operations_calls(scn: &Scenario) -> Vec<Call> {
    scn.calls_of("stow-admin")
}

#[test]
fn operations_declarations() {
    let wf = operations();
    let triggers = field(&wf, "on")
        .and_then(serde_yml::Value::as_mapping)
        .expect("triggers");
    assert_eq!(
        triggers.keys().map(scalar).collect::<Vec<_>>(),
        vec!["workflow_dispatch".to_owned()],
        "dispatch is the only trigger — no other event may run it"
    );
    assert_eq!(
        at(&wf, "jobs.run.environment").map(scalar).as_deref(),
        Some("operations")
    );
    assert_eq!(
        at(&wf, "permissions.id-token").map(scalar).as_deref(),
        Some("write")
    );
    assert_eq!(
        at(&wf, "concurrency.group").map(scalar).as_deref(),
        Some("operations")
    );
}

/// The command line is data: an argument carrying shell syntax reaches
/// stow-admin as one literal argument, and an edge-class command sees
/// no Cloudflare credential and no GitHub token.
#[test]
fn operations_replays_argv_literally_without_secrets() {
    let scn = Scenario::new();
    let runner = operations_runner(
        &scn,
        r#"["queue","cancel","--crate","a b; $(touch pwned)","--yes"]"#,
        None,
    );
    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);
    let calls = operations_calls(&scn);
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(
        calls[0].argv,
        ["queue", "cancel", "--crate", "a b; $(touch pwned)", "--yes"]
    );
    assert!(!scn.workdir().join("pwned").exists(), "argv was evaluated");
    for secret in ["CLOUDFLARE_API_TOKEN", "CF_ANALYTICS_TOKEN", "GH_TOKEN"] {
        assert_eq!(
            calls[0].env.get(secret).map(String::as_str),
            Some("<empty>"),
            "{secret} leaked into an edge command"
        );
    }
    assert_eq!(
        calls[0].env.get("STOW_EDGE_URL").map(String::as_str),
        Some("https://edge.invalid")
    );
}

/// Each secret reaches only the command class that needs it.
#[test]
fn operations_scopes_secrets_by_command() {
    for (argv, cloudflare, analytics) in [
        (
            r#"["maintenance","on","--scope","lanes","--yes"]"#,
            "<set>",
            "<empty>",
        ),
        (r#"["watchdog","clear"]"#, "<set>", "<empty>"),
        (
            r#"["preheat","missed","--rustc-version","1.98.1","--yes"]"#,
            "<empty>",
            "<set>",
        ),
        (r#"["preheat","binary","--yes"]"#, "<empty>", "<empty>"),
    ] {
        let scn = Scenario::new();
        let runner = operations_runner(&scn, argv, None);
        assert_eq!(runner.status(), Status::Ok, "{argv}: {:?}", runner.outcomes);
        let calls = operations_calls(&scn);
        assert_eq!(calls.len(), 1, "{argv}: {calls:?}");
        assert_eq!(
            calls[0].env.get("CLOUDFLARE_API_TOKEN").map(String::as_str),
            Some(cloudflare),
            "{argv}"
        );
        assert_eq!(
            calls[0].env.get("GH_TOKEN").map(String::as_str),
            Some(cloudflare),
            "{argv}"
        );
        assert_eq!(
            calls[0].env.get("CF_ANALYTICS_TOKEN").map(String::as_str),
            Some(analytics),
            "{argv}"
        );
    }
}

#[test]
fn operations_installs_and_checks_the_compiler_only_for_resolves() {
    for argv in [
        r#"["submit","--rustc-version=1.99.0"]"#,
        r#"["preheat","manual","--rustc-version","1.99.0"]"#,
        r#"["preheat","binary","ripgrep","--rustc-version","1.99.0"]"#,
        r#"["preheat","top-binaries","--rustc-version","1.99.0"]"#,
        r#"["preheat","projects","submit","--rustc-version","1.99.0"]"#,
        r#"["preheat","plan","ripgrep","--rustc-version","1.99.0"]"#,
        r#"["preheat","rebuild-inputs","--rustc-version","1.99.0"]"#,
        r#"["queue","migrate-scripts","--rustc-version","1.99.0"]"#,
    ] {
        let scn = Scenario::new();
        let runner = operations_runner_with(
            &scn,
            argv,
            &[("STUB_RUSTC_VERSION", "rustc 1.99.0 (a1b2c3d4e 2026-08-17)")],
        );
        assert_eq!(runner.status(), Status::Ok, "{argv}: {:?}", runner.outcomes);
        let calls = scn.calls_of("rustup");
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0].argv,
            ["toolchain", "install", "1.99.0", "--profile", "minimal"]
        );
        assert_eq!(
            calls[0].env["RUSTUP_DIST_SERVER"],
            "https://dev-static.rust-lang.org"
        );
        assert_eq!(calls[1].argv, ["run", "1.99.0", "rustc", "--version"]);
        assert_eq!(operations_calls(&scn).len(), 1);
    }
    let scn = Scenario::new();
    let runner = operations_runner(&scn, r#"["preheat","binary","ripgrep"]"#, None);
    assert_eq!(runner.status(), Status::Ok);
    assert_eq!(scn.calls_of("rustup")[0].argv[2], "1.98.1");
    let scn = Scenario::new();
    let runner = operations_runner(
        &scn,
        r#"["preheat","missed","--rustc-version","1.98.1"]"#,
        None,
    );
    assert_eq!(runner.status(), Status::Ok);
    assert!(scn.calls_of("rustup").is_empty());
}

#[test]
fn conditions_after_failure_require_an_explicit_status_check() {
    let ctx = actions_ctx();
    let selected = |condition| support::eval_if(Some(condition), &ctx, Status::Failed);
    assert!(!selected("'failure()' == 'failure()'"));
    assert!(!selected("success()"));
    assert!(selected("${{ failure() && !cancelled() }}"));
    assert!(selected("always()"));
    assert!(selected("'run' || failure()"));
    assert_eq!(substitute("${{ 'run' }}", &ctx, Status::Failed), "run");
}

#[test]
fn operations_refuses_a_respin_or_ambiguous_version_before_submission() {
    for argv in [
        r#"["submit","--rustc-version","1.99.0"]"#,
        r#"["submit","--rustc-version","1.99.0","--rustc-version=1.99.0"]"#,
        r#"["preheat","manual","--rustc-version=stable"]"#,
        r#"["preheat","manual"]"#,
    ] {
        let scn = Scenario::new();
        let runner = operations_runner_with(
            &scn,
            argv,
            &[("STUB_RUSTC_VERSION", "rustc 1.99.0 (111111111 2026-08-17)")],
        );
        assert_eq!(runner.status(), Status::Failed, "{argv}");
        assert!(operations_calls(&scn).is_empty());
    }
}

/// Commands outside the operator set, malformed argv and file names
/// that leave the files directory never reach stow-admin.
#[test]
fn operations_refuses_what_it_does_not_run() {
    for (argv, files) in [
        (r#"["deploy","verdict","--phase","canary"]"#, None),
        (r#"["index","report"]"#, None),
        (r#""queue retry --yes""#, None),
        ("[]", None),
        (r#"["queue",1]"#, None),
        (
            r#"["preheat","manual","--yes"]"#,
            Some(r#"{"../escape":"x"}"#),
        ),
        (r#"["preheat","manual","--yes"]"#, Some(r#"{"a/b":"x"}"#)),
        (r#"["preheat","manual","--yes"]"#, Some(r#"{"..":"x"}"#)),
    ] {
        let scn = Scenario::new();
        let runner = operations_runner(&scn, argv, files);
        assert_eq!(runner.status(), Status::Failed, "{argv} {files:?}");
        assert!(
            operations_calls(&scn).is_empty(),
            "{argv} {files:?} reached stow-admin"
        );
    }
}

// ---------------------------------------------------------------------------
// operations.yml: the refill after a scheduler reset (stow#1094)
// ---------------------------------------------------------------------------

/// The workflow dispatch POSTs of the refill step: workflow file, ref and
/// input fields.
fn refill_dispatches(scn: &Scenario) -> Vec<(String, String, BTreeMap<String, String>)> {
    scn.calls_of("gh")
        .iter()
        .filter(|call| is_dispatch(call))
        .map(|call| {
            let dispatch = gh_dispatch(call);
            (dispatch.workflow, dispatch.reference, dispatch.inputs)
        })
        .collect()
}

const RESET_ARGV: &str = r#"["scheduler","reset","--yes"]"#;

#[test]
fn operations_reset_refills_every_published_rustc_and_forces_a_preheat() {
    let scn = Scenario::new();
    let runner = operations_runner_with(&scn, RESET_ARGV, &[("STUB_STDOUT", "1.99.0\n1.99.1\n")]);
    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);
    assert_eq!(
        runner.outcome_of("Refill the index report and the queue after a reset"),
        &Outcome::Ran(0)
    );
    // The reset, then the enumeration of the published rustcs.
    let admin = operations_calls(&scn);
    assert_eq!(admin.len(), 2, "{admin:?}");
    assert_eq!(admin[0].argv, ["scheduler", "reset", "--yes"]);
    assert_eq!(admin[1].argv, ["index", "published-rustcs"]);

    let report = |rustc: &str| {
        (
            "index-publish.yml".to_owned(),
            RUN_TAG.to_owned(),
            BTreeMap::from([
                ("report".to_owned(), "true".to_owned()),
                ("rustc_version".to_owned(), rustc.to_owned()),
            ]),
        )
    };
    assert_eq!(
        refill_dispatches(&scn),
        vec![
            report("1.99.0"),
            report("1.99.1"),
            (
                "preheat-cron.yml".to_owned(),
                RUN_TAG.to_owned(),
                BTreeMap::from([("refresh".to_owned(), "true".to_owned())]),
            ),
        ]
    );
    let refill = scn
        .calls_of("gh")
        .into_iter()
        .find(is_dispatch)
        .expect("a dispatch");
    assert_eq!(
        refill.env.get("GH_TOKEN").map(String::as_str),
        Some("<set>")
    );
    assert_eq!(
        refill.env.get("GH_REPO").map(String::as_str),
        Some("water-rs/stow")
    );
}

/// Only a reset refills: every other command, and a reset that failed,
/// dispatches nothing.
#[test]
fn operations_refills_only_after_a_successful_reset() {
    for argv in [
        r#"["queue","purge","--yes"]"#,
        r#"["scheduler","demand-feed"]"#,
        r#"["preheat","binary","--yes"]"#,
    ] {
        let scn = Scenario::new();
        let runner = operations_runner_with(&scn, argv, &[("STUB_STDOUT", "1.99.0")]);
        assert_eq!(runner.status(), Status::Ok, "{argv}: {:?}", runner.outcomes);
        assert!(refill_dispatches(&scn).is_empty(), "{argv}");
    }
    let scn = Scenario::new();
    let runner = operations_runner_with(
        &scn,
        RESET_ARGV,
        &[("STUB_STDOUT", "1.99.0"), ("STUB_ADMIN_EXIT", "1")],
    );
    assert_eq!(runner.status(), Status::Failed);
    assert_eq!(
        runner.outcome_of("Refill the index report and the queue after a reset"),
        &Outcome::Skipped
    );
    assert!(
        refill_dispatches(&scn).is_empty(),
        "a failed reset refilled"
    );
}

/// A failed enumeration or dispatch fails the run, and an enumeration
/// that fails dispatches nothing at all.
#[test]
fn operations_refill_failure_fails_the_run() {
    for (fail, dispatched) in [
        ("published-rustcs", 0),
        ("index-publish", 1),
        ("preheat-cron", 3),
    ] {
        let scn = Scenario::new();
        let runner = operations_runner_with(
            &scn,
            RESET_ARGV,
            &[("STUB_STDOUT", "1.99.0\n1.99.1\n"), ("STUB_FAIL_RE", fail)],
        );
        assert_eq!(runner.status(), Status::Failed, "{fail}");
        assert_eq!(refill_dispatches(&scn).len(), dispatched, "{fail}");
    }
}

#[test]
fn operations_refill_and_preheat_cron_declare_what_they_dispatch() {
    let wf = operations();
    assert_eq!(
        at(&wf, "permissions.actions").map(scalar).as_deref(),
        Some("write")
    );
    let cron = preheat_cron();
    let dispatch = dispatch_inputs(&cron);
    assert!(dispatch.contains_key("refresh"), "{dispatch:?}");
}

/// The watchdog reads its history levels from the environment its two
/// entry points hand it (stow#1094).
#[test]
fn watchdog_entry_points_pass_the_history_levels() {
    let text = |file: &str| {
        std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../.github/workflows")
                .join(file),
        )
        .expect("workflow file")
    };
    for file in ["watchdog.yml", "operations.yml"] {
        let text = text(file);
        for name in [
            "STOW_WATCHDOG_OPERATIONS_WINDOW_HOURS",
            "STOW_WATCHDOG_RUN_GAP_HOURS",
            "STOW_CF_DO_ROWS_READ_MONTHLY",
            "STOW_CF_DO_ROWS_WRITTEN_MONTHLY",
            "STOW_CF_DO_REQUESTS_MONTHLY",
            "STOW_CF_DO_DURATION_GB_S_MONTHLY",
            "STOW_CF_WORKER_REQUESTS_MONTHLY",
            "STOW_CF_WORKER_CPU_MS_MONTHLY",
            "STOW_CF_BILLING_ANCHOR_DAY",
        ] {
            assert!(
                text.contains(&format!("{name}: ${{{{ vars.{name} }}}}")),
                "{file} does not pass {name}"
            );
        }
    }
}

#[test]
fn watchdog_resolves_release_toolchain_on_non_tag_runs() {
    let wf = support::load_workflow("watchdog.yml");
    let steps = support::job_steps(&wf, "watchdog");
    let resolve = steps
        .iter()
        .find(|s| s.id.as_deref() == Some("toolchain"))
        .expect("watchdog.yml must carry a toolchain resolution step");
    let script = resolve.run.as_deref().expect("toolchain step runs shell");
    assert!(
        script.contains(r#"if [ "$REF_TYPE" = "tag" ]"#)
            && script.contains("releases/latest")
            && script.contains("commits/$tag"),
        "non-tag watchdog runs must resolve a release tag's commit sha: {script}"
    );
    let pull = steps
        .iter()
        .find(|s| s.uses.as_deref() == Some("./.github/actions/stow-toolchain"))
        .expect("stow-toolchain step");
    assert_eq!(
        pull.with.get("sha").map(String::as_str),
        Some("${{ steps.toolchain.outputs.sha }}"),
        "stow-toolchain must pull the resolved release commit"
    );
}

// ===========================================================================
// index-publish.yml (stow#1104)
// ===========================================================================

/// Position of the step named `name` (exact) and its `if:` gate.
fn index_publish_step(steps: &[support::Step], name: &str) -> (usize, String) {
    let index = steps
        .iter()
        .position(|s| s.name == name)
        .unwrap_or_else(|| panic!("index-publish.yml has no step {name:?}"));
    (index, steps[index].if_cond.clone().unwrap_or_default())
}

/// Evaluate the `if:` gates of the reconcile steps for one dispatch
/// shape: the gates are the two conjunctions of `inputs.report` and
/// `inputs.full` the workflow declares.
fn gate_runs(gate: &str, report: bool, full: bool) -> bool {
    let gate = gate.replace("${{", "").replace("}}", "");
    match gate.trim() {
        "inputs.report && !inputs.full" => report && !full,
        "inputs.report && inputs.full" => report && full,
        other => panic!("unexpected reconcile gate {other:?}"),
    }
}

#[test]
fn index_publish_reconciles_after_the_publish_under_full() {
    let wf = load_workflow("index-publish.yml");
    let steps = job_steps(&wf, "publish");
    let reconcile_steps: Vec<_> = steps
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.run
                .as_deref()
                .is_some_and(|r| r.contains("stow-admin index reconcile"))
        })
        .collect();
    let (refresh, reconcile_steps) = reconcile_steps.split_first().expect("local macro refresh");
    assert_eq!(
        refresh.1.if_cond.as_deref(),
        Some("inputs.refresh_local_programs")
    );
    assert!(
        refresh
            .1
            .run
            .as_deref()
            .unwrap()
            .contains("--refresh-local-programs")
    );
    for name in [
        "Resolve the rustc the export scopes to",
        "Promote or discard provisional pre-release slices",
        "Export every index slice in one pass",
        "Publish and sign each changed slice",
    ] {
        let (_, gate) = index_publish_step(&steps, name);
        assert!(gate.contains("!inputs.refresh_local_programs"), "{name}");
    }
    assert_eq!(
        reconcile_steps.len(),
        2,
        "one reconcile before the export, one after the publish"
    );
    let (export, _) = index_publish_step(&steps, "Export every index slice in one pass");
    let (publish, _) = index_publish_step(&steps, "Publish and sign each changed slice");
    assert!(export < publish);

    let (before, after) = (reconcile_steps[0], reconcile_steps[1]);
    assert!(before.0 < export, "the plain reconcile precedes the export");
    assert!(after.0 > publish, "the full reconcile follows the publish");
    let before_gate = before.1.if_cond.as_deref().unwrap_or_default();
    let after_gate = after.1.if_cond.as_deref().unwrap_or_default();
    assert_eq!(before.1.run, after.1.run, "both placements run one command");

    for (report, full) in [(false, false), (false, true), (true, false), (true, true)] {
        let ran_before = gate_runs(before_gate, report, full);
        let ran_after = gate_runs(after_gate, report, full);
        match (report, full) {
            (false, _) => assert!(!ran_before && !ran_after, "no reconcile without report"),
            (true, false) => assert!(
                ran_before && !ran_after,
                "report without full reconciles before the export"
            ),
            (true, true) => assert!(
                !ran_before && ran_after,
                "report with full reconciles after the publish"
            ),
        }
    }
}

#[test]
fn index_publish_scopes_concurrency_per_rustc() {
    let wf = load_workflow("index-publish.yml");
    assert!(
        at(&wf, "concurrency").is_none(),
        "top-level concurrency would starve secondary rustc waves"
    );
    assert_eq!(
        at(&wf, "jobs.resolve-rustc.if").map(scalar).as_deref(),
        Some("inputs.rustc_version == ''")
    );
    let publish = at(&wf, "jobs.publish.if").map(scalar).unwrap();
    let retain = at(&wf, "jobs.retain.if").map(scalar).unwrap();
    // A partial retention request must enter validation and never publish.
    for (prefix, writes) in [("", ""), ("a", ""), ("", "1"), ("a", "1")] {
        let mut ctx = actions_ctx();
        set_path(&mut ctx, "inputs.retain_prefix", Val::Str(prefix.into()));
        set_path(&mut ctx, "inputs.retain_writes", Val::Str(writes.into()));
        let maintenance = !prefix.is_empty() || !writes.is_empty();
        assert_eq!(
            support::eval_if(Some(&retain), &ctx, Status::Ok),
            maintenance
        );
        for result in ["success", "skipped", "failure", "cancelled"] {
            set_path(
                &mut ctx,
                "needs.resolve-rustc.result",
                Val::Str(result.into()),
            );
            assert_eq!(
                support::eval_if(Some(&publish), &ctx, Status::Ok),
                !maintenance && matches!(result, "success" | "skipped")
            );
        }
    }
    assert_eq!(
        at(&wf, "jobs.retain.concurrency.group")
            .map(scalar)
            .as_deref(),
        Some("index-publish-${{ inputs.rustc_version }}")
    );
    assert_eq!(
        at(&wf, "jobs.retain.concurrency.cancel-in-progress")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
    assert_eq!(
        at(&wf, "jobs.publish.concurrency.group")
            .map(scalar)
            .as_deref(),
        Some(
            "index-publish-${{ inputs.rustc_version || needs.resolve-rustc.outputs.rustc_version }}"
        )
    );
    assert_eq!(
        at(&wf, "jobs.publish.concurrency.cancel-in-progress")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
}

// ===========================================================================
// repack-followup.yml
// ===========================================================================

fn repack_followup() -> serde_yml::Value {
    load_workflow("repack-followup.yml")
}

/// A completed `workflow_run` delivery for the follow-up's `job`.
fn followup_runner<'a>(
    scn: &'a Scenario,
    job: &str,
    title: &str,
    conclusion: &str,
    vars: &[(&str, &str)],
    env: &[(&str, &str)],
) -> support::Runner<'a> {
    let mut ctx = actions_ctx();
    set_path(
        &mut ctx,
        "github.event_name",
        Val::Str("workflow_run".to_owned()),
    );
    for (key, value) in [
        ("github.event.workflow_run.display_title", title),
        ("github.event.workflow_run.head_branch", TRIGGER_TAG),
        ("github.event.workflow_run.conclusion", conclusion),
        ("github.event.workflow_run.id", "4242"),
        // The run object's `name` is the run-name, as in production.
        ("github.event.workflow_run.name", title),
        (
            "github.event.workflow_run.path",
            ".github/workflows/repack.yml",
        ),
        ("steps.app-token.outputs.token", "test-app-token"),
    ] {
        set_path(&mut ctx, key, Val::Str(value.to_owned()));
    }
    for (name, value) in vars {
        set_path(
            &mut ctx,
            &format!("vars.{name}"),
            Val::Str((*value).to_owned()),
        );
    }
    run_job(scn, &repack_followup(), job, ctx, base_env(env))
}

fn resume_runner<'a>(
    scn: &'a Scenario,
    title: &str,
    conclusion: &str,
    vars: &[(&str, &str)],
    env: &[(&str, &str)],
) -> support::Runner<'a> {
    followup_runner(scn, "resume", title, conclusion, vars, env)
}

const RESUME_STEP: &str = "Follow up the repack run";

/// The run list the per-day bound reads: `n` repack runs for 1.99.0 inside
/// the window (a far-future timestamp is always after the cutoff), the
/// last of them in progress when `active`.
fn runs_json(n: usize, active: bool) -> String {
    let runs: Vec<_> = (0..n)
        .map(|i| {
            let status = if active && i + 1 == n { "in_progress" } else { "completed" };
            format!(r#"{{"display_title":"1.99.0-repack","status":"{status}","created_at":"2099-01-01T00:00:00Z"}}"#)
        })
        .chain(std::iter::once(
            r#"{"display_title":"1.99.0-0123456789ab","status":"completed"}"#.to_owned(),
        ))
        .collect();
    format!(
        r#"{{"total_count":{},"workflow_runs":[{}]}}"#,
        runs.len(),
        runs.join(",")
    )
}

fn job_json(conclusion: &str, minutes: i64) -> String {
    let end = format!("2026-01-01T{:02}:{:02}:00Z", minutes / 60, minutes % 60);
    let start = "2026-01-01T00:00:00Z";
    format!(
        r#"{{"total_count":2,"jobs":[{{"name":"other","conclusion":"success","started_at":"{start}","completed_at":"{start}"}},{{"name":"repack / repack 1.99.0","conclusion":"{conclusion}","started_at":"{start}","completed_at":"{end}"}}]}}"#,
    )
}

#[test]
fn followup_declarations() {
    let wf = repack_followup();
    assert_eq!(
        at(&wf, "on.workflow_run.workflows")
            .and_then(|s| s.as_sequence())
            .map(|s| s.iter().map(scalar).collect::<Vec<_>>()),
        Some(vec!["repack".to_owned(), "Index publish".to_owned()])
    );
    assert_eq!(
        at(&wf, "on.workflow_run.types")
            .and_then(|s| s.as_sequence())
            .map(|s| s.iter().map(scalar).collect::<Vec<_>>()),
        Some(vec!["completed".to_owned()])
    );
    assert!(at(&wf, "on.workflow_dispatch").is_none());
    // Dispatches use the App token, so the run's own token needs no write.
    assert!(at(&wf, "permissions.actions").is_none());
    assert_eq!(
        at(&wf, "permissions.contents").map(scalar).as_deref(),
        Some("read")
    );
    // One group per completed run title; completions queue, never cancel.
    assert_eq!(
        at(&wf, "concurrency.group").map(scalar).as_deref(),
        Some("repack-followup-${{ github.event.workflow_run.display_title }}")
    );
    assert_eq!(
        at(&wf, "concurrency.cancel-in-progress")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
    // Jobs match the triggering workflow by `path` (the run's `name` is its
    // run-name) and dispatch with an App token scoped to actions:write.
    for (job, path) in [("resume", "repack.yml"), ("retry", "index-publish.yml")] {
        let gate = at(&wf, &format!("jobs.{job}.if"))
            .map(scalar)
            .expect("gate");
        assert!(
            gate.contains(&format!(
                "github.event.workflow_run.path == '.github/workflows/{path}'"
            )),
            "{gate}"
        );
        assert!(!gate.contains("workflow_run.name"), "{gate}");
        let steps = job_steps(&wf, job);
        let mint = &steps[0];
        assert_eq!(
            mint.uses.as_deref(),
            job_steps(&load_workflow("release-gate.yml"), "release-pr")[0]
                .uses
                .as_deref()
        );
        assert_eq!(mint.id.as_deref(), Some("app-token"));
        assert_eq!(
            steps[1].env.get("GH_TOKEN").map(String::as_str),
            Some("${{ steps.app-token.outputs.token }}")
        );
    }
    // The timeout the cancelled-job heuristic measures is the repack job's.
    let steps = job_steps(&wf, "resume");
    let env = &steps[1].env;
    let build = load_workflow("build-crate.yml");
    assert_eq!(
        env.get("REPACK_JOB_TIMEOUT_MINUTES").map(String::as_str),
        at(&build, "jobs.repack.timeout-minutes")
            .map(scalar)
            .as_deref()
    );
    // The retry follows the workflow `workflow_run` names, and the marker
    // reads the title `operations.yml` renders for the argv.
    let publish = load_workflow("index-publish.yml");
    assert_eq!(
        at(&publish, "name").map(scalar).as_deref(),
        Some("Index publish")
    );
    assert!(at(&publish, "on.workflow_dispatch.inputs.after_repack").is_none());
    let operations = load_workflow("operations.yml");
    assert_eq!(
        at(&operations, "run-name").map(scalar).as_deref(),
        Some("stow-admin ${{ inputs.argv }} (by ${{ github.actor }})")
    );
}

#[test]
fn followup_success_publishes_the_index_then_refreshes_the_preheat() {
    let scn = Scenario::new();
    let runner = resume_runner(&scn, "1.99.0-repack", "success", &[], &[]);
    assert_eq!(runner.outcome_of(RESUME_STEP), &Outcome::Ran(0));
    let dispatches = refill_dispatches(&scn);
    assert_eq!(
        dispatches,
        [
            (
                "index-publish.yml".to_owned(),
                TRIGGER_TAG.to_owned(),
                BTreeMap::from([
                    ("report".to_owned(), "true".to_owned()),
                    ("rustc_version".to_owned(), "1.99.0".to_owned()),
                ])
            ),
            (
                "preheat-cron.yml".to_owned(),
                TRIGGER_TAG.to_owned(),
                BTreeMap::from([("refresh".to_owned(), "true".to_owned())])
            ),
        ]
    );
}

const RETRY_STEP: &str = "Retry the failed nodes of repacked rustcs";
const REPACK_DONE: &str = "2026-03-01T10:00:00Z";
const RETRY_ARGV: &str = r#"["queue","retry","--status","failed","--rustc","1.99.0","--yes"]"#;

fn repack_run(title: &str, created: &str, conclusion: &str) -> String {
    format!(
        r#"{{"display_title":"{title}","created_at":"{created}","updated_at":"{REPACK_DONE}","status":"completed","conclusion":"{conclusion}"}}"#
    )
}

fn run_list(runs: &[String]) -> String {
    format!(r#"{{"workflow_runs":[{}]}}"#, runs.join(","))
}

/// A successful `Index publish` completion created at `index_created`,
/// with the given repack and operations run lists.
fn retry_runner<'a>(
    scn: &'a Scenario,
    index_created: &str,
    repacks: &[String],
    operations: &[String],
) -> support::Runner<'a> {
    let mut ctx = actions_ctx();
    set_path(
        &mut ctx,
        "github.event_name",
        Val::Str("workflow_run".to_owned()),
    );
    for (key, value) in [
        // No `run-name`: the run object's `name` is the workflow name.
        ("github.event.workflow_run.name", "Index publish"),
        (
            "github.event.workflow_run.path",
            ".github/workflows/index-publish.yml",
        ),
        ("steps.app-token.outputs.token", "test-app-token"),
        ("github.event.workflow_run.conclusion", "success"),
        ("github.event.workflow_run.head_branch", TRIGGER_TAG),
        ("github.event.workflow_run.created_at", index_created),
    ] {
        set_path(&mut ctx, key, Val::Str(value.to_owned()));
    }
    let repacks = run_list(repacks);
    let operations = run_list(operations);
    let runner = run_job(
        scn,
        &repack_followup(),
        "retry",
        ctx,
        base_env(&[
            ("STUB_GH_RUNS", &repacks),
            ("STUB_GH_OPS_RUNS", &operations),
        ]),
    );
    assert_eq!(runner.outcome_of(RETRY_STEP), &Outcome::Ran(0));
    runner
}

fn retry_dispatches(scn: &Scenario) -> Vec<String> {
    let dispatches = refill_dispatches(scn);
    for (workflow, reference, _) in &dispatches {
        assert_eq!(
            (workflow.as_str(), reference.as_str()),
            ("operations.yml", TRIGGER_TAG)
        );
    }
    dispatches
        .into_iter()
        .map(|(_, _, fields)| fields["argv"].clone())
        .collect()
}

#[test]
fn followup_retry_fires_once_after_the_post_repack_fold() {
    let scn = Scenario::new();
    let repacks = [repack_run(
        "1.99.0-repack",
        "2026-03-01T06:00:00Z",
        "success",
    )];
    retry_runner(&scn, "2026-03-01T10:05:00Z", &repacks, &[]);
    assert_eq!(retry_dispatches(&scn), [RETRY_ARGV]);
    let gate = at(&repack_followup(), "jobs.retry.if")
        .map(scalar)
        .expect("retry gate");
    assert!(gate.contains("conclusion == 'success'"), "{gate}");
}

#[test]
fn followup_retry_waits_for_a_publish_created_after_the_repack() {
    let scn = Scenario::new();
    let repacks = [repack_run(
        "1.99.0-repack",
        "2026-03-01T06:00:00Z",
        "success",
    )];
    retry_runner(&scn, "2026-03-01T09:00:00Z", &repacks, &[]);
    assert!(retry_dispatches(&scn).is_empty(), "{:?}", scn.calls());
}

#[test]
fn followup_retry_is_one_shot() {
    let scn = Scenario::new();
    let repacks = [repack_run(
        "1.99.0-repack",
        "2026-03-01T06:00:00Z",
        "success",
    )];
    let operations = [
        r#"{"display_title":"stow-admin [\"scheduler\",\"reset\",\"--yes\"] (by a)"}"#.to_owned(),
        format!(
            r#"{{"display_title":{}}}"#,
            serde_json::to_string(&format!("stow-admin {RETRY_ARGV} (by github-actions[bot])"))
                .expect("json")
        ),
    ];
    retry_runner(&scn, "2026-03-01T10:30:00Z", &repacks, &operations);
    assert!(retry_dispatches(&scn).is_empty(), "{:?}", scn.calls());
}

#[test]
fn followup_retry_ignores_rustcs_without_a_successful_newest_repack() {
    let scn = Scenario::new();
    let repacks = [
        // 1.99.0: an older success, then a newer failure.
        repack_run("1.99.0-repack", "2026-03-01T01:00:00Z", "success"),
        repack_run("1.99.0-repack", "2026-03-01T06:00:00Z", "timed_out"),
        // A build run and a non-repack title never count.
        repack_run("1.99.1-0123456789ab", "2026-03-01T06:00:00Z", "success"),
        repack_run("1.99.2-repack-x", "2026-03-01T06:00:00Z", "success"),
    ];
    retry_runner(&scn, "2026-03-01T10:05:00Z", &repacks, &[]);
    assert!(retry_dispatches(&scn).is_empty(), "{:?}", scn.calls());
}

#[test]
fn followup_timeout_resumes_with_the_variable_concurrency() {
    // A `timed_out` run, and a `cancelled` run whose job ran to its limit
    // (GitHub may report the job timeout either way), each resume.
    for (conclusion, jobs) in [
        ("timed_out", String::new()),
        ("failure", String::new()),
        ("cancelled", job_json("cancelled", 350)),
        ("cancelled", job_json("timed_out", 350)),
    ] {
        let scn = Scenario::new();
        let runs = runs_json(2, false);
        let runner = resume_runner(
            &scn,
            "1.99.0-repack",
            conclusion,
            &[("STOW_REPACK_CONCURRENCY", "12")],
            &[("STUB_GH_JOBS", &jobs), ("STUB_GH_RUNS", &runs)],
        );
        assert_eq!(
            runner.outcome_of(RESUME_STEP),
            &Outcome::Ran(0),
            "{conclusion}"
        );
        let dispatches = refill_dispatches(&scn);
        assert_eq!(dispatches.len(), 1, "{conclusion}: {dispatches:?}");
        assert_eq!(dispatches[0].0, "repack.yml");
        assert_eq!(dispatches[0].1, TRIGGER_TAG);
        assert_eq!(
            dispatches[0].2,
            BTreeMap::from([
                ("repack_rustc".to_owned(), "1.99.0".to_owned()),
                ("repack_concurrency".to_owned(), "12".to_owned()),
            ])
        );
    }
}

#[test]
fn followup_unset_variables_default_to_32_and_8() {
    let scn = Scenario::new();
    let runs = runs_json(7, false);
    resume_runner(
        &scn,
        "1.99.0-repack",
        "failure",
        &[("STOW_REPACK_CONCURRENCY", "")],
        &[("STUB_GH_RUNS", &runs)],
    );
    let dispatches = refill_dispatches(&scn);
    assert_eq!(dispatches.len(), 1, "7 runs is under the default 8");
    assert_eq!(
        dispatches[0]
            .2
            .get("repack_concurrency")
            .map(String::as_str),
        Some("32")
    );
}

#[test]
fn followup_operator_cancel_is_not_resumed() {
    for jobs in [
        job_json("cancelled", 20),
        job_json("cancelled", 334),
        String::new(),
    ] {
        let scn = Scenario::new();
        let runs = runs_json(1, false);
        let runner = resume_runner(
            &scn,
            "1.99.0-repack",
            "cancelled",
            &[],
            &[("STUB_GH_JOBS", &jobs), ("STUB_GH_RUNS", &runs)],
        );
        assert_eq!(runner.outcome_of(RESUME_STEP), &Outcome::Ran(0));
        assert!(refill_dispatches(&scn).is_empty(), "{:?}", scn.calls());
    }
}

#[test]
fn followup_per_day_bound_fails_the_job() {
    let scn = Scenario::new();
    let runs = runs_json(3, false);
    let runner = resume_runner(
        &scn,
        "1.99.0-repack",
        "timed_out",
        &[("STOW_REPACK_MAX_RUNS_PER_DAY", "3")],
        &[("STUB_GH_RUNS", &runs)],
    );
    assert_eq!(runner.outcome_of(RESUME_STEP), &Outcome::Ran(1));
    assert!(refill_dispatches(&scn).is_empty(), "{:?}", scn.calls());
}

#[test]
fn followup_does_not_double_dispatch_an_active_resume() {
    let scn = Scenario::new();
    let runs = runs_json(2, true);
    let runner = resume_runner(
        &scn,
        "1.99.0-repack",
        "failure",
        &[],
        &[("STUB_GH_RUNS", &runs)],
    );
    assert_eq!(runner.outcome_of(RESUME_STEP), &Outcome::Ran(0));
    assert!(refill_dispatches(&scn).is_empty(), "{:?}", scn.calls());
}

#[test]
fn followup_ignores_non_repack_titles() {
    for title in [
        "1.99.0-0123456789ab",
        "1.99.0-repack-x",
        "x1.99.0-repack",
        "-repack",
        "Index publish",
    ] {
        let scn = Scenario::new();
        let runner = resume_runner(&scn, title, "success", &[], &[]);
        assert_eq!(runner.outcome_of(RESUME_STEP), &Outcome::Ran(0), "{title}");
        assert!(scn.calls_of("gh").is_empty(), "{title}: {:?}", scn.calls());
    }
}

// ===========================================================================
// rollback.yml (stow#1532)
// ===========================================================================

fn rollback_wf() -> serde_yml::Value {
    load_workflow("rollback.yml")
}

fn rollback_runner<'a>(scn: &'a Scenario, inputs: &[(&str, Val)]) -> support::Runner<'a> {
    let mut ctx = actions_ctx();
    for (key, value) in [
        ("github.actor", "octo-operator"),
        ("secrets.GITHUB_TOKEN", "test-github-token"),
        ("secrets.CLOUDFLARE_API_TOKEN", "test-cloudflare-token"),
        ("secrets.CLOUDFLARE_ACCOUNT_ID", "test-cf-account"),
    ] {
        set_path(&mut ctx, key, Val::Str(value.to_owned()));
    }
    let mut ctx = with_inputs(ctx, inputs);
    let wf = rollback_wf();
    apply_dispatch_defaults(&mut ctx, &wf);
    run_job(scn, &wf, "rollback", ctx, base_env(&[]))
}

#[test]
fn rollback_both_halves_and_secret_scoping() {
    let scn = Scenario::new();
    let runner = rollback_runner(
        &scn,
        &[
            ("rollback_edge", Val::Bool(true)),
            ("rollback_cli", Val::Bool(true)),
            ("target_tag", Val::Str("v0.21.6".to_owned())),
            ("cli_target_tag", Val::Str("stow-cli/v0.21.6".to_owned())),
            ("reason", Val::Str("bad index parser".to_owned())),
        ],
    );
    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);
    let calls = scn.calls_of("stow-admin");
    assert_eq!(calls.len(), 2, "{calls:?}");

    assert_eq!(
        calls[0].argv,
        [
            "deploy",
            "rollback",
            "--edge",
            "--target-tag",
            "v0.21.6",
            "--script",
            "stow-edge",
            "--reason",
            "bad index parser (by octo-operator)",
            "--yes",
        ]
    );
    assert_eq!(
        calls[0].env.get("CLOUDFLARE_API_TOKEN").map(String::as_str),
        Some("<set>")
    );
    assert_eq!(
        calls[0].env.get("GH_TOKEN").map(String::as_str),
        Some("<empty>")
    );

    assert_eq!(
        calls[1].argv,
        [
            "deploy",
            "rollback",
            "--cli",
            "--cli-target-tag",
            "stow-cli/v0.21.6",
            "--repo",
            "water-rs/stow",
            "--yes",
        ]
    );
    assert_eq!(
        calls[1].env.get("GH_TOKEN").map(String::as_str),
        Some("<set>")
    );
    assert_eq!(
        calls[1].env.get("CLOUDFLARE_API_TOKEN").map(String::as_str),
        Some("<empty>")
    );
}

#[test]
fn rollback_each_half_independently_and_dry_run() {
    // Edge-only with explicit version override.
    let scn = Scenario::new();
    let runner = rollback_runner(
        &scn,
        &[
            ("target_tag", Val::Str("v0.21.6".to_owned())),
            ("rollback_edge", Val::Bool(true)),
            ("rollback_cli", Val::Bool(false)),
            ("edge_version_id", Val::Str("ver-216".to_owned())),
        ],
    );
    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);
    assert_eq!(
        runner.outcome_of("Roll back CLI GitHub Release"),
        &Outcome::Skipped
    );
    let calls = scn.calls_of("stow-admin");
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert!(calls[0].argv.iter().any(|a| a == "--edge"));
    assert_eq!(
        flag_value(&calls[0].argv, "--edge-version-id").as_deref(),
        Some("ver-216")
    );
    assert!(calls[0].argv.iter().any(|a| a == "--yes"));

    // CLI-only with explicit bad_tag and dry_run=true.
    let scn = Scenario::new();
    let runner = rollback_runner(
        &scn,
        &[
            ("cli_target_tag", Val::Str("stow-cli/v0.21.6".to_owned())),
            ("bad_tag", Val::Str("stow-cli/v0.21.7".to_owned())),
            ("rollback_edge", Val::Bool(false)),
            ("rollback_cli", Val::Bool(true)),
            ("dry_run", Val::Bool(true)),
        ],
    );
    assert_eq!(runner.status(), Status::Ok, "{:?}", runner.outcomes);
    assert_eq!(
        runner.outcome_of("Roll back edge Worker"),
        &Outcome::Skipped
    );
    let calls = scn.calls_of("stow-admin");
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert!(calls[0].argv.iter().any(|a| a == "--cli"));
    assert_eq!(
        flag_value(&calls[0].argv, "--cli-target-tag").as_deref(),
        Some("stow-cli/v0.21.6")
    );
    assert_eq!(
        flag_value(&calls[0].argv, "--bad-tag").as_deref(),
        Some("stow-cli/v0.21.7")
    );
    assert!(!calls[0].argv.iter().any(|a| a == "--yes"));
}

#[test]
fn rollback_refuses_invalid_inputs_before_secrets() {
    for inputs in [
        vec![
            ("rollback_edge", Val::Bool(true)),
            ("target_tag", Val::Str("main".to_owned())),
        ],
        vec![
            ("target_tag", Val::Str("v0.21.6".to_owned())),
            ("rollback_edge", Val::Bool(false)),
            ("rollback_cli", Val::Bool(false)),
        ],
        vec![
            ("rollback_cli", Val::Bool(true)),
            ("cli_target_tag", Val::Str("stow-cli/v0.21.6".to_owned())),
            ("bad_tag", Val::Str("stow-cli/v0.21.6".to_owned())),
        ],
        vec![
            ("rollback_edge", Val::Bool(true)),
            ("target_tag", Val::Str("v0.21.6".to_owned())),
            ("rollback_cli", Val::Bool(false)),
            ("bad_tag", Val::Str("stow-cli/v0.21.7".to_owned())),
        ],
        vec![
            ("rollback_cli", Val::Bool(true)),
            ("cli_target_tag", Val::Str("stow-cli/v0.21.6".to_owned())),
            ("rollback_edge", Val::Bool(false)),
            ("edge_version_id", Val::Str("ver-216".to_owned())),
        ],
    ] {
        let scn = Scenario::new();
        let runner = rollback_runner(&scn, &inputs);
        assert_eq!(runner.status(), Status::Failed, "{inputs:?}");
        assert!(
            scn.calls_of("stow-admin").is_empty(),
            "{inputs:?} reached stow-admin"
        );
    }
}

#[test]
fn toolchain_retries_only_transient_registry_failures() {
    let script =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/toolchain-retry.sh");
    let status = std::process::Command::new("bash")
        .arg(script)
        .status()
        .expect("run the toolchain registry fixture");
    assert!(status.success(), "toolchain retry fixture failed: {status}");
}
