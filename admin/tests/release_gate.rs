//! Certification and CI-action invariants for `release-gate.yml`, `test.yml`,
//! and `.github/actions/install-skyzen-cli/action.yml`. Host-independent: it
//! parses the checked-out YAML files directly without executing runner steps.

use std::collections::BTreeSet;
use std::path::Path;

use serde_yml::Value;

fn load_yaml(relative: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(relative);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_yml::from_str(&text).unwrap_or_else(|error| panic!("parse {}: {error}", path.display()))
}

fn field<'v>(value: &'v Value, key: &str) -> Option<&'v Value> {
    value.as_mapping()?.get(key)
}

fn at<'v>(value: &'v Value, path: &str) -> Option<&'v Value> {
    let mut cur = value;
    for seg in path.split('.') {
        cur = field(cur, seg)?;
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

fn string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        None => Vec::new(),
        Some(Value::Sequence(items)) => items.iter().map(scalar).collect(),
        Some(single) => vec![scalar(single)],
    }
}

fn steps_of<'v>(value: &'v Value, path: &str) -> &'v [Value] {
    at(value, path)
        .and_then(Value::as_sequence)
        .unwrap_or_else(|| panic!("missing steps at {path}"))
}

#[test]
fn install_skyzen_cli_caches_binary_by_rev() {
    let action = load_yaml(".github/actions/install-skyzen-cli/action.yml");
    assert_eq!(
        at(&action, "runs.using").map(scalar).as_deref(),
        Some("composite")
    );
    let steps = steps_of(&action, "runs.steps");

    // Pin must match the `actions/cache` SHA used elsewhere in workflows.
    let resolve_request = load_yaml(".github/workflows/resolve-request.yml");
    let pinned_cache = steps_of(&resolve_request, "jobs.resolve.steps")
        .iter()
        .filter_map(|step| field(step, "uses").map(scalar))
        .find(|uses| uses.starts_with("actions/cache@"))
        .expect("resolve-request.yml pins actions/cache");

    let cache_pos = steps
        .iter()
        .position(|step| {
            field(step, "uses")
                .map(scalar)
                .is_some_and(|u| u.starts_with("actions/cache@"))
        })
        .expect("install-skyzen-cli must declare an actions/cache step");
    let cache = &steps[cache_pos];
    assert_eq!(
        field(cache, "uses").map(scalar).as_deref(),
        Some(pinned_cache.as_str()),
        "actions/cache pin must match workflow pin"
    );
    let cache_id = field(cache, "id")
        .map(scalar)
        .expect("cache step must declare an id");
    assert_eq!(
        at(cache, "with.path").map(scalar).as_deref(),
        Some("~/.cargo/bin/skyzen*")
    );
    assert_eq!(
        at(cache, "with.key").map(scalar).as_deref(),
        Some("skyzen-cli-${{ runner.os }}-${{ runner.arch }}-${{ inputs.rev }}")
    );

    let install_pos = steps
        .iter()
        .position(|step| {
            field(step, "run")
                .map(scalar)
                .is_some_and(|run| run.contains("cargo install") && run.contains("skyzen-cli"))
        })
        .expect("install-skyzen-cli must declare a cargo install step");
    assert!(
        install_pos > cache_pos,
        "cargo install must follow the cache step"
    );
    let install = &steps[install_pos];
    assert_eq!(
        field(install, "if").map(scalar).as_deref(),
        Some(format!("steps.{cache_id}.outputs.cache-hit != 'true'").as_str()),
        "cargo install must run only on a cache miss"
    );
    assert_eq!(
        at(install, "env.SKYZEN_REV").map(scalar).as_deref(),
        Some("${{ inputs.rev }}")
    );

    let verify_pos = steps
        .iter()
        .position(|step| {
            field(step, "run")
                .map(scalar)
                .is_some_and(|run| run.contains("skyzen --version"))
        })
        .expect("install-skyzen-cli must verify the binary with `skyzen --version`");
    assert!(
        verify_pos > install_pos,
        "verify step must follow cargo install"
    );
    assert!(
        field(&steps[verify_pos], "if").is_none(),
        "skyzen --version must run on both cache hit and cache miss"
    );
}

#[test]
fn test_workflow_supports_workflow_call() {
    let wf = load_yaml(".github/workflows/test.yml");
    for trigger in [
        "pull_request",
        "merge_group",
        "workflow_dispatch",
        "workflow_call",
    ] {
        assert!(
            at(&wf, &format!("on.{trigger}")).is_some(),
            "test.yml must keep trigger {trigger}"
        );
    }

    assert_eq!(
        at(&wf, "on.workflow_call.inputs.ref.type")
            .map(scalar)
            .as_deref(),
        Some("string")
    );
    assert_eq!(
        at(&wf, "on.workflow_call.inputs.ref.default")
            .map(scalar)
            .as_deref(),
        Some("")
    );
    assert_eq!(
        at(&wf, "on.workflow_call.inputs.full.type")
            .map(scalar)
            .as_deref(),
        Some("boolean")
    );
    assert_eq!(
        at(&wf, "on.workflow_call.inputs.full.default")
            .map(scalar)
            .as_deref(),
        Some("false")
    );

    // Full workflow calls skip merge_group diffing.
    let scope_if = at(&wf, "jobs.scope.if").map(scalar).expect("scope job if");
    assert!(
        scope_if.contains("github.event_name != 'pull_request'"),
        "{scope_if}"
    );
    assert!(
        scope_if.contains("!(github.event_name == 'workflow_call' && inputs.full)"),
        "{scope_if}"
    );
    let bump_step = steps_of(&wf, "jobs.scope.steps")
        .iter()
        .find(|step| field(step, "id").map(scalar).as_deref() == Some("bump"))
        .expect("bump step");
    assert_eq!(
        field(bump_step, "if").map(scalar).as_deref(),
        Some("github.event_name == 'merge_group'")
    );

    // Every execution leg runs on workflow_call even when `scope` was skipped,
    // checks out `inputs.ref || github.sha`, and stays gated on `!failure() && !cancelled()`.
    for job in ["test", "lint", "edge-idle"] {
        let cond =
            at(&wf, &format!("jobs.{job}.if")).map_or_else(|| panic!("jobs.{job}.if"), scalar);
        assert!(
            cond.contains("!failure() && !cancelled()"),
            "{job} must tolerate a skipped scope job without running after failure: {cond}"
        );
        assert!(
            cond.contains("github.event_name == 'workflow_call'"),
            "{job} must run on workflow_call: {cond}"
        );
        assert!(
            cond.contains("github.event_name == 'workflow_dispatch'"),
            "{job} must keep workflow_dispatch: {cond}"
        );
        let checkout = steps_of(&wf, &format!("jobs.{job}.steps"))
            .iter()
            .find(|step| {
                field(step, "uses")
                    .map(scalar)
                    .is_some_and(|u| u.starts_with("actions/checkout@"))
            })
            .unwrap_or_else(|| panic!("{job} checkout step"));
        let checkout_ref =
            at(checkout, "with.ref").map_or_else(|| panic!("{job} checkout ref"), scalar);
        assert!(
            checkout_ref.contains("inputs.ref || github.sha"),
            "{job} checkout must support inputs.ref on workflow_call: {checkout_ref}"
        );
    }

    // `gate.needs` must cover every other job in test.yml.
    let declared: BTreeSet<String> = field(&wf, "jobs")
        .and_then(Value::as_mapping)
        .expect("jobs mapping")
        .keys()
        .map(scalar)
        .filter(|name| name != "gate")
        .collect();
    let needed: BTreeSet<String> = string_list(at(&wf, "jobs.gate.needs"))
        .into_iter()
        .collect();
    assert_eq!(needed, declared, "test.yml gate.needs must cover every job");
}

#[test]
fn release_gate_trampoline_and_target_resolution() {
    let wf = load_yaml(".github/workflows/release-gate.yml");
    // The cadence is the edge Cron Trigger's, pinned by `periodic_schedule.rs`;
    // the workflow carries no `schedule`, `pull_request`, or `merge_group`.
    assert!(at(&wf, "on.schedule").is_none());
    assert!(at(&wf, "on.pull_request").is_none());
    assert!(at(&wf, "on.merge_group").is_none());
    assert!(at(&wf, "on.workflow_dispatch").is_some());

    // The edge dispatches it on its release tag with no inputs: that run only
    // dispatches the nightly certification on `main` (which calls `test.yml`
    // directly rather than dispatching a second standalone run).
    assert_eq!(
        at(&wf, "jobs.trampoline.if").map(scalar).as_deref(),
        Some("github.ref_type == 'tag'")
    );
    let trampoline = steps_of(&wf, "jobs.trampoline.steps");
    let trampoline_run = field(&trampoline[0], "run")
        .map(scalar)
        .expect("trampoline run");
    assert!(
        trampoline_run.contains("gh workflow run release-gate.yml --ref main -f nightly=true"),
        "{trampoline_run}"
    );
    assert!(
        !trampoline_run.contains("gh workflow run test.yml"),
        "trampoline should not dispatch a duplicate test.yml run: {trampoline_run}"
    );

    // No partial tag-diff scope job may skip certification legs.
    assert!(
        at(&wf, "jobs.scope").is_none(),
        "release-gate.yml must not skip certification legs via a scope job"
    );

    // `resolve` pins the exact commit and verifies an explicit `inputs.sha` is
    // on `origin/main`.
    assert_eq!(
        at(&wf, "jobs.resolve.if").map(scalar).as_deref(),
        Some("github.ref_type != 'tag'")
    );
    assert!(at(&wf, "jobs.resolve.outputs.sha").is_some());
    let resolve_run = steps_of(&wf, "jobs.resolve.steps")
        .iter()
        .filter_map(|step| field(step, "run").map(scalar))
        .find(|run| run.contains("git rev-parse"))
        .expect("resolve target commit step");
    assert!(
        resolve_run.contains("git merge-base --is-ancestor") && resolve_run.contains("origin/main"),
        "resolve must verify inputs.sha is an ancestor of origin/main: {resolve_run}"
    );
}

#[test]
fn release_gate_requires_full_nightly_certification() {
    let wf = load_yaml(".github/workflows/release-gate.yml");

    // `test` calls `test.yml` with `full: true` and the exact target SHA.
    assert_eq!(
        at(&wf, "jobs.test.uses").map(scalar).as_deref(),
        Some("./.github/workflows/test.yml")
    );
    assert_eq!(
        at(&wf, "jobs.test.if").map(scalar).as_deref(),
        Some("github.ref_type != 'tag'")
    );
    assert_eq!(
        string_list(at(&wf, "jobs.test.needs")),
        vec!["resolve".to_owned()]
    );
    assert_eq!(
        at(&wf, "jobs.test.with.full").map(scalar).as_deref(),
        Some("true")
    );
    assert_eq!(
        at(&wf, "jobs.test.with.ref").map(scalar).as_deref(),
        Some("${{ needs.resolve.outputs.sha }}")
    );

    // `tools` unconditionally builds all three variants for the target SHA.
    assert_eq!(
        at(&wf, "jobs.tools.if").map(scalar).as_deref(),
        Some("github.ref_type != 'tag'")
    );
    let variants: BTreeSet<String> = string_list(at(&wf, "jobs.tools.strategy.matrix.variant"))
        .into_iter()
        .collect();
    assert_eq!(
        variants,
        BTreeSet::from([
            "mock".to_owned(),
            "preheat".to_owned(),
            "production".to_owned(),
        ])
    );

    // Every heavy certification leg runs unconditionally on the resolved SHA.
    for job in ["mock-e2e", "traffic-cost", "preheat-cost", "release-flow"] {
        assert_eq!(
            at(&wf, &format!("jobs.{job}.if")).map(scalar).as_deref(),
            Some("github.ref_type != 'tag'"),
            "{job} must run unconditionally on every certification"
        );
        let needs: BTreeSet<String> = string_list(at(&wf, &format!("jobs.{job}.needs")))
            .into_iter()
            .collect();
        assert_eq!(
            needs,
            BTreeSet::from(["resolve".to_owned(), "tools".to_owned()]),
            "{job} needs"
        );
        let checkout = steps_of(&wf, &format!("jobs.{job}.steps"))
            .iter()
            .find(|step| {
                field(step, "uses")
                    .map(scalar)
                    .is_some_and(|u| u.starts_with("actions/checkout@"))
            })
            .unwrap_or_else(|| panic!("{job} checkout"));
        assert_eq!(
            at(checkout, "with.ref").map(scalar).as_deref(),
            Some("${{ needs.resolve.outputs.sha }}"),
            "{job} must check out the resolved SHA"
        );
    }
}

#[test]
fn release_gate_verdict_and_release_pr() {
    let wf = load_yaml(".github/workflows/release-gate.yml");

    // `gate` covers every certification job — including `test` — and requires
    // every single leg to succeed (no skipped leg may certify a commit).
    let expected_gate_needs = BTreeSet::from([
        "resolve".to_owned(),
        "test".to_owned(),
        "tools".to_owned(),
        "mock-e2e".to_owned(),
        "release-flow".to_owned(),
        "traffic-cost".to_owned(),
        "preheat-cost".to_owned(),
    ]);
    let gate_needs: BTreeSet<String> = string_list(at(&wf, "jobs.gate.needs"))
        .into_iter()
        .collect();
    assert_eq!(gate_needs, expected_gate_needs);
    let declared_cert_jobs: BTreeSet<String> = field(&wf, "jobs")
        .and_then(Value::as_mapping)
        .expect("jobs mapping")
        .keys()
        .map(scalar)
        .filter(|name| {
            !matches!(
                name.as_str(),
                "gate" | "trampoline" | "release-pr" | "nightly-report"
            )
        })
        .collect();
    assert_eq!(gate_needs, declared_cert_jobs);
    let gate_verdict = steps_of(&wf, "jobs.gate.steps")
        .iter()
        .filter_map(|step| field(step, "run").map(scalar))
        .find(|run| run.contains("jq -e"))
        .expect("gate verdict step");
    assert!(
        gate_verdict.contains(r#"all(. == "success")"#) && !gate_verdict.contains("skipped"),
        "release-gate verdict must require every leg to succeed without skips: {gate_verdict}"
    );

    // `release-pr` runs only after `gate` succeeds and certifies the resolved SHA.
    let release_pr_if = at(&wf, "jobs.release-pr.if")
        .map(scalar)
        .expect("release-pr if");
    assert!(
        release_pr_if.contains("needs.gate.result == 'success'"),
        "{release_pr_if}"
    );
    let release_pr_step = steps_of(&wf, "jobs.release-pr.steps")
        .iter()
        .find(|step| {
            field(step, "run")
                .map(scalar)
                .is_some_and(|run| run.contains("scripts/release-pr.sh"))
        })
        .expect("release-pr step");
    assert_eq!(
        at(release_pr_step, "env.CERTIFIED_SHA")
            .map(scalar)
            .as_deref(),
        Some("${{ needs.resolve.outputs.sha }}")
    );

    // `nightly-report` covers every certification job and runs only on nightly runs.
    assert_eq!(
        at(&wf, "jobs.nightly-report.if").map(scalar).as_deref(),
        Some("always() && inputs.nightly && github.ref_type != 'tag'")
    );
    let report_needs: BTreeSet<String> = string_list(at(&wf, "jobs.nightly-report.needs"))
        .into_iter()
        .collect();
    let mut expected_report_needs = expected_gate_needs;
    expected_report_needs.insert("gate".to_owned());
    assert_eq!(report_needs, expected_report_needs);
}
