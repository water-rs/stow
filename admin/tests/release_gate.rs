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
    // A dependency update must invalidate the cached Worker generator.
    let lock: toml::Table = toml::from_str(include_str!("../../Cargo.lock")).unwrap();
    let mut runtimes = lock["package"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|package| package["name"].as_str() == Some("skyzen-cloudflare"));
    let runtime = runtimes.next().expect("locked Worker runtime");
    assert!(runtimes.next().is_none(), "ambiguous Skyzen runtime");
    let (_, revision) = runtime["source"]
        .as_str()
        .unwrap()
        .rsplit_once('#')
        .expect("Skyzen runtime must be pinned to a git commit");
    assert_eq!(
        at(&action, "inputs.rev.default").and_then(Value::as_str),
        Some(revision),
        "the cached skyzen-cli must generate the shim for the locked runtime"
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

    for (input, expected_type, expected_default) in [
        ("ref", "string", ""),
        ("base", "string", ""),
        ("packages", "string", ""),
        ("full", "boolean", "false"),
    ] {
        assert_eq!(
            at(&wf, &format!("on.workflow_call.inputs.{input}.type"))
                .map(scalar)
                .as_deref(),
            Some(expected_type)
        );
        assert_eq!(
            at(&wf, &format!("on.workflow_call.inputs.{input}.default"))
                .map(scalar)
                .as_deref(),
            Some(expected_default)
        );
    }

    // Reusable workflows inherit the caller's `github.event_name` (e.g.
    // `workflow_dispatch`), never `'workflow_call'`, so `test.yml` must never
    // gate on `github.event_name == 'workflow_call'` or `!= 'workflow_call'`.
    let raw_test_yml = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/test.yml"),
    )
    .expect("read test.yml");
    assert!(
        !raw_test_yml.contains("github.event_name == 'workflow_call'")
            && !raw_test_yml.contains("github.event_name != 'workflow_call'"),
        "test.yml must not branch on github.event_name ==/!= 'workflow_call'"
    );

    // `scope` runs on merge_group and on scoped workflow calls (inputs.base or
    // inputs.packages when !inputs.full); direct workflow_dispatch and full
    // workflow calls skip `scope` and run the full workspace.
    let scope_if = at(&wf, "jobs.scope.if").map(scalar).expect("scope job if");
    assert_eq!(
        scope_if,
        "github.event_name == 'merge_group' || (!inputs.full && (inputs.base != '' || inputs.packages != ''))"
    );
    let bump_step = steps_of(&wf, "jobs.scope.steps")
        .iter()
        .find(|step| field(step, "id").map(scalar).as_deref() == Some("bump"))
        .expect("bump step");
    assert_eq!(
        field(bump_step, "if").map(scalar).as_deref(),
        Some("github.event_name == 'merge_group'")
    );

    // Every execution leg honors `scope` outputs when `scope` ran, runs full
    // workspace when `scope` was skipped (except on pull_request), checks out
    // `inputs.ref || ''`, and stays gated on `!failure() && !cancelled()`.
    for job in ["test", "lint", "edge-idle"] {
        let cond =
            at(&wf, &format!("jobs.{job}.if")).map_or_else(|| panic!("jobs.{job}.if"), scalar);
        assert!(
            cond.contains("!failure() && !cancelled()"),
            "{job} must tolerate a skipped scope job without running after failure: {cond}"
        );
        assert!(
            cond.contains("github.event_name != 'pull_request'"),
            "{job} must skip pull_request runs: {cond}"
        );
        assert!(
            cond.contains("needs.scope.result == 'skipped'"),
            "{job} must treat a skipped scope job as full-workspace: {cond}"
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
        assert_eq!(
            checkout_ref, "${{ inputs.ref || '' }}",
            "{job} checkout must honor inputs.ref without checking github.event_name"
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

    // `component` selects on-demand scope (`all`), standalone CLI (`cli`), or
    // unconditional certification (`full`).
    assert_eq!(
        at(&wf, "on.workflow_dispatch.inputs.component.default")
            .map(scalar)
            .as_deref(),
        Some("all")
    );
    let components: BTreeSet<String> =
        string_list(at(&wf, "on.workflow_dispatch.inputs.component.options"))
            .into_iter()
            .collect();
    assert_eq!(
        components,
        BTreeSet::from(["all".to_owned(), "cli".to_owned(), "full".to_owned()])
    );

    // `scope` computes which legs are affected by changes since the last
    // certified commit (or targeted `component`).
    assert_eq!(
        at(&wf, "jobs.scope.if").map(scalar).as_deref(),
        Some("github.ref_type != 'tag'")
    );
    assert_eq!(
        string_list(at(&wf, "jobs.scope.needs")),
        vec!["resolve".to_owned()]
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
fn release_gate_uses_on_demand_certification_scope() {
    let wf = load_yaml(".github/workflows/release-gate.yml");

    // `test` calls `test.yml` scoped by `needs.scope.outputs.*` on the exact target SHA.
    assert_eq!(
        at(&wf, "jobs.test.uses").map(scalar).as_deref(),
        Some("./.github/workflows/test.yml")
    );
    assert_eq!(
        at(&wf, "jobs.test.if").map(scalar).as_deref(),
        Some("github.ref_type != 'tag' && needs.scope.outputs.run-test == 'true'")
    );
    assert_eq!(
        string_list(at(&wf, "jobs.test.needs")),
        vec!["resolve".to_owned(), "scope".to_owned()]
    );
    assert_eq!(
        at(&wf, "jobs.test.with.full").map(scalar).as_deref(),
        Some("${{ needs.scope.outputs.test-full == 'true' }}")
    );
    assert_eq!(
        at(&wf, "jobs.test.with.ref").map(scalar).as_deref(),
        Some("${{ needs.resolve.outputs.sha }}")
    );
    assert_eq!(
        at(&wf, "jobs.test.with.base").map(scalar).as_deref(),
        Some("${{ needs.scope.outputs.base }}")
    );
    assert_eq!(
        at(&wf, "jobs.test.with.packages").map(scalar).as_deref(),
        Some("${{ needs.scope.outputs.test-packages }}")
    );

    // `tools` builds only the variants required by the selected legs.
    assert_eq!(
        at(&wf, "jobs.tools.if").map(scalar).as_deref(),
        Some("github.ref_type != 'tag' && needs.scope.outputs.run-tools == 'true'")
    );
    assert_eq!(
        at(&wf, "jobs.tools.strategy.matrix.variant")
            .map(scalar)
            .as_deref(),
        Some("${{ fromJson(needs.scope.outputs.tools-variants) }}")
    );

    // Every heavy certification leg is gated by its corresponding scope output
    // and checks out the resolved SHA.
    for (job, output_key) in [
        ("mock-e2e", "run-mock-e2e"),
        ("traffic-cost", "run-traffic-cost"),
        ("preheat-cost", "run-preheat-cost"),
        ("production-wave", "run-production-wave"),
        ("release-flow", "run-release-flow"),
    ] {
        assert_eq!(
            at(&wf, &format!("jobs.{job}.if")).map(scalar).as_deref(),
            Some(
                format!("github.ref_type != 'tag' && needs.scope.outputs.{output_key} == 'true'")
                    .as_str()
            ),
            "{job} must be gated by needs.scope.outputs.{output_key}"
        );
        let needs: BTreeSet<String> = string_list(at(&wf, &format!("jobs.{job}.needs")))
            .into_iter()
            .collect();
        assert_eq!(
            needs,
            BTreeSet::from(["resolve".to_owned(), "scope".to_owned(), "tools".to_owned()]),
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
fn release_gate_scope_script_behavior() {
    // Exercise `.github/scripts/release-gate-scope.py` across CLI-only, edge,
    // docs-only, and full certification cases.
    let run_scope = |component: &str, base: &str, report: Option<&str>, changed: &[&str]| {
        let dir = tempfile::tempdir().expect("tempdir");
        let report_path = dir.path().join("report.json");
        let changed_path = dir.path().join("changed.txt");
        if let Some(json) = report {
            std::fs::write(&report_path, json).expect("write report");
        }
        std::fs::write(&changed_path, changed.join("\n")).expect("write changed");
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/scripts/release-gate-scope.py");
        let mut cmd = std::process::Command::new("python3");
        cmd.env_remove("GITHUB_OUTPUT")
            .arg(&script)
            .args(["--component", component, "--base", base])
            .arg("--changed-files-file")
            .arg(&changed_path);
        if report.is_some() {
            cmd.arg("--report-file").arg(&report_path);
        }
        let output = cmd.output().expect("run release-gate-scope.py");
        assert!(
            output.status.success(),
            "release-gate-scope.py failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("utf8 stdout")
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect::<std::collections::BTreeMap<String, String>>()
    };

    // Standalone CLI certification skips all scheduler/preheat/wave cost legs.
    let cli = run_scope("cli", "deadbeef", None, &["cli/src/lib.rs"]);
    assert_eq!(cli["run-test"], "true");
    assert_eq!(cli["test-packages"], "stow-cli");
    assert_eq!(cli["run-mock-e2e"], "true");
    assert_eq!(cli["run-traffic-cost"], "false");
    assert_eq!(cli["run-preheat-cost"], "false");
    assert_eq!(cli["run-production-wave"], "false");
    assert_eq!(cli["run-projection"], "false");
    assert_eq!(cli["run-release-flow"], "false");
    assert_eq!(cli["tools-variants"], r#"["mock"]"#);
    assert_eq!(cli["status-context"], "Certified (cli)");
    assert_eq!(cli["release-plz-args"], "--package stow-cli");

    // `all` with a CLI-only diff skips all cost legs too.
    let cli_all = run_scope(
        "all",
        "deadbeef",
        Some(r#"{"workspace": false, "affected": ["stow-cli", "stow-build"]}"#),
        &["cli/src/lib.rs"],
    );
    assert_eq!(cli_all["run-test"], "true");
    assert_eq!(cli_all["run-mock-e2e"], "true");
    assert_eq!(cli_all["run-traffic-cost"], "false");
    assert_eq!(cli_all["run-preheat-cost"], "false");
    assert_eq!(cli_all["run-production-wave"], "false");
    assert_eq!(cli_all["run-projection"], "false");
    assert_eq!(cli_all["tools-variants"], r#"["mock"]"#);

    // `all` with an edge diff runs the full cost + projection group.
    let edge_all = run_scope(
        "all",
        "deadbeef",
        Some(r#"{"workspace": false, "affected": ["stow-edge"]}"#),
        &["edge/src/scheduler/object.rs"],
    );
    assert_eq!(edge_all["run-traffic-cost"], "true");
    assert_eq!(edge_all["run-preheat-cost"], "true");
    assert_eq!(edge_all["run-production-wave"], "true");
    assert_eq!(edge_all["run-projection"], "true");
    assert_eq!(
        edge_all["tools-variants"],
        r#"["production", "preheat", "mock"]"#
    );

    // `all` with a docs-only diff skips every heavy leg and tool build.
    let docs_all = run_scope(
        "all",
        "deadbeef",
        Some(r#"{"workspace": false, "affected": []}"#),
        &["docs/DEPLOYMENT.md"],
    );
    assert_eq!(docs_all["run-test"], "false");
    assert_eq!(docs_all["run-mock-e2e"], "false");
    assert_eq!(docs_all["run-traffic-cost"], "false");
    assert_eq!(docs_all["run-tools"], "false");
    assert_eq!(docs_all["tools-variants"], "[]");
}

#[test]
fn release_gate_parallelizes_cost_legs_without_dropping_coverage() {
    let wf = load_yaml(".github/workflows/release-gate.yml");

    // `traffic-cost` runs its four independent phases in parallel without
    // fail-fast, and `traffic-cost-verdict` joins the cross-phase verdict.
    assert_eq!(
        at(&wf, "jobs.traffic-cost.strategy.fail-fast")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
    let traffic_phases: BTreeSet<String> =
        string_list(at(&wf, "jobs.traffic-cost.strategy.matrix.phase"))
            .into_iter()
            .collect();
    assert_eq!(
        traffic_phases,
        BTreeSet::from([
            "population".to_owned(),
            "large".to_owned(),
            "cpu".to_owned(),
            "peak".to_owned(),
        ])
    );
    assert_eq!(
        at(&wf, "jobs.traffic-cost-verdict.if")
            .map(scalar)
            .as_deref(),
        Some("github.ref_type != 'tag' && needs.scope.outputs.run-traffic-cost == 'true'")
    );
    let verdict_needs: BTreeSet<String> = string_list(at(&wf, "jobs.traffic-cost-verdict.needs"))
        .into_iter()
        .collect();
    assert_eq!(
        verdict_needs,
        BTreeSet::from([
            "resolve".to_owned(),
            "scope".to_owned(),
            "tools".to_owned(),
            "traffic-cost".to_owned(),
        ])
    );
    let verdict_run = steps_of(&wf, "jobs.traffic-cost-verdict.steps")
        .iter()
        .filter_map(|step| field(step, "run").map(scalar))
        .find(|run| run.contains("traffic-cost verdict"))
        .expect("traffic-cost-verdict must run `traffic-cost verdict`");
    for needle in [
        "budget-small.json",
        "budget-large.json",
        "budget-after.json",
        "launch-model.toml",
    ] {
        assert!(
            verdict_run.contains(needle),
            "traffic-cost-verdict missing {needle}: {verdict_run}"
        );
    }

    // `preheat-cost` shards across all three disjoint runner families without
    // fail-fast, and `scripts/preheat-cost.sh` maps those families to the
    // exact `CI_TARGET_TRIPLES` partition.
    assert_eq!(
        at(&wf, "jobs.preheat-cost.strategy.fail-fast")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
    let preheat_families: BTreeSet<String> =
        string_list(at(&wf, "jobs.preheat-cost.strategy.matrix.family"))
            .into_iter()
            .collect();
    assert_eq!(
        preheat_families,
        BTreeSet::from([
            "linux".to_owned(),
            "linux-arm".to_owned(),
            "macos".to_owned(),
            "windows".to_owned(),
        ])
    );
    let script_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/preheat-cost.sh");
    let script = std::fs::read_to_string(&script_path).expect("read scripts/preheat-cost.sh");
    let mut covered_targets = BTreeSet::new();
    for (family_name, family) in [
        ("linux", stow_types::api::RunnerFamily::Linux),
        ("linux-arm", stow_types::api::RunnerFamily::LinuxArm),
        ("macos", stow_types::api::RunnerFamily::MacOs),
        ("windows", stow_types::api::RunnerFamily::Windows),
    ] {
        let expected = format!("TARGETS=\"{}\"", family.targets().join(","));
        assert!(
            script.contains(&expected),
            "scripts/preheat-cost.sh {family_name} family targets drifted from RunnerFamily::{family:?}: expected `{expected}`"
        );
        for target in family.targets() {
            assert!(
                covered_targets.insert(*target),
                "duplicate target {target} across runner families"
            );
        }
    }
    let canonical_targets: BTreeSet<&str> =
        stow_types::api::CI_TARGET_TRIPLES.iter().copied().collect();
    assert_eq!(covered_targets, canonical_targets);
}

#[test]
fn preheat_cost_settle_projects_and_affected_rules_stay_aligned() {
    let wf = load_yaml(".github/workflows/release-gate.yml");
    let script_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/preheat-cost.sh");
    let script = std::fs::read_to_string(&script_path).expect("read scripts/preheat-cost.sh");

    // `scripts/preheat-cost.sh` must keep `edge/Skyzen.mock.toml`'s fast 1 s
    // batch-settlement cadence so mock-compile shards do not stall on 30 s
    // sleeps per layer/batch (`traffic-cost project` prices production wave
    // alarms analytically at `DEFAULT_BATCH_SETTLE_INTERVAL_SECS = 30 s`).
    assert!(
        !script.contains("STOW_BATCH_SETTLE_INTERVAL_SECS:"),
        "scripts/preheat-cost.sh must not override Skyzen.mock.toml's 1 s settle cadence"
    );

    // `preheat-cost` in `release-gate.yml` must resolve at least 1 project so
    // `submit_growth_check` compares two distinct inserting wave lanes instead
    // of comparing `top-binaries` against itself (stow#1832).
    let preheat_step = steps_of(&wf, "jobs.preheat-cost.steps")
        .iter()
        .find(|step| {
            field(step, "run")
                .map(scalar)
                .is_some_and(|run| run.contains("scripts/preheat-cost.sh"))
        })
        .expect("preheat-cost script step");
    let projects_limit: u32 = at(preheat_step, "env.STOW_PREHEAT_COST_PROJECTS")
        .map(scalar)
        .expect("STOW_PREHEAT_COST_PROJECTS env")
        .parse()
        .expect("numeric STOW_PREHEAT_COST_PROJECTS");
    assert!(
        projects_limit >= 1,
        "STOW_PREHEAT_COST_PROJECTS must be >= 1 so submit_growth_check compares two wave lanes, got {projects_limit}"
    );

    // Edits to any gate script must run `stow-admin` tests via affected-rules.toml.
    let rules_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/affected-rules.toml");
    let rules_text =
        std::fs::read_to_string(&rules_path).expect("read .github/affected-rules.toml");
    let rules: toml::Value = toml::from_str(&rules_text).expect("parse affected-rules.toml");
    let admin_globs: BTreeSet<String> = rules
        .get("path-rule")
        .and_then(toml::Value::as_array)
        .expect("path-rule array")
        .iter()
        .filter(|rule| {
            rule.get("mark-changed")
                .and_then(toml::Value::as_array)
                .is_some_and(|crates| crates.iter().any(|c| c.as_str() == Some("stow-admin")))
        })
        .flat_map(|rule| {
            rule.get("globs")
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    for script_glob in [
        "scripts/preheat-cost.sh",
        "scripts/traffic-cost.sh",
        "scripts/production-wave.sh",
    ] {
        assert!(
            admin_globs.contains(script_glob),
            ".github/affected-rules.toml must map {script_glob} to stow-admin"
        );
    }
}

#[test]
fn release_gate_projects_monthly_cloudflare_quotas() {
    let wf = load_yaml(".github/workflows/release-gate.yml");

    // `production-wave` shards across `top-binaries` and disjoint slices of
    // `preheat/projects.toml` without fail-fast.
    assert_eq!(
        at(&wf, "jobs.production-wave.strategy.fail-fast")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
    let wave_shards = string_list(at(&wf, "jobs.production-wave.strategy.matrix.shard"));
    assert_eq!(wave_shards[0], "top-binaries");
    assert!(wave_shards.len() > 1);
    for (index, name) in wave_shards.iter().enumerate().skip(1) {
        assert_eq!(name, &format!("projects-{index}"));
    }
    for step in steps_of(&wf, "jobs.production-wave.steps") {
        assert!(at(step, "env.STOW_RESOLVE_CONCURRENCY").is_none());
    }
    let projection = steps_of(&wf, "jobs.projection.steps");
    let download = projection
        .iter()
        .position(|step| {
            at(step, "with.pattern").map(scalar).as_deref() == Some("production-wave-lane-*")
        })
        .expect("download all production wave artifacts");
    assert!(at(&projection[download], "with.merge-multiple").is_none());
    let collect = projection
        .iter()
        .position(|step| {
            field(step, "run")
                .is_some_and(|run| scalar(run).contains("production-wave.sh --collect"))
        })
        .expect("check the downloaded lanes against the matrix");
    assert!(download < collect);

    // `projection` enforces monthly Cloudflare DO (90%) and Worker (80%)
    // allowances over the sharded traffic-cost, preheat-cost, and
    // production-wave artifacts (stow#1820).
    assert_eq!(
        at(&wf, "jobs.projection.if").map(scalar).as_deref(),
        Some("github.ref_type != 'tag' && needs.scope.outputs.run-projection == 'true'")
    );
    let projection_needs: BTreeSet<String> = string_list(at(&wf, "jobs.projection.needs"))
        .into_iter()
        .collect();
    assert_eq!(
        projection_needs,
        BTreeSet::from([
            "resolve".to_owned(),
            "scope".to_owned(),
            "tools".to_owned(),
            "traffic-cost".to_owned(),
            "preheat-cost".to_owned(),
            "production-wave".to_owned(),
        ])
    );
    let projection_run = steps_of(&wf, "jobs.projection.steps")
        .iter()
        .filter_map(|step| field(step, "run").map(scalar))
        .find(|run| run.contains("traffic-cost project"))
        .expect("projection must run `traffic-cost project`");
    for needle in [
        "preheat cost production",
        "budget-small.json",
        "budget-after.json",
        "worker-cpu.json",
        "preheat-cost/linux/preheat-cost-report.json",
        "preheat-cost/linux-arm/preheat-cost-report.json",
        "preheat-cost/macos/preheat-cost-report.json",
        "preheat-cost/windows/preheat-cost-report.json",
        "production-wave.json",
        "launch-model.toml",
    ] {
        assert!(
            projection_run.contains(needle),
            "projection missing {needle}: {projection_run}"
        );
    }
}

#[test]
fn release_gate_verdict_and_release_pr() {
    let wf = load_yaml(".github/workflows/release-gate.yml");

    // `gate` covers every certification job — including `scope`, `test`, and
    // `traffic-cost-verdict` — requires `resolve` and `scope` to succeed, and
    // accepts `skipped` only for scope-excluded legs.
    let expected_gate_needs = BTreeSet::from([
        "resolve".to_owned(),
        "scope".to_owned(),
        "test".to_owned(),
        "tools".to_owned(),
        "mock-e2e".to_owned(),
        "release-flow".to_owned(),
        "traffic-cost".to_owned(),
        "traffic-cost-verdict".to_owned(),
        "preheat-cost".to_owned(),
        "production-wave".to_owned(),
        "projection".to_owned(),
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
        gate_verdict.contains(r#".resolve.result == "success" and .scope.result == "success""#)
            && gate_verdict.contains(r#"all(. == "success" or . == "skipped")"#),
        "release-gate verdict must require resolve/scope success and selected legs success: {gate_verdict}"
    );

    // `release-pr` runs only after `gate` succeeds and certifies the resolved SHA
    // under the scoped status context and release-plz arguments.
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
    assert_eq!(
        at(release_pr_step, "env.STATUS_CONTEXT")
            .map(scalar)
            .as_deref(),
        Some("${{ needs.scope.outputs.status-context }}")
    );
    assert_eq!(
        at(release_pr_step, "env.RELEASE_PLZ_ARGS")
            .map(scalar)
            .as_deref(),
        Some("${{ needs.scope.outputs.release-plz-args }}")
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

#[test]
fn rollback_workflow_declarations_and_deploy_edge_tag_message() {
    let wf = load_yaml(".github/workflows/rollback.yml");

    // `workflow_dispatch`-only — never fires on push/schedule/PR.
    let triggers: BTreeSet<String> = field(&wf, "on")
        .and_then(Value::as_mapping)
        .expect("on mapping")
        .keys()
        .map(scalar)
        .collect();
    assert_eq!(triggers, BTreeSet::from(["workflow_dispatch".to_owned()]));

    let inputs: BTreeSet<String> = at(&wf, "on.workflow_dispatch.inputs")
        .and_then(Value::as_mapping)
        .expect("inputs mapping")
        .keys()
        .map(scalar)
        .collect();
    assert_eq!(
        inputs,
        BTreeSet::from([
            "target_tag".to_owned(),
            "cli_target_tag".to_owned(),
            "bad_tag".to_owned(),
            "rollback_edge".to_owned(),
            "rollback_cli".to_owned(),
            "edge_version_id".to_owned(),
            "reason".to_owned(),
            "dry_run".to_owned(),
        ])
    );
    assert_eq!(
        at(&wf, "on.workflow_dispatch.inputs.target_tag.required")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
    assert_eq!(
        at(&wf, "on.workflow_dispatch.inputs.cli_target_tag.required")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
    assert_eq!(
        at(&wf, "on.workflow_dispatch.inputs.rollback_edge.default")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
    assert_eq!(
        at(&wf, "on.workflow_dispatch.inputs.rollback_cli.default")
            .map(scalar)
            .as_deref(),
        Some("false")
    );
    assert_eq!(
        at(&wf, "on.workflow_dispatch.inputs.dry_run.default")
            .map(scalar)
            .as_deref(),
        Some("false")
    );

    assert_eq!(
        at(&wf, "permissions.contents").map(scalar).as_deref(),
        Some("write")
    );
    assert_eq!(
        at(&wf, "permissions.packages").map(scalar).as_deref(),
        Some("read")
    );
    assert_eq!(
        at(&wf, "concurrency.group").map(scalar).as_deref(),
        Some("rollback")
    );
    assert_eq!(
        at(&wf, "concurrency.cancel-in-progress")
            .map(scalar)
            .as_deref(),
        Some("false")
    );

    // Single job in `operations` (release-tag policy, no wait timer, no canary).
    let jobs: BTreeSet<String> = field(&wf, "jobs")
        .and_then(Value::as_mapping)
        .expect("jobs mapping")
        .keys()
        .map(scalar)
        .collect();
    assert_eq!(jobs, BTreeSet::from(["rollback".to_owned()]));
    assert_eq!(
        at(&wf, "jobs.rollback.environment").map(scalar).as_deref(),
        Some("operations")
    );
    let timeout = at(&wf, "jobs.rollback.timeout-minutes")
        .and_then(Value::as_i64)
        .expect("rollback timeout-minutes");
    assert!((1..=15).contains(&timeout), "unexpected timeout: {timeout}");
}

#[test]
fn rollback_workflow_secret_scoping_and_deploy_edge_tag_message() {
    let wf = load_yaml(".github/workflows/rollback.yml");
    let steps = steps_of(&wf, "jobs.rollback.steps");
    let check = steps
        .iter()
        .find(|s| field(s, "id").map(scalar).as_deref() == Some("check"))
        .expect("check step");
    let check_env = field(check, "env")
        .and_then(Value::as_mapping)
        .expect("check env");
    for secret_key in ["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID", "GH_TOKEN"] {
        assert!(
            !check_env.contains_key(secret_key),
            "check step must not receive {secret_key}"
        );
    }

    let edge_step = steps
        .iter()
        .find(|s| field(s, "name").map(scalar).as_deref() == Some("Roll back edge Worker"))
        .expect("edge rollback step");
    assert_eq!(
        field(edge_step, "if").map(scalar).as_deref(),
        Some("success() && inputs.rollback_edge")
    );
    let edge_env = field(edge_step, "env")
        .and_then(Value::as_mapping)
        .expect("edge env");
    assert!(edge_env.contains_key("CLOUDFLARE_API_TOKEN"));
    assert!(edge_env.contains_key("CLOUDFLARE_ACCOUNT_ID"));
    assert!(!edge_env.contains_key("GH_TOKEN"));

    let cli_step = steps
        .iter()
        .find(|s| field(s, "name").map(scalar).as_deref() == Some("Roll back CLI GitHub Release"))
        .expect("cli rollback step");
    assert_eq!(
        field(cli_step, "if").map(scalar).as_deref(),
        Some("success() && inputs.rollback_cli")
    );
    let cli_env = field(cli_step, "env")
        .and_then(Value::as_mapping)
        .expect("cli env");
    assert!(cli_env.contains_key("GH_TOKEN"));
    assert!(!cli_env.contains_key("CLOUDFLARE_API_TOKEN"));
    assert!(!cli_env.contains_key("CLOUDFLARE_ACCOUNT_ID"));

    // `deploy-edge.yml` stamps the release tag in its promoted deployment
    // message so `rollback.yml` can resolve the version without an override.
    let deploy_wf = load_yaml(".github/workflows/deploy-edge.yml");
    let promote_run = steps_of(&deploy_wf, "jobs.promote.steps")
        .iter()
        .filter_map(|s| field(s, "run").map(scalar))
        .find(|r| r.contains("wrangler versions deploy"))
        .expect("promote deploy step");
    assert!(
        promote_run.contains(r#"--message "deploy-edge: ${{ github.ref_name }}""#),
        "promote must stamp release tag in deployment message: {promote_run}"
    );
}

#[test]
fn measure_acceleration_workflow_is_manual_only_and_bounded() {
    let wf = load_yaml(".github/workflows/measure-acceleration.yml");

    // `workflow_dispatch`-only — never fires on push/pull_request/schedule.
    let triggers: BTreeSet<String> = field(&wf, "on")
        .and_then(Value::as_mapping)
        .expect("on mapping")
        .keys()
        .map(scalar)
        .collect();
    assert_eq!(triggers, BTreeSet::from(["workflow_dispatch".to_owned()]));

    // Top-level permissions stay empty; the job grants only contents:read.
    let top_permissions = field(&wf, "permissions")
        .and_then(Value::as_mapping)
        .expect("top-level permissions mapping");
    assert!(
        top_permissions.is_empty(),
        "top-level permissions must be empty: {top_permissions:?}"
    );
    assert_eq!(
        at(&wf, "jobs.measure.permissions.contents")
            .map(scalar)
            .as_deref(),
        Some("read")
    );

    let timeout = at(&wf, "jobs.measure.timeout-minutes")
        .and_then(Value::as_i64)
        .expect("measure timeout-minutes");
    assert!(
        (1..=360).contains(&timeout),
        "unexpected timeout: {timeout}"
    );

    assert_eq!(
        at(&wf, "on.workflow_dispatch.inputs.preset.default")
            .map(scalar)
            .as_deref(),
        Some("ripgrep")
    );
    let presets: BTreeSet<String> =
        string_list(at(&wf, "on.workflow_dispatch.inputs.preset.options"))
            .into_iter()
            .collect();
    assert_eq!(
        presets,
        BTreeSet::from([
            "ripgrep".to_owned(),
            "cargo-nextest".to_owned(),
            "custom".to_owned(),
        ])
    );
    assert_eq!(
        at(&wf, "on.workflow_dispatch.inputs.runner.default")
            .map(scalar)
            .as_deref(),
        Some("ubuntu-latest")
    );
    assert_eq!(
        at(&wf, "on.workflow_dispatch.inputs.rounds.default")
            .map(scalar)
            .as_deref(),
        Some("3")
    );
}

#[test]
fn linux_toolchain_publish_builds_static_musl() {
    let toolchain = load_yaml(".github/workflows/toolchain-publish.yml");
    let include = at(&toolchain, "jobs.toolchain.strategy.matrix.include")
        .and_then(Value::as_sequence)
        .expect("toolchain matrix include");
    let linux = include
        .iter()
        .find(|entry| field(entry, "key").map(scalar).as_deref() == Some("linux-x64"))
        .expect("linux-x64 matrix leg");
    assert_eq!(
        field(linux, "os").map(scalar).as_deref(),
        Some("ubuntu-latest"),
        "linux toolchain build must not pin an older Ubuntu image for glibc"
    );
    assert_eq!(
        field(linux, "target").map(scalar).as_deref(),
        Some("x86_64-unknown-linux-musl")
    );
    let linux_arm = include
        .iter()
        .find(|entry| field(entry, "key").map(scalar).as_deref() == Some("linux-arm64"))
        .expect("linux-arm64 matrix leg");
    assert_eq!(
        field(linux_arm, "target").map(scalar).as_deref(),
        Some("aarch64-unknown-linux-musl")
    );

    let steps = steps_of(&toolchain, "jobs.toolchain.steps");
    let rust_step = steps
        .iter()
        .find(|step| {
            field(step, "uses")
                .map(scalar)
                .is_some_and(|u| u.starts_with("dtolnay/rust-toolchain@"))
        })
        .expect("rust-toolchain step");
    assert_eq!(
        at(rust_step, "with.targets").map(scalar).as_deref(),
        Some("${{ matrix.target }}")
    );
    assert!(
        steps
            .iter()
            .filter_map(|step| field(step, "run").map(scalar))
            .any(|run| run.contains("musl-tools")),
        "toolchain-publish.yml must install musl-tools on Linux"
    );
    let build_run = steps
        .iter()
        .find(|step| {
            field(step, "name")
                .map(scalar)
                .is_some_and(|name| name.starts_with("Build "))
        })
        .and_then(|step| field(step, "run").map(scalar))
        .expect("build step");
    assert!(build_run.contains("+crt-static"), "{build_run}");
    assert!(build_run.contains("link-self-contained=yes"), "{build_run}");
    assert!(
        build_run.contains("CC_x86_64_unknown_linux_musl=musl-gcc"),
        "{build_run}"
    );
    assert!(
        build_run.contains("CC_aarch64_unknown_linux_musl=musl-gcc"),
        "{build_run}"
    );

    let publish_run = steps
        .iter()
        .find(|step| {
            field(step, "name").map(scalar).as_deref() == Some("Publish the toolchain artifact")
        })
        .and_then(|step| field(step, "run").map(scalar))
        .expect("publish step");
    assert!(
        publish_run.contains("target/${TARGET}/release"),
        "{publish_run}"
    );
    assert!(publish_run.contains("readelf -l"), "{publish_run}");
    assert!(publish_run.contains("readelf -d"), "{publish_run}");
    assert!(publish_run.contains(r#"bash scripts/publish-toolchain.sh "$PLATFORM_KEY""#));
}

#[test]
fn distributed_cli_selects_stable_before_building_on_every_runner() {
    let release = load_yaml(".github/workflows/release.yml");
    let steps = steps_of(&release, "jobs.build-local-artifacts.steps");
    let build = steps
        .iter()
        .position(|step| field(step, "run").is_some_and(|run| scalar(run).contains("dist build")))
        .expect("dist build step");
    assert!(
        steps[..build].iter().any(|step| {
            field(step, "uses")
                .is_some_and(|action| scalar(action).starts_with("dtolnay/rust-toolchain@"))
                && field(step, "if").is_none()
                && at(step, "with.toolchain").map(scalar).as_deref() == Some("stable")
        }),
        "all CLI archives must build with the current stable compiler"
    );
}

#[test]
fn distributed_cli_builds_static_musl() {
    let dist_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../dist-workspace.toml");
    let dist_text = std::fs::read_to_string(&dist_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", dist_path.display()));
    let dist: toml::Value = toml::from_str(&dist_text).expect("parse dist-workspace.toml");
    let targets: BTreeSet<String> = dist
        .get("dist")
        .and_then(|table| table.get("targets"))
        .and_then(toml::Value::as_array)
        .expect("dist.targets array")
        .iter()
        .map(|item| item.as_str().expect("target string").to_owned())
        .collect();
    assert!(targets.contains("x86_64-unknown-linux-musl"), "{targets:?}");
    assert!(
        targets.contains("aarch64-unknown-linux-musl"),
        "{targets:?}"
    );
    assert!(
        targets
            .iter()
            .all(|target| !target.ends_with("-unknown-linux-gnu")),
        "distributed CLI must not ship glibc-linked Linux targets: {targets:?}"
    );

    let release = load_yaml(".github/workflows/release.yml");
    let release_tags: BTreeSet<String> = string_list(at(&release, "on.push.tags"))
        .into_iter()
        .collect();
    assert_eq!(
        release_tags,
        BTreeSet::from(["stow-cli/v[0-9]*".to_owned()]),
        "release.yml must trigger only on standalone stow-cli/v* tags"
    );
    assert!(
        !string_list(at(&release, "on.pull_request.paths")).is_empty(),
        "release.yml pull_request trigger must be path-filtered"
    );
    let local_env = at(&release, "jobs.build-local-artifacts.env")
        .and_then(Value::as_mapping)
        .expect("build-local-artifacts env");
    assert_eq!(
        local_env
            .get("CC_x86_64_unknown_linux_musl")
            .map(scalar)
            .as_deref(),
        Some("musl-gcc")
    );
    assert_eq!(
        local_env
            .get("CC_aarch64_unknown_linux_musl")
            .map(scalar)
            .as_deref(),
        Some("musl-gcc")
    );
    let verify_run = steps_of(&release, "jobs.build-local-artifacts.steps")
        .iter()
        .find(|step| {
            field(step, "name").map(scalar).as_deref() == Some("Verify static Linux binaries")
        })
        .and_then(|step| field(step, "run").map(scalar))
        .expect("Verify static Linux binaries step");
    assert!(verify_run.contains("readelf -l"), "{verify_run}");
    assert!(verify_run.contains("readelf -d"), "{verify_run}");
}

#[test]
fn workflows_ban_magic_nix_cache_and_keep_build_crate_free_of_actions_cache() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");

    // Walk every `.yml` / `.yaml` under `.github/workflows` and `.github/actions`:
    // `DeterminateSystems/magic-nix-cache-action` is banned repository-wide
    // because without FlakeHub it issues per-store-path Actions Cache requests
    // and re-uploads duplicate `.nar.zstd-*` entries on HTTP 429 (stow#1854).
    let mut stack = vec![
        repo_root.join(".github/workflows"),
        repo_root.join(".github/actions"),
    ];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("read_dir {}: {error}", dir.display()))
        {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if !matches!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("yml" | "yaml")
            ) {
                continue;
            }
            visited += 1;
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            assert!(
                !text.contains("magic-nix-cache"),
                "{} must not use magic-nix-cache-action",
                path.display()
            );
        }
    }
    assert!(visited > 0, "expected workflow/action YAML files");

    // `build-crate.yml` and `.github/actions/build-environment/action.yml` must
    // declare zero `actions/cache` steps so high-concurrency crate builds never
    // consume or contend on the repository's Actions Cache quota.
    let build_env = load_yaml(".github/actions/build-environment/action.yml");
    for step in steps_of(&build_env, "runs.steps") {
        let uses = field(step, "uses").map_or_default(scalar);
        assert!(
            !uses.starts_with("actions/cache"),
            "build-environment must not touch actions/cache: {uses}"
        );
        assert!(
            !uses.contains("nix-installer-action"),
            "build-environment must pull the pre-built GHCR Linux environment rather than installing Nix per task: {uses}"
        );
    }
    let build_crate = load_yaml(".github/workflows/build-crate.yml");
    for (job_name, job) in field(&build_crate, "jobs")
        .and_then(Value::as_mapping)
        .expect("build-crate jobs")
    {
        let job_name = scalar(job_name);
        for step in at(job, "steps")
            .and_then(Value::as_sequence)
            .expect("job steps")
        {
            let uses = field(step, "uses").map_or_default(scalar);
            assert!(
                !uses.starts_with("actions/cache"),
                "build-crate job {job_name} must not touch actions/cache: {uses}"
            );
        }
    }
}

#[test]
fn toolchain_publish_linux_build_env_and_affected_rules_stay_aligned() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");

    // `toolchain-publish.yml` publishes signed `linux-build-env` bundles for
    // both Linux architectures and gates `deploy` on both `toolchain` and
    // `linux-build-env`.
    let tp = load_yaml(".github/workflows/toolchain-publish.yml");
    let deploy_needs: BTreeSet<String> = string_list(at(&tp, "jobs.deploy.needs"))
        .into_iter()
        .collect();
    assert_eq!(
        deploy_needs,
        BTreeSet::from(["toolchain".to_owned(), "linux-build-env".to_owned()])
    );
    let env_matrix = at(&tp, "jobs.linux-build-env.strategy.matrix.include")
        .and_then(Value::as_sequence)
        .expect("linux-build-env matrix include");
    let keys: BTreeSet<String> = env_matrix
        .iter()
        .map(|item| field(item, "key").map(scalar).expect("matrix key"))
        .collect();
    assert_eq!(
        keys,
        BTreeSet::from(["linux-x64".to_owned(), "linux-arm64".to_owned()])
    );
    assert_eq!(
        at(&tp, "jobs.linux-build-env.permissions.packages")
            .map(scalar)
            .as_deref(),
        Some("write")
    );
    assert_eq!(
        at(&tp, "jobs.linux-build-env.permissions.id-token")
            .map(scalar)
            .as_deref(),
        Some("write")
    );
    let env_publish = steps_of(&tp, "jobs.linux-build-env.steps")
        .iter()
        .find(|step| {
            field(step, "name").map(scalar).as_deref()
                == Some("Publish the Linux builder environment")
        })
        .and_then(|step| field(step, "run").map(scalar))
        .expect("Publish the Linux builder environment step");
    assert!(
        env_publish.contains(
            r#"bash "$GITHUB_WORKSPACE/scripts/publish-toolchain.sh" "linux-env-$PLATFORM_KEY""#
        ),
        "{env_publish}"
    );
    let publisher = include_str!("../../scripts/publish-toolchain.sh");
    for required in [
        r#"ref="${repository}:${GITHUB_SHA}-$1""#,
        r#"oras push --format json "$ref" "$layer""#,
        r#"digest="$(with_ghcr_retry push_manifest)""#,
        r#"cosign sign --yes "${repository}@${digest}""#,
    ] {
        assert!(
            publisher.contains(required),
            "publisher must use {required}"
        );
    }
    assert!(!publisher.contains("oras manifest fetch"));

    // `.github/affected-rules.toml` routes edits to these actions into `stow-admin`.
    let rules_path = repo_root.join(".github/affected-rules.toml");
    let rules: toml::Value =
        toml::from_str(&std::fs::read_to_string(&rules_path).expect("read affected-rules.toml"))
            .expect("parse affected-rules.toml");
    let admin_globs: BTreeSet<String> = rules
        .get("path-rule")
        .and_then(toml::Value::as_array)
        .expect("path-rule array")
        .iter()
        .filter(|rule| {
            rule.get("mark-changed")
                .and_then(toml::Value::as_array)
                .is_some_and(|crates| crates.iter().any(|c| c.as_str() == Some("stow-admin")))
        })
        .flat_map(|rule| {
            rule.get("globs")
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    for glob in [
        ".github/actions/build-environment/**",
        ".github/actions/nix-linux-toolchain/**",
        ".github/actions/stow-toolchain/**",
        "scripts/publish-toolchain.sh",
    ] {
        assert!(
            admin_globs.contains(glob),
            "affected-rules.toml must route {glob} to stow-admin"
        );
    }
}

#[test]
fn action_smoke_gates_all_legs_and_scopes_to_action_paths() {
    let wf = load_yaml(".github/workflows/action-smoke.yml");
    for trigger in ["push", "pull_request", "merge_group", "workflow_dispatch"] {
        assert!(
            at(&wf, &format!("on.{trigger}")).is_some(),
            "action-smoke.yml must keep trigger {trigger}"
        );
    }

    // `gate` (`Action smoke gate`) must cover every other job in `action-smoke.yml`.
    assert_eq!(
        at(&wf, "jobs.gate.name").map(scalar).as_deref(),
        Some("Action smoke gate")
    );
    assert_eq!(
        at(&wf, "jobs.gate.if").map(scalar).as_deref(),
        Some("always()")
    );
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
    assert_eq!(
        needed, declared,
        "Action smoke gate must cover every other job in action-smoke.yml"
    );
    let gate_verdict = steps_of(&wf, "jobs.gate.steps")
        .iter()
        .filter_map(|step| field(step, "run").map(scalar))
        .find(|run| run.contains("jq -e"))
        .expect("gate verdict step");
    assert!(
        gate_verdict.contains(r#"all(. == "success" or . == "skipped")"#),
        "{gate_verdict}"
    );

    // Path filter must match only action-related paths rather than `**`.
    let filter_run = steps_of(&wf, "jobs.changes.steps")
        .iter()
        .find(|step| field(step, "id").map(scalar).as_deref() == Some("filter"))
        .and_then(|step| field(step, "run").map(scalar))
        .expect("changes filter step");
    for needle in [
        "action.yml",
        "local/*",
        ".github/action-scripts/*",
        ".github/actions/stow-drain/*",
        ".github/workflows/action-smoke.yml",
    ] {
        assert!(
            filter_run.contains(needle),
            "changes filter missing {needle}: {filter_run}"
        );
    }

    // `smoke` skips cache saving on `windows-11-arm`, which `smoke-warm` never restores.
    for step_id in ["stow-remote", "stow-local"] {
        let step = steps_of(&wf, "jobs.smoke.steps")
            .iter()
            .find(|step| field(step, "id").map(scalar).as_deref() == Some(step_id))
            .unwrap_or_else(|| panic!("smoke step {step_id}"));
        assert_eq!(
            at(step, "with.save-if").map(scalar).as_deref(),
            Some("${{ matrix.os != 'windows-11-arm' && 'true' || 'false' }}"),
            "smoke {step_id} must skip saving unused windows-11-arm caches"
        );
    }
}
