//! `stow-admin preheat cost` — the `Preheat cost` lane's commands
//! (stow#773). `scripts/preheat-cost.sh` drives a preheat wave through
//! the mock stack and calls `ledger` at every boundary it measures;
//! `report` reads what the run left in the work directory, runs
//! [`report::analyse`] and writes
//! `preheat-cost-report.json`. `production` is the other job's half:
//! `scripts/production-wave.sh` plans the production lanes without an
//! edge and it counts their distinct nodes into `production-wave.json`.
//!
//! The work directory's layout is this module's contract with the
//! script, per phase. The phases are `wave`, then the resubmit passes
//! `resubmit/001`, `resubmit/002`, … (the script repeats the resubmit
//! until a pass inserts nothing, because the lanes resolve online and a
//! release published since the last phase gives a pass nodes the earlier
//! ones never planned): `<phase>` below is `wave` or `resubmit/<NNN>`.
//! The last pass is the measured resubmit; each earlier one is a drift
//! pass.
//!
//! ```text
//! <phase>/start.json                    ledger when the phase began
//! <phase>/lanes/<NN>-<lane>/before.json ledger before the lane ran
//! <phase>/lanes/<NN>-<lane>/after.json  ledger after it exited
//! <phase>/lanes/<NN>-<lane>/plan.json   the lane's `--json` envelope
//! <phase>/lanes/<NN>-<lane>/exit        the lane's exit status
//! <phase>/rounds/<NN>/before-report.json ledger before the round's first report
//! <phase>/rounds/<NN>/end.json          ledger after its last report
//! <phase>/rounds/<NN>/new-records.json  the round's `index export` delta
//! <phase>/end.json                      ledger when the phase ended
//! ```
//!
//! and, across every phase, every restart of the dev edge (the probe
//! ledger lives in the edge's memory past its last snapshot, so the
//! report carries every later read across each restart):
//!
//! ```text
//! restarts/<NNN>/before.json  ledger right before the edge stopped
//! restarts/<NNN>/after.json   ledger once the restarted edge answered
//! ```
//!
//! The production wave's size comes from a lanes directory
//! `scripts/production-wave.sh` fills with the production lanes'
//! plan-only runs (no `--yes`, nothing enqueued), laid out like a
//! phase's lanes:
//!
//! ```text
//! <NN>-<lane>/plan.json   the lane's `--json` envelope
//! <NN>-<lane>/exit        the lane's exit status
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use keyring_core::api::CredentialStoreApi;
use stow_types::api::{ArtifactRecord, SchedulerLedger};
use stow_types::identity::{TargetTriple, WireRustcVersion};
use stow_types::local_ci::LocalCiTasks;
use stow_types::public_cache::UnitSide;
use stow_types::stow_error;
use stow_types::task_graph::TaskNodeIdentity;
use stow_types::transient::Backoff;

use crate::projects::{ProjectsPlan, SubmitOutcome};
use crate::render::{self, Output, Planned, Table};

pub mod cpu;
pub mod report;

use report::{
    EdgeRestart, LaneRun, LedgerSnapshot, Node, PhaseObservations, PreheatCostReport,
    ProductionLane, ProductionTask, ProductionWave, ResubmitPass, Round, WaveObservations, analyse,
    count_production,
};

/// Scheduler costs plus complete CPU captures for both measured phases.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct MeasuredReport {
    #[serde(flatten)]
    pub report: PreheatCostReport,
    pub cpu: cpu::PreheatCpu,
}

impl MeasuredReport {
    /// Merge one or more disjoint runner-family `preheat-cost` reports into a
    /// single cross-platform report for monthly projection (stow#1820).
    ///
    /// # Errors
    /// Fails when `reports` is empty, when two shards built under different
    /// rustc versions, or when two shards overlap on a target triple.
    pub fn merge(reports: Vec<Self>) -> Result<Self, String> {
        let mut iter = reports.into_iter();
        let Some(mut merged) = iter.next() else {
            return Err("at least one preheat cost report is required".to_owned());
        };
        for shard in iter {
            if shard.report.rustc_version != merged.report.rustc_version {
                return Err(format!(
                    "preheat cost shards built different rustc versions: {} vs {}",
                    merged.report.rustc_version, shard.report.rustc_version
                ));
            }
            for (target, count) in shard.report.nodes_per_target {
                if merged
                    .report
                    .nodes_per_target
                    .insert(target.clone(), count)
                    .is_some()
                {
                    return Err(format!("preheat cost shards overlap on target {target}"));
                }
            }
            merged.report.nodes = merged
                .report
                .nodes
                .checked_add(shard.report.nodes)
                .ok_or_else(|| "merged preheat node count overflowed u64".to_owned())?;
            merge_phase_cost(&mut merged.report.wave, shard.report.wave);
            merge_phase_cost(&mut merged.report.resubmit, shard.report.resubmit);
            merged.report.resubmit_passes = merged
                .report
                .resubmit_passes
                .max(shard.report.resubmit_passes);
            merged.report.drift_passes.extend(shard.report.drift_passes);
            merged.report.layers.extend(shard.report.layers);
            merged.report.lanes.extend(shard.report.lanes);
            merged.report.checks.extend(shard.report.checks);

            merge_phase_cpu(&mut merged.cpu.wave, shard.cpu.wave);
            merge_phase_cpu(&mut merged.cpu.resubmit, shard.cpu.resubmit);
            merged.cpu.drift.extend(shard.cpu.drift);
        }
        Ok(merged)
    }
}

fn merge_phase_cost(target: &mut report::PhaseCost, shard: report::PhaseCost) {
    let mut kinds: BTreeMap<report::EventKind, report::KindCost> = target
        .kinds
        .drain(..)
        .map(|entry| (entry.kind, entry))
        .collect();
    for entry in shard.kinds {
        kinds
            .entry(entry.kind)
            .and_modify(|existing| {
                existing.events += entry.events;
                existing.rows_read += entry.rows_read;
                existing.rows_written += entry.rows_written;
            })
            .or_insert(entry);
    }
    target.kinds = kinds.into_values().collect();

    let mut other_ops: BTreeMap<String, stow_types::api::SchedulerLedgerOp> = target
        .other_ops
        .drain(..)
        .map(|op| (op.op.clone(), op))
        .collect();
    for op in shard.other_ops {
        other_ops
            .entry(op.op.clone())
            .and_modify(|existing| {
                existing.events += op.events;
                existing.rows_read += op.rows_read;
                existing.rows_written += op.rows_written;
            })
            .or_insert(op);
    }
    target.other_ops = other_ops.into_values().collect();

    target.rows_read += shard.rows_read;
    target.rows_written += shard.rows_written;
    target.tasks += shard.tasks;
    target.wall_ms += shard.wall_ms;
    target.active_ms += shard.active_ms;
}

fn merge_phase_cpu(target: &mut cpu::PhaseCpu, shard: cpu::PhaseCpu) {
    target.resumed.push(shard.initial);
    target.resumed.extend(shard.resumed);
}

/// `stow-admin preheat cost`.
#[derive(Args)]
pub struct CostArgs {
    #[command(subcommand)]
    command: CostCommand,
}

#[derive(Subcommand)]
enum CostCommand {
    /// Read the scheduler's probe ledger (budget-probe deploys only) and
    /// write it with the time it was read.
    Ledger(LedgerArgs),
    /// Capture one uninterrupted mock edge CPU segment through `DevTools`.
    Profile(crate::traffic_cost::SegmentArgs),
    /// Analyse a finished run's work directory and write the report;
    /// exits nonzero when any check fails.
    Report(ReportArgs),
    /// Count the distinct nodes the production preheat lanes planned and
    /// write `production-wave.json`; exits nonzero when a lane failed or
    /// planned nothing.
    Production(ProductionArgs),
}

#[derive(Args)]
struct LedgerArgs {
    /// Where to write the snapshot.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Args)]
struct ReportArgs {
    /// The run's work directory (layout in this module's docs).
    #[arg(long)]
    work_dir: PathBuf,
    /// The rustc the wave built for.
    #[arg(long)]
    rustc_version: String,
    /// The local CI server's base URL — its `GET /tasks` lists every run.
    #[arg(long)]
    local_ci_url: String,
    /// Logs to search for `overloaded` answers (the edge's, each
    /// lane's, the publish loop's).
    #[arg(long)]
    scan: Vec<PathBuf>,
    /// Where to write `preheat-cost-report.json`.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Args)]
struct ProductionArgs {
    /// The directory holding the production lanes' plan-only runs (layout
    /// in this module's docs).
    #[arg(long)]
    lanes_dir: PathBuf,
    /// Where to write `production-wave.json`.
    #[arg(long)]
    out: PathBuf,
}

/// Command entry point.
pub async fn run(
    args: CostArgs,
    output: Output,
    store: &(impl CredentialStoreApi + Sync),
) -> stow_types::error::Result<()> {
    match args.command {
        CostCommand::Ledger(args) => ledger(&args, store).await,
        CostCommand::Profile(args) => crate::traffic_cost::profile_preheat(&args).await,
        CostCommand::Report(args) => report(&args, output).await,
        CostCommand::Production(args) => production(&args, output).await,
    }
}

fn unix_millis() -> stow_types::error::Result<u64> {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| stow_error!("system clock before the epoch: {error}"))?;
    u64::try_from(elapsed.as_millis()).map_err(|_| stow_error!("unix millis overflow u64"))
}

async fn ledger(
    args: &LedgerArgs,
    store: &(impl CredentialStoreApi + Sync),
) -> stow_types::error::Result<()> {
    let edge = crate::Edge::connect(store)?;
    let ledger: SchedulerLedger = edge
        .get_json("/api/v1/admin/scheduler/budget/ledger")
        .await?;
    let snapshot = LedgerSnapshot {
        taken_at_ms: unix_millis()?,
        ledger,
    };
    tokio::fs::write(&args.out, serde_json::to_vec_pretty(&snapshot)?)
        .await
        .map_err(|error| stow_error!("write {}: {error}", args.out.display()))
}

async fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> stow_types::error::Result<T> {
    let bytes = tokio::fs::read(path)
        .await
        .map_err(|error| stow_error!("read {}: {error}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|error| stow_error!("parse {}: {error}", path.display()))
}

/// The entries of `dir` in name order — the script numbers them.
async fn sorted_entries(dir: &Path) -> stow_types::error::Result<Vec<PathBuf>> {
    let mut entries = Vec::new();
    let mut reader = match tokio::fs::read_dir(dir).await {
        Ok(reader) => reader,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(entries),
        Err(error) => return Err(stow_error!("list {}: {error}", dir.display())),
    };
    while let Some(entry) = reader
        .next_entry()
        .await
        .map_err(|error| stow_error!("list {}: {error}", dir.display()))?
    {
        entries.push(entry.path());
    }
    entries.sort();
    Ok(entries)
}

/// One lane's envelope: what it planned and what its submit returned.
struct LanePlan {
    tasks: Vec<stow_types::api::SubmissionTree>,
    outcome: Option<SubmitOutcome>,
    submit_failures: Vec<String>,
}

async fn lane_plan(lane: &str, dir: &Path) -> stow_types::error::Result<LanePlan> {
    let status = tokio::fs::read_to_string(dir.join("exit"))
        .await
        .map_err(|error| stow_error!("read {}/exit: {error}", dir.display()))?;
    let status = status.trim();
    if status != "0" {
        return Ok(LanePlan {
            tasks: Vec::new(),
            outcome: None,
            submit_failures: vec![format!(
                "lane exited with status {status} — see {}/stderr.log",
                dir.display()
            )],
        });
    }
    let plan_path = dir.join("plan.json");
    if lane == "projects" || lane.starts_with("projects-") {
        let envelope: Planned<ProjectsPlan, SubmitOutcome> = read_json(&plan_path).await?;
        Ok(LanePlan {
            submit_failures: envelope
                .plan
                .submit_failed
                .iter()
                .map(|failed| format!("{}: {}", failed.repo, failed.reason))
                .collect(),
            tasks: envelope.plan.trees,
            outcome: envelope.result,
        })
    } else if lane == "top-binaries" {
        let envelope: Planned<crate::preheat::BinariesPlan, SubmitOutcome> =
            read_json(&plan_path).await?;
        Ok(LanePlan {
            // `skipped` holds resolve/shape skips — a ranked binary that
            // ships no binary target is an expected lane outcome, not a
            // submit failure; a failed submit POST fails the lane
            // itself, which the exit status above reports.
            submit_failures: Vec::new(),
            tasks: envelope.plan.trees,
            outcome: envelope.result,
        })
    } else {
        let envelope: Planned<Vec<stow_types::api::SubmissionTree>, SubmitOutcome> =
            read_json(&plan_path).await?;
        Ok(LanePlan {
            tasks: envelope.plan,
            outcome: envelope.result,
            submit_failures: Vec::new(),
        })
    }
}

/// Every task id a round's `index export` carried records for.
fn published_task_ids(records: &[ArtifactRecord]) -> stow_types::error::Result<BTreeSet<String>> {
    records
        .iter()
        .map(|record| {
            Ok(TaskNodeIdentity {
                crate_name: record.crate_name.clone(),
                version: record.version.clone(),
                features_json: record.features_json.clone(),
                target: record.target.clone(),
                rustc_version: record.rustc_version.clone(),
                host_side: record.unit_shape.side == UnitSide::Host,
                profile: record.node_profile.clone(),
            }
            .task_id(&record.dependency_identity()?))
        })
        .collect()
}

/// The lane directories under `lanes` in run order, each with the lane
/// name its `<NN>-<lane>` directory carries.
async fn lane_dirs(lanes: &Path) -> stow_types::error::Result<Vec<(String, PathBuf)>> {
    sorted_entries(lanes)
        .await?
        .into_iter()
        .map(|lane_dir| {
            let name = lane_dir
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.split_once('-'))
                .map(|(_, lane)| lane.to_owned())
                .ok_or_else(|| {
                    stow_error!("lane directory {} is not <NN>-<lane>", lane_dir.display())
                })?;
            Ok((name, lane_dir))
        })
        .collect()
}

/// The production lanes' plan-only output. A lane that did not exit
/// cleanly would undercount the production wave, so it fails the count
/// instead of counting as an empty lane.
async fn production_lanes(lanes_dir: &Path) -> stow_types::error::Result<Vec<ProductionLane>> {
    let mut lanes = Vec::new();
    for (name, lane_dir) in lane_dirs(lanes_dir).await? {
        let plan = lane_plan(&name, &lane_dir).await?;
        if let Some(failure) = plan.submit_failures.first() {
            return Err(stow_error!("production lane {name}: {failure}"));
        }
        lanes.push(ProductionLane {
            tasks: plan
                .tasks
                .iter()
                .flat_map(|tree| &tree.nodes)
                .map(|node| {
                    Ok(ProductionTask {
                        task_id: node.task_id.clone(),
                        target: node.target.as_str().to_owned(),
                        edges: node.deps.len() as u64,
                        crate_name: node.crate_name.as_str().to_owned(),
                        version: node.version.to_string(),
                        features_json: node.features_json.raw(),
                    })
                })
                .collect::<stow_types::error::Result<_>>()?,
            lane: name,
        });
    }
    Ok(lanes)
}

/// What one phase directory held.
struct PhaseRead {
    observations: PhaseObservations,
    /// Every tree its lanes planned.
    trees: Vec<stow_types::api::SubmissionTree>,
    /// Its first-seen tasks by task id, each with its `crate_name version`.
    inserted: BTreeMap<String, String>,
}

/// A phase's observations plus every task its lanes planned.
///
/// `seen` holds the task ids the queue already carries: a first-seen task
/// is an inserted row, and its direct dependencies are the edges the
/// submit wrote for it. The wave phase seeds it empty — the harness
/// resets the store first — and every resubmit pass keeps accumulating,
/// so each phase's dedup set is exactly what its submits saw.
async fn phase(dir: &Path, seen: &mut BTreeSet<String>) -> stow_types::error::Result<PhaseRead> {
    let mut lanes = Vec::new();
    let mut tasks = Vec::new();
    let mut first_seen = BTreeMap::new();
    for (name, lane_dir) in lane_dirs(&dir.join("lanes")).await? {
        let plan = lane_plan(&name, &lane_dir).await?;
        let mut inserted = 0_u64;
        let mut inserted_edges = 0_u64;
        if let Some(outcome) = &plan.outcome {
            // The lane's tasks reached the scheduler: a first-seen task id
            // is a row it inserted and a dedup anchor for the next lane.
            for node in plan.tasks.iter().flat_map(|tree| &tree.nodes) {
                if seen.insert(node.task_id.clone()) {
                    first_seen.insert(
                        node.task_id.clone(),
                        format!("{} {}", node.crate_name, node.version),
                    );
                    inserted += 1;
                    inserted_edges += node.deps.len() as u64;
                }
            }
            if u64::from(outcome.inserted) != inserted {
                return Err(stow_error!(
                    "lane {name} posted {inserted} first-seen tasks but the scheduler inserted {}",
                    outcome.inserted
                ));
            }
        }
        lanes.push(LaneRun {
            lane: name,
            submitted: plan
                .outcome
                .as_ref()
                .map_or(0, |outcome| u64::from(outcome.submitted)),
            inserted,
            inserted_edges,
            submit_failures: plan.submit_failures,
            before: read_json(&lane_dir.join("before.json")).await?,
            after: read_json(&lane_dir.join("after.json")).await?,
        });
        tasks.extend(plan.tasks);
    }
    let mut rounds = Vec::new();
    for round_dir in sorted_entries(&dir.join("rounds")).await? {
        let records =
            read_json::<stow_types::records::BuildRecords>(&round_dir.join("new-records.json"))
                .await?
                .artifacts;
        rounds.push(Round {
            before_report: read_json(&round_dir.join("before-report.json")).await?,
            end: read_json(&round_dir.join("end.json")).await?,
            published: published_task_ids(&records)?,
        });
    }
    Ok(PhaseRead {
        observations: PhaseObservations {
            start: read_json(&dir.join("start.json")).await?,
            rounds,
            lanes,
            end: read_json(&dir.join("end.json")).await?,
        },
        trees: tasks,
        inserted: first_seen,
    })
}

/// The resubmit pass directories under `<work-dir>/resubmit`, in pass
/// order. The script numbers them `001`, `002`, … without a gap; a run
/// that left none, or a gap, is not a run this report can read.
async fn resubmit_pass_dirs(work_dir: &Path) -> stow_types::error::Result<Vec<PathBuf>> {
    let dirs = sorted_entries(&work_dir.join("resubmit")).await?;
    if dirs.is_empty() {
        return Err(stow_error!(
            "no resubmit pass directory under {}/resubmit",
            work_dir.display()
        ));
    }
    for (index, dir) in dirs.iter().enumerate() {
        let name = dir.file_name().and_then(|name| name.to_str());
        let expected = format!("{:03}", index + 1);
        if name != Some(expected.as_str()) {
            return Err(stow_error!(
                "resubmit pass directory {} should be named {expected}",
                dir.display()
            ));
        }
    }
    Ok(dirs)
}

/// The run's edge restarts, in the order the script numbered them.
async fn restarts(dir: &Path) -> stow_types::error::Result<Vec<EdgeRestart>> {
    let mut restarts = Vec::new();
    for restart_dir in sorted_entries(dir).await? {
        restarts.push(EdgeRestart {
            before: read_json(&restart_dir.join("before.json")).await?,
            after: read_json(&restart_dir.join("after.json")).await?,
        });
    }
    Ok(restarts)
}

/// Every line of `paths` that mentions an overload.
async fn overload_sightings(paths: &[PathBuf]) -> stow_types::error::Result<Vec<String>> {
    let mut sightings = Vec::new();
    for path in paths {
        let bytes = tokio::fs::read(path)
            .await
            .map_err(|error| stow_error!("read {}: {error}", path.display()))?;
        sightings.extend(
            String::from_utf8_lossy(&bytes)
                .lines()
                .filter(|line| line.to_ascii_lowercase().contains("overload"))
                .map(|line| format!("{}: {line}", path.display())),
        );
    }
    Ok(sightings)
}

async fn report(args: &ReportArgs, output: Output) -> stow_types::error::Result<()> {
    let rustc_version = WireRustcVersion::parse(args.rustc_version.clone())
        .map_err(|error| stow_error!("--rustc-version: {error}"))?;
    let mut seen = BTreeSet::new();
    let PhaseRead {
        observations: wave,
        trees: wave_tasks,
        inserted: wave_inserted,
    } = phase(&args.work_dir.join("wave"), &mut seen).await?;
    // The releases some earlier phase planned, as `crate_name version`.
    let mut releases: BTreeSet<String> = wave_inserted.into_values().collect();
    let mut resubmit = Vec::new();
    for dir in resubmit_pass_dirs(&args.work_dir).await? {
        let known = seen.clone();
        let known_releases = releases.clone();
        let read = phase(&dir, &mut seen).await?;
        releases.extend(read.inserted.values().cloned());
        resubmit.push(ResubmitPass {
            phase: read.observations,
            known,
            known_releases,
            inserted: read.inserted,
        });
    }

    let mut nodes = BTreeMap::new();
    let mut spellings = BTreeMap::new();
    for tree in &wave_tasks {
        for node in &tree.nodes {
            let dependencies: Vec<String> = node
                .deps
                .iter()
                .map(|&dep| tree.nodes[dep as usize].task_id.clone())
                .collect();
            spellings.insert(node.task_id.clone(), node.explicit_spelling);
            nodes.insert(
                node.task_id.clone(),
                Node {
                    target: node.target.as_str().to_owned(),
                    dependencies,
                },
            );
        }
    }
    let targets: Vec<TargetTriple> = wave_tasks
        .iter()
        .flat_map(|tree| tree.nodes.iter().map(|node| node.target.clone()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let covered = crate::manual::contextual_coverage(&targets, &rustc_version, &spellings).await?;
    let runs: LocalCiTasks = crate::github::get_url_json(
        &format!("{}/tasks", args.local_ci_url.trim_end_matches('/')),
        None,
        Backoff::new(),
    )
    .await?;

    let report = analyse(&WaveObservations {
        rustc_version: rustc_version.as_str().to_owned(),
        nodes,
        wave,
        resubmit,
        restarts: restarts(&args.work_dir.join("restarts")).await?,
        runs: runs.tasks,
        covered,
        overload_sightings: overload_sightings(&args.scan).await?,
    })?;
    let report = MeasuredReport {
        report,
        cpu: cpu::read(&args.work_dir).await?,
    };
    tokio::fs::write(&args.out, serde_json::to_vec_pretty(&report)?)
        .await
        .map_err(|error| stow_error!("write {}: {error}", args.out.display()))?;
    render::emit(output, &report, render_report)?;
    let failed = report.report.failures().count();
    if failed > 0 {
        return Err(stow_error!(
            "{failed} preheat cost check(s) failed — see {}",
            args.out.display()
        ));
    }
    Ok(())
}

/// `preheat cost production`: count the production lanes' distinct
/// nodes, write them as `production-wave.json` and refuse a count a
/// failed or empty lane would have understated.
async fn production(args: &ProductionArgs, output: Output) -> stow_types::error::Result<()> {
    let wave = count_production(&production_lanes(&args.lanes_dir).await?);
    wave.require_planned()?;
    tokio::fs::write(&args.out, serde_json::to_vec_pretty(&wave)?)
        .await
        .map_err(|error| stow_error!("write {}: {error}", args.out.display()))?;
    render::emit(output, &wave, render_production)
}

fn render_production(wave: &ProductionWave) -> String {
    let mut lanes = Table::new(&["lane", "planned", "new nodes"]);
    for lane in &wave.lanes {
        lanes.push([
            lane.lane.clone(),
            lane.planned.to_string(),
            lane.new_nodes.to_string(),
        ]);
    }
    let mut targets = Table::new(&["target", "nodes"]);
    for (target, count) in &wave.nodes_per_target {
        targets.push([target.clone(), count.to_string()]);
    }
    format!(
        "production wave: {} distinct nodes, {} edges, {} ready, {} strings ({} B text), \
         estimated wasm32 resident {} B\n\n{}\n\n{}",
        wave.nodes,
        wave.edges,
        wave.ready_nodes,
        wave.distinct_strings,
        wave.intern_text_bytes,
        wave.resident_bytes(),
        lanes.render(),
        targets.render()
    )
}

fn render_report(measured: &MeasuredReport) -> String {
    let report = &measured.report;
    let mut phases = Table::new(&[
        "phase",
        "rows read",
        "rows written",
        "runs",
        "wall s",
        "covered isolate CPU ms",
        "segments",
    ]);
    for (name, phase, cpu) in [
        ("wave", &report.wave, &measured.cpu.wave),
        ("resubmit", &report.resubmit, &measured.cpu.resubmit),
    ] {
        phases.push([
            name.to_owned(),
            phase.rows_read.to_string(),
            phase.rows_written.to_string(),
            phase.tasks.to_string(),
            (phase.wall_ms / 1000).to_string(),
            format!("{:.1}", cpu.total_ms()),
            cpu.segment_count().to_string(),
        ]);
    }
    let mut layers = Table::new(&[
        "layer",
        "published",
        "runs",
        "kind",
        "events",
        "read/event",
        "written/event",
    ]);
    for layer in &report.layers {
        for kind in &layer.kinds {
            let Some((read, written)) = kind.per_event() else {
                continue;
            };
            layers.push([
                layer.layer.to_string(),
                layer.published.to_string(),
                layer.tasks.to_string(),
                format!("{:?}", kind.kind),
                kind.events.to_string(),
                format!("{read:.1}"),
                format!("{written:.1}"),
            ]);
        }
    }
    let mut checks = Table::new(&["check", "result", "detail"]);
    for check in &report.checks {
        checks.push([
            check.name.clone(),
            if check.passed { "ok" } else { "FAILED" }.to_owned(),
            check.detail.clone(),
        ]);
    }
    let mut drift = Table::new(&[
        "resubmit pass",
        "inserted tasks",
        "build runs",
        "new releases",
    ]);
    for pass in &report.drift_passes {
        drift.push([
            format!("{} of {}", pass.pass, report.resubmit_passes),
            pass.inserted.to_string(),
            pass.tasks.to_string(),
            pass.releases_summary(),
        ]);
    }
    let drift = if report.drift_passes.is_empty() {
        format!("{} resubmit pass, no drift", report.resubmit_passes)
    } else {
        format!(
            "{} resubmit passes, the last one measured; drift passes:\n{}",
            report.resubmit_passes,
            drift.render()
        )
    };
    format!(
        "{} nodes ({}) on rustc {}\n\n{}\n\n{}\n\n{}\n\n{}",
        report.nodes,
        report
            .nodes_per_target
            .iter()
            .map(|(target, count)| format!("{target}: {count}"))
            .collect::<Vec<_>>()
            .join(", "),
        report.rustc_version,
        phases.render(),
        drift,
        layers.render(),
        checks.render()
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::report::{EventKind, KindCost, PhaseCost, PreheatCostReport};
    use super::{MeasuredReport, cpu};

    fn shard(
        rustc: &str,
        target: &str,
        nodes: u64,
        events: u64,
        rows_read: u64,
        rows_written: u64,
        cpu_ms: (f64, f64),
    ) -> MeasuredReport {
        let phase = PhaseCost {
            kinds: vec![KindCost {
                kind: EventKind::Dispatch,
                events,
                rows_read,
                rows_written,
            }],
            other_ops: Vec::new(),
            rows_read,
            rows_written,
            tasks: nodes,
            wall_ms: 1_000,
            active_ms: 100,
        };
        MeasuredReport {
            report: PreheatCostReport {
                rustc_version: rustc.to_owned(),
                nodes,
                nodes_per_target: BTreeMap::from([(target.to_owned(), nodes)]),
                wave: phase.clone(),
                resubmit: phase,
                resubmit_passes: 1,
                drift_passes: Vec::new(),
                layers: Vec::new(),
                lanes: Vec::new(),
                checks: Vec::new(),
            },
            cpu: cpu::test_cpu(cpu_ms.0, cpu_ms.1),
        }
    }

    #[test]
    fn merge_aggregates_disjoint_runner_family_shards() {
        let merged = MeasuredReport::merge(vec![
            shard(
                "1.99.0",
                "x86_64-unknown-linux-gnu",
                10,
                4,
                400,
                120,
                (50.0, 10.0),
            ),
            shard(
                "1.99.0",
                "aarch64-unknown-linux-gnu",
                12,
                5,
                500,
                150,
                (60.0, 12.0),
            ),
            shard("1.99.0", "aarch64-apple-darwin", 8, 3, 300, 90, (40.0, 8.0)),
            shard(
                "1.99.0",
                "x86_64-pc-windows-msvc",
                15,
                6,
                600,
                180,
                (75.0, 15.0),
            ),
        ])
        .expect("disjoint shards merge");

        assert_eq!(merged.report.rustc_version, "1.99.0");
        assert_eq!(merged.report.nodes, 45);
        assert_eq!(merged.report.nodes_per_target.len(), 4);
        assert_eq!(merged.report.wave.tasks, 45);
        assert_eq!(merged.report.wave.rows_read, 1_800);
        assert_eq!(merged.report.wave.rows_written, 540);
        assert_eq!(
            merged
                .report
                .wave
                .kinds
                .iter()
                .map(|k| k.events)
                .sum::<u64>(),
            18
        );
        assert!((merged.cpu.wave.total_ms() - 225.0).abs() < 1e-9);
        assert!((merged.cpu.resubmit.total_ms() - 45.0).abs() < 1e-9);
    }

    #[test]
    fn merge_rejects_empty_mismatched_rustc_and_duplicate_targets() {
        assert!(MeasuredReport::merge(Vec::new()).is_err());

        let rustc_mismatch = MeasuredReport::merge(vec![
            shard(
                "1.99.0",
                "x86_64-unknown-linux-gnu",
                10,
                4,
                400,
                120,
                (50.0, 10.0),
            ),
            shard(
                "1.100.0",
                "aarch64-apple-darwin",
                8,
                3,
                300,
                90,
                (40.0, 8.0),
            ),
        ]);
        assert!(rustc_mismatch.is_err());

        let overlap = MeasuredReport::merge(vec![
            shard(
                "1.99.0",
                "x86_64-unknown-linux-gnu",
                10,
                4,
                400,
                120,
                (50.0, 10.0),
            ),
            shard(
                "1.99.0",
                "x86_64-unknown-linux-gnu",
                5,
                2,
                200,
                60,
                (25.0, 5.0),
            ),
        ]);
        assert!(overlap.is_err());
    }

    #[tokio::test]
    async fn production_lanes_accepts_sharded_projects_directories() {
        let root = tempfile::tempdir().expect("tempdir");
        let binaries_plan = serde_json::to_string(&crate::render::Planned {
            dry_run: true,
            plan: crate::preheat::BinariesPlan {
                trees: Vec::new(),
                per_binary: Vec::new(),
                skipped: Vec::new(),
            },
            result: Option::<crate::projects::SubmitOutcome>::None,
        })
        .expect("serialize binaries plan");
        let projects_plan = serde_json::to_string(&crate::render::Planned {
            dry_run: true,
            plan: crate::projects::ProjectsPlan {
                file: "projects-shard.toml".to_owned(),
                trees: Vec::new(),
                per_repo: Vec::new(),
                out_of_scope: Vec::new(),
                skipped: Vec::new(),
                submit_failed: Vec::new(),
            },
            result: Option::<crate::projects::SubmitOutcome>::None,
        })
        .expect("serialize projects plan");
        for (dir_name, body) in [
            ("01-top-binaries", binaries_plan.as_str()),
            ("02-projects-1", projects_plan.as_str()),
            ("03-projects-2", projects_plan.as_str()),
        ] {
            let lane_dir = root.path().join(dir_name);
            tokio::fs::create_dir_all(&lane_dir).await.expect("mkdir");
            tokio::fs::write(lane_dir.join("exit"), "0\n")
                .await
                .expect("write exit");
            tokio::fs::write(lane_dir.join("plan.json"), body)
                .await
                .expect("write plan");
        }
        let lanes = super::production_lanes(root.path())
            .await
            .expect("parse sharded production lanes");
        let names: Vec<&str> = lanes.iter().map(|lane| lane.lane.as_str()).collect();
        assert_eq!(names, vec!["top-binaries", "projects-1", "projects-2"]);
    }
}
