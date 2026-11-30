//! The preheat share of the monthly projection (stow#775).
//!
//! A stable rustc release invalidates the whole public cache, so each
//! one brings a full preheat wave, and `preheat-cron.yml` resubmits the
//! whole list every day. The Preheat cost job measures both on a
//! reduced wave; the Production wave job resolves the production lanes
//! plan-only for the production node count. This module scales one to
//! the other:
//!
//! ```text
//! monthly = releases/month × (wave cost per node × production nodes + wave trigger)
//!         + days/month    × (((1 - churn) × resubmit + churn × wave) × production nodes + daily trigger)
//! ```
//!
//! Each daily resubmit also inserts a `churn` fraction of nodes that are new
//! since the previous day (crates.io releases and lane list turnover,
//! stow#1401); those new nodes build and pay the measured wave cost per node,
//! while the remaining `1 - churn` fraction pays the unchanged resubmit cost.
//!
//! The per-node costs are the report's measured phase totals over the
//! reduced wave's node count. That scaling is valid because the same
//! report proves per-event cost does not grow across layers.
//!
//! A run's completion is paid once per task — one task is one
//! `build-crate.yml` run — so the measured per-node cost already
//! carries the completion its node pays.
//!
//! Scheduler calls and rows are measured. Worker requests follow the
//! production delivery contract, including workflows the local mock
//! does not deliver. Trigger costs are fixed per wave, not per node.
//! Covered phase CPU includes scheduler and observer CPU. Missing build
//! and index lifecycle deliveries use their separately measured lanes.
//! Fixed trigger CPU uses its own entrypoint lanes. DO duration is not
//! measured here; the projection reports its monthly billing ceiling.

use crate::preheat_cost::MeasuredReport;
use crate::preheat_cost::report::{EventKind, PhaseCost, ProductionWave};
use stow_types::forwards::{
    BUILD_RUN_JOBS, INDEX_PUBLISH_RUN_JOBS, JobForwards, PREHEAT_RUN_JOBS, RunForwards,
};
use stow_types::launch_model::LaunchModel;

use super::cpu::WorkerCpuReport;

/// Own-repo `workflow_job` Worker deliveries per workflow run (0 DO forwards).
const BUILD_JOB_DELIVERIES: f64 = (BUILD_RUN_JOBS * JobForwards::DELIVERIES) as f64;
const INDEX_JOB_DELIVERIES: f64 = (INDEX_PUBLISH_RUN_JOBS * JobForwards::DELIVERIES) as f64;
const PREHEAT_JOB_DELIVERIES: f64 = (PREHEAT_RUN_JOBS * JobForwards::DELIVERIES) as f64;

/// Measured CPU and its route budget for a group of fixed events.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct CpuCost {
    pub measured_ms: f64,
    pub budget_ms: f64,
}

#[expect(
    clippy::cast_precision_loss,
    reason = "phase event counts fit f64 exactly"
)]
fn lifecycle_cpu(phase: &PhaseCost, cpu: &WorkerCpuReport) -> Result<CpuCost, String> {
    let mut result = CpuCost {
        measured_ms: 0.0,
        budget_ms: 0.0,
    };
    for cost in &phase.kinds {
        let lanes: &[(&str, f64)] = match cost.kind {
            // Un-forwarded `workflow_run` `requested` plus own-repo `workflow_job`
            // deliveries absent from the local mock run.
            EventKind::Completion => &[("build-requested", 1.0 + BUILD_JOB_DELIVERIES)],
            EventKind::SliceReport => &[
                ("index-requested", 1.0 + INDEX_JOB_DELIVERIES),
                ("index-in-progress", 1.0),
                ("index-completed", 1.0),
            ],
            EventKind::Submit | EventKind::Dispatch | EventKind::ExternalRunUpdate => &[],
        };
        for &(lane, count) in lanes {
            let events = cost.events as f64 * count;
            result.measured_ms = events.mul_add(cpu.lane_cpu_ms(lane)?, result.measured_ms);
            result.budget_ms = events.mul_add(cpu.lane_budget_ms(lane)?, result.budget_ms);
        }
    }
    Ok(result)
}

fn trigger_cpu(
    cpu: &WorkerCpuReport,
    trigger: &str,
    workflows: &[&[(&str, f64)]],
) -> Result<CpuCost, String> {
    let mut cost = CpuCost {
        measured_ms: cpu.lane_cpu_ms(trigger)?,
        budget_ms: cpu.lane_budget_ms(trigger)?,
    };
    for lanes in workflows {
        for &(lane, count) in *lanes {
            cost.measured_ms = count.mul_add(cpu.lane_cpu_ms(lane)?, cost.measured_ms);
            cost.budget_ms = count.mul_add(cpu.lane_budget_ms(lane)?, cost.budget_ms);
        }
    }
    Ok(cost)
}

/// A phase's measured cost per node of the wave that measured it.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct PerNode {
    /// Worker requests, including each build and index run's deliveries.
    pub worker_requests: f64,
    /// Covered isolate CPU, including scheduler and observer work.
    pub worker_cpu_ms: f64,
    /// Captured phase CPU plus missing lifecycle CPU at lane budgets.
    pub worker_cpu_ms_at_lifecycle_budget: f64,
    /// Durable Object calls the phase was billed.
    pub requests: f64,
    /// Durable Object `rowsRead`.
    pub rows_read: f64,
    /// Durable Object `rowsWritten`.
    pub rows_written: f64,
}

impl PerNode {
    /// `phase`'s totals over the `nodes` the wave submitted.
    #[expect(
        clippy::cast_precision_loss,
        reason = "measured counters fit f64 exactly past any wave"
    )]
    fn of(
        phase: &PhaseCost,
        nodes: u64,
        cpu_ms: f64,
        cpu: &WorkerCpuReport,
    ) -> Result<Self, String> {
        if !phase.other_ops.is_empty() {
            return Err(format!(
                "preheat Worker request count has unsupported operations: {:?}",
                phase.other_ops
            ));
        }
        let deliveries = f64::from(RunForwards::DELIVERIES);
        let worker_requests: f64 = phase
            .kinds
            .iter()
            .map(|cost| {
                let requests = match cost.kind {
                    EventKind::Submit => 1.0,
                    EventKind::Completion => deliveries + BUILD_JOB_DELIVERIES,
                    EventKind::SliceReport => 1.0 + deliveries + INDEX_JOB_DELIVERIES,
                    // Alarms invoke the object directly. An external
                    // in_progress delivery is already in its completed
                    // build run's lifecycle, not another lifecycle.
                    EventKind::Dispatch | EventKind::ExternalRunUpdate => 0.0,
                };
                cost.events as f64 * requests
            })
            .sum();
        let nodes = nodes as f64;
        let lifecycle = lifecycle_cpu(phase, cpu)?;
        Ok(Self {
            worker_requests: worker_requests / nodes,
            worker_cpu_ms: (cpu_ms + lifecycle.measured_ms) / nodes,
            worker_cpu_ms_at_lifecycle_budget: (cpu_ms + lifecycle.budget_ms) / nodes,
            requests: phase.requests() as f64 / nodes,
            rows_read: phase.rows_read as f64 / nodes,
            rows_written: phase.rows_written as f64 / nodes,
        })
    }
}

/// What preheat adds to a month.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct PreheatMonthly {
    /// Scheduler dispatch call made by the new-release webhook.
    pub wave_trigger_do_requests: f64,
    /// Scheduler dispatch call made by the daily scheduled tick.
    pub resubmit_trigger_do_requests: f64,
    /// New-release webhook plus the preheat-admin run's deliveries.
    pub wave_trigger_worker_requests: f64,
    /// Scheduled tick plus preheat-cron and preheat-admin deliveries.
    pub resubmit_trigger_worker_requests: f64,
    /// Measured fixed release entrypoint and workflow CPU, before node scaling.
    pub wave_trigger_cpu: CpuCost,
    /// Measured daily tick and two workflow lifecycles, before node scaling.
    pub resubmit_trigger_cpu: CpuCost,
    /// Nodes the reduced wave submitted — the denominator of the
    /// per-node costs.
    pub measured_nodes: u64,
    /// Distinct nodes the production lanes plan.
    pub production_nodes: u64,
    /// Stable rustc releases per month, from the launch model's cadence.
    pub releases_per_month: f64,
    /// Daily resubmits per month.
    pub resubmits_per_month: f64,
    /// Fraction of `production_nodes` newly inserted on an average daily
    /// resubmit between stable rustc releases (stow#1401).
    pub daily_churn_rate: f64,
    /// One wave's cost per node.
    pub wave: PerNode,
    /// One resubmit's cost per node.
    pub resubmit: PerNode,
    /// `build-crate.yml` runs the measured wave dispatched — one per
    /// task.
    pub wave_tasks: u64,
    /// `build-crate.yml` runs the measured resubmit dispatched.
    pub resubmit_tasks: u64,
}

impl PreheatMonthly {
    /// Scale the report's measured costs to the production wave and the
    /// model's cadence.
    ///
    /// # Errors
    /// The report measured no nodes, or the production lanes planned none
    /// — either leaves nothing to scale — or a phase contains an
    /// operation without a production Worker-request mapping.
    pub fn new(
        model: &LaunchModel,
        measured: &MeasuredReport,
        production: &ProductionWave,
        cpu: &WorkerCpuReport,
    ) -> Result<Self, String> {
        let report = &measured.report;
        if report.nodes == 0 {
            return Err(
                "preheat cost report measured 0 nodes — no per-node cost to scale".to_owned(),
            );
        }
        if production.nodes == 0 {
            return Err("production wave planned 0 nodes".to_owned());
        }
        let daily_churn_rate = model.cadence.daily_preheat_churn_rate;
        if !daily_churn_rate.is_finite() || !(0.0..=1.0).contains(&daily_churn_rate) {
            return Err(format!(
                "daily_preheat_churn_rate must be within 0.0..=1.0, got {daily_churn_rate}"
            ));
        }
        let preheat_run_deliveries = f64::from(RunForwards::DELIVERIES) + PREHEAT_JOB_DELIVERIES;
        Ok(Self {
            wave_trigger_do_requests: 1.0,
            resubmit_trigger_do_requests: 1.0,
            wave_trigger_worker_requests: 1.0 + preheat_run_deliveries,
            resubmit_trigger_worker_requests: 2.0_f64.mul_add(preheat_run_deliveries, 1.0),
            wave_trigger_cpu: trigger_cpu(
                cpu,
                "preheat-release",
                &[&[
                    ("preheat-requested", 1.0 + PREHEAT_JOB_DELIVERIES),
                    ("preheat-in-progress", 1.0),
                    ("preheat-completed", 1.0),
                ]],
            )?,
            resubmit_trigger_cpu: trigger_cpu(
                cpu,
                "preheat-scheduled",
                &[
                    &[
                        ("preheat-requested", 1.0 + PREHEAT_JOB_DELIVERIES),
                        ("preheat-in-progress", 1.0),
                        ("preheat-completed", 1.0),
                    ],
                    &[
                        ("preheat-cron-requested", 1.0 + PREHEAT_JOB_DELIVERIES),
                        ("preheat-cron-in-progress", 1.0),
                        ("preheat-cron-completed", 1.0),
                    ],
                ],
            )?,
            measured_nodes: report.nodes,
            production_nodes: production.nodes,
            releases_per_month: model.monthly_stable_releases(),
            resubmits_per_month: model.monthly_resubmits(),
            daily_churn_rate,
            wave: PerNode::of(
                &report.wave,
                report.nodes,
                measured.cpu.wave.total_ms(),
                cpu,
            )?,
            resubmit: PerNode::of(
                &report.resubmit,
                report.nodes,
                measured.cpu.resubmit.total_ms(),
                cpu,
            )?,
            wave_tasks: report.wave.tasks,
            resubmit_tasks: report.resubmit.tasks,
        })
    }

    /// The month's preheat usage of one product dimension, or `None`
    /// when the report does not measure it.
    #[expect(
        clippy::cast_precision_loss,
        reason = "node counts fit f64 exactly past any wave"
    )]
    pub fn monthly(&self, product: &str, dimension: &str) -> Option<f64> {
        let (pick, wave_fixed, resubmit_fixed): (fn(&PerNode) -> f64, f64, f64) =
            match (product, dimension) {
                ("workers", "requests") => (
                    |cost| cost.worker_requests,
                    self.wave_trigger_worker_requests,
                    self.resubmit_trigger_worker_requests,
                ),
                ("workers", "cpu_ms") => (
                    |cost| cost.worker_cpu_ms,
                    self.wave_trigger_cpu.measured_ms,
                    self.resubmit_trigger_cpu.measured_ms,
                ),
                ("workers", "cpu_ms_at_lifecycle_budget") => (
                    |cost| cost.worker_cpu_ms_at_lifecycle_budget,
                    self.wave_trigger_cpu.budget_ms,
                    self.resubmit_trigger_cpu.budget_ms,
                ),
                ("durable_objects", "requests") => (
                    |cost| cost.requests,
                    self.wave_trigger_do_requests,
                    self.resubmit_trigger_do_requests,
                ),
                ("durable_objects", "rows_read") => (|cost| cost.rows_read, 0.0, 0.0),
                ("durable_objects", "rows_written") => (|cost| cost.rows_written, 0.0, 0.0),
                _ => return None,
            };
        let nodes = self.production_nodes as f64;
        let wave_equiv_nodes = self
            .resubmits_per_month
            .mul_add(self.daily_churn_rate, self.releases_per_month)
            * nodes;
        let unchanged_resubmit_nodes =
            self.resubmits_per_month * (1.0 - self.daily_churn_rate) * nodes;
        let fixed = self
            .releases_per_month
            .mul_add(wave_fixed, self.resubmits_per_month * resubmit_fixed);
        Some(wave_equiv_nodes.mul_add(
            pick(&self.wave),
            unchanged_resubmit_nodes.mul_add(pick(&self.resubmit), fixed),
        ))
    }
}

/// A production wave of `nodes` distinct nodes.
#[cfg(test)]
pub(super) const fn test_production(nodes: u64) -> ProductionWave {
    ProductionWave {
        nodes,
        nodes_per_target: std::collections::BTreeMap::new(),
        lanes: Vec::new(),
    }
}

/// A report of `nodes` measured nodes whose wave and resubmit each cost
/// 100 calls, 1000 rows read and 500 rows written per phase, over 100
/// `build-crate.yml` runs — one per task.
#[cfg(test)]
pub(super) fn test_report(nodes: u64) -> MeasuredReport {
    use std::collections::BTreeMap;

    use crate::preheat_cost::report::{EventKind, KindCost, PreheatCostReport};

    let phase = PhaseCost {
        active_ms: 0,
        kinds: vec![KindCost {
            kind: EventKind::Completion,
            events: 100,
            rows_read: 1_000,
            rows_written: 500,
        }],
        other_ops: Vec::new(),
        rows_read: 1_000,
        rows_written: 500,
        tasks: 100,
        wall_ms: 0,
    };
    MeasuredReport {
        report: PreheatCostReport {
            rustc_version: "1.99.1".to_owned(),
            nodes,
            nodes_per_target: BTreeMap::new(),
            wave: phase.clone(),
            resubmit: phase,
            resubmit_passes: 1,
            drift_passes: Vec::new(),
            layers: Vec::new(),
            lanes: Vec::new(),
            checks: Vec::new(),
        },
        cpu: crate::preheat_cost::cpu::test_cpu(100.0, 20.0),
    }
}

#[cfg(test)]
mod tests {
    use super::{PreheatMonthly, test_production, test_report};
    use crate::traffic_cost::test_support::{fixture_cpu, model};

    fn monthly(nodes: u64, production: u64) -> PreheatMonthly {
        PreheatMonthly::new(
            &model(),
            &test_report(nodes),
            &test_production(production),
            &fixture_cpu(|_| 0.0),
        )
        .expect("scale")
    }

    #[test]
    fn missing_lifecycle_cpu_prices_only_deliveries_absent_from_the_phase() {
        use crate::preheat_cost::report::{EventKind, KindCost};

        let mut report = test_report(10);
        report.report.wave.kinds = [
            (EventKind::Completion, 10),
            (EventKind::SliceReport, 3),
            (EventKind::Submit, 7),
            (EventKind::ExternalRunUpdate, 4),
            (EventKind::Dispatch, 5),
        ]
        .into_iter()
        .map(|(kind, events)| KindCost {
            kind,
            events,
            rows_read: 0,
            rows_written: 0,
        })
        .collect();
        let mut cpu = crate::traffic_cost::test_support::fixture_cpu(|_| 0.0);
        for row in &mut cpu.rows {
            row.cpu_ms = match row.lane.as_str() {
                "build-requested" => 2.0,
                "index-requested" => 3.0,
                "index-in-progress" => 5.0,
                "index-completed" => 7.0,
                _ => 1_000.0,
            };
            row.budget_ms = row.cpu_ms * 2.0;
        }
        let extra = super::lifecycle_cpu(&report.report.wave, &cpu).expect("lifecycle cost");
        assert_eq!(extra.measured_ms, 239.0);
        assert_eq!(extra.budget_ms, 478.0);
        let preheat = PreheatMonthly::new(&model(), &report, &test_production(1_000), &cpu)
            .expect("priced phases");
        assert_eq!(preheat.wave.worker_cpu_ms, 33.9);
        assert_eq!(preheat.resubmit.worker_cpu_ms, 142.0);
        let churn = preheat.daily_churn_rate;
        let wave_mult = preheat
            .resubmits_per_month
            .mul_add(churn, preheat.releases_per_month);
        let resubmit_mult = preheat.resubmits_per_month * (1.0 - churn);
        let expected = wave_mult.mul_add(
            33_900.0,
            resubmit_mult.mul_add(
                142_000.0,
                preheat.releases_per_month.mul_add(
                    preheat.wave_trigger_cpu.measured_ms,
                    preheat.resubmits_per_month * preheat.resubmit_trigger_cpu.measured_ms,
                ),
            ),
        );
        assert!((preheat.monthly("workers", "cpu_ms").expect("CPU") - expected).abs() < 1e-6);
        let expected_budget = wave_mult.mul_add(
            57_800.0,
            resubmit_mult.mul_add(
                282_000.0,
                preheat.releases_per_month.mul_add(
                    preheat.wave_trigger_cpu.budget_ms,
                    preheat.resubmits_per_month * preheat.resubmit_trigger_cpu.budget_ms,
                ),
            ),
        );
        assert!(
            (preheat
                .monthly("workers", "cpu_ms_at_lifecycle_budget")
                .expect("budget")
                - expected_budget)
                .abs()
                < 1e-6
        );
        cpu.rows.retain(|row| row.lane != "index-completed");
        assert!(
            super::lifecycle_cpu(&report.report.wave, &cpu)
                .expect_err("missing price")
                .contains("index-completed")
        );
        assert!(
            PreheatMonthly::new(&model(), &report, &test_production(1_000), &cpu)
                .expect_err("projection needs all lifecycle prices")
                .contains("index-completed")
        );
    }

    /// Per-node cost is the phase total over the measured wave's nodes.
    #[test]
    fn per_node_cost_is_the_phase_total_over_the_measured_nodes() {
        let preheat = monthly(50, 50);
        assert!((preheat.wave.requests - 2.0).abs() < 1e-12);
        assert!((preheat.wave.rows_read - 20.0).abs() < 1e-12);
        assert!((preheat.resubmit.rows_written - 10.0).abs() < 1e-12);
        assert_eq!(preheat.wave_tasks, 100);
        assert_eq!(preheat.resubmit_tasks, 100);
        assert_eq!(preheat.wave.worker_cpu_ms, 2.0);
        assert_eq!(preheat.resubmit.worker_cpu_ms, 0.4);
    }

    #[test]
    fn covered_cpu_scales_wave_and_resubmit_with_their_own_cadence() {
        let preheat = monthly(50, 5_000);
        let wave_mult = preheat
            .resubmits_per_month
            .mul_add(preheat.daily_churn_rate, preheat.releases_per_month);
        let resubmit_mult = preheat.resubmits_per_month * (1.0 - preheat.daily_churn_rate);
        let expected = wave_mult.mul_add(10_000.0, resubmit_mult * 2_000.0);
        let actual = preheat.monthly("workers", "cpu_ms").expect("covered CPU");
        assert!((actual - expected).abs() < 1e-6, "{actual}");
        assert_eq!(preheat.wave_trigger_cpu.measured_ms, 0.0);
        assert_eq!(preheat.resubmit_trigger_cpu.measured_ms, 0.0);
    }

    #[test]
    fn fixed_trigger_cpu_uses_cadence_without_node_scaling() {
        let mut cpu = fixture_cpu(|_| 0.0);
        for row in &mut cpu.rows {
            row.cpu_ms = match row.lane.as_str() {
                "preheat-release" => 2.0,
                "preheat-scheduled" => 3.0,
                "preheat-requested" | "preheat-in-progress" | "preheat-completed" => 5.0,
                "preheat-cron-requested"
                | "preheat-cron-in-progress"
                | "preheat-cron-completed" => 7.0,
                _ => 0.0,
            };
            row.budget_ms = row.cpu_ms * 2.0;
        }
        for nodes in [10, 10_000] {
            let preheat =
                PreheatMonthly::new(&model(), &test_report(10), &test_production(nodes), &cpu)
                    .expect("fixed trigger prices");
            assert_eq!(preheat.wave_trigger_cpu.measured_ms, 32.0);
            assert_eq!(preheat.resubmit_trigger_cpu.measured_ms, 75.0);
            let n = f64::from(u32::try_from(nodes).expect("test node count"));
            let wave_mult = preheat
                .resubmits_per_month
                .mul_add(preheat.daily_churn_rate, preheat.releases_per_month);
            let resubmit_mult = preheat.resubmits_per_month * (1.0 - preheat.daily_churn_rate);
            let phase = wave_mult.mul_add(
                preheat.wave.worker_cpu_ms * n,
                resubmit_mult * preheat.resubmit.worker_cpu_ms * n,
            );
            let fixed = preheat
                .releases_per_month
                .mul_add(32.0, preheat.resubmits_per_month * 75.0);
            let actual = preheat.monthly("workers", "cpu_ms").expect("CPU");
            assert!((actual - phase - fixed).abs() < 1e-6);
        }
        let mut incomplete = cpu;
        incomplete
            .rows
            .retain(|row| row.lane != "preheat-cron-completed");
        assert!(
            PreheatMonthly::new(
                &model(),
                &test_report(10),
                &test_production(10),
                &incomplete
            )
            .expect_err("fixed lanes are required")
            .contains("preheat-cron-completed")
        );
    }

    #[test]
    fn a_cost_report_without_cpu_cannot_be_read_as_measured() {
        let mut value = serde_json::to_value(test_report(50)).expect("report JSON");
        value.as_object_mut().expect("object").remove("cpu");
        let error = serde_json::from_value::<crate::preheat_cost::MeasuredReport>(value)
            .expect_err("CPU is mandatory");
        assert!(error.to_string().contains("cpu"), "{error}");
    }

    /// The monthly usage is releases × wave + days × resubmit, each at
    /// per-node cost × production nodes.
    #[test]
    fn the_month_is_waves_per_release_plus_a_resubmit_per_day() {
        let model = model();
        let preheat = monthly(50, 5_000);
        let rows_read = preheat
            .monthly("durable_objects", "rows_read")
            .expect("measured");
        // 20 rows read per node in each phase, 5000 production nodes.
        let wave = model.monthly_stable_releases() * 20.0 * 5_000.0;
        let resubmits = f64::from(model.scale.days_per_month) * 20.0 * 5_000.0;
        assert!((rows_read - (wave + resubmits)).abs() < 1e-6, "{rows_read}");
        // 10 rows written per node, 2 calls per node.
        let rows_written = preheat
            .monthly("durable_objects", "rows_written")
            .expect("measured");
        let expected = (model.monthly_stable_releases() + 30.0) * 10.0 * 5_000.0;
        assert!((rows_written - expected).abs() < 1e-6, "{rows_written}");
        let requests = preheat
            .monthly("durable_objects", "requests")
            .expect("measured");
        let expected = (model.monthly_stable_releases() + 30.0) * 10_001.0;
        assert!((requests - expected).abs() < 1e-6, "{requests}");
    }

    /// Scaling by production nodes is linear: ten times the nodes at
    /// the same measured per-node cost is ten times the month.
    #[test]
    fn production_scale_is_linear_in_nodes() {
        let small = monthly(50, 1_000).monthly("durable_objects", "rows_written");
        let large = monthly(50, 10_000).monthly("durable_objects", "rows_written");
        assert!((large.unwrap() / small.unwrap() - 10.0).abs() < 1e-9);
    }

    #[test]
    fn worker_requests_follow_production_lifecycles() {
        use crate::preheat_cost::report::{EventKind, KindCost};

        let mut report = test_report(10);
        report.report.wave.kinds = [
            (EventKind::Submit, 2),
            (EventKind::Dispatch, 500),
            (EventKind::Completion, 10),
            (EventKind::SliceReport, 3),
            (EventKind::ExternalRunUpdate, 4),
        ]
        .into_iter()
        .map(|(kind, events)| KindCost {
            kind,
            events,
            rows_read: 0,
            rows_written: 0,
        })
        .collect();
        report.report.resubmit.kinds.clear();
        let preheat = PreheatMonthly::new(
            &model(),
            &report,
            &test_production(1_000),
            &fixture_cpu(|_| 0.0),
        )
        .expect("scale");
        // Two submits, ten complete build lifecycles (workflow_run + own-repo
        // workflow_job), three report + index-run lifecycles (workflow_run +
        // own-repo workflow_job). Neither alarms nor in_progress adds another
        // Worker lifecycle.
        assert!((preheat.wave.worker_requests - 12.2).abs() < 1e-12);
        assert_eq!(preheat.resubmit.worker_requests, 0.0);
        let wave_mult = preheat
            .resubmits_per_month
            .mul_add(preheat.daily_churn_rate, preheat.releases_per_month);
        let expected = wave_mult.mul_add(
            12_200.0,
            preheat
                .releases_per_month
                .mul_add(7.0, preheat.resubmits_per_month * 13.0),
        );
        let requests = preheat.monthly("workers", "requests").expect("counted");
        assert!((requests - expected).abs() < 1e-6);
    }

    /// stow#1401: nodes new since the previous day's submission pay the wave's
    /// per-node cost rather than the zero-change resubmit cost.
    #[test]
    fn inter_wave_churn_prices_new_daily_nodes_at_wave_cost() {
        use crate::preheat_cost::report::{EventKind, KindCost};

        let mut report = test_report(100);
        report.report.wave.kinds = vec![KindCost {
            kind: EventKind::Completion,
            events: 100,
            rows_read: 500,
            rows_written: 200,
        }];
        report.report.wave.rows_read = 500;
        report.report.wave.rows_written = 200;
        // Zero-change resubmit builds nothing and sends a single submit batch.
        report.report.resubmit.kinds = vec![KindCost {
            kind: EventKind::Submit,
            events: 1,
            rows_read: 100,
            rows_written: 0,
        }];
        report.report.resubmit.rows_read = 100;
        report.report.resubmit.rows_written = 0;

        let mut base_model = model();
        base_model.cadence.daily_preheat_churn_rate = 0.0;
        let zero = PreheatMonthly::new(
            &base_model,
            &report,
            &test_production(10_000),
            &fixture_cpu(|_| 0.0),
        )
        .expect("zero churn");

        let mut churn_model = model();
        churn_model.cadence.daily_preheat_churn_rate = 0.031;
        let churn = PreheatMonthly::new(
            &churn_model,
            &report,
            &test_production(10_000),
            &fixture_cpu(|_| 0.0),
        )
        .expect("3.1% churn");

        // 30 daily resubmits × 3.1% × 10,000 nodes = 9,300 new nodes/month,
        // each moving from resubmit's 0.01 DO req/node to wave's 1.0 DO req/node.
        let delta_req = churn.monthly("durable_objects", "requests").unwrap()
            - zero.monthly("durable_objects", "requests").unwrap();
        let expected_delta = 30.0 * 0.031 * 10_000.0 * (1.0 - 0.01);
        assert!(
            (delta_req - expected_delta).abs() < 1e-6,
            "delta {delta_req} != {expected_delta}"
        );

        // At 100% daily churn, every daily resubmit's nodes pay full wave cost.
        let mut full_model = model();
        full_model.cadence.daily_preheat_churn_rate = 1.0;
        let full = PreheatMonthly::new(
            &full_model,
            &report,
            &test_production(10_000),
            &fixture_cpu(|_| 0.0),
        )
        .expect("full churn");
        let expected_full = (full.releases_per_month + full.resubmits_per_month) * 10_001.0;
        assert!(
            (full.monthly("durable_objects", "requests").unwrap() - expected_full).abs() < 1e-6
        );

        // Out-of-range churn rates fail fast.
        for bad in [-0.01, 1.01, f64::NAN] {
            let mut bad_model = model();
            bad_model.cadence.daily_preheat_churn_rate = bad;
            assert!(
                PreheatMonthly::new(
                    &bad_model,
                    &report,
                    &test_production(10_000),
                    &fixture_cpu(|_| 0.0),
                )
                .is_err(),
                "churn rate {bad} must fail"
            );
        }
    }

    #[test]
    fn trigger_requests_do_not_scale_with_nodes() {
        let mut report = test_report(10);
        report.report.wave.kinds.clear();
        report.report.resubmit.kinds.clear();
        let small = PreheatMonthly::new(
            &model(),
            &report,
            &test_production(10),
            &fixture_cpu(|_| 0.0),
        )
        .expect("small");
        let large = PreheatMonthly::new(
            &model(),
            &report,
            &test_production(10_000),
            &fixture_cpu(|_| 0.0),
        )
        .expect("large");
        assert_eq!(
            small.monthly("workers", "requests"),
            large.monthly("workers", "requests")
        );
        assert!(small.monthly("workers", "requests").unwrap() > 0.0);
        let scheduler_requests = small.monthly("durable_objects", "requests");
        assert_eq!(
            scheduler_requests,
            large.monthly("durable_objects", "requests")
        );
        assert_eq!(
            scheduler_requests,
            Some(small.releases_per_month + small.resubmits_per_month)
        );
    }

    #[test]
    fn unknown_phase_operations_refuse_projection() {
        let mut report = test_report(10);
        report
            .report
            .resubmit
            .other_ops
            .push(stow_types::api::SchedulerLedgerOp {
                op: "POST /unknown".to_owned(),
                events: 1,
                rows_read: 0,
                rows_written: 0,
            });
        let error = PreheatMonthly::new(
            &model(),
            &report,
            &test_production(10),
            &fixture_cpu(|_| 0.0),
        )
        .expect_err("unknown operation");
        assert!(error.contains("POST /unknown"), "{error}");
    }

    /// DO active duration has no preheat usage, never phase wall time.
    #[test]
    fn duration_has_no_preheat_usage() {
        let preheat = monthly(50, 50);
        assert_eq!(preheat.monthly("durable_objects", "duration_gb_s"), None);
    }

    #[test]
    fn nothing_to_scale_is_refused() {
        let unmeasured = PreheatMonthly::new(
            &model(),
            &test_report(0),
            &test_production(10),
            &fixture_cpu(|_| 0.0),
        )
        .expect_err("0 nodes");
        assert!(unmeasured.contains("0 nodes"), "{unmeasured}");
        let unplanned = PreheatMonthly::new(
            &model(),
            &test_report(10),
            &test_production(0),
            &fixture_cpu(|_| 0.0),
        )
        .expect_err("0 plan");
        assert!(unplanned.contains("0 nodes"), "{unplanned}");
    }
}
