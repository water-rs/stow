//! The preheat share of the monthly projection (stow#775, stow#1832).
//!
//! A stable rustc release invalidates the whole public cache, so each
//! one brings a full preheat wave, and `preheat-cron.yml` resubmits the
//! whole list every day. The Preheat cost job measures both on a
//! reduced wave; the Production wave job resolves the production lanes
//! plan-only for the production node count and graph memory shape. This
//! module scales one to the other:
//!
//! ```text
//! monthly = releases/month × (wave cost per node × production nodes + wave alarm passes + wave trigger)
//!         + days/month    × (((1 - churn) × resubmit + churn × wave) × production nodes + churn alarm passes + daily trigger)
//! ```
//!
//! Each daily resubmit also inserts a `churn` fraction of nodes that are new
//! since the previous day (crates.io releases and lane list turnover,
//! stow#1401); those new nodes build and pay the measured wave cost per node,
//! while the remaining `1 - churn` fraction pays the unchanged resubmit cost.
//!
//! Per-node `Submit` and `SliceReport` DO requests, SQL rows, and Worker CPU
//! scale linearly with `production_nodes` (valid because the report proves
//! per-event cost does not grow across layers). Wall-clock `Dispatch` (alarm)
//! invocations do NOT scale linearly from a small mock run: instead, one
//! wave's alarm count and active DO duration are derived from its modeled
//! drain time under production concurrency and dispatch-rate caps divided by
//! `DEFAULT_BATCH_SETTLE_INTERVAL_SECS` (30 s).

use stow_types::api::{DEFAULT_BATCH_SETTLE_INTERVAL_SECS, RunnerFamily, runner_family};
use stow_types::do_budgets::{DO_BILLED_GB, DO_IDLE_HIBERNATION_SECS, DO_OBJECTS};
use stow_types::launch_model::LaunchModel;

use crate::preheat_cost::MeasuredReport;
use crate::preheat_cost::report::{PhaseCost, ProductionWave};

use super::cpu::WorkerCpuReport;

/// Production total concurrent `build-crate.yml` jobs across all runner
/// families (`docs/DEPLOYMENT.md`: `water-rs` Enterprise allocation).
pub const PRODUCTION_MAX_CONCURRENT_JOBS: f64 = 500.0;

/// Production concurrent `macos-*` jobs within [`PRODUCTION_MAX_CONCURRENT_JOBS`]
/// (`docs/DEPLOYMENT.md`: `dispatch-cap set --jobs 500 --macos 60`).
pub const PRODUCTION_MAX_CONCURRENT_MACOS_JOBS: f64 = 60.0;

/// Production `workflow_dispatch` rate ceiling in dispatches per minute
/// (`docs/DEPLOYMENT.md`: `dispatch-rate set --per-minute 150`).
pub const PRODUCTION_DISPATCH_RATE_PER_MINUTE: f64 = 150.0;

/// Modeled mean `build-crate.yml` run duration in seconds on GitHub-hosted
/// runners (runner boot + toolchain/cache restore + compile + sign + push).
pub const MEAN_BUILD_DURATION_SECS: f64 = 90.0;

/// Modeled active drain duration of one full [`ProductionWave`] in seconds,
/// bounded by the tightest of:
/// - the `150/min` (`2.5/s`) `workflow_dispatch` rate ceiling,
/// - the `500`-job total concurrency pool at [`MEAN_BUILD_DURATION_SECS`],
/// - the `60`-job macOS pool for Apple targets in `nodes_per_target`.
#[expect(
    clippy::cast_precision_loss,
    reason = "node counts fit f64 exactly past any wave"
)]
#[must_use]
pub fn wave_drain_secs(production: &ProductionWave) -> f64 {
    if production.nodes == 0 {
        return 0.0;
    }
    let total_nodes = production.nodes as f64;
    let macos_nodes: u64 = production
        .nodes_per_target
        .iter()
        .filter(|(target, _)| runner_family(target.as_str()) == Some(RunnerFamily::MacOs))
        .map(|(_, &count)| count)
        .sum();
    let dispatch_rate_secs = total_nodes / (PRODUCTION_DISPATCH_RATE_PER_MINUTE / 60.0);
    let total_pool_secs = total_nodes * MEAN_BUILD_DURATION_SECS / PRODUCTION_MAX_CONCURRENT_JOBS;
    let macos_pool_secs =
        (macos_nodes as f64) * MEAN_BUILD_DURATION_SECS / PRODUCTION_MAX_CONCURRENT_MACOS_JOBS;
    dispatch_rate_secs.max(total_pool_secs).max(macos_pool_secs)
}

/// Measured CPU and its route budget for a group of fixed events.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct CpuCost {
    pub measured_ms: f64,
    pub budget_ms: f64,
}

fn trigger_cpu(cpu: &WorkerCpuReport, trigger: &str) -> Result<CpuCost, String> {
    Ok(CpuCost {
        measured_ms: cpu.lane_cpu_ms(trigger)?,
        budget_ms: cpu.lane_budget_ms(trigger)?,
    })
}

/// A phase's measured cost per node of the wave that measured it.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct PerNode {
    /// Worker requests (`Submit` + `SliceReport`), per node.
    pub worker_requests: f64,
    /// Covered isolate CPU, including scheduler and observer work.
    pub worker_cpu_ms: f64,
    /// Captured phase CPU plus missing lifecycle CPU at lane budgets.
    pub worker_cpu_ms_at_lifecycle_budget: f64,
    /// Node-scaled Durable Object calls (`Submit` + `SliceReport`), excluding
    /// wall-clock `Dispatch` (alarm) ticks which are derived from wave drain
    /// duration divided by `DEFAULT_BATCH_SETTLE_INTERVAL_SECS`.
    pub requests: f64,
    /// Durable Object `rowsRead` (all counted operations, including claim and
    /// completion rows inside alarm passes).
    pub rows_read: f64,
    /// Durable Object `rowsWritten` (all counted operations).
    pub rows_written: f64,
}

impl PerNode {
    /// `phase`'s totals over the `nodes` the wave submitted.
    #[expect(
        clippy::cast_precision_loss,
        reason = "measured counters fit f64 exactly past any wave"
    )]
    fn of(phase: &PhaseCost, nodes: u64, cpu_ms: f64) -> Result<Self, String> {
        if !phase.other_ops.is_empty() {
            return Err(format!(
                "preheat Worker request count has unsupported operations: {:?}",
                phase.other_ops
            ));
        }
        let non_alarm_events = phase.non_alarm_requests() as f64;
        let nodes = nodes as f64;
        Ok(Self {
            worker_requests: non_alarm_events / nodes,
            worker_cpu_ms: cpu_ms / nodes,
            worker_cpu_ms_at_lifecycle_budget: cpu_ms / nodes,
            requests: non_alarm_events / nodes,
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
    /// Exact wasm32 resident-graph bytes of the full [`ProductionWave`].
    pub wave_resident_bytes: u64,
    /// Modeled active drain time of one full wave in seconds under production
    /// concurrency and dispatch-rate caps.
    pub single_wave_drain_secs: f64,
    /// Modeled alarm DO requests for one full wave
    /// (`single_wave_drain_secs / DEFAULT_BATCH_SETTLE_INTERVAL_SECS`).
    pub single_wave_alarm_requests: f64,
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
        let single_wave_drain_secs = wave_drain_secs(production);
        let single_wave_alarm_requests =
            single_wave_drain_secs / f64::from(DEFAULT_BATCH_SETTLE_INTERVAL_SECS);
        Ok(Self {
            wave_trigger_do_requests: 1.0,
            resubmit_trigger_do_requests: 1.0,
            wave_trigger_worker_requests: 1.0,
            resubmit_trigger_worker_requests: 1.0,
            wave_trigger_cpu: trigger_cpu(cpu, "preheat-release")?,
            resubmit_trigger_cpu: trigger_cpu(cpu, "preheat-scheduled")?,
            measured_nodes: report.nodes,
            production_nodes: production.nodes,
            wave_resident_bytes: production.resident_bytes(),
            single_wave_drain_secs,
            single_wave_alarm_requests,
            releases_per_month: model.monthly_stable_releases(),
            resubmits_per_month: model.monthly_resubmits(),
            daily_churn_rate,
            wave: PerNode::of(&report.wave, report.nodes, measured.cpu.wave.total_ms())?,
            resubmit: PerNode::of(
                &report.resubmit,
                report.nodes,
                measured.cpu.resubmit.total_ms(),
            )?,
            wave_tasks: report.wave.tasks,
            resubmit_tasks: report.resubmit.tasks,
        })
    }

    /// Wave-equivalent build drains per month: full stable-release waves plus
    /// the churn fraction of daily resubmits.
    #[must_use]
    pub const fn wave_equivalents_per_month(&self) -> f64 {
        self.resubmits_per_month
            .mul_add(self.daily_churn_rate, self.releases_per_month)
    }

    /// Modeled monthly Durable Object active seconds attributable to preheat
    /// waves, daily churn build drains, and unchanged daily resubmit passes.
    #[expect(
        clippy::cast_precision_loss,
        reason = "node counts fit f64 exactly past any wave"
    )]
    #[must_use]
    pub fn monthly_active_secs(&self) -> f64 {
        let wave_secs = self.wave_equivalents_per_month() * self.single_wave_drain_secs;
        let resubmit_calls = (self.production_nodes as f64)
            .mul_add(self.resubmit.requests, self.resubmit_trigger_do_requests);
        // Back-to-back resubmit POSTs (~0.5 s active per submit batch) plus one
        // Cloudflare idle hibernation tail after the pass finishes.
        let per_resubmit_secs = if resubmit_calls > 0.0 {
            resubmit_calls.mul_add(0.5, DO_IDLE_HIBERNATION_SECS)
        } else {
            0.0
        };
        let resubmit_secs =
            self.resubmits_per_month * (1.0 - self.daily_churn_rate) * per_resubmit_secs;
        wave_secs + resubmit_secs
    }

    /// Base SQL rows written during one full preheat wave (before incremental
    /// snapshot overhead).
    #[expect(
        clippy::cast_precision_loss,
        reason = "node counts fit f64 exactly past any wave"
    )]
    #[must_use]
    pub fn single_wave_rows_written(&self) -> f64 {
        self.production_nodes as f64 * self.wave.rows_written
    }

    /// Peak hourly contribution of one active preheat wave draining, for
    /// watchdog `cf.*.hourly` burst evaluation (300% of `allowance / 744h`).
    ///
    /// A wave shorter than one hour lands wholly within a single 1-hour
    /// watchdog window (`drain_hours.max(1.0)`), so the hourly sum never
    /// exceeds the single wave's total.
    #[expect(
        clippy::cast_precision_loss,
        reason = "node counts fit f64 exactly past any wave"
    )]
    #[must_use]
    pub fn wave_hourly(
        &self,
        product: &str,
        dimension: &str,
        wave_snapshot_rows_read: f64,
        wave_snapshot_rows_written: f64,
    ) -> Option<f64> {
        let nodes = self.production_nodes as f64;
        let drain_hours = (self.single_wave_drain_secs / 3600.0).max(1.0);
        match (product, dimension) {
            ("workers", "requests") => Some(
                nodes.mul_add(self.wave.worker_requests, self.wave_trigger_worker_requests)
                    / drain_hours,
            ),
            ("workers", "cpu_ms") => Some(
                nodes.mul_add(self.wave.worker_cpu_ms, self.wave_trigger_cpu.measured_ms)
                    / drain_hours,
            ),
            ("durable_objects", "requests") => Some(
                nodes.mul_add(
                    self.wave.requests,
                    self.single_wave_alarm_requests + self.wave_trigger_do_requests,
                ) / drain_hours,
            ),
            ("durable_objects", "rows_read") => {
                Some(nodes.mul_add(self.wave.rows_read, wave_snapshot_rows_read) / drain_hours)
            }
            ("durable_objects", "rows_written") => Some(
                nodes.mul_add(self.wave.rows_written, wave_snapshot_rows_written) / drain_hours,
            ),
            ("durable_objects", "duration_gb_s") => {
                Some(self.single_wave_drain_secs.min(3600.0) * DO_OBJECTS * DO_BILLED_GB)
            }
            _ => None,
        }
    }

    /// This preheat share scaled to a worst-case 2-release, 31-day billing month.
    #[cfg(test)]
    #[must_use]
    pub(super) const fn for_two_release_month(&self) -> Self {
        Self {
            releases_per_month: self.releases_per_month.max(2.0),
            resubmits_per_month: self.resubmits_per_month.max(31.0),
            ..*self
        }
    }

    /// The month's preheat usage of one product dimension, or `None`
    /// when the report does not measure it.
    #[expect(
        clippy::cast_precision_loss,
        reason = "node counts fit f64 exactly past any wave"
    )]
    pub fn monthly(&self, product: &str, dimension: &str) -> Option<f64> {
        if (product, dimension) == ("durable_objects", "duration_gb_s") {
            return Some(self.monthly_active_secs() * DO_OBJECTS * DO_BILLED_GB);
        }
        let (pick, wave_fixed, resubmit_fixed, wave_alarms): (fn(&PerNode) -> f64, f64, f64, f64) =
            match (product, dimension) {
                ("workers", "requests") => (
                    |cost| cost.worker_requests,
                    self.wave_trigger_worker_requests,
                    self.resubmit_trigger_worker_requests,
                    0.0,
                ),
                ("workers", "cpu_ms") => (
                    |cost| cost.worker_cpu_ms,
                    self.wave_trigger_cpu.measured_ms,
                    self.resubmit_trigger_cpu.measured_ms,
                    0.0,
                ),
                ("workers", "cpu_ms_at_lifecycle_budget") => (
                    |cost| cost.worker_cpu_ms_at_lifecycle_budget,
                    self.wave_trigger_cpu.budget_ms,
                    self.resubmit_trigger_cpu.budget_ms,
                    0.0,
                ),
                ("durable_objects", "requests") => (
                    |cost| cost.requests,
                    self.wave_trigger_do_requests,
                    self.resubmit_trigger_do_requests,
                    self.single_wave_alarm_requests,
                ),
                ("durable_objects", "rows_read") => (|cost| cost.rows_read, 0.0, 0.0, 0.0),
                ("durable_objects", "rows_written") => (|cost| cost.rows_written, 0.0, 0.0, 0.0),
                _ => return None,
            };
        let nodes = self.production_nodes as f64;
        let wave_equiv = self.wave_equivalents_per_month();
        let wave_equiv_nodes = wave_equiv * nodes;
        let unchanged_resubmit_nodes =
            self.resubmits_per_month * (1.0 - self.daily_churn_rate) * nodes;
        let fixed = wave_equiv.mul_add(
            wave_alarms,
            self.releases_per_month
                .mul_add(wave_fixed, self.resubmits_per_month * resubmit_fixed),
        );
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
        edges: 0,
        distinct_strings: 0,
        intern_text_bytes: 0,
        ready_nodes: 0,
        nodes_per_target: std::collections::BTreeMap::new(),
        lanes: Vec::new(),
    }
}

/// A report of `nodes` measured nodes whose wave and resubmit each cost
/// 100 submit calls, 1000 rows read and 500 rows written per phase, over 100
/// `build-crate.yml` runs — one per task.
#[cfg(test)]
pub(super) fn test_report(nodes: u64) -> MeasuredReport {
    use std::collections::BTreeMap;

    use crate::preheat_cost::report::{EventKind, KindCost, PreheatCostReport};

    let phase = PhaseCost {
        active_ms: 0,
        kinds: vec![KindCost {
            kind: EventKind::Submit,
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
    use std::collections::BTreeMap;

    use stow_types::api::DEFAULT_BATCH_SETTLE_INTERVAL_SECS;

    use super::{
        MEAN_BUILD_DURATION_SECS, PRODUCTION_DISPATCH_RATE_PER_MINUTE,
        PRODUCTION_MAX_CONCURRENT_MACOS_JOBS, PreheatMonthly, test_production, test_report,
        wave_drain_secs,
    };
    use crate::preheat_cost::report::{EventKind, KindCost, ProductionWave};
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
                _ => 0.0,
            };
            row.budget_ms = row.cpu_ms * 2.0;
        }
        for nodes in [10, 10_000] {
            let preheat =
                PreheatMonthly::new(&model(), &test_report(10), &test_production(nodes), &cpu)
                    .expect("fixed trigger prices");
            assert_eq!(preheat.wave_trigger_cpu.measured_ms, 2.0);
            assert_eq!(preheat.resubmit_trigger_cpu.measured_ms, 3.0);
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
                .mul_add(2.0, preheat.resubmits_per_month * 3.0);
            let actual = preheat.monthly("workers", "cpu_ms").expect("CPU");
            assert!((actual - phase - fixed).abs() < 1e-6);
        }
        let mut incomplete = cpu;
        incomplete
            .rows
            .retain(|row| row.lane != "preheat-scheduled");
        assert!(
            PreheatMonthly::new(
                &model(),
                &test_report(10),
                &test_production(10),
                &incomplete
            )
            .expect_err("fixed lanes are required")
            .contains("preheat-scheduled")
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
    /// per-node cost × production nodes, plus wave-drain alarm passes.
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
        // 10 rows written per node.
        let rows_written = preheat
            .monthly("durable_objects", "rows_written")
            .expect("measured");
        let expected = (model.monthly_stable_releases() + 30.0) * 10.0 * 5_000.0;
        assert!((rows_written - expected).abs() < 1e-6, "{rows_written}");
        // 2 submit calls per node + trigger + modeled wave-drain alarm passes.
        let requests = preheat
            .monthly("durable_objects", "requests")
            .expect("measured");
        let wave_equiv = preheat.wave_equivalents_per_month();
        let expected = wave_equiv.mul_add(
            preheat.single_wave_alarm_requests,
            (model.monthly_stable_releases() + 30.0) * 10_001.0,
        );
        assert!(
            (requests - expected).abs() < 1e-6,
            "{requests} != {expected}"
        );
    }

    /// Scaling by production nodes is linear for SQL rows: ten times the nodes
    /// at the same measured per-node cost is ten times the month.
    #[test]
    fn production_scale_is_linear_in_nodes() {
        let small = monthly(50, 1_000).monthly("durable_objects", "rows_written");
        let large = monthly(50, 10_000).monthly("durable_objects", "rows_written");
        assert!((large.unwrap() / small.unwrap() - 10.0).abs() < 1e-9);
    }

    /// Wall-clock `Dispatch` (alarm) counts from a small mock run must NOT scale
    /// linearly with `production_nodes / measured_nodes`; alarm DO requests come
    /// from modeled wave drain seconds / `DEFAULT_BATCH_SETTLE_INTERVAL_SECS`.
    #[test]
    fn dispatch_alarm_requests_derive_from_wave_drain_not_mock_ticks() {
        let mut low_ticks = test_report(100);
        low_ticks.report.wave.kinds = vec![
            KindCost {
                kind: EventKind::Submit,
                events: 2,
                rows_read: 100,
                rows_written: 50,
            },
            KindCost {
                kind: EventKind::Dispatch,
                events: 50,
                rows_read: 400,
                rows_written: 150,
            },
            KindCost {
                kind: EventKind::SliceReport,
                events: 3,
                rows_read: 50,
                rows_written: 10,
            },
        ];
        low_ticks.report.resubmit.kinds.clear();

        let mut high_ticks = test_report(100);
        high_ticks.report.wave.kinds = low_ticks.report.wave.kinds.clone();
        high_ticks.report.wave.kinds[1].events = 50_000;
        high_ticks.report.resubmit.kinds.clear();

        let production = ProductionWave {
            nodes: 544_000,
            edges: 2_257_600,
            distinct_strings: 30_000,
            intern_text_bytes: 600_000,
            ready_nodes: 116_416,
            nodes_per_target: BTreeMap::from([
                ("x86_64-unknown-linux-gnu".to_owned(), 200_000),
                ("aarch64-unknown-linux-gnu".to_owned(), 162_667),
                ("aarch64-apple-darwin".to_owned(), 181_333),
            ]),
            lanes: Vec::new(),
        };

        let a = PreheatMonthly::new(&model(), &low_ticks, &production, &fixture_cpu(|_| 0.0))
            .expect("low ticks");
        let b = PreheatMonthly::new(&model(), &high_ticks, &production, &fixture_cpu(|_| 0.0))
            .expect("high ticks");

        assert!(
            (a.monthly("durable_objects", "requests").unwrap()
                - b.monthly("durable_objects", "requests").unwrap())
            .abs()
                < 1e-9,
            "mock alarm tick count must not change projected DO requests"
        );
        // 181,333 macOS nodes × 90 s / 60 slots = 271,999.5 s (~75.56 h) -> ~9,066.65 alarm passes/wave.
        let expected_drain =
            181_333.0 * MEAN_BUILD_DURATION_SECS / PRODUCTION_MAX_CONCURRENT_MACOS_JOBS;
        assert!((a.single_wave_drain_secs - expected_drain).abs() < 1e-6);
        let expected_alarms = expected_drain / f64::from(DEFAULT_BATCH_SETTLE_INTERVAL_SECS);
        assert!((a.single_wave_alarm_requests - expected_alarms).abs() < 1e-6);
    }

    #[test]
    fn wave_drain_models_dispatch_rate_and_macos_pool_bottlenecks() {
        // Pure Linux wave: dispatch-rate cap (150/min = 2.5/s) binds before
        // 500-slot total pool (500 / 90 s = 5.56/s).
        let linux_only = ProductionWave {
            nodes: 100_000,
            nodes_per_target: BTreeMap::from([("x86_64-unknown-linux-gnu".to_owned(), 100_000)]),
            ..test_production(100_000)
        };
        let expected_rate = 100_000.0 / (PRODUCTION_DISPATCH_RATE_PER_MINUTE / 60.0);
        assert!((wave_drain_secs(&linux_only) - expected_rate).abs() < 1e-6);

        // macOS-heavy wave: 60-slot macOS pool (60 / 90 s = 0.667/s) binds.
        let macos_heavy = ProductionWave {
            nodes: 100_000,
            nodes_per_target: BTreeMap::from([("aarch64-apple-darwin".to_owned(), 50_000)]),
            ..test_production(100_000)
        };
        let expected_macos =
            50_000.0 * MEAN_BUILD_DURATION_SECS / PRODUCTION_MAX_CONCURRENT_MACOS_JOBS;
        assert!((wave_drain_secs(&macos_heavy) - expected_macos).abs() < 1e-6);
    }

    #[test]
    fn worker_requests_follow_production_lifecycles() {
        let mut report = test_report(10);
        report.report.wave.kinds = [
            (EventKind::Submit, 2),
            (EventKind::Dispatch, 500),
            (EventKind::SliceReport, 3),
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
        // Two submits and three slice reports over 10 nodes = 0.5/node.
        // Alarms invoke the DO directly with zero Worker webhook deliveries.
        assert!((preheat.wave.worker_requests - 0.5).abs() < 1e-12);
        assert!((preheat.wave.requests - 0.5).abs() < 1e-12);
        assert_eq!(preheat.resubmit.worker_requests, 0.0);
        let wave_mult = preheat
            .resubmits_per_month
            .mul_add(preheat.daily_churn_rate, preheat.releases_per_month);
        let expected = wave_mult.mul_add(
            500.0,
            preheat
                .releases_per_month
                .mul_add(1.0, preheat.resubmits_per_month * 1.0),
        );
        let requests = preheat.monthly("workers", "requests").expect("counted");
        assert!((requests - expected).abs() < 1e-6);
    }

    /// stow#1401: nodes new since the previous day's submission pay the wave's
    /// per-node cost rather than the zero-change resubmit cost.
    #[test]
    fn inter_wave_churn_prices_new_daily_nodes_at_wave_cost() {
        let mut report = test_report(100);
        report.report.wave.kinds = vec![KindCost {
            kind: EventKind::Submit,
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
        // each moving from resubmit's 0.01 DO req/node to wave's 1.0 DO req/node,
        // plus the churn fraction's wave-drain alarm passes.
        let delta_req = churn.monthly("durable_objects", "requests").unwrap()
            - zero.monthly("durable_objects", "requests").unwrap();
        let expected_delta = (30.0_f64 * 0.031).mul_add(
            churn.single_wave_alarm_requests,
            30.0 * 0.031 * 10_000.0 * (1.0 - 0.01),
        );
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
        let expected_full = (full.releases_per_month + full.resubmits_per_month)
            * (10_001.0 + full.single_wave_alarm_requests);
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
        // DO requests grow only by modeled wave-drain alarms, not by trigger count.
        let expected_small = small.wave_equivalents_per_month().mul_add(
            small.single_wave_alarm_requests,
            small.releases_per_month + small.resubmits_per_month,
        );
        assert!(
            (small.monthly("durable_objects", "requests").unwrap() - expected_small).abs() < 1e-9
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

    /// DO active duration models preheat wave drain + daily churn drain.
    #[test]
    fn duration_models_preheat_wave_and_churn_drain() {
        let preheat = monthly(50, 50_000);
        let duration = preheat
            .monthly("durable_objects", "duration_gb_s")
            .expect("modeled preheat duration");
        assert!(duration > 0.0);
        assert!(
            preheat
                .monthly_active_secs()
                .mul_add(-stow_types::do_budgets::DO_BILLED_GB, duration)
                .abs()
                < 1e-6
        );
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
