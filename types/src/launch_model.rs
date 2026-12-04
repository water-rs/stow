//! The checked-in launch traffic model (`launch-model.toml`) — stow#452.
//!
//! `stow-admin launch-model export` regenerates the file from production's
//! own events; `stow-admin traffic-cost` reads it back through this
//! module. Every rate is events per active install per day over the
//! measurement window, or an explicit flat daily cadence for the lanes that
//! do not scale with installs (operator work and index publishes). The
//! file is reviewed like code: each field names what it counts and the
//! provenance is the window the export measured.

use serde::{Deserialize, Serialize};

/// The launch assumption stow#452 fixes: ten thousand active installs
/// (about 35× the 289 measured the week before the freeze), and a peak
/// hour ten times the average hour.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LaunchScale {
    /// Active installs at launch.
    pub installs: u64,
    /// Peak-hour multiplier over the average hour.
    pub peak_factor: f64,
    /// Days in the monthly window every allowance is quoted for.
    pub days_per_month: u32,
}

/// The production window the rates were measured in. `install_days`
/// counts distinct installs seen in `stow_events.index1` — the
/// per-install denominators every rate divides by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchWindow {
    /// Window length in days (the last week before the account froze).
    pub days: u32,
    /// The window's last day — the freeze day — `YYYY-MM-DD`.
    pub end: String,
    /// Distinct installs the window saw.
    pub install_days: u64,
}

/// The stable-release cadence the model assumes.
///
/// Every stable rustc release — minor and point — invalidates the whole
/// public cache (the cache identity pins the exact version), so each one
/// brings a full preheat wave; the projection prices that wave once per
/// release.
///
/// The count is read from Rust's published release history over the
/// `period_days` before the window's end, never chosen by hand.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LaunchCadence {
    /// Stable rustc releases (minor and point) published in the period.
    pub stable_releases: u32,
    /// Length of the period the releases were counted over, in days.
    pub period_days: u32,
    /// Fraction of a preheat wave's nodes that are newly inserted on an
    /// average daily resubmit between stable rustc releases (stow#1401),
    /// derived from production's daily preheat `inserted` counts.
    pub daily_preheat_churn_rate: f64,
}

/// The per-install traffic kinds, each in events per install-day, plus
/// the flat daily cadences that do not scale with installs.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LaunchRates {
    /// `GET /api/v1/bundles/{rustc_version}/{digest}` — one per covered
    /// unit an install's
    /// builds consume. Analytics Engine `stow_events`, `sum(double1)`
    /// where `blob1 = 'hit'` (the 1/10 sample's weight restores the true
    /// count).
    pub cli_byte_path_fetch: f64,
    /// `POST /api/v1/admissions` — miss admissions minted.
    pub admission: f64,
    /// `POST /api/v1/enqueue` — admission tickets redeemed.
    pub enqueue_redemption: f64,
    /// `POST /api/v1/requests` — Turnstile-verified human requests.
    pub human_request: f64,
    /// `GET /api/v1/requests/{id}` — status reads (the `/requests/{id}`
    /// page polls this route). Not in the issue's rate list by name; it
    /// is a distinct route hitting the scheduler, so it carries its own
    /// measured rate — zone `httpRequestsAdaptiveGroups`.
    pub request_status_read: f64,
    /// `GET /api/v1/stats` — hourly-cached, so each view is cheap but
    /// it still bills a worker request. The site's page loads are
    /// Pages traffic and bill nothing.
    pub stats_view: f64,
    /// `dependency_graph_misses` nodes admitted per install-day —
    /// Analytics Engine `stow_cache_misses`, one point per uncovered
    /// node. This is the denominator of [`LaunchRatios::builds_per_miss`].
    pub miss_node: f64,
    /// Operator work (`stow-admin` reads, queue mutations, store resets,
    /// trusted submits) — a flat daily cadence, not install-scaled. The
    /// window's own operations show a handful a day; fifty leaves the
    /// launch fleet room and stays well under any allowance line.
    pub admin_operations_per_day: f64,
    /// Index publish reports — fleet cadence, not install-scaled. The
    /// window counted one `POST /api/v1/admin/index/*` per slice; a
    /// publish run now reports all of its slices in one request
    /// (stow#940), so the recorded four a day bounds the runs from
    /// above.
    pub index_publishes_per_day: f64,
    /// `GET /api/v1/scheduler/health` probes — the external uptime
    /// monitor's flat cadence, not install-scaled. The cadence is the
    /// operator's decision, not a measurement: once a minute
    /// (stow#940).
    pub health_probes_per_day: f64,
    /// Periodic enterprise occupancy polls per day (stow#1819).
    ///
    /// Flat cadence, not install-scaled: `enterprise-occupancy.yml` polls
    /// active non-`stow` GitHub-hosted jobs every 30 minutes (48/day) and
    /// posts one snapshot to `POST /api/v1/admin/enterprise/occupancy` →
    /// `POST /enterprise/occupancy`.
    pub enterprise_occupancy_polls_per_day: f64,
    /// Periodic watchdog runs per day (`watchdog.yml`, `*/15 * * * *` = 96/day).
    ///
    /// Flat cadence, not install-scaled: dispatched by the Worker Cron Trigger
    /// (`POST /periodic/dispatch`) and reads scheduler/admin status + health.
    pub watchdog_runs_per_day: f64,
    /// Periodic hourly demand-feed runs per day (`demand-feed.yml`, `5 * * * *` = 24/day).
    ///
    /// Flat cadence, not install-scaled: dispatched by the Worker Cron Trigger
    /// (`POST /periodic/dispatch`) and runs the durable demand-feed staging,
    /// delivery, and cleanup cycle.
    pub demand_feed_runs_per_day: f64,
    /// Remaining daily and weekly periodic workflow dispatches per day
    /// (`build-failure-digest.yml` + `release-gate.yml` daily,
    /// `preheat-projects.yml` + `preheat-missed.yml` weekly = 2 + 2/7 ≈ 2.2857/day).
    ///
    /// Flat cadence, not install-scaled: each tick dispatches one workflow via
    /// the Worker Cron Trigger (`POST /periodic/dispatch`). `preheat-cron.yml`
    /// is priced separately in `PreheatMonthly`.
    pub periodic_maintenance_dispatches_per_day: f64,
    /// Expected scheduler Durable Object wakes per day from isolate
    /// evictions and deploys (stow#936): flat cadence, not install-scaled.
    /// Each wake replays the snapshot and log tail inside the incoming
    /// request or alarm that woke the isolate (0 extra DO requests).
    pub scheduler_wakes_per_day: f64,
}

/// Ratios the event chain needs rather than per-install rates.
///
/// A miss only builds once its ticket is redeemed and dispatched. Each
/// build is its own `build-crate.yml` run (stow#876), so its webhook
/// deliveries are a fixed shape per build ([`EventKind::BuildCallback`]),
/// not a ratio.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LaunchRatios {
    /// Builds dispatched per miss node minted. Bounded at 1 by
    /// construction — a node can enqueue one task — and realistically
    /// lower: missed nodes are deduplicated upstream and not every
    /// admission is redeemed.
    pub builds_per_miss: f64,
    /// Queue rows a single human request submits — the request's whole
    /// dependency closure. The submit itself is one scheduler call; the
    /// row count sets how many builds the human lane causes.
    pub tasks_per_human_request: f64,
}

/// The typed `launch-model.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LaunchModel {
    /// The launch-scale assumptions.
    pub scale: LaunchScale,
    /// The measurement window the rates came from.
    pub window: LaunchWindow,
    /// The stable-release cadence the preheat waves are priced at.
    pub cadence: LaunchCadence,
    /// Per-install-day rates and flat daily cadences.
    pub rates: LaunchRates,
    /// Event-chain ratios.
    pub ratios: LaunchRatios,
}

/// A traffic kind the model projects. Each worker route and scheduler
/// lane sums a few of these to get its monthly event count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// [`LaunchRates::cli_byte_path_fetch`]
    CliBytePathFetch,
    /// [`LaunchRates::admission`]
    Admission,
    /// [`LaunchRates::enqueue_redemption`]
    EnqueueRedemption,
    /// [`LaunchRates::human_request`]
    HumanRequest,
    /// [`LaunchRates::request_status_read`]
    RequestStatusRead,
    /// [`LaunchRates::stats_view`]
    StatsView,
    /// [`LaunchRates::miss_node`]
    MissNode,
    /// [`LaunchRates::admin_operations_per_day`]
    AdminOperation,
    /// [`LaunchRates::index_publishes_per_day`]
    IndexPublish,
    /// Queue rows the human lane submits —
    /// `human_request × tasks_per_human_request`.
    HumanTask,
    /// Dispatched builds — `miss_node × builds_per_miss + HumanTask`.
    /// Each build's completion settles in batch inside the scheduler
    /// alarm (`EventKind::AlarmPass`, stow#1819) with zero Worker requests.
    Build,
    /// [`LaunchRates::health_probes_per_day`]
    HealthProbe,
    /// [`LaunchRates::enterprise_occupancy_polls_per_day`] — 30-minute
    /// enterprise occupancy snapshots posted to `POST /enterprise/occupancy`.
    EnterpriseOccupancyPoll,
    /// [`LaunchRates::watchdog_runs_per_day`] — 15-minute `watchdog.yml`
    /// Cron Trigger dispatch + admin/status/health reads.
    WatchdogRun,
    /// [`LaunchRates::demand_feed_runs_per_day`] — hourly `demand-feed.yml`
    /// Cron Trigger dispatch + durable feed staging, delivery, and cleanup.
    DemandFeedRun,
    /// [`LaunchRates::periodic_maintenance_dispatches_per_day`] — daily and
    /// weekly Cron Trigger dispatches (`build-failure-digest.yml`,
    /// `release-gate.yml`, `preheat-projects.yml`, `preheat-missed.yml`).
    PeriodicMaintenanceDispatch,
    /// Scheduler alarm passes — one age-gated wake per enqueue redemption
    /// (upper bound) plus the batch-settlement alarm ticks while builds or
    /// human requests are live, bounded by
    /// [`crate::api::DEFAULT_BATCH_SETTLE_INTERVAL_MS`] (at most 2,880/day
    /// = 86,400/month under continuous saturation; 0 when idle; stow#1819).
    AlarmPass,
    /// [`LaunchRates::scheduler_wakes_per_day`] — scheduler Durable Object
    /// cold wakes (snapshot + log replay) after isolate eviction or deploy
    /// (stow#936).
    SchedulerWake,
}

impl EventKind {
    /// Every traffic kind the launch model projects, in declaration order.
    pub const ALL: &[Self] = &[
        Self::CliBytePathFetch,
        Self::Admission,
        Self::EnqueueRedemption,
        Self::HumanRequest,
        Self::RequestStatusRead,
        Self::StatsView,
        Self::MissNode,
        Self::AdminOperation,
        Self::IndexPublish,
        Self::HumanTask,
        Self::Build,
        Self::HealthProbe,
        Self::EnterpriseOccupancyPoll,
        Self::WatchdogRun,
        Self::DemandFeedRun,
        Self::PeriodicMaintenanceDispatch,
        Self::AlarmPass,
        Self::SchedulerWake,
    ];
}

/// Maximum daily batch-settlement alarm wakes under continuous build saturation.
///
/// 2,880/day = 86,400/month at the default 30 s cadence (stow#1819).
#[expect(
    clippy::cast_precision_loss,
    reason = "a day's batch-settle wake count is a small exact integer"
)]
pub const BATCH_SETTLE_WAKES_PER_DAY: f64 =
    (MS_PER_DAY / crate::api::DEFAULT_BATCH_SETTLE_INTERVAL_MS) as f64;

/// Milliseconds in a day.
const MS_PER_DAY: i64 = 24 * 60 * 60 * 1000;

impl LaunchModel {
    /// Parse a `launch-model.toml` document.
    ///
    /// # Errors
    /// TOML syntax or schema errors, as text.
    pub fn from_toml(document: &str) -> Result<Self, String> {
        toml::from_str(document).map_err(|error| format!("parse launch model: {error}"))
    }

    /// Serialize the model in the fixed section order
    /// `launch-model.toml` is checked in under — the export emits this.
    ///
    /// # Errors
    /// TOML serialization failure, as text.
    pub fn to_toml(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|error| format!("serialize launch model: {error}"))
    }

    /// Events of `kind` in an average day at launch scale.
    #[expect(
        clippy::cast_precision_loss,
        reason = "event counts fit f64 exactly far past any launch traffic"
    )]
    #[must_use]
    pub fn daily_events(&self, kind: EventKind) -> f64 {
        match kind {
            EventKind::CliBytePathFetch => {
                self.rates.cli_byte_path_fetch * self.scale.installs as f64
            }
            EventKind::Admission => self.rates.admission * self.scale.installs as f64,
            EventKind::EnqueueRedemption => {
                self.rates.enqueue_redemption * self.scale.installs as f64
            }
            EventKind::HumanRequest => self.rates.human_request * self.scale.installs as f64,
            EventKind::RequestStatusRead => {
                self.rates.request_status_read * self.scale.installs as f64
            }
            EventKind::StatsView => self.rates.stats_view * self.scale.installs as f64,
            EventKind::MissNode => self.rates.miss_node * self.scale.installs as f64,
            EventKind::AdminOperation => self.rates.admin_operations_per_day,
            EventKind::IndexPublish => self.rates.index_publishes_per_day,
            EventKind::HealthProbe => self.rates.health_probes_per_day,
            EventKind::EnterpriseOccupancyPoll => self.rates.enterprise_occupancy_polls_per_day,
            EventKind::WatchdogRun => self.rates.watchdog_runs_per_day,
            EventKind::DemandFeedRun => self.rates.demand_feed_runs_per_day,
            EventKind::PeriodicMaintenanceDispatch => {
                self.rates.periodic_maintenance_dispatches_per_day
            }
            EventKind::HumanTask => {
                self.daily_events(EventKind::HumanRequest) * self.ratios.tasks_per_human_request
            }
            EventKind::Build => self.daily_events(EventKind::MissNode).mul_add(
                self.ratios.builds_per_miss,
                self.daily_events(EventKind::HumanTask),
            ),
            EventKind::AlarmPass => {
                // An enqueued miss waits out the dispatch age gate, so
                // its submit arms a wake for when the gate passes; active
                // builds settle in batch on the alarm's 30 s cadence
                // (at most BATCH_SETTLE_WAKES_PER_DAY under continuous
                // saturation, 0 when idle; stow#1819).
                self.daily_events(EventKind::EnqueueRedemption) + BATCH_SETTLE_WAKES_PER_DAY
            }
            EventKind::SchedulerWake => self.rates.scheduler_wakes_per_day,
        }
    }

    /// Events of `kind` over one monthly window at launch scale.
    #[must_use]
    pub fn monthly_events(&self, kind: EventKind) -> f64 {
        self.daily_events(kind) * f64::from(self.scale.days_per_month)
    }

    /// Stable rustc releases — preheat waves — over one monthly window:
    /// the counted releases spread over their period, scaled to the
    /// window's days.
    #[must_use]
    pub fn monthly_stable_releases(&self) -> f64 {
        f64::from(self.cadence.stable_releases) * f64::from(self.scale.days_per_month)
            / f64::from(self.cadence.period_days)
    }

    /// Daily preheat resubmits over one monthly window — the cron
    /// resubmits the whole list every day.
    #[must_use]
    pub fn monthly_resubmits(&self) -> f64 {
        f64::from(self.scale.days_per_month)
    }

    /// Events of `kind` in one peak hour: the monthly count spread over
    /// the window's hours and multiplied by the peak factor.
    #[must_use]
    pub fn peak_hourly_events(&self, kind: EventKind) -> f64 {
        self.monthly_events(kind) * self.scale.peak_factor
            / (f64::from(self.scale.days_per_month) * 24.0)
    }

    /// Events of `kind` per second at peak-hour rate.
    #[must_use]
    pub fn peak_events_per_second(&self, kind: EventKind) -> f64 {
        self.peak_hourly_events(kind) / 3600.0
    }

    /// Physical peak-hour events of `kind` for watchdog hourly-pace checks:
    /// install-scaled user traffic scales by [`LaunchScale::peak_factor`],
    /// while fixed-cadence cron triggers, health probes, and the 30 s
    /// batch-settlement timer stay at their real 1× hourly cadence.
    #[must_use]
    pub fn steady_peak_hourly_events(&self, kind: EventKind) -> f64 {
        match kind {
            EventKind::CliBytePathFetch
            | EventKind::Admission
            | EventKind::EnqueueRedemption
            | EventKind::HumanRequest
            | EventKind::RequestStatusRead
            | EventKind::StatsView
            | EventKind::MissNode
            | EventKind::HumanTask
            | EventKind::Build => self.daily_events(kind) * self.scale.peak_factor / 24.0,
            EventKind::AlarmPass => {
                // Enqueue age-gate wakes scale with peak-hour redemptions;
                // batch-settlement ticks are physically bounded at 3600/30 = 120/h.
                self.daily_events(EventKind::EnqueueRedemption)
                    .mul_add(self.scale.peak_factor, BATCH_SETTLE_WAKES_PER_DAY)
                    / 24.0
            }
            EventKind::AdminOperation
            | EventKind::IndexPublish
            | EventKind::HealthProbe
            | EventKind::EnterpriseOccupancyPoll
            | EventKind::WatchdogRun
            | EventKind::DemandFeedRun
            | EventKind::PeriodicMaintenanceDispatch
            | EventKind::SchedulerWake => self.daily_events(kind) / 24.0,
        }
    }

    /// A worst-case 31-day billing month containing two stable rustc releases
    /// (one 6-week minor release plus one point release).
    ///
    /// If this model already projects more than 2 releases/month or more than
    /// 31 days/month, the higher figure is preserved so the worst-case month
    /// is never softer than the average month.
    #[must_use]
    pub fn worst_case_two_release_month(&self) -> Self {
        let mut worst = self.clone();
        worst.scale.days_per_month = worst.scale.days_per_month.max(31);
        if worst.monthly_stable_releases() < 2.0 {
            worst.cadence.stable_releases = 2;
            worst.cadence.period_days = worst.scale.days_per_month;
        }
        worst
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EventKind, LaunchCadence, LaunchModel, LaunchRates, LaunchRatios, LaunchScale, LaunchWindow,
    };

    fn model(stable_releases: u32, period_days: u32, days_per_month: u32) -> LaunchModel {
        LaunchModel {
            scale: LaunchScale {
                installs: 10_000,
                peak_factor: 10.0,
                days_per_month,
            },
            window: LaunchWindow {
                days: 7,
                end: "2026-09-27".to_owned(),
                install_days: 289,
            },
            cadence: LaunchCadence {
                stable_releases,
                period_days,
                daily_preheat_churn_rate: 0.004,
            },
            rates: LaunchRates {
                cli_byte_path_fetch: 0.0,
                admission: 0.0,
                enqueue_redemption: 0.0,
                human_request: 0.0,
                request_status_read: 0.0,
                stats_view: 0.0,
                miss_node: 0.0,
                admin_operations_per_day: 0.0,
                index_publishes_per_day: 0.0,
                health_probes_per_day: 0.0,
                enterprise_occupancy_polls_per_day: 0.0,
                watchdog_runs_per_day: 0.0,
                demand_feed_runs_per_day: 0.0,
                periodic_maintenance_dispatches_per_day: 0.0,
                scheduler_wakes_per_day: 0.0,
            },
            ratios: LaunchRatios {
                builds_per_miss: 0.0,
                tasks_per_human_request: 0.0,
            },
        }
    }

    #[test]
    fn releases_scale_from_their_period_to_the_month() {
        // 14 releases in 365 days, a 30-day month.
        let monthly = model(14, 365, 30).monthly_stable_releases();
        assert!((monthly - 14.0 * 30.0 / 365.0).abs() < 1e-12, "{monthly}");
        // A period equal to the month is the count itself.
        assert!((model(3, 30, 30).monthly_stable_releases() - 3.0).abs() < 1e-12);
    }

    #[test]
    fn the_cron_resubmits_every_day_of_the_month() {
        assert!((model(14, 365, 30).monthly_resubmits() - 30.0).abs() < 1e-12);
    }

    /// Alarm passes are the timer's work alone (stow#1819): one age-gated
    /// wake per enqueue redemption plus the batch-settlement cadence.
    #[test]
    fn alarm_passes_are_enqueue_wakes_plus_the_batch_settle_cadence() {
        let mut model = model(14, 365, 30);
        assert!(
            (model.daily_events(EventKind::AlarmPass) - super::BATCH_SETTLE_WAKES_PER_DAY).abs()
                < 1e-12
        );
        assert!((super::BATCH_SETTLE_WAKES_PER_DAY - 2_880.0).abs() < 1e-12);
        model.rates.enqueue_redemption = 0.5;
        let idle = model.daily_events(EventKind::AlarmPass);
        model.rates.admission = 3.0;
        model.rates.human_request = 2.0;
        model.rates.miss_node = 4.0;
        model.ratios.builds_per_miss = 1.0;
        model.rates.index_publishes_per_day = 9.0;
        assert!((model.daily_events(EventKind::AlarmPass) - idle).abs() < 1e-9);
        assert!((idle - (5_000.0 + 2_880.0)).abs() < 1e-9, "{idle}");
    }

    /// Dispatched builds sum miss builds and human-request tasks.
    #[test]
    fn builds_sum_miss_and_human_work() {
        let mut model = model(14, 365, 30);
        model.rates.miss_node = 0.2;
        model.ratios.builds_per_miss = 0.5;
        model.rates.human_request = 0.01;
        model.ratios.tasks_per_human_request = 5.0;
        // 2,000 misses × 0.5 + 100 requests × 5 tasks.
        let builds = model.daily_events(EventKind::Build);
        assert!((builds - 1_500.0).abs() < 1e-9, "{builds}");
    }

    /// The health probe is a flat cadence: 1,440 a day is 43,200 in a
    /// 30-day month, whatever the install count.
    #[test]
    fn the_health_probe_is_a_flat_cadence() {
        let mut model = model(14, 365, 30);
        model.rates.health_probes_per_day = 1_440.0;
        assert!((model.monthly_events(EventKind::HealthProbe) - 43_200.0).abs() < 1e-9);
        model.scale.installs = 1;
        assert!((model.monthly_events(EventKind::HealthProbe) - 43_200.0).abs() < 1e-9);
    }

    /// Enterprise occupancy polls are a flat cadence, independent of install count.
    #[test]
    fn enterprise_occupancy_polls_are_a_flat_cadence() {
        let mut model = model(14, 365, 30);
        model.rates.enterprise_occupancy_polls_per_day = 48.0;
        assert!((model.monthly_events(EventKind::EnterpriseOccupancyPoll) - 1_440.0).abs() < 1e-9);
        model.scale.installs = 1;
        assert!((model.monthly_events(EventKind::EnterpriseOccupancyPoll) - 1_440.0).abs() < 1e-9);
    }

    #[test]
    fn the_cadence_round_trips_through_toml() {
        let model = model(14, 365, 30);
        let reparsed = LaunchModel::from_toml(&model.to_toml().expect("serialize")).expect("parse");
        assert_eq!(reparsed, model);
    }

    #[test]
    fn worst_case_two_release_month_sets_31_days_and_two_releases() {
        let avg = model(14, 365, 30);
        let worst = avg.worst_case_two_release_month();
        assert_eq!(worst.scale.days_per_month, 31);
        assert!((worst.monthly_stable_releases() - 2.0).abs() < 1e-12);
        assert!((worst.monthly_resubmits() - 31.0).abs() < 1e-12);

        // Already above 2 releases/month stays at least as severe.
        let high = model(3, 30, 30);
        let worst_high = high.worst_case_two_release_month();
        assert_eq!(worst_high.scale.days_per_month, 31);
        assert!(worst_high.monthly_stable_releases() >= 3.0);
    }

    #[test]
    fn steady_peak_hourly_events_scales_user_traffic_without_multiplying_crons() {
        let mut m = model(14, 365, 30);
        m.rates.enqueue_redemption = 0.09; // 900/day -> 37.5/h avg -> 375/h peak
        m.rates.health_probes_per_day = 1_440.0; // 60/h fixed
        m.rates.watchdog_runs_per_day = 96.0; // 4/h fixed
        m.rates.demand_feed_runs_per_day = 24.0; // 1/h fixed
        m.rates.periodic_maintenance_dispatches_per_day = 2.2857;
        assert!((m.steady_peak_hourly_events(EventKind::EnqueueRedemption) - 375.0).abs() < 1e-9);
        assert!((m.steady_peak_hourly_events(EventKind::HealthProbe) - 60.0).abs() < 1e-9);
        assert!((m.steady_peak_hourly_events(EventKind::WatchdogRun) - 4.0).abs() < 1e-9);
        assert!((m.steady_peak_hourly_events(EventKind::DemandFeedRun) - 1.0).abs() < 1e-9);
        // AlarmPass = 375/h enqueue wakes + 120/h batch-settle ticks.
        assert!((m.steady_peak_hourly_events(EventKind::AlarmPass) - 495.0).abs() < 1e-9);
    }
}
