//! The traffic-cost budget tables, shared as data: the scheduler
//! Durable Object drives' row budgets and the traffic lanes' Worker CPU
//! budgets.
//!
//! Data only, so it compiles on every target and every consumer (the
//! edge's probe routes and host drift gate, the admin crate's budget
//! renderer, and the traffic-cost projection and CPU pass) reads the
//! same tables.

/// Default Durable Objects `rowsRead` included per month on Workers Paid
/// (SQLite storage billing): 25 billion.
/// <https://developers.cloudflare.com/durable-objects/platform/pricing/>
pub const DO_ROWS_READ_MONTHLY: f64 = 25e9;
/// Default Durable Objects `rowsWritten` included per month on Workers Paid:
/// 50 million — the scarcer of the two by three orders of magnitude, so
/// every write budget below is the one that binds first.
pub const DO_ROWS_WRITTEN_MONTHLY: f64 = 50e6;
/// Default Durable Objects requests included per month on Workers Paid:
/// 1 million.
/// <https://developers.cloudflare.com/durable-objects/platform/pricing/>
pub const DO_REQUESTS_MONTHLY: f64 = 1e6;
/// Default Durable Objects duration included per month on Workers Paid:
/// 400,000 GB-s.
/// <https://developers.cloudflare.com/durable-objects/platform/pricing/>
pub const DO_DURATION_GB_S_MONTHLY: f64 = 400e3;
/// Default Workers requests included per month on Workers Paid:
/// 10 million.
/// <https://developers.cloudflare.com/workers/platform/pricing/>
pub const WORKER_REQUESTS_MONTHLY: f64 = 10e6;
/// Default Workers CPU time included per month on Workers Paid:
/// 30 million ms.
/// <https://developers.cloudflare.com/workers/platform/pricing/>
pub const WORKER_CPU_MS_MONTHLY: f64 = 30e6;

/// Default UTC day of month (1st) when the Cloudflare billing cycle resets.
pub const DEFAULT_BILLING_ANCHOR_DAY: u8 = 1;

/// Operator setting overriding [`DO_ROWS_READ_MONTHLY`].
pub const STOW_CF_DO_ROWS_READ_MONTHLY_ENV: &str = "STOW_CF_DO_ROWS_READ_MONTHLY";
/// Operator setting overriding [`DO_ROWS_WRITTEN_MONTHLY`].
pub const STOW_CF_DO_ROWS_WRITTEN_MONTHLY_ENV: &str = "STOW_CF_DO_ROWS_WRITTEN_MONTHLY";
/// Operator setting overriding [`DO_REQUESTS_MONTHLY`].
pub const STOW_CF_DO_REQUESTS_MONTHLY_ENV: &str = "STOW_CF_DO_REQUESTS_MONTHLY";
/// Operator setting overriding [`DO_DURATION_GB_S_MONTHLY`].
pub const STOW_CF_DO_DURATION_GB_S_MONTHLY_ENV: &str = "STOW_CF_DO_DURATION_GB_S_MONTHLY";
/// Operator setting overriding [`WORKER_REQUESTS_MONTHLY`].
pub const STOW_CF_WORKER_REQUESTS_MONTHLY_ENV: &str = "STOW_CF_WORKER_REQUESTS_MONTHLY";
/// Operator setting overriding [`WORKER_CPU_MS_MONTHLY`].
pub const STOW_CF_WORKER_CPU_MS_MONTHLY_ENV: &str = "STOW_CF_WORKER_CPU_MS_MONTHLY";
/// Operator setting overriding [`DEFAULT_BILLING_ANCHOR_DAY`] (UTC day of month `1..=31`).
pub const STOW_CF_BILLING_ANCHOR_DAY_ENV: &str = "STOW_CF_BILLING_ANCHOR_DAY";

/// Runtime Cloudflare monthly allowances shared by the watchdog, in-edge
/// breaker, preheat budget, and release gate (stow#1045).
///
/// Each field defaults to the current published Workers Paid allowance and
/// accepts any positive finite value an operator sets — no ceiling or guard.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CloudflareAllowances {
    /// Monthly Durable Object SQL `rowsRead` allowance.
    pub do_rows_read_monthly: f64,
    /// Monthly Durable Object SQL `rowsWritten` allowance.
    pub do_rows_written_monthly: f64,
    /// Monthly Durable Object requests allowance.
    pub do_requests_monthly: f64,
    /// Monthly Durable Object duration allowance (GB-s).
    pub do_duration_gb_s_monthly: f64,
    /// Monthly Worker requests allowance.
    pub worker_requests_monthly: f64,
    /// Monthly Worker CPU time allowance (ms).
    pub worker_cpu_ms_monthly: f64,
}

impl Default for CloudflareAllowances {
    fn default() -> Self {
        Self {
            do_rows_read_monthly: DO_ROWS_READ_MONTHLY,
            do_rows_written_monthly: DO_ROWS_WRITTEN_MONTHLY,
            do_requests_monthly: DO_REQUESTS_MONTHLY,
            do_duration_gb_s_monthly: DO_DURATION_GB_S_MONTHLY,
            worker_requests_monthly: WORKER_REQUESTS_MONTHLY,
            worker_cpu_ms_monthly: WORKER_CPU_MS_MONTHLY,
        }
    }
}

/// Parse one operator-configured monthly allowance.
///
/// Unset or whitespace-only returns `default`. Any positive finite number is
/// accepted with no ceiling or policy guard; non-numeric, non-finite, zero, or
/// negative values fail fast.
///
/// # Errors
/// Returns an error when `raw` is set but not a positive finite number.
pub fn parse_allowance(name: &str, raw: Option<&str>, default: f64) -> crate::error::Result<f64> {
    match raw.map(str::trim) {
        None | Some("") => Ok(default),
        Some(text) => text
            .parse::<f64>()
            .ok()
            .filter(|value| value.is_finite() && *value > 0.0)
            .ok_or_else(|| crate::stow_error!("{name}: `{text}` must be a positive finite number")),
    }
}

impl CloudflareAllowances {
    /// Load every monthly allowance through a key lookup closure (usable on
    /// both host processes and wasm32 Worker bindings).
    ///
    /// # Errors
    /// Fails fast if any configured variable is not a positive finite number.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> crate::error::Result<Self> {
        let read = |name: &str, default: f64| parse_allowance(name, get(name).as_deref(), default);
        Ok(Self {
            do_rows_read_monthly: read(STOW_CF_DO_ROWS_READ_MONTHLY_ENV, DO_ROWS_READ_MONTHLY)?,
            do_rows_written_monthly: read(
                STOW_CF_DO_ROWS_WRITTEN_MONTHLY_ENV,
                DO_ROWS_WRITTEN_MONTHLY,
            )?,
            do_requests_monthly: read(STOW_CF_DO_REQUESTS_MONTHLY_ENV, DO_REQUESTS_MONTHLY)?,
            do_duration_gb_s_monthly: read(
                STOW_CF_DO_DURATION_GB_S_MONTHLY_ENV,
                DO_DURATION_GB_S_MONTHLY,
            )?,
            worker_requests_monthly: read(
                STOW_CF_WORKER_REQUESTS_MONTHLY_ENV,
                WORKER_REQUESTS_MONTHLY,
            )?,
            worker_cpu_ms_monthly: read(STOW_CF_WORKER_CPU_MS_MONTHLY_ENV, WORKER_CPU_MS_MONTHLY)?,
        })
    }

    /// Load every monthly allowance from the process environment.
    ///
    /// # Errors
    /// Fails fast if any configured environment variable is malformed.
    pub fn from_env() -> crate::error::Result<Self> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }
}

/// Account billing-cycle anchor — the UTC day of month (`1..=31`) at
/// `00:00:00Z` when each monthly billing cycle starts (stow#1045).
///
/// Months with fewer days than `day` clamp to that month's last day (e.g.
/// anchor day `31` falls on Feb 28/29 and Apr 30).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BillingAnchor {
    /// Day of month (`1..=31`, UTC midnight).
    pub day: u8,
}

impl Default for BillingAnchor {
    fn default() -> Self {
        Self {
            day: DEFAULT_BILLING_ANCHOR_DAY,
        }
    }
}

impl BillingAnchor {
    /// Parse [`STOW_CF_BILLING_ANCHOR_DAY_ENV`]. Unset or whitespace-only
    /// defaults to day `1`.
    ///
    /// # Errors
    /// Fails fast when `raw` is set but not an integer in `1..=31`.
    pub fn parse(raw: Option<&str>) -> crate::error::Result<Self> {
        match raw.map(str::trim) {
            None | Some("") => Ok(Self::default()),
            Some(text) => text
                .parse::<u8>()
                .ok()
                .filter(|&day| (1..=31).contains(&day))
                .map(|day| Self { day })
                .ok_or_else(|| {
                    crate::stow_error!(
                        "{STOW_CF_BILLING_ANCHOR_DAY_ENV}: `{text}` must be a UTC day of month in 1..=31"
                    )
                }),
        }
    }

    /// Load the billing anchor through a key lookup closure.
    ///
    /// # Errors
    /// Mirrors [`Self::parse`].
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> crate::error::Result<Self> {
        Self::parse(get(STOW_CF_BILLING_ANCHOR_DAY_ENV).as_deref())
    }

    /// Load the billing anchor from the process environment.
    ///
    /// # Errors
    /// Mirrors [`Self::parse`].
    pub fn from_env() -> crate::error::Result<Self> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Anchor instant (`00:00:00Z`) for `(year, month)`, clamped to the last
    /// day of that month.
    fn boundary_in(
        self,
        year: i32,
        month: time::Month,
    ) -> crate::error::Result<time::OffsetDateTime> {
        let clamped_day = self.day.min(time::util::days_in_month(month, year));
        let date = time::Date::from_calendar_date(year, month, clamped_day).map_err(|error| {
            crate::stow_error!("billing anchor date {year}-{month:?}-{clamped_day}: {error}")
        })?;
        Ok(date.midnight().assume_utc())
    }

    /// The half-open `[cycle_start, cycle_end)` billing cycle containing `now`.
    ///
    /// # Errors
    /// Returns an error only on calendar-date overflow outside `time::Date`.
    pub fn cycle_bounds(
        self,
        now: time::OffsetDateTime,
    ) -> crate::error::Result<(time::OffsetDateTime, time::OffsetDateTime)> {
        let now_utc = now.to_offset(time::UtcOffset::UTC);
        let year = now_utc.year();
        let month = now_utc.month();
        let current = self.boundary_in(year, month)?;
        if now_utc >= current {
            let (next_year, next_month) = if month == time::Month::December {
                (year + 1, time::Month::January)
            } else {
                (year, month.next())
            };
            let end = self.boundary_in(next_year, next_month)?;
            Ok((current, end))
        } else {
            let (prev_year, prev_month) = if month == time::Month::January {
                (year - 1, time::Month::December)
            } else {
                (year, month.previous())
            };
            let start = self.boundary_in(prev_year, prev_month)?;
            Ok((start, current))
        }
    }

    /// Day-bounded `[since, until)` windows from the start of the billing
    /// cycle containing `now` up to `now`. Each window spans at most 24 hours.
    ///
    /// # Errors
    /// Mirrors [`Self::cycle_bounds`].
    pub fn day_windows(
        self,
        now: time::OffsetDateTime,
    ) -> crate::error::Result<Vec<(time::OffsetDateTime, time::OffsetDateTime)>> {
        let now_utc = now.to_offset(time::UtcOffset::UTC);
        let (mut since, _) = self.cycle_bounds(now_utc)?;
        let mut windows = Vec::new();
        while since < now_utc {
            let until = (since + time::Duration::days(1)).min(now_utc);
            windows.push((since, until));
            since = until;
        }
        Ok(windows)
    }

    /// Exact number of hours in the billing cycle containing `now` — the
    /// divisor of the watchdog's hourly pace.
    ///
    /// # Errors
    /// Mirrors [`Self::cycle_bounds`].
    #[expect(
        clippy::cast_precision_loss,
        reason = "a billing cycle has at most 31 * 24 = 744 hours, exact in f64"
    )]
    pub fn hours_in_cycle(self, now: time::OffsetDateTime) -> crate::error::Result<f64> {
        let (start, end) = self.cycle_bounds(now)?;
        Ok((end - start).whole_hours() as f64)
    }
}

/// Memory Cloudflare bills a Durable Object for while it is active:
/// 128 MB per object, in GB.
/// <https://developers.cloudflare.com/durable-objects/platform/pricing/>
pub const DO_BILLED_GB: f64 = 0.128;
/// Durable Objects stow deploys: the scheduler, the only one.
pub const DO_OBJECTS: f64 = 1.0;
/// Seconds in the longest calendar month, 31 days.
pub const LONGEST_MONTH_SECONDS: f64 = 31.0 * 24.0 * 60.0 * 60.0;
/// The most Durable Object duration a month can bill, in GB-s.
///
/// Duration is billed per object for every second it is active, shared
/// across all requests active on it at once, so each object bills at
/// most its billed memory for every second of the month. The release
/// gate reports this as the month's usage instead of modelling duration.
/// <https://developers.cloudflare.com/durable-objects/platform/pricing/>
pub const DO_DURATION_CEILING_GB_S_MONTHLY: f64 = DO_OBJECTS * DO_BILLED_GB * LONGEST_MONTH_SECONDS;

/// Events appended to the scheduler's `event_log` since the last snapshot
/// that trigger the next incremental snapshot (stow#936).
pub const SNAPSHOT_EVENT_THRESHOLD: u64 = 8192;

/// The probe ledger's key for the scheduler alarm — the dispatch pass,
/// which has no route of its own. Every other ledger key is the
/// scheduler route as `<METHOD> <path>`.
pub const LEDGER_OP_ALARM: &str = "alarm";

/// The probe ledger's key for a build run's completion — the scheduler
/// route `POST /tasks/complete-run`, whose task id rides the body, so
/// every run's completion lands on one row.
pub const LEDGER_OP_TASK_COMPLETE: &str = "POST /tasks/complete-run";

/// The default cost line: 80% of the monthly Workers Paid allowance.
/// Durable Object requests use [`DO_REQUEST_ALLOWANCE_FRACTION`] and
/// Durable Object duration [`DO_DURATION_ALLOWANCE_FRACTION`].
///
/// The release gate's monthly projection bounds other dimensions' totals —
/// user traffic plus preheat — at this fraction of its allowance
/// (`stow-admin traffic-cost project`); the in-edge breaker derives
/// its runtime daily guard from it through [`DAILY_SHARE`].
pub const ALLOWANCE_FRACTION: f64 = 0.8;

/// Monthly request budget for the scheduler Durable Object.
pub const DO_REQUEST_ALLOWANCE_FRACTION: f64 = 0.9;

/// Monthly duration budget for the scheduler Durable Object: the whole
/// allowance. The projection's duration usage is the month's ceiling,
/// so the 80% line is held at run time by the watchdog instead.
pub const DO_DURATION_ALLOWANCE_FRACTION: f64 = 1.0;

/// One UTC day's share of the line — `ALLOWANCE_FRACTION / 30`.
///
/// A 31-day month at this pace reaches 82.7% of the allowance, not 80%;
/// the watchdog's month-to-date usage trips judge the real month total
/// against `ALLOWANCE_FRACTION`, so that overshoot is caught at the line
/// at run time and the breaker's daily share stays an early guard.
///
/// The in-edge cost breaker freezes dispatch once a UTC day's billed
/// rows pass this share of the monthly allowance
/// (`edge/src/scheduler/meter.rs`, [`daily_budget`]), so a sustained
/// burn at the line's pace trips within a day.
pub const DAILY_SHARE: f64 = ALLOWANCE_FRACTION / 30.0;

/// The in-edge breaker's daily budget on `monthly`: one thirtieth of
/// the line, scaled by `STOW_COST_BUDGET_MULTIPLIER` so a shared
/// account can trip earlier.
#[must_use]
pub const fn daily_budget(monthly: f64, multiplier: f64) -> f64 {
    monthly * DAILY_SHARE * multiplier
}

/// One probe budget row — statements, cursor counters and wall time.
///
/// These are the numbers that gate a merge: each was measured on the
/// 100k fixture under workerd and carries ~2× headroom. A drive that
/// goes queue-size-proportional exceeds its row by orders of magnitude,
/// not by slack. `wall_ms` is the serialized-Duration piece of the
/// stow#452 launch projection: the single object's pass can never run
/// in parallel with itself.
#[derive(Debug, Clone, Copy)]
pub struct DriveBudget {
    /// The route or pass the drive exercises — the report row's key.
    pub name: &'static str,
    /// Budgeted statement count.
    pub statements: u64,
    /// Budgeted `rowsRead` total.
    pub rows_read: u64,
    /// Budgeted `rowsWritten` total.
    pub rows_written: u64,
    /// Budgeted wall milliseconds.
    pub wall_ms: u64,
}

impl DriveBudget {
    /// `true` when the measured counts exceed a gated dimension —
    /// statements, `rowsRead`, or `rowsWritten`. Wall time is not in
    /// this set; see [`Self::over_wall`].
    #[must_use]
    pub const fn over_budget(&self, statements: u64, rows_read: u64, rows_written: u64) -> bool {
        statements > self.statements
            || rows_read > self.rows_read
            || rows_written > self.rows_written
    }

    /// `true` when the measured wall exceeded this budget — reported
    /// but never gated: the local workerd lane's `wall_ms` is mostly
    /// the in-window `db.sync()` durability barrier on the runner's
    /// own SQLite, storage latency rather than the code's cost
    /// (stow#567).
    #[must_use]
    pub const fn over_wall(&self, wall_ms: u64) -> bool {
        wall_ms > self.wall_ms
    }
}

/// The flatness tolerance a scale check applies between two fixture
/// sizes or wave layers (stow#433, stow#785): a per-event cost may
/// exceed its earlier value by this fraction ...
pub const GROWTH_TOLERANCE_FRACTION: f64 = 0.10;
/// ... plus this many rows.
pub const GROWTH_TOLERANCE_ROWS: f64 = 50.0;

/// `true` when `later` exceeds `earlier` past the growth tolerance —
/// the "same per event at every layer" assertion `stow#785` applies
/// to the alarm pass, slice report and submit reads.
#[must_use]
pub fn grew(earlier: f64, later: f64) -> bool {
    later > earlier.mul_add(1.0 + GROWTH_TOLERANCE_FRACTION, GROWTH_TOLERANCE_ROWS)
}

/// The two drives whose work is the graph's bulk.
///
/// The wake reads the snapshot and the snapshot write stores it, so
/// their rows follow the stored state. No scale check compares them
/// across fixture sizes; their row budgets bound them at every size a
/// gate runs.
pub const BULK_DRIVES: &[&str] = &["wake (snapshot + log replay)", "snapshot write"];

/// The workerd budget table the host gate carries.
///
/// Measured in the units Cloudflare bills, filled from the harness's
/// reported measurements; a regression fails `stow-admin scheduler
/// budget` nonzero.
pub const DO_BUDGETS: &[DriveBudget] = &[
    DriveBudget {
        name: "GET /status",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 100,
    },
    DriveBudget {
        name: "GET /health",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 100,
    },
    DriveBudget {
        // In-flight rows' task ids are minted from `digest_overlay` plus
        // `node_digest_blocks` (1,024 fixed modulo buckets, 16 per direct
        // bound `IN` statement, no `json_each` 2× penalty). Bounded by
        // the dispatch cap (45 at the gate's settings): at most 45
        // distinct buckets -> ceil(45 / 16) = 3 statements, 45 reads:
        // 2 + 3 statements, 4 + 45 reads.
        name: "GET /admin/status",
        statements: 5,
        rows_read: 49,
        rows_written: 4,
        wall_ms: 200,
    },
    DriveBudget {
        // A listing mints up to `ADMIN_LIST_LIMIT` (500) rows plus at
        // most as many blocked-by ids from `digest_overlay` plus
        // `node_digest_blocks` (1,024 fixed modulo buckets so each
        // bucket's `hex(entries)` stays <= ~70 KiB < 128 KiB V8
        // `NEW_SPACE`, read 16 per direct bound `IN` statement, no
        // `json_each`). At most 1,000 distinct buckets in ceil(1000 / 16)
        // = 63 statements: 2 + 63 statements, 4 + 1,000 reads.
        name: "GET /tasks",
        statements: 65,
        rows_read: 1004,
        rows_written: 4,
        wall_ms: 150,
    },
    DriveBudget {
        // Failed rows name no blocked-by id, minting at most
        // `ADMIN_LIST_LIMIT` (500) ids across at most 500
        // `node_digest_blocks` buckets (ceil(500 / 16) = 32 statements):
        // 2 + 32 statements, 4 + 500 reads.
        name: "GET /tasks?status=failed",
        statements: 34,
        rows_read: 504,
        rows_written: 4,
        wall_ms: 150,
    },
    DriveBudget {
        // As the unfiltered listing — at most 1,000 `node_digest_blocks`
        // buckets in 63 statements: 2 + 63 statements, 4 + 1,000 reads.
        name: "GET /tasks?status=pending",
        statements: 65,
        rows_read: 1004,
        rows_written: 4,
        wall_ms: 150,
    },
    DriveBudget {
        // As the unfiltered listing — at most 1,000 `node_digest_blocks`
        // buckets in 63 statements: 2 + 63 statements, 4 + 1,000 reads.
        name: "GET /tasks?status=blocked",
        statements: 65,
        rows_read: 1004,
        rows_written: 4,
        wall_ms: 200,
    },
    DriveBudget {
        // As the unfiltered listing — at most 1,000 `node_digest_blocks`
        // buckets in 63 statements: 2 + 63 statements, 4 + 1,000 reads.
        name: "GET /tasks?target=…",
        statements: 65,
        rows_read: 1004,
        rows_written: 4,
        wall_ms: 150,
    },
    DriveBudget {
        // As the unfiltered listing — at most 1,000 `node_digest_blocks`
        // buckets in 63 statements: 2 + 63 statements, 4 + 1,000 reads.
        name: "GET /tasks?crate=…",
        statements: 65,
        rows_read: 1004,
        rows_written: 4,
        wall_ms: 150,
    },
    DriveBudget {
        // As the unfiltered listing — at most 1,000 `node_digest_blocks`
        // buckets in 63 statements: 2 + 63 statements, 4 + 1,000 reads.
        name: "GET /tasks?older_than=86400",
        statements: 65,
        rows_read: 1004,
        rows_written: 4,
        wall_ms: 150,
    },
    DriveBudget {
        name: "GET /tasks?task_ids=…",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 100,
    },
    DriveBudget {
        name: "POST /tasks/retry",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 200,
    },
    DriveBudget {
        name: "POST /tasks/cancel",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 200,
    },
    DriveBudget {
        name: "POST /tasks/promote",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 200,
    },
    DriveBudget {
        name: "POST /tasks/purge",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 200,
    },
    DriveBudget {
        name: "GET /requests/{id}",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 200,
    },
    DriveBudget {
        name: "POST /requests",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 600,
    },
    DriveBudget {
        name: "POST /requests/{id}/run-update (in_progress)",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 150,
    },
    DriveBudget {
        // Fresh digests stay in `digest_overlay` (0 SQL writes on
        // merge); the post-merge probe reads at most 2 digest buckets
        // (0 for fresh overlay slots, <= 1 statement / 2 reads for
        // prior-snapshot slots) and the merge reads at most 2
        // `published_buckets` rows in 1 direct bound statement (no
        // `json_each`): 4 + 2 statements, 6 + 2 + 2 reads, 6 writes.
        name: "POST /requests/{id}/outcome",
        statements: 6,
        rows_read: 10,
        rows_written: 6,
        wall_ms: 600,
    },
    DriveBudget {
        name: "POST /requests/{id}/run-update (completed)",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 150,
    },
    DriveBudget {
        name: "POST /enqueue (untrusted)",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 300,
    },
    DriveBudget {
        // Fresh digests stay in `digest_overlay` (0 SQL writes). The
        // batch's 34 published-key lookups hit at most 34 buckets of
        // `published_buckets` in ceil(34 / 32) = 2 direct bound
        // statements (no `json_each`): 4 + 2 statements, 6 + 34 reads,
        // 6 writes.
        name: "POST /enqueue (untrusted accept)",
        statements: 6,
        rows_read: 40,
        rows_written: 6,
        wall_ms: 600,
    },
    DriveBudget {
        // Fresh digests stay in `digest_overlay` (0 SQL writes). One
        // direct bound `published_buckets` lookup reads at most 1
        // bucket: 3 + 1 statements, 5 + 1 reads, 5 writes.
        name: "POST /admin/enqueue (trusted)",
        statements: 4,
        rows_read: 6,
        rows_written: 5,
        wall_ms: 400,
    },
    DriveBudget {
        name: "POST /admin/enqueue (submit-ids)",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 500,
    },
    DriveBudget {
        name: "POST /admin/enqueue (resubmit)",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 400,
    },
    DriveBudget {
        // Fresh digests stay in `digest_overlay` (0 SQL writes). One
        // direct bound `published_buckets` lookup reads at most 1
        // bucket: 3 + 1 statements, 5 + 1 reads, 5 writes.
        name: "POST /tasks/submit (operations)",
        statements: 4,
        rows_read: 6,
        rows_written: 5,
        wall_ms: 400,
    },
    DriveBudget {
        // stow#1501: the overflow path of a one-part tree — one backlog
        // insert and two tally upserts (the tree goes in verbatim):
        // measured on workerd 4 statements, 1 row read, 6 written. A
        // larger tree adds one insert per body-limit part.
        name: "POST /tasks/submit (backlogged)",
        statements: 8,
        rows_read: 2,
        rows_written: 12,
        wall_ms: 400,
    },
    DriveBudget {
        // stow#1501: one one-part entry — head read, direct bound
        // `published_buckets` lookup, the merge's log append (0 digest
        // SQL writes: fresh digests stay in `digest_overlay`), the
        // delete and the tally upserts.
        name: "backlog admission",
        statements: 12,
        rows_read: 12,
        rows_written: 8,
        wall_ms: 400,
    },
    DriveBudget {
        // As the operations lane — 0 digest SQL writes, 1 direct bound
        // `published_buckets` lookup.
        name: "POST /tasks/submit (preheat)",
        statements: 4,
        rows_read: 6,
        rows_written: 5,
        wall_ms: 400,
    },
    DriveBudget {
        // The resident graph checks its recovery fence in memory;
        // successful dispatch writes no log row. Cold recovery is
        // measured separately by the wake drive. A limit response
        // appends one recovery event instead of making more CI calls.
        name: "POST /preheat/release",
        statements: 0,
        rows_read: 0,
        rows_written: 0,
        wall_ms: 500,
    },
    DriveBudget {
        // Periodic dispatch shares release preheat's in-memory fence
        // and credential path. No successful-path SQL is added; cold
        // recovery belongs to the separate wake drive.
        name: "POST /periodic/dispatch",
        statements: 0,
        rows_read: 0,
        rows_written: 0,
        wall_ms: 500,
    },
    DriveBudget {
        // As the operations lane — 0 digest SQL writes, 1 direct bound
        // `published_buckets` lookup.
        name: "POST /tasks/submit (inexact-hit)",
        statements: 4,
        rows_read: 6,
        rows_written: 5,
        wall_ms: 400,
    },
    DriveBudget {
        // The drive's closure is 12 slots -> at most 12
        // `node_digest_blocks` buckets in 1 direct bound statement (no
        // `json_each`): 3 + 1 statements, 5 + 12 reads, 5 writes.
        name: "POST /demand",
        statements: 4,
        rows_read: 17,
        rows_written: 5,
        wall_ms: 500,
    },
    DriveBudget {
        // Inline claim pass mints at most 45 ids from
        // `node_digest_blocks` (<= 3 statements, <= 45 reads). The full
        // slice listing scans `published_buckets` in pages of 32
        // (<= 2 statements, <= 64 buckets — <= 130 workerd rows read
        // even for a 200k-crate slice): 4 + 3 + 2 statements,
        // 6 + 45 + 130 reads.
        name: "POST /index/published (full)",
        statements: 9,
        rows_read: 181,
        rows_written: 6,
        wall_ms: 500,
    },
    DriveBudget {
        // Inline claim pass bounded by the dispatch cap (45) against
        // `node_digest_blocks`: 4 + 3 statements, 6 + 45 reads.
        name: "POST /index/published (part)",
        statements: 7,
        rows_read: 51,
        rows_written: 6,
        wall_ms: 500,
    },
    DriveBudget {
        // Inline claim pass (<= 3 statements, <= 45 reads) plus delta
        // lookup of 45 keys in `published_buckets` (<= 45 buckets in
        // <= 2 direct bound statements, no `json_each`): 4 + 3 + 2
        // statements, 6 + 45 + 45 reads.
        name: "POST /index/published (delta)",
        statements: 9,
        rows_read: 96,
        rows_written: 6,
        wall_ms: 500,
    },
    DriveBudget {
        // Claim pass bounded by the dispatch cap (45) against
        // `node_digest_blocks`: 3 + 3 statements, 5 + 45 reads.
        name: "alarm pass (floor claim)",
        statements: 6,
        rows_read: 50,
        rows_written: 5,
        wall_ms: 3,
    },
    DriveBudget {
        // Claim pass bounded by the dispatch cap (45) against
        // `node_digest_blocks`: 4 + 3 statements, 6 + 45 reads.
        name: "alarm pass",
        statements: 7,
        rows_read: 51,
        rows_written: 6,
        wall_ms: 3,
    },
    DriveBudget {
        name: "alarm pass (idle)",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 300,
    },
    DriveBudget {
        // stow#1481: floor claim + refusal bounded by the dispatch cap
        // (45) against `node_digest_blocks`: 4 + 3 statements, 6 + 45
        // reads.
        name: "alarm pass (closure refusal)",
        statements: 7,
        rows_read: 51,
        rows_written: 6,
        wall_ms: 3,
    },
    DriveBudget {
        name: "GET /dispatch-cap",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 300,
    },
    DriveBudget {
        // stow#1039 provisional: the `DispatchCap` append and the wake
        // re-plan; the route runs no dispatch pass — the alarm armed at
        // `now` sends the freed slots' runs — so the cost is
        // independent of the dispatch cap: measured 1 append, no
        // claim reads.
        name: "POST /dispatch-cap",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 300,
    },
    DriveBudget {
        name: "GET /dispatch-rate",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 300,
    },
    DriveBudget {
        // stow#1568 provisional: the `DispatchRate` append and the wake
        // re-plan; the route runs no dispatch pass — the alarm armed at
        // `now` sends the freed claims' runs — so the cost is
        // independent of the rate: 1 append, no claim reads. Priced as
        // `POST /dispatch-cap`, which has the same shape; the workerd
        // absolute awaits a probe run.
        name: "POST /dispatch-rate",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 300,
    },
    DriveBudget {
        name: "GET /release-priority",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 300,
    },
    DriveBudget {
        // stow#1012 provisional: one `ReleasePriority` append and no
        // dispatch pass — ranks are read at claim time.
        name: "POST /release-priority",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 400,
    },
    DriveBudget {
        name: "GET /min-cli-version",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 300,
    },
    DriveBudget {
        // stow#1605 provisional: one `MinCliVersion` append and no
        // dispatch pass — priced as `POST /release-priority`, which has
        // the same shape.
        name: "POST /min-cli-version",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 400,
    },
    DriveBudget {
        name: "GET /cost-budget",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 300,
    },
    DriveBudget {
        // One `CostBudget` append and no dispatch pass — priced as
        // `POST /min-cli-version`, which has the same shape.
        name: "POST /cost-budget",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 400,
    },
    DriveBudget {
        // stow#1501: the `memory_line` row, read once per isolate (the
        // cold read priced here), and no wake: measured 1 statement,
        // 0 rows read (no row before a set), 0 written.
        name: "GET /memory-line",
        statements: 2,
        rows_read: 2,
        rows_written: 1,
        wall_ms: 300,
    },
    DriveBudget {
        // stow#1501: one upsert of the `memory_line` row, no graph
        // read: measured 1 statement, 0 rows read, 1 written.
        name: "POST /memory-line",
        statements: 2,
        rows_read: 2,
        rows_written: 2,
        wall_ms: 300,
    },
    DriveBudget {
        name: "POST /tasks/complete-run (success)",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 400,
    },
    DriveBudget {
        name: "POST /tasks/complete-run (failure)",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 300,
    },
    DriveBudget {
        name: "POST /tasks/run-update (in_progress)",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 150,
    },
    DriveBudget {
        // stow#1697: in-memory enterprise yield map with 60m TTL — zero SQLite I/O.
        name: "POST /enterprise/job-update",
        statements: 0,
        rows_read: 0,
        rows_written: 0,
        wall_ms: 50,
    },
    DriveBudget {
        // Re-claim mints at most the dispatch cap (45) ids from
        // `node_digest_blocks`: 2 + 3 statements, 4 + 45 reads.
        name: "alarm pass (stale recovery)",
        statements: 5,
        rows_read: 49,
        rows_written: 4,
        wall_ms: 300,
    },
    DriveBudget {
        // stow#1071: direct-probe recovery of a bound claim whose
        // `completed` delivery was lost. Steady state (0 missing bound
        // claims) pays 0 extra statements, 0 rows, and 0 GitHub calls.
        // For k missing bound claims (m settled): ceil(k / 16)
        // `node_digest_blocks` SELECTs (<= k rows read, no `json_each`)
        // + 1 batched `event_log` append (m rows read + m rows written).
        // For this k=1, m=1 drive: 2 + 2 statements, 4 + 2 reads,
        // 4 + 1 writes.
        name: "alarm pass (lost-delivery reconcile)",
        statements: 4,
        rows_read: 6,
        rows_written: 5,
        wall_ms: 300,
    },
    DriveBudget {
        // Completion's `RunFinished` append + inline pass's `Claims`
        // and `Bindings`, minting at most 45 claims from
        // `node_digest_blocks`: 5 + 3 statements, 7 + 45 reads.
        name: "POST /tasks/complete-run (dispatching)",
        statements: 8,
        rows_read: 52,
        rows_written: 7,
        wall_ms: 500,
    },
    DriveBudget {
        // Slice append + inline pass's claims (<= 3 statements, <= 45
        // reads) + full slice scan over `published_buckets` (<= 2
        // statements, <= 130 workerd reads): 5 + 3 + 2 statements,
        // 7 + 45 + 130 reads.
        name: "POST /index/published (dispatching)",
        statements: 10,
        rows_read: 182,
        rows_written: 7,
        wall_ms: 500,
    },
    DriveBudget {
        // Outcome merge (0 digest SQL writes; <= 1 probe digest
        // statement, <= 2 reads; <= 1 published lookup, <= 2 reads) +
        // inline claim pass (<= 3 digest statements, <= 45 reads):
        // 5 + 5 statements, 7 + 2 + 2 + 45 reads, 7 writes.
        name: "POST /requests/{id}/outcome (dispatching)",
        statements: 10,
        rows_read: 56,
        rows_written: 7,
        wall_ms: 500,
    },
    DriveBudget {
        name: "GET /scheduler/demand-feed/status",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 40,
    },
    DriveBudget {
        name: "POST /scheduler/demand-feed/begin (fresh)",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 60,
    },
    DriveBudget {
        name: "POST /scheduler/demand-feed/begin (rotation)",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 120,
    },
    DriveBudget {
        name: "POST /scheduler/demand-feed/page (append)",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 60,
    },
    DriveBudget {
        name: "POST /scheduler/demand-feed/page (replay)",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 50,
    },
    DriveBudget {
        name: "POST /scheduler/demand-feed/complete (nonempty)",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 60,
    },
    DriveBudget {
        name: "POST /scheduler/demand-feed/complete (empty)",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 50,
    },
    DriveBudget {
        // The 256-entry page walks a 384-slot closure, hitting at most
        // 384 `node_digest_blocks` buckets in ceil(384 / 16) = 24 direct
        // bound statements (no `json_each`): 4 + 24 statements,
        // 6 + 384 reads.
        name: "POST /scheduler/demand-feed/deliver (page apply)",
        statements: 28,
        rows_read: 390,
        rows_written: 6,
        wall_ms: 600,
    },
    DriveBudget {
        name: "POST /scheduler/demand-feed/deliver (terminal)",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 200,
    },
    DriveBudget {
        name: "POST /scheduler/demand-feed/deliver (replay)",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 80,
    },
    DriveBudget {
        name: "POST /scheduler/demand-feed/cleanup (full chunk)",
        statements: 3,
        rows_read: 5,
        rows_written: 5,
        wall_ms: 200,
    },
    DriveBudget {
        name: "POST /scheduler/demand-feed/cleanup (none obsolete)",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 60,
    },
    DriveBudget {
        // Fresh digests of the 1,000 new nodes stay in `digest_overlay`
        // (0 SQL writes on submit; flushed into <= 1,024
        // `node_digest_blocks` rows at the next snapshot). The merge's
        // 1,064 published-key lookups hit at most 64 `published_buckets`
        // rows in 2 direct bound statements (no `json_each`): 4 + 2
        // statements, 6 + 64 reads, 6 writes.
        name: "POST /tasks/submit (1k-node merge)",
        statements: 6,
        rows_read: 70,
        rows_written: 6,
        wall_ms: 5000,
    },
    DriveBudget {
        // 112 KiB snapshot rows (`STATEMENT_ROWS = 9`, staying under
        // V8's 128 KiB `kMaxRegularHeapObjectSize` so chunk strings stay
        // in `NEW_SPACE` instead of promoting to `LO_SPACE`; bound 850
        // snapshot rows in <= 95 SELECT statements) + 128 tail rows
        // (<= 9 pages) + 4 (watermark, meter, checkpoint) + tail
        // `published_buckets` reads (1k-node merge <= 64, feed event
        // graph <= 64, 4 single submits <= 4, 1 members scan <= 130 =
        // <= 262): 1,244 reads, 5 writes.
        name: "wake (snapshot + log replay)",
        statements: 225,
        rows_read: 1244,
        rows_written: 5,
        wall_ms: 5000,
    },
    DriveBudget {
        // Incremental snapshot: 112 KiB `snapshot_chunks` upserts
        // (`STATEMENT_ROWS = 9`, skipping no-op stale-tail DELETEs when
        // spans do not shrink) + `digest_overlay` flush into
        // `node_digest_blocks` (24 fresh slots moved off `Submit` ->
        // <= 24 touched buckets in <= 2 SELECT + <= 2 UPSERT, billing
        // <= 48 reads and <= 24 writes on workerd) + `published`
        // overlay flush into `published_buckets` (45 delta masks in 1
        // slice -> <= 45 touched buckets in <= 2 SELECT + <= 2 UPSERT,
        // billing <= 90 reads and <= 45 writes on workerd; capped at
        // <= 64 buckets per slice) + covered-log drop + meta + max_seq
        // + checkpoint.
        name: "snapshot write",
        statements: 45,
        rows_read: 225,
        rows_written: 208,
        wall_ms: 5000,
    },
];

/// One traffic lane's Worker CPU budget — isolate CPU per lane event,
/// relative to a fixed reference workload, measured by the Traffic cost
/// test's profiler pass (`stow-admin traffic-cost cpu`).
///
/// The measured quantity is the CPU the edge isolate spends executing
/// one event, sampled by V8's profiler through the dev inspector — the
/// Worker's own handler plus any scheduler Durable Object code the event
/// runs, which shares the isolate under `wrangler dev`. It therefore
/// reads at or above the Worker CPU Cloudflare bills for the event,
/// never below it.
///
/// Its milliseconds scale with the runner the pass lands on, so the
/// budget is not in milliseconds: the same pass profiles the reference
/// workload (`admin/src/traffic_cost/reference_workload.js`) in the same
/// isolate on the same runner, and a lane's figure is its CPU per event
/// over the reference's CPU. A budget of 0.25 lets one event spend a
/// quarter of what the reference spends, on whatever runner measures it.
#[derive(Debug, Clone, Copy)]
pub struct WorkerCpuBudget {
    /// The lane (`admin/src/traffic_cost/lanes.rs`) — the report row's
    /// key.
    pub lane: &'static str,
    /// Budgeted CPU per lane event over the reference workload's CPU.
    pub relative_cpu: f64,
}

impl WorkerCpuBudget {
    /// `true` when the measured per-event CPU, relative to the
    /// reference, exceeds the budget.
    #[must_use]
    pub fn over_budget(&self, relative_cpu: f64) -> bool {
        relative_cpu > self.relative_cpu
    }
}

/// The Worker CPU budget table, one row per traffic lane. A lane the
/// profiler pass measures without a row here fails the test, as a
/// scheduler route without a drive does.
///
/// How a row's number is derived: the lane's relative CPU per event —
/// the smallest of the profiler pass's three rounds over the reference,
/// read as `relative_cpu` from a Traffic cost run's `worker-cpu.json` —
/// times a 2× margin, rounded up to the next 0.05. The 2× is the same
/// headroom `DO_BUDGETS` keeps over its measured rows: room for ordinary
/// code growth, while a change that doubles a lane's CPU fails. Each
/// row's comment names the run and the measured value it came from.
///
/// Newly covered lanes initially share the bound of the existing route class
/// named in their comment; their own calibration requires the first measurement.
///
/// A budget is also bounded by the allowance, not only by the
/// measurement: `stow-admin traffic-cost project` prices every route
/// at its full budget — in the run's milliseconds, the budget times that
/// run's reference — under the launch model, fails when that month
/// passes `ALLOWANCE_FRACTION` of the Worker CPU allowance
/// (`cpu_ms_at_budget`), and prints each route's share of the allowance
/// at its measured figure and at its budget.
pub const WORKER_CPU_BUDGETS: &[WorkerCpuBudget] = &[
    // Fixed preheat entrypoints compose the existing dispatch and signed
    // webhook route-class bounds; these are bounds, not measurements.
    WorkerCpuBudget {
        lane: "preheat-release",
        relative_cpu: 0.60,
    },
    WorkerCpuBudget {
        lane: "preheat-scheduled",
        relative_cpu: 0.25,
    },
    WorkerCpuBudget {
        lane: "preheat-requested",
        relative_cpu: 0.35,
    },
    WorkerCpuBudget {
        lane: "preheat-in-progress",
        relative_cpu: 0.35,
    },
    WorkerCpuBudget {
        lane: "preheat-completed",
        relative_cpu: 0.35,
    },
    WorkerCpuBudget {
        lane: "preheat-cron-requested",
        relative_cpu: 0.35,
    },
    WorkerCpuBudget {
        lane: "preheat-cron-in-progress",
        relative_cpu: 0.35,
    },
    WorkerCpuBudget {
        lane: "preheat-cron-completed",
        relative_cpu: 0.35,
    },
    // Initial bounds from status-read, trusted-submit and workflow-callback,
    // respectively; these are route-class bounds, not measurements of new lanes.
    WorkerCpuBudget {
        lane: "health-probe",
        relative_cpu: 0.15,
    },
    WorkerCpuBudget {
        lane: "index-report",
        relative_cpu: 0.25,
    },
    WorkerCpuBudget {
        lane: "index-requested",
        relative_cpu: 0.35,
    },
    WorkerCpuBudget {
        lane: "build-requested",
        relative_cpu: 0.35,
    },
    WorkerCpuBudget {
        lane: "index-in-progress",
        relative_cpu: 0.35,
    },
    WorkerCpuBudget {
        lane: "index-completed",
        relative_cpu: 0.35,
    },
    WorkerCpuBudget {
        // Eight Analytics Engine SQL queries per page (stow#896);
        // Workers Cache serves the deployed route for an hour after
        // each. Run 40631853262: 0.149 (3.315 ms of 22.2 ms).
        lane: "stats",
        relative_cpu: 0.30,
    },
    WorkerCpuBudget {
        // A covered bundle streamed through the byte path — the
        // dominant CPU line at 9e5 events/mo. stow#738 measured 11–24 ms
        // mean on the deployed Worker, far above this local figure.
        // Run 40631853262: 0.041 (0.92 ms of 22.2 ms).
        lane: "bundle-fetch",
        relative_cpu: 0.10,
    },
    WorkerCpuBudget {
        // Counters and the pending human-lane index (stow#932).
        // Run 40637518261: 0.069 (1.645 ms of 23.7 ms).
        lane: "status-read",
        relative_cpu: 0.15,
    },
    WorkerCpuBudget {
        // Counters and the pending-age index (stow#932). The lane is
        // authenticated by an OIDC token, so its CPU includes the
        // signature check: 0.116 before OIDC (run 40637518261), 0.2547
        // with the check in wasm big-integer code (release gate run
        // 40907504842), now WebCrypto with the key imported once per
        // `kid` (stow#1088).
        lane: "admin-status",
        relative_cpu: 0.25,
    },
    WorkerCpuBudget {
        // Run 40631853262: 0.319 (7.09 ms of 22.2 ms).
        lane: "queue-read",
        relative_cpu: 0.65,
    },
    WorkerCpuBudget {
        // Run 40631853262: 0.136 (3.025 ms of 22.2 ms).
        lane: "queue-mutate",
        relative_cpu: 0.30,
    },
    WorkerCpuBudget {
        // Run 40631853262: 0.118 (2.625 ms of 22.2 ms).
        lane: "trusted-submit",
        relative_cpu: 0.25,
    },
    WorkerCpuBudget {
        // One whole lifecycle: two scheduler mutations and three signed
        // deliveries, composed from their existing per-request bounds.
        lane: "human-lifecycle",
        relative_cpu: 3.0f64.mul_add(0.35, 2.0 * 0.25),
    },
    WorkerCpuBudget {
        // Run 40631853262: 0.038 (0.85 ms of 22.2 ms).
        lane: "admission",
        relative_cpu: 0.10,
    },
    WorkerCpuBudget {
        // Run 40631853262: 0.113 (2.51 ms of 22.2 ms).
        lane: "enqueue-redeem",
        relative_cpu: 0.25,
    },
    WorkerCpuBudget {
        // The signed `workflow_run` callback: HMAC check, the run's
        // title decode and the forward to the scheduler.
        // Run 40631853262: 0.161 (3.575 ms of 22.2 ms).
        lane: "workflow-callback",
        relative_cpu: 0.35,
    },
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use time::macros::datetime;

    use super::*;

    #[test]
    fn allowances_default_to_workers_paid_values() {
        let allowances = CloudflareAllowances::from_lookup(|_| None).expect("default");
        assert_eq!(allowances, CloudflareAllowances::default());
        assert!((allowances.do_rows_read_monthly - DO_ROWS_READ_MONTHLY).abs() < f64::EPSILON);
        assert!(
            (allowances.do_rows_written_monthly - DO_ROWS_WRITTEN_MONTHLY).abs() < f64::EPSILON
        );
        assert!((allowances.do_requests_monthly - DO_REQUESTS_MONTHLY).abs() < f64::EPSILON);
        assert!(
            (allowances.do_duration_gb_s_monthly - DO_DURATION_GB_S_MONTHLY).abs() < f64::EPSILON
        );
        assert!(
            (allowances.worker_requests_monthly - WORKER_REQUESTS_MONTHLY).abs() < f64::EPSILON
        );
        assert!((allowances.worker_cpu_ms_monthly - WORKER_CPU_MS_MONTHLY).abs() < f64::EPSILON);
    }

    #[test]
    fn allowances_accept_unbounded_operator_values_and_reject_malformed() {
        let overrides = BTreeMap::from([
            (STOW_CF_DO_ROWS_READ_MONTHLY_ENV, "1e18"),
            (STOW_CF_DO_ROWS_WRITTEN_MONTHLY_ENV, "1"),
            (STOW_CF_DO_REQUESTS_MONTHLY_ENV, "2500000"),
            (STOW_CF_DO_DURATION_GB_S_MONTHLY_ENV, "0.5"),
            (STOW_CF_WORKER_REQUESTS_MONTHLY_ENV, "50000000"),
            (STOW_CF_WORKER_CPU_MS_MONTHLY_ENV, "120000000"),
        ]);
        let parsed =
            CloudflareAllowances::from_lookup(|name| overrides.get(name).map(|v| (*v).to_owned()))
                .expect("custom");
        assert!((parsed.do_rows_read_monthly - 1e18).abs() < 1.0);
        assert!((parsed.do_rows_written_monthly - 1.0).abs() < f64::EPSILON);
        assert!((parsed.do_requests_monthly - 2_500_000.0).abs() < f64::EPSILON);
        assert!((parsed.do_duration_gb_s_monthly - 0.5).abs() < f64::EPSILON);
        assert!((parsed.worker_requests_monthly - 50_000_000.0).abs() < f64::EPSILON);
        assert!((parsed.worker_cpu_ms_monthly - 120_000_000.0).abs() < f64::EPSILON);

        for bad in ["0", "-10", "nan", "inf", "abc"] {
            assert!(
                parse_allowance(STOW_CF_DO_REQUESTS_MONTHLY_ENV, Some(bad), 1.0).is_err(),
                "{bad} must fail"
            );
        }
        assert!(
            (parse_allowance(STOW_CF_DO_REQUESTS_MONTHLY_ENV, Some("  "), 42.0).expect("blank")
                - 42.0)
                .abs()
                < f64::EPSILON
        );
    }

    #[test]
    fn billing_anchor_computes_cycle_bounds_and_day_windows() {
        assert_eq!(BillingAnchor::parse(None).expect("default").day, 1);
        assert_eq!(BillingAnchor::parse(Some("  ")).expect("blank").day, 1);
        assert_eq!(BillingAnchor::parse(Some("15")).expect("15").day, 15);
        for bad in ["0", "32", "-1", "15.5", "first"] {
            assert!(BillingAnchor::parse(Some(bad)).is_err(), "{bad} must fail");
        }

        // Before anchor day -> cycle starts in the previous month.
        let anchor = BillingAnchor { day: 15 };
        let now = datetime!(2026-10-10 06:00:00 UTC);
        let (start, end) = anchor.cycle_bounds(now).expect("bounds");
        assert_eq!(start, datetime!(2026-09-15 00:00:00 UTC));
        assert_eq!(end, datetime!(2026-10-15 00:00:00 UTC));
        assert!((anchor.hours_in_cycle(now).expect("hours") - 720.0).abs() < f64::EPSILON);
        let windows = anchor.day_windows(now).expect("windows");
        assert_eq!(windows.first().expect("first").0, start);
        assert_eq!(windows.last().expect("last").1, now);
        assert_eq!(windows.len(), 26); // 16 days in Sep (15..=30) + 9 full days + 6h in Oct

        // On/after anchor day -> cycle starts in current month.
        let on_anchor = datetime!(2026-10-15 00:00:00 UTC);
        let (start, end) = anchor.cycle_bounds(on_anchor).expect("bounds");
        assert_eq!(start, datetime!(2026-10-15 00:00:00 UTC));
        assert_eq!(end, datetime!(2026-11-15 00:00:00 UTC));
        assert_eq!(anchor.day_windows(on_anchor).expect("empty").len(), 0);

        // Year rollover: Jan 5 with anchor day 20 -> Dec 20 of previous year.
        let jan = datetime!(2026-01-05 12:00:00 UTC);
        let (start, end) = (BillingAnchor { day: 20 }).cycle_bounds(jan).expect("jan");
        assert_eq!(start, datetime!(2025-12-20 00:00:00 UTC));
        assert_eq!(end, datetime!(2026-01-20 00:00:00 UTC));

        // Short-month clamping: anchor day 31 on Mar 10 -> Feb 28 to Mar 31.
        let mar = datetime!(2026-03-10 00:00:00 UTC);
        let (start, end) = (BillingAnchor { day: 31 }).cycle_bounds(mar).expect("mar");
        assert_eq!(start, datetime!(2026-02-28 00:00:00 UTC));
        assert_eq!(end, datetime!(2026-03-31 00:00:00 UTC));
    }
}
