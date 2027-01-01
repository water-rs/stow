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
/// Hours in the longest calendar month, 31 days (`744.0`) — the strictest
/// hourly-pace divisor `watchdog` uses (`allowance / 744h`).
pub const HOURS_IN_LONGEST_MONTH: f64 = 31.0 * 24.0;
/// Cloudflare Durable Objects idle hibernation tail after a request or
/// alarm finishes before duration billing stops (~10 s).
/// <https://developers.cloudflare.com/durable-objects/platform/pricing/>
pub const DO_IDLE_HIBERNATION_SECS: f64 = 10.0;
/// Physical upper cap on monthly Durable Object duration for a single
/// object in a 31-day month, in GB-s (`342,835.2 GB-s`).
///
/// Duration is billed per object for every second it is active, shared
/// across all requests active on it at once, so each object bills at
/// most its billed memory for every second of the month. The release
/// gate models active duration from preheat drain and traffic occupancy
/// and caps the total here against the 80% (`ALLOWANCE_FRACTION`) line.
/// <https://developers.cloudflare.com/durable-objects/platform/pricing/>
pub const DO_DURATION_CEILING_GB_S_MONTHLY: f64 = DO_OBJECTS * DO_BILLED_GB * LONGEST_MONTH_SECONDS;

/// Watchdog steady-peak hourly pace alert multiplier (200% of
/// `allowance / 744h`, matching `STOW_WATCHDOG_HOURLY_ALERT_PERCENTS`).
pub const WATCHDOG_HOURLY_STEADY_PACE_MULTIPLIER: f64 = 2.0;
/// Watchdog burst hourly pace alert multiplier (300% of
/// `allowance / 744h`, matching `STOW_WATCHDOG_HOURLY_ALERT_PERCENTS`).
pub const WATCHDOG_HOURLY_BURST_PACE_MULTIPLIER: f64 = 3.0;

/// A Durable Object isolate's memory limit — JavaScript heap and Wasm
/// together — as Cloudflare publishes it: 128 MB.
/// <https://developers.cloudflare.com/durable-objects/platform/limits/>
pub const ISOLATE_MEMORY_BYTES: u64 = 128_000_000;

/// Default for `STOW_SCHEDULER_SMALL_MEMORY_LINE` (85 MB): the hard
/// wake ceiling and small-submission line.
///
/// Leaves 43 MB of [`ISOLATE_MEMORY_BYTES`] for transient buffers, JS
/// heap, and allocator fragmentation.
pub const DEFAULT_SMALL_MEMORY_LINE: u64 = ISOLATE_MEMORY_BYTES - 43_000_000;

/// Default for `STOW_SCHEDULER_MEMORY_LINE` (75 MB): resident graph
/// line above which large submissions enter the SQLite backlog.
pub const DEFAULT_NORMAL_MEMORY_LINE: u64 = DEFAULT_SMALL_MEMORY_LINE - 10_000_000;

/// Watchdog `scheduler.memory` alert threshold: 80% of
/// [`DEFAULT_SMALL_MEMORY_LINE`] (68 MB).
pub const MEMORY_ALERT_LINE: u64 = DEFAULT_SMALL_MEMORY_LINE * 80 / 100;

/// Size of one scheduler graph `Node` record in bytes, pinned by unit
/// test in `stow-edge`.
pub const GRAPH_NODE_BYTES: usize = 44;
/// Size of one scheduler graph `State` record in bytes, pinned by unit
/// test in `stow-edge`.
pub const GRAPH_STATE_BYTES: usize = 24;
/// Size of one ready-queue entry `(i64, u32)` in bytes.
pub const GRAPH_READY_ENTRY_BYTES: usize = 16;
/// Size of one staged slice mask entry (`[u8; 16]` key + `u8` mask) in
/// bytes.
pub const GRAPH_STAGED_MASK_ENTRY_BYTES: usize = 17;
/// Pointer width of the deployed `wasm32-unknown-unknown` Durable Object
/// isolate, in bytes.
pub const WASM32_POINTER_BYTES: usize = 4;

/// Keys a `std::collections::BTreeMap` / `BTreeSet` node holds at most
/// (`2 * B - 1` with `B = 6`).
const BTREE_NODE_KEYS: usize = 11;
/// Keys an average B-tree node holds under insert growth (~2/3 full).
const BTREE_NODE_FILL: usize = 7;

/// Heap bytes of a B-tree of `len` entries of `entry` bytes each for a
/// target with `pointer_bytes`-byte pointers.
#[must_use]
pub const fn btree_bytes_for_pointer(len: u64, entry: u64, pointer_bytes: u64) -> u64 {
    let header = 2 * pointer_bytes;
    let leaf = header + (BTREE_NODE_KEYS as u64) * entry;
    let internal = leaf + ((BTREE_NODE_KEYS + 1) as u64) * pointer_bytes;
    let leaves = len.div_ceil(BTREE_NODE_FILL as u64);
    leaves * leaf + leaves.div_ceil(BTREE_NODE_FILL as u64) * internal
}

/// Counts the scheduler resident-bytes formula reads: node/state/edge
/// arenas, interned strings and text bytes, ready-queue entries, and
/// staged full slice report masks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResidentCounts {
    /// Node slots, freed ones included until the next compaction.
    pub nodes: u64,
    /// State slots, vacant ones included.
    pub states: u64,
    /// Dependency edges.
    pub edges: u64,
    /// Interned strings.
    pub strings: u64,
    /// Bytes of interned text.
    pub text: u64,
    /// Entries of the ready queues.
    pub ready: u64,
    /// Folded `(IdKey -> mask)` entries held in staged full slice reports.
    pub staged_masks: u64,
}

impl ResidentCounts {
    /// Exact resident-graph footprint by formula for a target with
    /// `pointer_bytes`-byte pointers (4 on `wasm32-unknown-unknown`, 8 on
    /// 64-bit hosts).
    #[must_use]
    pub const fn resident_bytes_for_pointer(&self, pointer_bytes: usize) -> u64 {
        const fn arena(records: u64, record: u64) -> u64 {
            // SplitVec::with_growth allocates its first fragment at construction.
            // Price that fragment even when compaction has since freed it.
            let chunks = if records == 0 {
                1
            } else {
                records.div_ceil(1024)
            };
            chunks * 1024 * record
        }
        const fn table(entries: u64) -> u64 {
            let cap = (entries * 8).div_ceil(7);
            let cap = if cap < 8 { 8 } else { cap };
            // Every probe slot holds one three-byte resident index.
            cap * 3
        }
        let ptr = pointer_bytes as u64;
        arena(self.nodes, GRAPH_NODE_BYTES as u64)
            + arena(self.states, GRAPH_STATE_BYTES as u64)
            + self.states.div_ceil(8)
            + self.text.next_power_of_two()
            + self.strings * 4
            + table(self.strings)
            + 2 * table(self.nodes)
            // Forward dependencies and reverse owners are three-byte node indices.
            + 2 * arena(self.edges, 3)
            // Each group of eight edges shares four shape bytes and one fulfillment byte.
            + arena(self.edges.div_ceil(8), 5)
            + arena(self.nodes + 1, 4)
            + self.nodes.div_ceil(8)
            + btree_bytes_for_pointer(self.ready, GRAPH_READY_ENTRY_BYTES as u64, ptr)
            + btree_bytes_for_pointer(self.staged_masks, GRAPH_STAGED_MASK_ENTRY_BYTES as u64, ptr)
    }

    /// Resident-graph footprint on the deployed `wasm32-unknown-unknown`
    /// Durable Object isolate.
    #[must_use]
    pub const fn resident_bytes_wasm32(&self) -> u64 {
        self.resident_bytes_for_pointer(WASM32_POINTER_BYTES)
    }

    /// Resident-graph footprint for the compiled target's pointer width.
    #[must_use]
    pub const fn resident_bytes_target(&self) -> u64 {
        self.resident_bytes_for_pointer(size_of::<usize>())
    }
}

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
///
/// Only Durable Object requests use [`DO_REQUEST_ALLOWANCE_FRACTION`]
/// (90%); every other metered dimension — including Durable Object
/// duration — is held to this 80% line.
///
/// The release gate's monthly projection bounds other dimensions' totals —
/// user traffic plus preheat — at this fraction of its allowance
/// (`stow-admin traffic-cost project`); the in-edge breaker derives
/// its runtime daily guard from it through [`DAILY_SHARE`].
pub const ALLOWANCE_FRACTION: f64 = 0.8;

/// Monthly request budget for the scheduler Durable Object.
pub const DO_REQUEST_ALLOWANCE_FRACTION: f64 = 0.9;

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
        // stow#1378: the in-flight rows' task ids are minted from their
        // digest rows in one statement. A digest read bills two rows
        // read (the `json_each` list row and the `node_digests` row;
        // the sqlite test backend's meter counts only the table row).
        // The bound is the in-flight section, at most the dispatch cap
        // (45 at the gate's settings): 4 + 2×45 reads, 2 + 1 statements.
        name: "GET /admin/status",
        statements: 3,
        rows_read: 94,
        rows_written: 4,
        wall_ms: 200,
    },
    DriveBudget {
        // stow#1378: a listing mints the task id of each unnamed row it
        // returns and, for a blocked row, its failed dependency's, from
        // digest rows in one statement; each digest read bills two rows
        // read (the list row and the table row; the sqlite test
        // backend's meter counts only the table row). The bound is
        // `ADMIN_LIST_LIMIT` (500) rows plus at most as many blocked-by
        // ids: 4 + 2×1,000 reads, 2 + 1 statements, at any population.
        name: "GET /tasks",
        statements: 3,
        rows_read: 2004,
        rows_written: 4,
        wall_ms: 150,
    },
    DriveBudget {
        // stow#1378: failed rows name no blocked-by id, so the bound is
        // `ADMIN_LIST_LIMIT` (500) digest reads of two rows each:
        // 4 + 2×500, 2 + 1.
        name: "GET /tasks?status=failed",
        statements: 3,
        rows_read: 1004,
        rows_written: 4,
        wall_ms: 150,
    },
    DriveBudget {
        // stow#1378: as the unfiltered listing — a pending row may be
        // blocked: 4 + 2×(500 rows + 500 blocked-by ids) reads,
        // 2 + 1 statements.
        name: "GET /tasks?status=pending",
        statements: 3,
        rows_read: 2004,
        rows_written: 4,
        wall_ms: 150,
    },
    DriveBudget {
        // stow#1378: as the unfiltered listing — every row is blocked
        // and names its failed dependency: 4 + 2×(500 + 500) reads,
        // 2 + 1 statements.
        name: "GET /tasks?status=blocked",
        statements: 3,
        rows_read: 2004,
        rows_written: 4,
        wall_ms: 200,
    },
    DriveBudget {
        // stow#1378: as the unfiltered listing: 4 + 2×(500 + 500)
        // reads, 2 + 1 statements.
        name: "GET /tasks?target=…",
        statements: 3,
        rows_read: 2004,
        rows_written: 4,
        wall_ms: 150,
    },
    DriveBudget {
        // stow#1378: a listing like the others, bounded by
        // `ADMIN_LIST_LIMIT` rather than by the name's version set:
        // 4 + 2×(500 + 500) reads, 2 + 1 statements.
        name: "GET /tasks?crate=…",
        statements: 3,
        rows_read: 2004,
        rows_written: 4,
        wall_ms: 150,
    },
    DriveBudget {
        // stow#1378: as the unfiltered listing: 4 + 2×(500 + 500)
        // reads, 2 + 1 statements.
        name: "GET /tasks?older_than=86400",
        statements: 3,
        rows_read: 2004,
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
    // One waiting part read for preview, comparison and readback.
    // The part and the byte counter are the only rows updated.
    DriveBudget {
        name: "POST /tasks/script-scan",
        statements: 5,
        rows_read: 5,
        rows_written: 2,
        wall_ms: 600,
    },
    // One replacement submission plus a checked handoff in the same turn.
    DriveBudget {
        name: "POST /tasks/script-migration",
        statements: 8,
        rows_read: 13,
        rows_written: 11,
        wall_ms: 600,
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
        // stow#1378: the tree's fresh nodes upsert their digest rows (at
        // most the tree's 2 nodes: 2 written, 1 statement) and the
        // post-merge probe mints at most one blocked-by id per root
        // (2 roots: 2 read, 1 statement). A digest write bills two rows
        // read and one written, a digest read two rows read: 4 + 2
        // statements, 6 + 2×2 + 2×2 reads, 6 + 2 writes.
        //
        // stow#1379: the merge reads the published mask of the nodes it
        // touches from the `published` table in one keyed statement. A
        // keyed read through `JOIN json_each` bills one row read per
        // key named and one per key found (workerd, 1M queue rows). The
        // tree names 2 keys and its one node with a row is the most it
        // can find: 6 + 1 statements, 14 + 2 + 1 reads.
        name: "POST /requests/{id}/outcome",
        statements: 7,
        rows_read: 17,
        rows_written: 8,
        wall_ms: 600,
    },
    DriveBudget {
        name: "POST /enqueue (untrusted)",
        statements: 2,
        rows_read: 4,
        rows_written: 4,
        wall_ms: 300,
    },
    DriveBudget {
        // stow#1378: the batch's fresh nodes (3 named nodes over its two
        // trees) upsert their digest rows in one statement; a digest
        // write bills two rows read and one written: 4 + 1 statements,
        // 6 + 2×3 reads, 6 + 3 writes.
        //
        // stow#1379: the batch reads the published masks of the nodes
        // its trees touch in one keyed statement, one row read per key
        // named and one per key found. The trees name 34 keys and gate
        // on 31 published nodes, the most the read can find: 4 + 1 + 1
        // statements, 12 + 34 + 31 reads.
        name: "POST /enqueue (untrusted accept)",
        statements: 6,
        rows_read: 77,
        rows_written: 9,
        wall_ms: 600,
    },
    DriveBudget {
        // stow#1378: as the untrusted accept — 3 fresh nodes, one digest
        // upsert statement: 3 + 1 statements, 5 + 2×3 reads, 5 + 3
        // writes.
        //
        // stow#1379: one keyed statement reads the published masks the
        // batch touches; it names one key and finds none (one row read
        // per key named, one per key found): 3 + 1 + 1 statements, 11 +
        // 1 reads.
        name: "POST /admin/enqueue (trusted)",
        statements: 5,
        rows_read: 12,
        rows_written: 8,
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
        // stow#1378: one fresh node, one digest upsert statement:
        // 3 + 1 statements, 5 + 2×1 reads (a digest write bills two
        // rows read), 5 + 1 writes.
        //
        // stow#1379: plus one keyed published read, which names the one
        // fresh node and finds no key (one row read per key named, one
        // per key found): 3 + 1 + 1 statements, 7 + 1 reads.
        name: "POST /tasks/submit (operations)",
        statements: 5,
        rows_read: 8,
        rows_written: 6,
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
        // stow#1501: one one-part entry — head read, keyed published
        // read, the merge's append and digest upsert, the delete and the
        // tally upserts, each write billing the row it reads: measured
        // on workerd 7 statements, 8 rows read, 5 written. Bounded per
        // pass by one request body of stored text.
        name: "backlog admission",
        statements: 14,
        rows_read: 16,
        rows_written: 10,
        wall_ms: 400,
    },
    DriveBudget {
        // stow#1378: as the operations lane — one fresh node; stow#1379:
        // and its one keyed published read, one key named and none found.
        name: "POST /tasks/submit (preheat)",
        statements: 5,
        rows_read: 8,
        rows_written: 6,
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
        // stow#1378: as the operations lane — one fresh node; stow#1379:
        // and its one keyed published read, one key named and none found.
        name: "POST /tasks/submit (inexact-hit)",
        statements: 5,
        rows_read: 8,
        rows_written: 6,
        wall_ms: 400,
    },
    DriveBudget {
        // stow#1378: each task the batch touches mints its id from its
        // digest row in one statement; a digest read bills two rows
        // read. The drive's closure is its keyed root plus the root's
        // 11 unmet dependencies, a fixture constant: 5 + 2×12 reads,
        // 3 + 1 statements.
        name: "POST /demand",
        statements: 4,
        rows_read: 29,
        rows_written: 5,
        wall_ms: 500,
    },
    DriveBudget {
        // stow#1378: the inline claim pass mints the ids it claims from
        // their digest rows in one statement, two rows read per digest
        // read; claims are bounded by the dispatch cap (45 at the
        // gate's settings): 4 + 1 statements, 6 + 2×45 reads.
        //
        // stow#1379: a full report reads the slice's members from the
        // `published` table, paged 4,096 to a statement. The drive's
        // slice holds 50 members, which workerd bills as 101 rows read
        // (two a member and the row that ends the range; 1M queue
        // rows): +1 statement, +101 reads.
        name: "POST /index/published (full)",
        statements: 6,
        rows_read: 197,
        rows_written: 6,
        wall_ms: 500,
    },
    DriveBudget {
        // stow#1378: as the full report — claims bounded by the dispatch
        // cap: 4 + 1 statements, 6 + 2×45 reads.
        name: "POST /index/published (part)",
        statements: 5,
        rows_read: 96,
        rows_written: 6,
        wall_ms: 500,
    },
    DriveBudget {
        // stow#1378: as the full report — claims bounded by the dispatch
        // cap: 4 + 1 statements, 6 + 2×45 reads.
        //
        // stow#1379: the delta reads the published masks of the nodes
        // it changes in one keyed statement, one row read per key named
        // and one per key found. It names 45 nodes of which 30 hold a
        // row, and 45 is the most a report of this size can find: +1
        // statement, +45 + 45 reads.
        name: "POST /index/published (delta)",
        statements: 6,
        rows_read: 186,
        rows_written: 6,
        wall_ms: 500,
    },
    DriveBudget {
        // stow#1378: the claim mints its ids from their digest rows in
        // one statement, two rows read per digest read, at most the
        // dispatch cap (45): 3 + 1 statements, 5 + 2×45 reads.
        name: "alarm pass (floor claim)",
        statements: 4,
        rows_read: 95,
        rows_written: 5,
        wall_ms: 3,
    },
    DriveBudget {
        // stow#1378: as the floor claim — claims bounded by the dispatch
        // cap (45): 4 + 1 statements, 6 + 2×45 reads.
        name: "alarm pass",
        statements: 5,
        rows_read: 96,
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
        // stow#1481 provisional: the floor claim plus the refusal. A
        // refused task takes a slot of the pass, so the digest reads
        // stay at most the dispatch cap (45) in one statement, two rows
        // read each, and the refusals add ONE `ClosuresRefused` row to
        // the `Claims` append: 4 + 1 statements, 6 + 2×45 reads. The
        // host gate measured 3/17/2 against the floor claim's 2/7/1;
        // the workerd absolute awaits a probe run.
        name: "alarm pass (closure refusal)",
        statements: 5,
        rows_read: 96,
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
        // One queued part: seek, conditional write, readback, tail seek.
        // A page stops at the replay row or admission byte boundary.
        name: "POST /repack-backlog",
        statements: 4,
        rows_read: 4,
        rows_written: 1,
        wall_ms: 400,
    },
    DriveBudget {
        // 1,024 indexed inserts, readback and exact membership probes.
        name: "POST /rebuild-membership",
        statements: 3,
        rows_read: 5 * 1024,
        rows_written: 2 * 1024,
        wall_ms: 500,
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
        // stow#1819: in-memory enterprise occupancy snapshot with 45m TTL — zero SQLite I/O.
        name: "POST /enterprise/occupancy",
        statements: 0,
        rows_read: 0,
        rows_written: 0,
        wall_ms: 50,
    },
    DriveBudget {
        // stow#1378: the re-claim mints its ids from digest rows, one
        // read each in one statement; the stale claims are in flight,
        // so at most the dispatch cap (45); two rows read per digest
        // read: 2 + 1 statements, 4 + 2×45 reads.
        name: "alarm pass (stale recovery)",
        statements: 3,
        rows_read: 94,
        rows_written: 4,
        wall_ms: 300,
    },
    DriveBudget {
        // stow#1071: direct-probe recovery of a bound claim whose
        // `completed` delivery was lost. Steady state (0 missing bound
        // claims) pays 0 extra statements, 0 rows, and 0 GitHub calls.
        // For k missing bound claims (m settled): 1 `node_digests` SELECT
        // (2*k rows read on workerd) + 1 batched `event_log` append
        // (m rows read + m rows written), plus k direct
        // `GET /repos/{repo}/actions/runs/{id}` calls (concurrency cap 4)
        // and 1 GHCR manifest GET per success (or 1 attempt-jobs GET per
        // non-cancelled failure). For this k=1, m=1 drive: 2 + 2 statements,
        // 4 + 3 reads, 4 + 1 writes.
        name: "alarm pass (lost-delivery reconcile)",
        statements: 4,
        rows_read: 7,
        rows_written: 5,
        wall_ms: 300,
    },
    DriveBudget {
        // stow#940 provisional: the completion's `RunFinished` append
        // (durable before the pass), then the inline pass's `Claims`
        // and `Bindings` — the host gate measured 3/3/3; the workerd
        // absolute awaits a mock-stack `stow-admin scheduler budget`
        // run.
        // stow#1378: the pass's claims mint their ids from digest rows,
        // at most the dispatch cap (45) in one statement, two rows
        // read per digest read: 5 + 1 statements, 7 + 2×45 reads.
        name: "POST /tasks/complete-run (dispatching)",
        statements: 6,
        rows_read: 97,
        rows_written: 7,
        wall_ms: 500,
    },
    DriveBudget {
        // stow#940 provisional: the slice append plus the inline
        // pass's `Claims` and `Bindings` — host-measured 3/3/3; the
        // workerd absolute awaits the same probe run.
        // stow#1378: claims bounded by the dispatch cap (45), one
        // statement, two rows read per digest read: 5 + 1 statements,
        // 7 + 2×45 reads.
        // stow#1379: the report is the full drive's, so it reads its
        // slice's members from the `published` table: +1 statement,
        // +101 reads (the full drive's 50 members).
        name: "POST /index/published (dispatching)",
        statements: 7,
        rows_read: 198,
        rows_written: 7,
        wall_ms: 500,
    },
    DriveBudget {
        // stow#940 provisional: the outcome's merge rows plus the
        // inline pass's `Claims` and `Bindings` — host-measured 3/3/3;
        // the workerd absolute awaits the same probe run.
        // stow#1378: the outcome's costs (2 fresh digest writes, 2
        // probe reads) plus claims bounded by the dispatch cap (45); a
        // digest write bills two rows read and one written, a digest
        // read two rows read: 5 + 3 statements, 7 + 2×2 + 2×2 + 2×45
        // reads, 7 + 2 writes.
        // stow#1379: plus the outcome's keyed published read, naming 2
        // keys and finding at most its one gated node: +1 statement,
        // +2 + 1 reads.
        name: "POST /requests/{id}/outcome (dispatching)",
        statements: 9,
        rows_read: 108,
        rows_written: 9,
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
        // stow#1378: the page's demand pass mints the id of each task
        // it touches from its digest row, one read each in one
        // statement. The drive's 256-entry page walks a closure of
        // exactly 256 roots + 128 dependencies (the event graph's
        // construction); two rows read per digest read: 6 + 2×384
        // reads, 4 + 1 statements.
        name: "POST /scheduler/demand-feed/deliver (page apply)",
        statements: 5,
        rows_read: 774,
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
        // stow#1378: the merge upserts its fresh slots' digest rows in
        // the same turn; a digest write bills two rows read and one
        // written per fresh node. The tree has 1,000 fresh nodes
        // (`MERGE_NODES`), under the 4,096 a statement carries: 4 + 1
        // statements, 6 + 2×1,000 reads, 6 + 1,000 writes.
        //
        // stow#1379: one keyed statement reads the published masks of
        // the 1,064 nodes the merge touches (under the 4,096 a statement
        // carries), one row read per key named and one per key found.
        // Only the tree's 64 pool leaves it gates on can hold a row: +1
        // statement, +1,064 + 64 reads. Measured on workerd: 4
        // statements, 3,130 rows read.
        name: "POST /tasks/submit (1k-node merge)",
        statements: 6,
        rows_read: 3134,
        rows_written: 1006,
        wall_ms: 5000,
    },
    DriveBudget {
        // stow#931 added the meter row's read and the wake
        // checkpoint's `UPDATE .. RETURNING` — +2 statements, +3
        // billed reads (the UPDATE reads the row it changes plus the
        // RETURNING row on workerd, release gate run 40186665163; the
        // host backend bills it identically), +1 billed write over
        // the pre-#931 row by construction.
        //
        // stow#1380: rows are billed, statements are not, and a
        // snapshot row is 64 KiB (`CHUNK_TEXT_BYTES`) read 16 to a
        // statement (`STATEMENT_ROWS`). The largest fixture the gate
        // seeds (1M queue rows, 721,412 nodes, ~87 MB of snapshot
        // text) is 1,415 rows on workerd (1,404 on the host): 1,325
        // full rows plus the closing row of each range. The bound is
        // 96 statements x 16 = 1,536 snapshot rows, 8.5% over that. The
        // log tail reads in pages of 16 rows (`LOG_PAGE_ROWS`); the
        // fixture's tail is bounded at 128 rows, eight full pages and
        // the short one that ends the read. Statements: 96 snapshot +
        // 1 watermark + 1 meter row + 9 tail pages + 1 checkpoint =
        // 108. Rows read: 1,536 snapshot + 128 tail + 1 watermark + 1
        // meter + 2 checkpoint (UPDATE .. RETURNING) = 1,668. Measured
        // on workerd: 98 statements, 1,517 rows read.
        //
        // stow#1379: the published masks are no longer snapshot rows:
        // the same fixture is 1,260 rows on workerd, and the snapshot
        // bound drops to 85 statements x 16 = 1,360 rows, 7.9% over
        // that. The replay adds the published reads of the tail's
        // events: at most one statement per tail row (128), a keyed
        // read billing one row per key named and one per key found.
        // The fixture's tail merges name 1,452 keys (the 1,000-node
        // merge 1,064, the feed's event graph 384, four single-node
        // submits) and find the merge's 64 pool leaves, and one members
        // page reads 2 rows: 1,518. Statements: 85 snapshot + 1
        // watermark + 1 meter row + 9 tail pages + 1 checkpoint + 128
        // published = 225. Rows read: 1,360 snapshot + 128 tail + 4 +
        // 1,518 published = 3,010. Measured on workerd: 96 statements,
        // 2,893 rows read.
        // Snapshot rows raised from 64 KiB (`STATEMENT_ROWS = 16`) to
        // 112 KiB (`STATEMENT_ROWS = 9`, staying under V8's 128 KiB
        // `kMaxRegularHeapObjectSize` so chunk strings stay in
        // `NEW_SPACE` instead of promoting to `LO_SPACE`): 9 × 112 KiB
        // keeps the ~1 MiB per-statement payload bound while cutting
        // `snapshot_chunks` row counts ~1.75× (bound 850 snapshot rows,
        // <= 95 SELECT statements). Rows read: 850 snapshot + 128 tail
        // + 4 (watermark, meter, checkpoint) + 1,518 published = 2,500.
        name: "wake (snapshot + log replay)",
        statements: 225,
        rows_read: 2500,
        rows_written: 5,
        wall_ms: 5000,
    },
    DriveBudget {
        // stow#931 added the snapshot checkpoint's `UPDATE ..
        // RETURNING` after the covered-log drop — +1 statement, +2
        // billed reads (the changed row plus the RETURNING row,
        // release gate run 40186665163), +1 billed write by
        // construction; the host delta matches.
        //
        // stow#1379: the published masks are no longer snapshot rows, so
        // the batch's slice report dirties no published bucket. The turn
        // writes the overlay's changes to the `published` table instead,
        // through `json_each` at 4,096 to a statement (one upsert, one
        // delete for retired keys); the report's 45 changed masks bill
        // 45 rows read and 45 written. workerd bills an upserted
        // snapshot row as a row read as well.
        //
        // With 112 KiB snapshot rows (`CHUNK_TEXT_BYTES = 112 * 1024`,
        // `STATEMENT_ROWS = 9`), the widest ranges (`nodes`, `edges`,
        // `intern`) fit in at most 8 rows instead of 13, and persisted
        // per-span row tracking skips no-op stale-tail `DELETE`s when a
        // span does not shrink. The batch dirties 18 spans (6 fixed +
        // 2 × `fixture::DELTA_DEPENDENTS` = 18): at most 144 upserted
        // rows (<= 16 upsert statements).
        // Rows written: 144 upserts + 16 covered-log rows + 2 meta +
        // 1 checkpoint + 45 published = 208.
        // Rows read: 144 upserts + 16 covered-log rows + 1 covered-seq +
        // 2 checkpoint + 2 meta + 45 published + 15 headroom = 225.
        name: "snapshot write",
        statements: 39,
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
    // Fixed preheat entrypoints compose the existing dispatch route-class
    // bounds; these are bounds, not measurements.
    WorkerCpuBudget {
        lane: "preheat-release",
        relative_cpu: 0.60,
    },
    WorkerCpuBudget {
        lane: "preheat-scheduled",
        relative_cpu: 0.25,
    },
    // Initial bounds from status-read and trusted-submit.
    WorkerCpuBudget {
        lane: "health-probe",
        relative_cpu: 0.15,
    },
    WorkerCpuBudget {
        lane: "index-report",
        relative_cpu: 0.25,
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
        // One whole lifecycle: two scheduler mutations (admit + outcome),
        // composed from their existing per-request bounds (stow#1819).
        lane: "human-lifecycle",
        relative_cpu: 2.0 * 0.25,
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

    #[test]
    fn memory_lines_and_resident_bytes_match_production_scale() {
        assert_eq!(ISOLATE_MEMORY_BYTES, 128_000_000);
        assert_eq!(DEFAULT_SMALL_MEMORY_LINE, 85_000_000);
        assert_eq!(DEFAULT_NORMAL_MEMORY_LINE, 75_000_000);
        assert_eq!(MEMORY_ALERT_LINE, 68_000_000);

        // Realistic 544k-node production wave (~4.15 edges/node, ~21.4% leaves).
        let wave = ResidentCounts {
            nodes: 544_000,
            states: 544_000,
            edges: 2_257_600,
            strings: 30_000,
            text: 600_000,
            ready: 116_416,
            staged_masks: 0,
        };
        let bytes = wave.resident_bytes_wasm32();
        assert!(
            bytes < DEFAULT_NORMAL_MEMORY_LINE,
            "544k wave should fit under 75 MB normal line, got {bytes}"
        );
        assert!(
            bytes < DEFAULT_SMALL_MEMORY_LINE,
            "544k wave must fit under 85 MB small line, got {bytes}"
        );
    }
}
