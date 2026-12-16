//! The production-shaped scheduler fixture's pure shape math.
//!
//! The seed SQL lives in `edge/src/scheduler/fixture.rs`; what lives
//! here is the *shape* — which queue-order `n` is pending, completed,
//! failed or in-flight, and the canonical task id it carries — so every
//! consumer computes the same row: the edge's seeders and drives, the
//! host drift gate, and `stow-admin traffic-cost`'s lanes (which
//! name seeded ids directly). A shape that exists in two places drifts —
//! the reason `DO_BUDGETS` moved here too.

use crate::api::CI_TARGET_TRIPLES;

/// The row-count shape the seeded database takes.
///
/// Every split below is derived from `queue_rows`, so the host gate and
/// the workerd harness share one shape at two scales and a drive whose
/// counters grow with the stored bulk fails — only `queue_rows` moves,
/// so every quantity a route may legitimately be bounded by is held
/// constant across shapes.
#[derive(Debug, Clone, Copy)]
pub struct FixtureShape {
    /// Total `queue` rows to seed.
    pub queue_rows: u32,
}

impl FixtureShape {
    /// The production shape — 100k rows — the workerd harness seeds by
    /// default (`STOW_TRAFFIC_SIZES` in `scripts/traffic-cost.sh`
    /// pairs it with the 1M shape).
    pub const PRODUCTION: Self = Self {
        queue_rows: 100_000,
    };
    /// The in-flight set — `dispatched`/`running` rows — capped so the
    /// dispatch limit still leaves slots for the claim pass to fill.
    /// Each row binds one `build-crate.yml` run, so the set holds
    /// exactly this many runner slots. Held constant across fixture
    /// sizes: the alarm's claim is bounded by this plus the dispatch
    /// cap, not by the queue.
    pub const IN_FLIGHT_ROWS: u32 = 30;
    /// Pending rows on the human lane — held constant so a lane-position
    /// probe reads the same depth at every fixture size.
    pub const HUMAN_LANE_ROWS: u32 = 2_000;
    /// The human lane's tail rows pin their single edge at a completed
    /// row, so they are unblocked at every fixture size — a lane-status
    /// drive can name a fixed id whose lane-position probe always runs
    /// instead of silently skipping when a size-dependent edge set
    /// flips `blocked`. The seed also parks them behind a future
    /// `not_before`: they stay `pending`, unblocked and
    /// `dispatch_eligible = 1`, but the claim's page predicate refuses
    /// them — a human pin would rank first and fill the pass with
    /// one-slot tasks, hiding the miss-row claim the gate exists to
    /// price.
    pub const HUMAN_PROBE_ROWS: u32 = 16;
    /// Rows `updated_at` inside the last 24 h — held constant: an
    /// `/admin/status` outcome count is legitimately bounded by 24 h
    /// throughput, which the scale check must not let grow with the
    /// stored bulk.
    pub const LAST_24H_ROWS: u32 = 3_000;
    /// Minimum dispatch-eligible window above the human lane. The edge
    /// expands this window to retain two passes for the configured
    /// runner capacity, excluding blocked rows and respecting the target
    /// distribution. Capacity stays fixed across queue sizes, so the
    /// cost comparison changes stored bulk alone.
    pub const DISPATCH_ELIGIBLE_ROWS: u32 = 640;

    /// Pending rows take 60%, less any extra failed rows a small
    /// fixture needs to cover every runner. Keep the completed slice
    /// large enough for the delta drive.
    #[must_use]
    pub const fn pending_end(self) -> u32 {
        let extra = self.queue_rows / 20 * 19 - self.completed_end();
        (self.queue_rows / 10 * 6).saturating_sub(extra)
    }

    /// Completed rows take 35% except in small fixtures where the
    /// failed group needs a full cycle of host dependency rows.
    #[must_use]
    pub const fn completed_end(self) -> u32 {
        let end = self.queue_rows / 20 * 19;
        let latest = self.failed_end().saturating_sub(Self::HOST_CYCLE);
        if end < latest { end } else { latest }
    }

    /// Every tenth row on each target returns to the same host and rustc.
    #[allow(clippy::cast_possible_truncation)] // CI target count fits u32
    pub const HOST_CYCLE: u32 = 10 * CI_TARGET_TRIPLES.len() as u32;

    /// Rows `completed_end < n <= failed_end` are `failed` — at least 2.5%.
    #[must_use]
    pub const fn failed_end(self) -> u32 {
        self.queue_rows / 40 * 39
    }

    /// A `pending` row id — `n` indexes the pending group.
    #[must_use]
    pub const fn pending_row(n: u32) -> u32 {
        n
    }

    /// A `completed` row id — `k` indexes the completed group.
    #[must_use]
    pub const fn completed_row(self, k: u32) -> u32 {
        self.pending_end() + 1 + k
    }

    /// A `failed` row id — `k` indexes the failed group.
    #[must_use]
    pub const fn failed_row(self, k: u32) -> u32 {
        self.completed_end() + 1 + k
    }

    /// The one `running` row the run-completion drive reports.
    #[must_use]
    pub const fn running_row(self) -> u32 {
        self.failed_end() + 3
    }

    /// A `dispatched`/`running` row id — `k` indexes the in-flight
    /// group; even `n` are `dispatched`, odd `running`.
    #[must_use]
    pub const fn in_flight_row(self, k: u32) -> u32 {
        self.failed_end() + 1 + k % Self::IN_FLIGHT_ROWS
    }

    /// A `dispatched` row id — the even `n` half of the in-flight
    /// group, first to last.
    #[must_use]
    pub const fn dispatched_row(self, k: u32) -> u32 {
        let first = if self.failed_end().is_multiple_of(2) {
            2
        } else {
            1
        };
        self.failed_end() + first + (k % (Self::IN_FLIGHT_ROWS / 2)) * 2
    }

    /// The bound run of the `k`-th in-flight row — `k` indexes the
    /// in-flight group like [`Self::in_flight_row`]. The seed binds
    /// every in-flight row to its own `build-crate.yml` run
    /// (`in_flight_runs_update_sql` in the edge fixture): the run id is
    /// the row number and the rustc is the row's own.
    #[must_use]
    pub fn in_flight_run(self, k: u32) -> InFlightRun {
        let n = u64::from(self.in_flight_row(k));
        InFlightRun {
            run_id: n,
            rustc_version: seeded_rustc(n),
            task_id: fixture_task_id(n),
        }
    }

    /// A `completed` dep on `CI_TARGET_TRIPLES[target_index]` for a
    /// drive's tree — `k` picks among that target's completed rows, so
    /// the dep's node is real and published and a closure keeps one
    /// target (stow#1593).
    #[must_use]
    pub fn dep_row(self, target_index: u32, k: u32) -> u32 {
        self.slice_first_row(target_index) + k % self.slice_live_rows(target_index) * target_count()
    }

    /// Pool leaf `leaf` (of 64) on `CI_TARGET_TRIPLES[target_index]`: the
    /// published rows the dispatch window's pending nodes and the merge
    /// drives' fresh nodes depend on, spread so no leaf's fan-in grows
    /// with the window. The pool starts at `completed_row(2)`, clear of
    /// the purge drive's `completed_row(0)` and `completed_row(1)`.
    #[must_use]
    pub fn pool_row(self, target_index: u32, leaf: u32) -> u32 {
        let targets = target_count();
        let base = self.completed_row(2) + leaf % 64 * targets;
        base + (target_index + targets - base % targets) % targets
    }

    /// The first `n % TARGETS == target_index` row inside the completed
    /// group — where the slice's live members start. Strictly greater
    /// than `pending_end`: the boundary row itself is still `pending`.
    #[must_use]
    pub fn slice_first_row(self, target_index: u32) -> u32 {
        let targets = target_count();
        let offset = (targets + target_index - self.pending_end() % targets) % targets;
        self.pending_end() + if offset == 0 { targets } else { offset }
    }

    /// How many live members the `(CI_TARGET_TRIPLES[target_index],
    /// '1.85.0')` slice carries — the completed rows whose `n` lands on
    /// the target index (and `n % 9 == 0` implies `n % 3 == 0`, the
    /// 1.85.0 rustc arm).
    #[must_use]
    pub fn slice_live_rows(self, target_index: u32) -> u32 {
        let first = self.slice_first_row(target_index);
        if first > self.completed_end() {
            return 0;
        }
        (self.completed_end() - first) / target_count() + 1
    }
}

/// One seeded in-flight run: a bound, undelivered `build-crate.yml`
/// run for one task — what a production dispatch looks like between
/// the run's creation and its `completed` delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFlightRun {
    /// The run the task is bound to (`queue.github_run_id`).
    pub run_id: u64,
    /// The run's rustc — the run title's lead and the records tag's
    /// namespace.
    pub rustc_version: &'static str,
    /// The task's id.
    pub task_id: String,
}

/// Toolchains used by the fixed scheduler population.
pub const SEEDED_RUSTC_VERSIONS: [&str; 2] = ["1.85.0", "1.86.0"];

/// A seeded row's rustc — the seed SQL's `RUSTC_CASE_SQL` over `n`.
#[must_use]
pub const fn seeded_rustc(n: u64) -> &'static str {
    if n % 3 < 2 {
        SEEDED_RUSTC_VERSIONS[0]
    } else {
        SEEDED_RUSTC_VERSIONS[1]
    }
}

/// How the fixture's `n % len` target spread maps onto
/// [`CI_TARGET_TRIPLES`].
///
/// # Panics
/// When the target list holds more than `u32::MAX` entries.
#[must_use]
pub fn target_count() -> u32 {
    u32::try_from(CI_TARGET_TRIPLES.len()).expect("target count fits u32")
}

/// Nodes one crate name covers — the fixture's pinned per-name bound.
///
/// `'crate' || (n / CRATE_NAME_ROWS)` bounds every name to at most
/// `CRATE_NAME_ROWS` nodes at any `queue_rows`, so a `crate_name =`
/// selector reads a size-invariant cardinality at every size.
pub const CRATE_NAME_ROWS: u32 = 50;

/// A fixture node's crate name and version.
///
/// `(crate, version)` is injective in `n` at any size — `n % 500` picks
/// the major and `n / 20000` the minor. One name's [`CRATE_NAME_ROWS`] consecutive
/// nodes sit on distinct majors, so no fixture closure holds two
/// semver-compatible versions of one crate, which no real resolve
/// produces and the scheduler refuses (stow#1487).
#[must_use]
pub fn crate_identity(n: u32) -> (String, String) {
    (
        format!("crate{}", n / CRATE_NAME_ROWS),
        format!("{}.{}.0", n % 500 + 1, n / 20000),
    )
}

/// Spread rows across all CI targets, projecting every tenth row to
/// the runner that compiles that target's host dependencies.
///
/// # Panics
/// A configured CI target lacks a runner family.
#[must_use]
pub fn target_of(n: u32) -> &'static str {
    let target = CI_TARGET_TRIPLES[n as usize % CI_TARGET_TRIPLES.len()];
    if n.is_multiple_of(10) {
        crate::api::runner_family(target)
            .expect("CI target has a runner")
            .host_triple()
    } else {
        target
    }
}

/// A seeded node's dependency digest — its own number as 64 hex
/// digits, the formula the edges and slice rows agree on.
#[must_use]
pub fn digest_hex(n: u64) -> String {
    format!("{n:064x}")
}

/// The canonical task id of fixture node `n`.
///
/// The identity [`crate_identity`], [`target_of`] and [`seeded_rustc`] spread over
/// the row, host-side on every tenth, with [`digest_hex`] as its
/// dependency digest — the id the scheduler re-mints from the node.
///
/// # Panics
/// When `n` exceeds the fixture's `u32` row range.
#[must_use]
pub fn fixture_task_id(n: u64) -> String {
    let row = u32::try_from(n).expect("fixture rows fit u32");
    let (crate_name, version) = crate_identity(row);
    crate::task_graph::canonical_task_id(&crate::task_graph::TaskIdFields {
        crate_name: &crate_name,
        version: &version,
        features_json: &crate::identity::FeaturesJson::default().raw(),
        target: target_of(row),
        rustc_version: seeded_rustc(n),
        dependency_identity: &digest_hex(n),
        host_side: row.is_multiple_of(10),
        profile: crate::node_profile::NodeProfile::Dev,
    })
}

/// The canonical task id of a drive-owned node outside the fixture's
/// row range: crate `name` at `1.0.0` on `target` under rustc `1.86.0`,
/// `seed` as its dependency digest.
#[must_use]
pub fn named_task_id(name: &str, seed: u64, target: &str) -> String {
    crate::task_graph::canonical_task_id(&crate::task_graph::TaskIdFields {
        crate_name: name,
        version: "1.0.0",
        features_json: &crate::identity::FeaturesJson::default().raw(),
        target,
        rustc_version: NAMED_RUSTC,
        dependency_identity: &digest_hex(seed),
        host_side: false,
        profile: crate::node_profile::NodeProfile::Dev,
    })
}

/// The rustc every drive-owned node compiles under.
pub const NAMED_RUSTC: &str = "1.86.0";

/// The `enqueued` fixture request record's id.
///
/// `seed_requests` writes it and `GET /requests/{id}`-shaped drives name
/// it. The stored roots in its `outcome_json` point at seeded queue
/// rows, so the read exercises the live root re-probe at every fixture
/// size.
pub const REQUEST_FIXTURE_ENQUEUED: &str = "req-fixture-enqueued";

/// The `failed` fixture request record's id — a static read with no
/// root re-probe.
pub const REQUEST_FIXTURE_FAILED: &str = "req-fixture-failed";

#[cfg(test)]
mod tests {
    use super::{FixtureShape, seeded_rustc};

    /// Every in-flight row names its own bound run, and the k-th run
    /// is the k-th in-flight row's.
    #[test]
    fn each_in_flight_row_is_its_own_bound_run() {
        let shape = FixtureShape::PRODUCTION;
        let runs: Vec<_> = (0..FixtureShape::IN_FLIGHT_ROWS)
            .map(|k| shape.in_flight_run(k))
            .collect();
        for (k, run) in (0..).zip(&runs) {
            let n = u64::from(shape.in_flight_row(k));
            assert_eq!(run.run_id, n);
            assert_eq!(run.task_id, super::fixture_task_id(n));
            assert_eq!(run.rustc_version, seeded_rustc(n));
        }
        // Both rustc arms are in flight, so a lane that titled every
        // run with one rustc would misname a third of them.
        assert!(runs.iter().any(|run| run.rustc_version == "1.86.0"));
        assert!(runs.iter().any(|run| run.rustc_version == "1.85.0"));
    }
}
