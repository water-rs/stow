use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use stow_types::error::Context;

use crate::config::StowConfig;
use crate::state_db::db_int;

/// The user's own cumulative benefit from cache hits, kept in
/// `<cache dir>/stats.json`. Local-only by construction — nothing in it
/// ever leaves the machine.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalStats {
    /// Served cache hits.
    pub hits: u64,
    /// Sum of the served bundles' recorded compile times — the rustc CPU
    /// time this install skipped.
    pub cpu_millis_saved: u64,
    /// Sum of every served cache entry's byte size, wherever it came from.
    #[serde(default)]
    pub bytes_served: u64,
    /// The part of `bytes_served` that crossed the network. A local cache
    /// hit downloads nothing and does not count here.
    pub bytes_downloaded: u64,
}

/// Where a served bundle came from, which decides whether its bytes count
/// as downloaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitSource {
    /// Materialized from the local artifact cache; no network involved.
    Local,
    /// Fetched from the registry during this build.
    Downloaded,
}

/// Buffered local usage statistics accumulated in daemon memory and flushed
/// to `<cache_dir>/stats.json` on session end and daemon shutdown.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StatsDelta {
    pub hits: u64,
    pub cpu_millis_saved: u64,
    pub bytes_served: u64,
    pub bytes_downloaded: u64,
}

impl StatsDelta {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.hits == 0
            && self.cpu_millis_saved == 0
            && self.bytes_served == 0
            && self.bytes_downloaded == 0
    }

    pub const fn record(&mut self, compile_millis: u64, bytes: u64, source: HitSource) {
        self.hits = self.hits.saturating_add(1);
        self.cpu_millis_saved = self.cpu_millis_saved.saturating_add(compile_millis);
        self.bytes_served = self.bytes_served.saturating_add(bytes);
        if matches!(source, HitSource::Downloaded) {
            self.bytes_downloaded = self.bytes_downloaded.saturating_add(bytes);
        }
    }

    pub const fn merge(&mut self, other: Self) {
        self.hits = self.hits.saturating_add(other.hits);
        self.cpu_millis_saved = self.cpu_millis_saved.saturating_add(other.cpu_millis_saved);
        self.bytes_served = self.bytes_served.saturating_add(other.bytes_served);
        self.bytes_downloaded = self.bytes_downloaded.saturating_add(other.bytes_downloaded);
    }
}

fn stats_file_path_in(cache_dir: &std::path::Path) -> PathBuf {
    cache_dir.join("stats.json")
}

fn stats_file_path(config: &StowConfig) -> PathBuf {
    stats_file_path_in(&config.cache_dir)
}

/// Read `stats.json` under its lock, treating a missing file as zeroed
/// counters. A corrupt file is an error — silently resetting it would
/// erase the user's record without a trace.
///
/// The lock is the writers' own ([`record_served_bundle`]): each update
/// replaces the file by rename, and on Windows a read racing that rename
/// can find the path absent, which would read as zeroed counters.
pub async fn read_local_stats(config: &StowConfig) -> stow_types::error::Result<LocalStats> {
    let path = stats_file_path(config);
    let Some(_guard) = lock_local_stats_shared(&path).await? else {
        return Ok(LocalStats::default());
    };
    read_stats_file(&path).await
}

/// Read `stats.json` at `path`; the caller holds its lock.
async fn read_stats_file(path: &std::path::Path) -> stow_types::error::Result<LocalStats> {
    match async_fs::read(path).await {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).wrap_err_with(|| format!("parse {}", path.display()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(LocalStats::default()),
        Err(error) => Err(error).wrap_err_with(|| format!("read {}", path.display())),
    }
}

/// Add one served hit to `stats.json`: read, increment, write.
///
/// A build serves its units concurrently, so this runs concurrently with
/// itself. Read-modify-write under an advisory lock, and stage through a
/// temp file whose name carries the pid: with one shared `stats.json.tmp`
/// two updaters raced, the first rename took the file both had written and
/// the second failed with `No such file or directory` — which is what a
/// 41-unit build printed. Without the lock they also both read the same
/// counter and one hit vanished, silently understating the only number
/// that tells a user what the cache saved them.
pub async fn record_served_bundle(
    config: &StowConfig,
    compile_millis: u64,
    bytes: u64,
    source: HitSource,
) -> stow_types::error::Result<()> {
    if let Some(buffer) = config.stats_buffer.as_deref() {
        buffer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(compile_millis, bytes, source);
        return Ok(());
    }
    let mut delta = StatsDelta::default();
    delta.record(compile_millis, bytes, source);
    apply_stats_delta(&config.cache_dir, delta).await
}

/// Flush any buffered local usage statistics in `buffer` to
/// `<cache_dir>/stats.json` under its advisory lock. A no-op when no hits
/// have accumulated.
///
/// # Errors
///
/// Whatever creating, locking, reading, or atomically replacing `stats.json`
/// fails with. On error, the drained delta is merged back into `buffer` so
/// counts are not lost.
pub async fn flush_stats_buffer(
    cache_dir: &std::path::Path,
    buffer: &std::sync::Mutex<StatsDelta>,
) -> stow_types::error::Result<()> {
    let delta = {
        let mut guard = buffer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *guard)
    };
    if delta.is_empty() {
        return Ok(());
    }
    if let Err(error) = apply_stats_delta(cache_dir, delta).await {
        buffer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .merge(delta);
        return Err(error);
    }
    Ok(())
}

async fn apply_stats_delta(
    cache_dir: &std::path::Path,
    delta: StatsDelta,
) -> stow_types::error::Result<()> {
    let path = stats_file_path_in(cache_dir);
    if let Some(parent) = path.parent() {
        async_fs::create_dir_all(parent)
            .await
            .wrap_err_with(|| format!("create {}", parent.display()))?;
    }
    let _guard = lock_local_stats(&path).await?;
    let mut stats = read_stats_file(&path).await?;
    stats.hits = stats.hits.saturating_add(delta.hits);
    stats.cpu_millis_saved = stats
        .cpu_millis_saved
        .saturating_add(delta.cpu_millis_saved);
    stats.bytes_served = stats.bytes_served.saturating_add(delta.bytes_served);
    stats.bytes_downloaded = stats
        .bytes_downloaded
        .saturating_add(delta.bytes_downloaded);
    let body = serde_json::to_vec_pretty(&stats).wrap_err("serialize stats.json")?;
    let temp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    async_fs::write(&temp, body)
        .await
        .wrap_err_with(|| format!("write {}", temp.display()))?;
    async_fs::rename(&temp, &path)
        .await
        .wrap_err_with(|| format!("rename {} to {}", temp.display(), path.display()))
}

/// Hold `stats.json.lock` exclusively for one read-modify-write.
///
/// The lock is a sibling file rather than `stats.json` itself, so the
/// rename that replaces the counters never moves the object the lock is
/// held on.
async fn lock_local_stats(
    path: &std::path::Path,
) -> stow_types::error::Result<crate::file_lock::FileLock> {
    let lock_path = path.with_extension("json.lock");
    tokio::task::spawn_blocking(move || {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .wrap_err_with(|| format!("open {}", lock_path.display()))?;
        crate::file_lock::FileLock::exclusive(file)
            .wrap_err_with(|| format!("lock {}", lock_path.display()))
    })
    .await
    .wrap_err("join the local stats lock task")?
}

/// Hold `stats.json.lock` shared for one read, so no update's rename
/// lands during it. `None` when the cache directory does not exist:
/// nothing was ever recorded, and a read never creates the directory.
async fn lock_local_stats_shared(
    path: &std::path::Path,
) -> stow_types::error::Result<Option<crate::file_lock::FileLock>> {
    let lock_path = path.with_extension("json.lock");
    smol::unblock(move || {
        let file = match std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).wrap_err_with(|| format!("open {}", lock_path.display()));
            }
        };
        crate::file_lock::FileLock::shared(file)
            .map(Some)
            .wrap_err_with(|| format!("lock {} shared", lock_path.display()))
    })
    .await
}

pub async fn record_hit(config: &StowConfig, crate_name: &str) -> stow_types::error::Result<()> {
    update_stats(config, crate_name, StatsField::Hits).await
}

pub async fn record_miss(config: &StowConfig, crate_name: &str) -> stow_types::error::Result<()> {
    update_stats(config, crate_name, StatsField::Misses).await
}

/// Count a refusal: the index named an artifact this host's glibc cannot
/// `dlopen`, so the unit compiled locally. Distinct from a miss — the
/// artifact exists; it is simply unservable here.
pub async fn record_glibc_refusal(
    config: &StowConfig,
    crate_name: &str,
) -> stow_types::error::Result<()> {
    update_stats(config, crate_name, StatsField::GlibcRefusals).await
}

/// Count a unit that compiled locally without a lookup: a dependency it
/// links was compiled locally in this build, so its cached copy —
/// compiled against CI's copy of that dependency — could not serve it
/// (stow#734). Distinct from a miss: the artifact exists and the unit
/// was never offered one.
pub async fn record_local_dependency_build(
    config: &StowConfig,
    crate_name: &str,
) -> stow_types::error::Result<()> {
    update_stats(config, crate_name, StatsField::LocalDependencyBuilds).await
}

pub async fn record_error(config: &StowConfig, crate_name: &str) -> stow_types::error::Result<()> {
    update_stats(config, crate_name, StatsField::Errors).await
}

/// Where in the serve path a unit's serve was attempted from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeSource {
    /// The local artifact cache entry under the unit's exact key.
    LocalEntry,
    /// A local entry found through the semantic lookup.
    LocalSemanticEntry,
    /// The bundle of the unit's exact index row, fetched from the registry.
    ExactDownload,
    /// The bundle of a semantic index row, fetched from the registry.
    SemanticDownload,
    /// A bundle already fetched, through either row.
    DownloadedBundle,
}

impl ServeSource {
    const fn label(self) -> &'static str {
        match self {
            Self::LocalEntry => "local cache entry",
            Self::LocalSemanticEntry => "local semantic cache entry",
            Self::ExactDownload => "exact bundle",
            Self::SemanticDownload => "semantic bundle",
            Self::DownloadedBundle => "downloaded bundle",
        }
    }
}

/// The stage of serving a unit that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeStage {
    /// Fetching the bundle from the registry.
    Fetch,
    /// Reading the local cache entry.
    Read,
    /// The entry's identity does not describe the unit asked for.
    Identity,
    /// Verifying the entry's signature.
    Verify,
    /// Storing the downloaded bundle in the local cache.
    Store,
    /// Materializing the dependency closure aliases.
    ClosureAliases,
    /// Writing the artifacts into the target directory.
    Materialize,
    /// Recording the materialized outputs.
    RecordOutputs,
    /// Computing the artifact notifications the unit owes cargo.
    Notifications,
}

impl ServeStage {
    const fn label(self) -> &'static str {
        match self {
            Self::Fetch => "fetch",
            Self::Read => "read",
            Self::Identity => "identity check",
            Self::Verify => "signature verification",
            Self::Store => "store",
            Self::ClosureAliases => "dependency closure aliases",
            Self::Materialize => "materialize",
            Self::RecordOutputs => "record outputs",
            Self::Notifications => "artifact notifications",
        }
    }
}

/// One stage of one unit's serve that failed, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeFailure {
    source: ServeSource,
    stage: ServeStage,
    reason: String,
}

impl ServeFailure {
    pub fn new(source: ServeSource, stage: ServeStage, reason: impl std::fmt::Display) -> Self {
        Self {
            source,
            stage,
            reason: reason.to_string(),
        }
    }
}

impl std::fmt::Display for ServeFailure {
    /// One line, whatever the reason's own formatting.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} {} failed: ",
            self.source.label(),
            self.stage.label()
        )?;
        for (index, line) in self.reason.lines().enumerate() {
            if index > 0 {
                formatter.write_str(" ")?;
            }
            formatter.write_str(line.trim())?;
        }
        Ok(())
    }
}

/// Count an errored unit and keep why it errored: the failures the serve
/// chain saw, in order, as the line the build summary prints.
pub async fn record_unit_error(
    config: &StowConfig,
    crate_name: &str,
    failures: &[ServeFailure],
) -> stow_types::error::Result<()> {
    let failure = failures
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ");
    let connection = config.state_db_pool().await?;
    let keep = async {
        sqlx::query(
            "INSERT INTO metadata_values (key, value) VALUES (?, ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(format!("{SERVE_FAILURE_KEY_PREFIX}{crate_name}"))
        .bind(failure)
        .execute(&connection)
        .await?;
        Ok(())
    };
    tokio::try_join!(update_stats(config, crate_name, StatsField::Errors), keep)?;
    Ok(())
}

/// The prefix of the `metadata_values` keys that hold, per crate name, the
/// line for its latest errored unit.
const SERVE_FAILURE_KEY_PREFIX: &str = "serve_failure:";

/// Exclusive ASCII upper bound for `SERVE_FAILURE_KEY_PREFIX` (`';'` is `':' + 1`),
/// letting `metadata_values` range scans use the primary key index instead of
/// full-table `substr(...)` scans.
const SERVE_FAILURE_KEY_UPPER: &str = "serve_failure;";

/// One line per crate that errored during the build, naming the stage that
/// failed and why. A crate with no recorded failure gets none.
#[must_use]
pub fn failure_lines(errored_crates: &[String], failures: &BTreeMap<String, String>) -> String {
    let mut lines = String::new();
    for crate_name in errored_crates {
        if let Some(failure) = failures.get(crate_name) {
            let _ = writeln!(lines, "stow: {crate_name}: {failure}");
        }
    }
    lines
}

/// The key `metadata_values` holds the last profile divergence under.
const PROFILE_DIVERGENCE_KEY: &str = "profile_divergence";

/// A cached artifact's profile against the one a compile asked for, plus a
/// running count of how many artifacts diverged that way.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDivergence {
    /// The cached artifacts' diverging profile fields, as `k=v`.
    pub cached: String,
    /// The same fields as the compiles requested them.
    pub wanted: String,
    /// How many artifacts have been rejected this way, ever.
    pub seen: u64,
}

/// Record one artifact rejected for its profile.
///
/// The rustc wrapper is a separate process whose diagnostics never reach the
/// parent, so a systematic divergence — one `[profile.dev]` line in the
/// user's cargo config rejecting every artifact the public cache holds —
/// showed up only as a build that downloaded bundles and served none.
pub async fn record_profile_divergence(
    config: &StowConfig,
    cached: &str,
    wanted: &str,
) -> stow_types::error::Result<()> {
    let connection = config.state_db_pool().await?;
    let mut tx = connection.begin_with("BEGIN IMMEDIATE").await?;
    let previous = load_profile_divergence(&mut *tx).await?;
    let divergence = ProfileDivergence {
        cached: cached.to_owned(),
        wanted: wanted.to_owned(),
        seen: previous.map_or(1, |previous| previous.seen.saturating_add(1)),
    };
    let value = serde_json::to_string(&divergence).wrap_err("serialize the profile divergence")?;
    sqlx::query(
        "INSERT INTO metadata_values (key, value) VALUES (?, ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(PROFILE_DIVERGENCE_KEY)
    .bind(value)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Read the last recorded profile divergence, if any.
pub async fn read_profile_divergence(
    config: &StowConfig,
) -> stow_types::error::Result<Option<ProfileDivergence>> {
    let connection = config.state_db_read_pool().await?;
    load_profile_divergence(&connection).await
}

async fn load_profile_divergence<'a>(
    connection: impl sqlx::Executor<'a, Database = sqlx::Sqlite>,
) -> stow_types::error::Result<Option<ProfileDivergence>> {
    let row = sqlx::query_as::<_, (String,)>("SELECT value FROM metadata_values WHERE key = ?")
        .bind(PROFILE_DIVERGENCE_KEY)
        .fetch_optional(connection)
        .await?;
    let Some((value,)) = row else {
        return Ok(None);
    };
    serde_json::from_str(&value)
        .map(Some)
        .wrap_err("parse the recorded profile divergence")
}

/// The line that explains a build whose artifacts all diverged, given the
/// divergence recorded before it started. `None` when this build rejected
/// nothing for its profile.
#[must_use]
pub fn profile_divergence_line(
    before: Option<&ProfileDivergence>,
    after: Option<&ProfileDivergence>,
) -> Option<String> {
    let after = after?;
    let rejected = after
        .seen
        .saturating_sub(before.map_or(0, |before| before.seen));
    if rejected == 0 {
        return None;
    }
    let (subject, built) = if rejected == 1 {
        ("cached artifact", "it was built with")
    } else {
        ("cached artifacts", "they were built with")
    };
    Some(format!(
        "stow: {rejected} {subject} could not serve this build: {built} {}, this build asks for {}; \
         the public cache is built with cargo's default profiles\n",
        after.cached, after.wanted
    ))
}

/// The crates whose error count grew between `before` and `after`.
#[must_use]
pub fn newly_errored(before: &BTreeMap<String, u64>, after: &BTreeMap<String, u64>) -> Vec<String> {
    after
        .iter()
        .filter(|(crate_name, errors)| **errors > before.get(*crate_name).copied().unwrap_or(0))
        .map(|(crate_name, _)| crate_name.clone())
        .collect()
}

pub async fn read_summary(config: &StowConfig) -> stow_types::error::Result<StatsSummary> {
    Ok(read_counters(config).await?.summary)
}

/// Coverage totals and Rust error names from the same crate-statistics rows.
#[derive(Default)]
pub struct CrateCounters {
    pub summary: StatsSummary,
    pub errors: BTreeMap<String, u64>,
    /// The last failure each errored crate recorded, as a line.
    pub failures: BTreeMap<String, String>,
}

pub async fn read_counters(config: &StowConfig) -> stow_types::error::Result<CrateCounters> {
    let connection = config.state_db_read_pool().await?;
    let (rows, failure_rows) = tokio::try_join!(
        sqlx::query_as::<_, (String, i64, i64, i64, i64, i64)>(
            "SELECT crate_name, hits, misses, errors, glibc_refusals, local_dependency_builds \
             FROM crate_stats",
        )
        .fetch_all(&connection),
        sqlx::query_as::<_, (String, String)>(
            "SELECT substr(key, ?), value FROM metadata_values WHERE key >= ? AND key < ?",
        )
        .bind(i64::try_from(SERVE_FAILURE_KEY_PREFIX.len() + 1).expect("prefix length"))
        .bind(SERVE_FAILURE_KEY_PREFIX)
        .bind(SERVE_FAILURE_KEY_UPPER)
        .fetch_all(&connection),
    )?;
    let failures: BTreeMap<String, String> = failure_rows.into_iter().collect();

    let mut summary = StatsSummary::default();
    let mut error_counts = BTreeMap::new();
    for (crate_name, hits, misses, errors, glibc_refusals, local_dependency_builds) in rows {
        let hits: u64 = db_int(hits, "crate stats hits")?;
        let misses: u64 = db_int(misses, "crate stats misses")?;
        let errors: u64 = db_int(errors, "crate stats errors")?;
        let glibc_refusals: u64 = db_int(glibc_refusals, "crate stats glibc refusals")?;
        let local_dependency_builds: u64 = db_int(
            local_dependency_builds,
            "crate stats local dependency builds",
        )?;
        if crate_name.starts_with("cc:") {
            summary.cc_hits = summary.cc_hits.saturating_add(hits);
            summary.cc_misses = summary.cc_misses.saturating_add(misses);
            summary.cc_errors = summary.cc_errors.saturating_add(errors);
        } else {
            if errors > 0 {
                error_counts.insert(crate_name, errors);
            }
            summary.rust_hits = summary.rust_hits.saturating_add(hits);
            summary.rust_misses = summary.rust_misses.saturating_add(misses);
            summary.rust_errors = summary.rust_errors.saturating_add(errors);
            summary.rust_glibc_refusals =
                summary.rust_glibc_refusals.saturating_add(glibc_refusals);
            summary.rust_local_dependency_builds = summary
                .rust_local_dependency_builds
                .saturating_add(local_dependency_builds);
        }
    }
    Ok(CrateCounters {
        summary,
        errors: error_counts,
        failures,
    })
}

async fn update_stats(
    config: &StowConfig,
    crate_name: &str,
    field: StatsField,
) -> stow_types::error::Result<()> {
    let connection = config.state_db_pool().await?;
    let query = match field {
        StatsField::Hits => {
            "INSERT INTO crate_stats (crate_name, hits, misses, errors) VALUES (?, 1, 0, 0) \
             ON CONFLICT(crate_name) DO UPDATE SET hits = crate_stats.hits + 1"
        }
        StatsField::Misses => {
            "INSERT INTO crate_stats (crate_name, hits, misses, errors) VALUES (?, 0, 1, 0) \
             ON CONFLICT(crate_name) DO UPDATE SET misses = crate_stats.misses + 1"
        }
        StatsField::Errors => {
            "INSERT INTO crate_stats (crate_name, hits, misses, errors) VALUES (?, 0, 0, 1) \
             ON CONFLICT(crate_name) DO UPDATE SET errors = crate_stats.errors + 1"
        }
        StatsField::GlibcRefusals => {
            "INSERT INTO crate_stats (crate_name, hits, misses, errors, glibc_refusals) \
             VALUES (?, 0, 0, 0, 1) \
             ON CONFLICT(crate_name) DO UPDATE SET \
             glibc_refusals = crate_stats.glibc_refusals + 1"
        }
        StatsField::LocalDependencyBuilds => {
            "INSERT INTO crate_stats (crate_name, hits, misses, errors, local_dependency_builds) \
             VALUES (?, 0, 0, 0, 1) \
             ON CONFLICT(crate_name) DO UPDATE SET \
             local_dependency_builds = crate_stats.local_dependency_builds + 1"
        }
    };
    sqlx::query(query)
        .bind(crate_name)
        .execute(&connection)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum StatsField {
    Hits,
    Misses,
    Errors,
    GlibcRefusals,
    LocalDependencyBuilds,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StatsSummary {
    pub rust_hits: u64,
    pub rust_misses: u64,
    pub rust_errors: u64,
    /// Lookups that resolved to an artifact this host's glibc cannot
    /// load — counted apart from misses because the artifact exists;
    /// the unit compiled locally and no enqueue can change that.
    pub rust_glibc_refusals: u64,
    /// Units compiled locally without a lookup because a dependency they
    /// link was compiled locally in this build — counted apart from
    /// misses for the same reason: the artifact exists; it just links
    /// the wrong copy of that dependency for this build (stow#734).
    pub rust_local_dependency_builds: u64,
    pub cc_hits: u64,
    pub cc_misses: u64,
    pub cc_errors: u64,
}

impl StatsSummary {
    /// What this build did, given the totals recorded before it started.
    ///
    /// `crate_stats` is cumulative across every stow invocation, so a single
    /// build's coverage is only visible as a delta.
    #[must_use]
    pub const fn since(self, before: Self) -> Self {
        Self {
            rust_hits: self.rust_hits.saturating_sub(before.rust_hits),
            rust_misses: self.rust_misses.saturating_sub(before.rust_misses),
            rust_errors: self.rust_errors.saturating_sub(before.rust_errors),
            rust_glibc_refusals: self
                .rust_glibc_refusals
                .saturating_sub(before.rust_glibc_refusals),
            rust_local_dependency_builds: self
                .rust_local_dependency_builds
                .saturating_sub(before.rust_local_dependency_builds),
            cc_hits: self.cc_hits.saturating_sub(before.cc_hits),
            cc_misses: self.cc_misses.saturating_sub(before.cc_misses),
            cc_errors: self.cc_errors.saturating_sub(before.cc_errors),
        }
    }

    /// Cache lookups this build made.
    #[must_use]
    pub const fn rust_lookups(self) -> u64 {
        self.rust_hits
            .saturating_add(self.rust_misses)
            .saturating_add(self.rust_errors)
            .saturating_add(self.rust_glibc_refusals)
    }

    /// One line a user can read without turning on `RUST_LOG`.
    ///
    /// "Served N of M" is the number that says whether stow is working at all.
    /// Every defect the acceleration audit turned up was invisible at default
    /// verbosity, and a 1.02x median looked exactly like a working cache.
    ///
    /// The denominator is every unit the wrapper could have served — the
    /// lookups it ran, plus the units it sent local without one because a
    /// linked dependency compiled locally in this build — not the artifact
    /// count the edge advertised, which counts several shapes per crate
    /// (stow#734). `covered_units` is used only to catch the case that
    /// motivated this line: artifacts were available and the cache was
    /// never consulted at all.
    #[must_use]
    pub fn summary_line(self, covered_units: usize, errored_crates: &[String]) -> String {
        let servable = self
            .rust_lookups()
            .saturating_add(self.rust_local_dependency_builds);
        if servable == 0 {
            return format!(
                "stow: cache not consulted for this build ({covered_units} artifacts available)\n"
            );
        }
        let mut line = format!(
            "stow: served {} of {} cacheable dependencies",
            self.rust_hits, servable
        );
        if self.rust_misses > 0 {
            let _ = write!(line, ", {} missed", self.rust_misses);
        }
        if self.rust_errors > 0 {
            let _ = write!(line, ", {} errored", self.rust_errors);
            if !errored_crates.is_empty() {
                let _ = write!(line, " ({})", name_list(errored_crates));
            }
        }
        if self.rust_glibc_refusals > 0 {
            let _ = write!(
                line,
                ", {} refused for host glibc",
                self.rust_glibc_refusals
            );
        }
        if self.rust_local_dependency_builds > 0 {
            let _ = write!(
                line,
                ", {} compiled locally behind a local dependency",
                self.rust_local_dependency_builds
            );
        }
        if self.cc_hits > 0 || self.cc_misses > 0 {
            let _ = write!(
                line,
                " | C objects: {} of {}",
                self.cc_hits,
                self.cc_hits.saturating_add(self.cc_misses)
            );
        }
        line.push('\n');
        line
    }
}

/// The names, capped so one bad build cannot print a paragraph.
fn name_list(names: &[String]) -> String {
    const SHOWN: usize = 5;
    if names.len() <= SHOWN {
        return names.join(", ");
    }
    format!(
        "{}, +{} more",
        names[..SHOWN].join(", "),
        names.len() - SHOWN
    )
}

#[cfg(test)]
mod tests {
    use super::{
        LocalStats, ProfileDivergence, StatsSummary, read_local_stats, record_served_bundle,
    };
    use crate::config::StowConfig;
    use std::path::PathBuf;
    use std::time::Duration;

    fn test_config(cache_dir: PathBuf) -> StowConfig {
        StowConfig {
            cache: crate::config::CacheLayers::default(),
            edge_url: "https://stow.waterui.dev".to_owned(),
            registry_base_url: stow_types::registry::GHCR_REGISTRY_URL.to_owned(),
            cache_dir,
            request_timeout: Duration::from_mins(5),
            negative_cache_ttl: Duration::from_mins(5),
            circuit_reset_after: Duration::from_mins(1),
            circuit_trip_threshold: 5,
            artifact_cache_max_bytes: 1024,
            index_refresh_interval: Duration::from_mins(5),
            build_dir_idle: crate::config::DEFAULT_BUILD_DIR_IDLE,
            build_dir_max_bytes: crate::config::DEFAULT_BUILD_DIR_MAX_BYTES,
            build_dir_min_free_bytes: crate::config::DEFAULT_BUILD_DIR_MIN_FREE_BYTES,
            fuse: false,
            verify_mode: crate::config::VerifyMode::GithubCi,
            switches: crate::config::Switches::default(),
            state_db: crate::state_db::StateDb::default(),
            trust_material: std::sync::Arc::default(),
            registry_http: std::sync::Arc::default(),
            artifact_cache_staging: std::sync::Arc::default(),
            version_leases: crate::artifact_cache::SharedVersionLeases::default(),
            bucket: None,
            bucket_handles: crate::bucket_cache::BucketCacheHandles::default(),
            non_additive_cache: std::sync::Arc::default(),
            stats_buffer: None,
            inflight_prefetches: crate::prefetch::InflightPrefetches::default(),
            exec_write_gate: crate::wrapper_shim::ExecWriteGate::default(),
        }
    }

    #[tokio::test]
    async fn coverage_totals_and_error_names_share_one_counter_read() {
        let directory = tempfile::tempdir().expect("cache directory");
        let config = test_config(directory.path().to_path_buf());
        let empty = super::read_counters(&config).await.expect("empty counters");
        assert_eq!(empty.summary, StatsSummary::default());
        assert_eq!(empty.errors, std::collections::BTreeMap::new());
        let pool = config.state_db_pool().await.expect("state pool");
        sqlx::query("INSERT INTO crate_stats (crate_name, hits, misses, errors, glibc_refusals, local_dependency_builds) VALUES ('serde', 2, 3, 4, 5, 6), ('syn', 7, 8, 0, 9, 10), ('cc:cc', 11, 12, 13, 14, 15)")
            .execute(&pool)
            .await
            .expect("seed Rust and C counters");
        let counters = super::read_counters(&config).await.expect("counters");
        assert_eq!(
            counters.summary,
            StatsSummary {
                rust_hits: 9,
                rust_misses: 11,
                rust_errors: 4,
                rust_glibc_refusals: 14,
                rust_local_dependency_builds: 16,
                cc_hits: 11,
                cc_misses: 12,
                cc_errors: 13,
            }
        );
        assert_eq!(
            counters.errors,
            std::collections::BTreeMap::from([("serde".to_owned(), 4)])
        );
        assert_eq!(
            super::read_summary(&config).await.expect("summary"),
            counters.summary
        );
        pool.close().await;
    }

    /// An errored unit's stages and reasons come back from the counter read
    /// as the one line the build prints, whatever the reason's own layout.
    #[tokio::test]
    async fn an_errored_unit_keeps_its_stage_and_reason() {
        let directory = tempfile::tempdir().expect("cache directory");
        let config = test_config(directory.path().to_path_buf());
        super::record_unit_error(
            &config,
            "serde",
            &[
                super::ServeFailure::new(
                    super::ServeSource::ExactDownload,
                    super::ServeStage::Fetch,
                    "connection reset\n  while reading the body",
                ),
                super::ServeFailure::new(
                    super::ServeSource::LocalEntry,
                    super::ServeStage::Verify,
                    "bad signature",
                ),
            ],
        )
        .await
        .expect("record the errored unit");
        let counters = super::read_counters(&config).await.expect("counters");
        assert_eq!(counters.summary.rust_errors, 1);
        assert_eq!(
            super::failure_lines(&["serde".to_owned(), "syn".to_owned()], &counters.failures),
            "stow: serde: exact bundle fetch failed: connection reset while reading the body; \
             local cache entry signature verification failed: bad signature\n"
        );
    }

    #[tokio::test]
    async fn local_stats_accumulate_hits_in_a_json_file() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path().to_path_buf());

        assert_eq!(
            read_local_stats(&config).await.expect("empty stats"),
            LocalStats::default()
        );

        record_served_bundle(&config, 4_200, 2_048, super::HitSource::Downloaded)
            .await
            .expect("first hit");
        record_served_bundle(&config, 800, 512, super::HitSource::Local)
            .await
            .expect("second hit");

        let stats = read_local_stats(&config).await.expect("read stats");
        assert_eq!(
            stats,
            LocalStats {
                hits: 2,
                cpu_millis_saved: 5_000,
                bytes_served: 2_560,
                // Only the first hit crossed the network; the local one
                // materialized bytes that were already on this machine.
                bytes_downloaded: 2_048,
            }
        );
        // The temp file must not linger next to the real one.
        assert!(!tempdir.path().join("stats.json.tmp").exists());
    }

    #[tokio::test]
    async fn buffered_stats_skip_disk_until_flushed() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let buffer = std::sync::Arc::new(std::sync::Mutex::new(super::StatsDelta::default()));
        let mut config = test_config(tempdir.path().to_path_buf());
        config.stats_buffer = Some(std::sync::Arc::clone(&buffer));

        record_served_bundle(&config, 4_200, 2_048, super::HitSource::Downloaded)
            .await
            .expect("first buffered hit");
        record_served_bundle(&config, 800, 512, super::HitSource::Local)
            .await
            .expect("second buffered hit");

        assert!(
            !tempdir.path().join("stats.json").exists(),
            "buffered hits must not write stats.json before flush"
        );

        super::flush_stats_buffer(&config.cache_dir, &buffer)
            .await
            .expect("flush stats");
        assert_eq!(
            read_local_stats(&config).await.expect("read stats"),
            LocalStats {
                hits: 2,
                cpu_millis_saved: 5_000,
                bytes_served: 2_560,
                bytes_downloaded: 2_048,
            }
        );

        // Second flush is a no-op and does not double-count.
        super::flush_stats_buffer(&config.cache_dir, &buffer)
            .await
            .expect("empty flush");
        assert_eq!(
            read_local_stats(&config).await.expect("read stats again"),
            LocalStats {
                hits: 2,
                cpu_millis_saved: 5_000,
                bytes_served: 2_560,
                bytes_downloaded: 2_048,
            }
        );
    }

    fn summary(hits: u64, misses: u64, errors: u64) -> StatsSummary {
        StatsSummary {
            rust_hits: hits,
            rust_misses: misses,
            rust_errors: errors,
            ..StatsSummary::default()
        }
    }

    #[test]
    fn a_builds_coverage_is_the_delta_against_the_totals_before_it() {
        let before = summary(100, 5, 1);
        let after = summary(124, 7, 1);
        let delta = after.since(before);
        assert_eq!(delta.rust_hits, 24);
        assert_eq!(delta.rust_misses, 2);
        assert_eq!(delta.rust_errors, 0);
    }

    #[test]
    fn a_clean_run_reports_only_what_it_served() {
        assert_eq!(
            summary(24, 0, 0).summary_line(48, &[]),
            "stow: served 24 of 24 cacheable dependencies\n"
        );
    }

    #[test]
    fn misses_and_errors_are_named_so_a_regression_is_legible() {
        assert_eq!(
            summary(3, 20, 1).summary_line(48, &[]),
            "stow: served 3 of 24 cacheable dependencies, 20 missed, 1 errored\n"
        );
    }

    /// A unit sent local because a linked dependency compiled locally
    /// joins the denominator without ever reaching a lookup (stow#734).
    #[test]
    fn local_dependency_builds_join_the_denominator() {
        let summary = StatsSummary {
            rust_hits: 24,
            rust_local_dependency_builds: 2,
            ..StatsSummary::default()
        };
        assert_eq!(
            summary.summary_line(48, &[]),
            "stow: served 24 of 26 cacheable dependencies, \
             2 compiled locally behind a local dependency\n"
        );
    }

    /// An errored unit is the expensive failure — the artifact was fetched
    /// and then not used — so the line names which crates it happened to.
    #[test]
    fn errored_crates_are_named() {
        assert_eq!(
            summary(3, 0, 2).summary_line(48, &["memchr".to_owned(), "libc".to_owned()]),
            "stow: served 3 of 5 cacheable dependencies, 2 errored (memchr, libc)\n"
        );
    }

    /// One bad build must not print a paragraph.
    #[test]
    fn a_long_list_of_errored_crates_is_capped() {
        let names: Vec<String> = (0..8).map(|index| format!("crate{index}")).collect();
        assert_eq!(
            summary(0, 0, 8).summary_line(48, &names),
            "stow: served 0 of 8 cacheable dependencies, 8 errored \
             (crate0, crate1, crate2, crate3, crate4, +3 more)\n"
        );
    }

    /// The names come from the crates whose error count grew during this
    /// build, not from every crate that ever errored.
    #[test]
    fn only_this_build_s_errors_are_named() {
        let before =
            std::collections::BTreeMap::from([("memchr".to_owned(), 3), ("libc".to_owned(), 1)]);
        let after = std::collections::BTreeMap::from([
            ("memchr".to_owned(), 3),
            ("libc".to_owned(), 2),
            ("serde".to_owned(), 1),
        ]);
        assert_eq!(super::newly_errored(&before, &after), vec!["libc", "serde"]);
    }

    #[test]
    fn a_cache_that_was_never_consulted_says_so() {
        // The failure mode this line exists for: artifacts were available and
        // not one lookup happened. Reporting "0 of 0" would read as success.
        assert_eq!(
            summary(0, 0, 0).summary_line(48, &[]),
            "stow: cache not consulted for this build (48 artifacts available)\n"
        );
    }

    #[test]
    fn c_objects_are_reported_only_when_some_were_compiled() {
        let with_c = StatsSummary {
            rust_hits: 2,
            cc_hits: 5,
            cc_misses: 1,
            ..StatsSummary::default()
        };
        assert!(with_c.summary_line(2, &[]).contains("C objects: 5 of 6"));
        assert!(!summary(2, 0, 0).summary_line(2, &[]).contains("C objects"));
    }

    #[test]
    fn counters_never_underflow_when_another_process_reset_the_totals() {
        assert_eq!(summary(1, 0, 0).since(summary(9, 9, 9)).rust_hits, 0);
    }

    /// Concurrent hits must all land. Before the lock two updaters read the
    /// same counter and one hit vanished; before the per-process temp name
    /// the loser's rename failed outright with `No such file or directory`,
    /// which is what a 41-unit build printed.
    #[test]
    fn concurrent_hits_all_land() {
        let cache_dir = tempfile::tempdir().expect("cache dir");
        let config = test_config(cache_dir.path().to_path_buf());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let mut handles = Vec::new();
            for _ in 0..16 {
                let config = config.clone();
                handles.push(tokio::spawn(async move {
                    record_served_bundle(&config, 10, 100, super::HitSource::Downloaded)
                        .await
                        .expect("record hit");
                }));
            }
            for handle in handles {
                handle.await.expect("join hit task");
            }
            let stats = read_local_stats(&config).await.expect("read stats");
            assert_eq!(stats.hits, 16);
            assert_eq!(stats.cpu_millis_saved, 160);
            assert_eq!(stats.bytes_served, 1600);
            assert_eq!(stats.bytes_downloaded, 1600);
        });
    }

    #[tokio::test]
    async fn independent_writers_count_both_profile_rejections() {
        let dir = tempfile::tempdir().unwrap();
        let first = test_config(dir.path().to_owned());
        let second = test_config(dir.path().to_owned());
        tokio::try_join!(
            super::record_profile_divergence(&first, "debug=0", "debug=1"),
            super::record_profile_divergence(&second, "debug=1", "debug=2"),
        )
        .unwrap();
        let result = super::read_profile_divergence(&first)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.seen, 2);
        assert!(matches!(
            (result.cached.as_str(), result.wanted.as_str()),
            ("debug=0", "debug=1") | ("debug=1", "debug=2")
        ));
    }

    #[test]
    fn a_profile_divergence_names_the_knob_and_counts_only_this_build() {
        let before = ProfileDivergence {
            cached: "debuginfo=2".to_owned(),
            wanted: "debuginfo=1".to_owned(),
            seen: 4,
        };
        let after = ProfileDivergence {
            seen: 11,
            ..before.clone()
        };
        let line = super::profile_divergence_line(Some(&before), Some(&after))
            .expect("a divergence this build saw is reported");
        assert!(
            line.starts_with("stow: 7 cached artifacts could not serve this build"),
            "{line}"
        );
        assert!(line.contains("they were built with debuginfo=2"), "{line}");
        assert!(line.contains("this build asks for debuginfo=1"), "{line}");
        // The same totals before and after mean an older build recorded it.
        assert_eq!(
            super::profile_divergence_line(Some(&after), Some(&after)),
            None
        );
        assert_eq!(super::profile_divergence_line(None, None), None);
    }
}
