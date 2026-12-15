//! The stow lockfile resolver, run locally over a verified index slice.
//!
//! Ported from the edge's `resolver.rs` (stow#194): given a project's
//! direct deps, synthesize a `Cargo.lock` whose every package pins a
//! cached artifact. The search (seed fast path, candidate filtering,
//! backtracking) is pure data logic over
//! [`stow_types::index::ArtifactIndexRow`] — the whole
//! `(target, rustc_version)` slice is already resident, so every closure
//! walk resolves against the in-memory index the slice decodes to.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use stow_types::identity::CrateName;
use stow_types::index::ArtifactIndexRow;
use stow_types::versioning::{SemverBreakingLine, breaking_line};

/// Minimum allowed version per `(normalized_crate_name, SemverBreakingLine)`
/// read from a workspace's existing `Cargo.lock`.
///
/// Rust crates only promise forward semver compatibility (`>= locked`).
/// Synthesizing a lockfile that downgrades a crate on the same breaking line
/// (for instance `chrono 0.4.38 -> 0.4.19`) passes `cargo --locked` semver
/// syntax checks while failing `rustc` when user code calls APIs introduced
/// in newer minor or patch releases.
#[derive(Debug, Clone, Default)]
pub struct LockedVersionFloors {
    floors: BTreeMap<(String, SemverBreakingLine), semver::Version>,
}

impl LockedVersionFloors {
    /// Build version floors from the registry package versions already pinned
    /// in a workspace's `Cargo.lock`.
    #[must_use]
    pub fn from_locked_versions(versions: &BTreeMap<String, BTreeSet<semver::Version>>) -> Self {
        let mut floors = Self::default();
        for (crate_name, vers) in versions {
            for version in vers {
                floors.insert(crate_name, version.clone());
            }
        }
        floors
    }

    /// Record a locked version floor for `crate_name` on its semver breaking
    /// line, keeping the highest version seen on that line.
    pub fn insert(&mut self, crate_name: &str, version: semver::Version) {
        let key = (normalize_crate_name(crate_name), breaking_line(&version));
        match self.floors.get_mut(&key) {
            Some(existing) if version > *existing => *existing = version,
            Some(_) => {}
            None => {
                self.floors.insert(key, version);
            }
        }
    }

    /// Whether `candidate` may replace any locked version of `crate_name` on
    /// the same semver breaking line without downgrading or jumping from a
    /// stable release to a pre-release.
    #[must_use]
    pub fn allows(&self, crate_name: &str, candidate: &semver::Version) -> bool {
        let key = (normalize_crate_name(crate_name), breaking_line(candidate));
        match self.floors.get(&key) {
            Some(floor) => {
                if candidate < floor {
                    return false;
                }
                if floor.pre.is_empty() && !candidate.pre.is_empty() {
                    return false;
                }
                true
            }
            None => true,
        }
    }
}

fn normalize_crate_name(name: &str) -> String {
    name.replace('_', "-")
}

/// Whether `candidate_features` satisfies every feature in `user_features`.
///
/// `"default"` is a meta-feature: cargo only passes `--cfg feature="default"`
/// when the crate declares a `default` feature, so a crate with no `default`
/// feature recorded in cache satisfies a user's `"default"` request as a no-op.
fn features_satisfied(
    user_features: &BTreeSet<String>,
    candidate_features: &BTreeSet<String>,
) -> bool {
    let mut effective = user_features.clone();
    if effective.contains("default") && !candidate_features.contains("default") {
        effective.remove("default");
    }
    effective.is_subset(candidate_features)
}

/// A direct dep the user's manifests declare: crate name, the semver
/// requirement string from `[dependencies]`, and the feature names the
/// manifest enables (`default` included unless `default-features = false`).
/// The local equivalent of the edge's `DirectDependency`.
#[derive(Debug, Clone)]
pub struct DirectDependency {
    /// Crate name as published on crates.io.
    pub crate_name: CrateName,
    /// Semver requirement string (e.g. `"^1.0"`, `">=1.0,<2"`, `"=1.5.3"`).
    pub req: String,
    /// Feature names the manifest enables for this dep, in raw form.
    pub features: Vec<String>,
}

/// The outcome of a lockfile resolve — the local equivalent of the edge's
/// `LockfileResolution`.
#[derive(Debug, Clone)]
pub struct LockfileResolution {
    /// `Some` when the resolver found a consistent cache-optimized
    /// assignment for every direct dep + transitive closure. `None` when
    /// no consistent assignment exists in cache — the caller falls back
    /// to cargo's own resolver.
    pub lockfile_toml: Option<String>,
    /// Crate names from `direct` the resolver could not satisfy from
    /// cache. Empty when `lockfile_toml` is `Some`.
    pub uncovered_direct: Vec<CrateName>,
    /// Number of (crate, version) candidate slots the resolver explored.
    pub candidates_considered: u32,
    /// Top partial-match candidates from the seed search, each entry
    /// `"<crate> <version> covered=<n>/<total>: <reason>"`. Empty when a
    /// seed was found.
    pub seed_diagnostics: Vec<String>,
}

/// A direct dep with its semver requirement and requested feature set
/// parsed once, before candidate search begins.
type TypedDirectDep = (CrateName, semver::VersionReq, BTreeSet<String>);

/// Mutable counters shared by every search step: `considered` is reported
/// back as `candidates_considered`, `budget` hard-caps search steps so a
/// pathological closure cannot stall the resolve.
#[derive(Debug)]
struct SearchState {
    considered: u32,
    budget: u32,
}

impl SearchState {
    /// Spend one search step; false once the budget is exhausted.
    const fn step(&mut self) -> bool {
        if self.budget == 0 {
            return false;
        }
        self.budget -= 1;
        self.considered = self.considered.saturating_add(1);
        true
    }
}

/// In-memory index over the slice's rows: seed candidates, plus the
/// `by_pair`/`by_c_metadata`/`by_crate` maps every closure walk resolves
/// against.
///
/// `by_pair` is dual-keyed on the dashed and underscored name forms:
/// `dependency_c_metadata_json` is captured from rustc `--extern` arg
/// names (underscored — `grep_cli`, `nu_ansi_term`), but the row's
/// `crate_name` carries cargo's published name (dashed — `grep-cli`,
/// `nu-ansi-term`). Both forms are cached under the same `c_metadata`,
/// so both resolve to the same row. The fix-at-write-time lives in the
/// CI capture path (stow-build's `dep_scan`); this in-resolver
/// normalization is a forward-compatible bridge.
struct ResolverIndex<'a> {
    /// Rows whose dep closure could cover the whole direct-dep set —
    /// the only rows the seed scan may consider.
    seeds: Vec<&'a ArtifactIndexRow>,
    by_pair: HashMap<(Cow<'a, str>, &'a str), &'a ArtifactIndexRow>,
    /// `c_metadata` is unique per (target, `rustc_version`), so this is a
    /// 1:1 index — the fallback when a `dependency_c_metadata_json`
    /// entry's name disagrees with the cached row's name (Cargo lets a
    /// project rename a dep via `package = "..."`; rustc captures the
    /// local alias, the cache stores the published name).
    by_c_metadata: HashMap<&'a str, &'a ArtifactIndexRow>,
    by_crate: HashMap<&'a str, Vec<&'a ArtifactIndexRow>>,
    locked_floors: &'a LockedVersionFloors,
}

impl<'a> ResolverIndex<'a> {
    fn new(
        primary: &'a [ArtifactIndexRow],
        host: Option<&'a [ArtifactIndexRow]>,
        min_seed_deps: usize,
        locked_floors: &'a LockedVersionFloors,
    ) -> Self {
        let total = primary.len() + host.map_or(0, <[ArtifactIndexRow]>::len);
        let mut index = Self {
            seeds: Vec::new(),
            by_pair: HashMap::with_capacity(total),
            by_c_metadata: HashMap::with_capacity(total),
            by_crate: HashMap::new(),
            locked_floors,
        };
        for row in primary.iter().chain(host.into_iter().flatten()) {
            if row.dependency_c_metadata_json.entries().len() >= min_seed_deps {
                index.seeds.push(row);
            }
            let name = row.crate_name.as_str();
            let c_metadata = row.c_metadata.as_str();
            index.by_pair.insert((Cow::Borrowed(name), c_metadata), row);
            if name.contains('-') {
                index
                    .by_pair
                    .insert((Cow::Owned(name.replace('-', "_")), c_metadata), row);
            }
            index.by_c_metadata.insert(c_metadata, row);
            index.by_crate.entry(name).or_default().push(row);
        }
        index
    }

    /// Look up a cached row by (name, `c_metadata`), trying the verbatim
    /// name first, then the dash↔underscore alt, then — for renamed deps
    /// where the rustc alias diverges from the cargo-published name
    /// entirely — by `c_metadata` alone (1:1 in this target/rustc index).
    fn lookup_dep_row(&self, name: &str, c_metadata: &str) -> Option<&'a ArtifactIndexRow> {
        if let Some(row) = self.by_pair.get(&(Cow::Borrowed(name), c_metadata)) {
            return Some(*row);
        }
        if name.contains('_') {
            let alt = name.replace('_', "-");
            if let Some(row) = self.by_pair.get(&(Cow::Borrowed(alt.as_str()), c_metadata)) {
                return Some(*row);
            }
        }
        if name.contains('-') {
            let alt = name.replace('-', "_");
            if let Some(row) = self.by_pair.get(&(Cow::Borrowed(alt.as_str()), c_metadata)) {
                return Some(*row);
            }
        }
        self.by_c_metadata.get(c_metadata).copied()
    }

    /// Reject candidates whose own version or transitive closure contains a
    /// (name, `c_metadata`) pair we have no cached row for or a crate that
    /// downgrades below `locked_floors`. Pre-filtering this before
    /// backtracking enters its inner loop turns the search from "explore
    /// every dead-end version" into "search only over coherent candidates",
    /// which is what makes large user dep graphs solvable.
    fn candidate_closure_is_cached(&self, candidate: &'a ArtifactIndexRow) -> bool {
        if !self
            .locked_floors
            .allows(candidate.crate_name.as_str(), candidate.version.as_semver())
        {
            return false;
        }
        let mut visited: HashSet<&'a str> = HashSet::new();
        self.closure_is_cached_recursive(candidate, &mut visited)
    }

    /// Closure check for a seed row whose own root crate is discarded after
    /// extending its dependencies: every dependency and transitive dependency
    /// must be cached and respect `locked_floors`.
    fn seed_deps_closure_is_cached(&self, seed: &'a ArtifactIndexRow) -> bool {
        let mut visited: HashSet<&'a str> = HashSet::new();
        self.closure_is_cached_recursive(seed, &mut visited)
    }

    /// Diagnostic version of [`Self::seed_deps_closure_is_cached`] —
    /// returns the first dependency along the closure walk that has no
    /// cached row or downgrades below `Cargo.lock`.
    fn first_uncached_in_closure(
        &self,
        candidate: &'a ArtifactIndexRow,
    ) -> Option<(String, String)> {
        let mut visited: HashSet<&'a str> = HashSet::new();
        self.first_uncached_recursive(candidate, &mut visited)
    }

    fn first_uncached_recursive(
        &self,
        candidate: &'a ArtifactIndexRow,
        visited: &mut HashSet<&'a str>,
    ) -> Option<(String, String)> {
        if !visited.insert(candidate.c_metadata.as_str()) {
            return None;
        }
        for entry in candidate.dependency_c_metadata_json.entries() {
            let name = entry.crate_name.as_str();
            let c_metadata = entry.c_metadata.as_str();
            let Some(dep_row) = self.lookup_dep_row(name, c_metadata) else {
                return Some((name.to_owned(), c_metadata.to_owned()));
            };
            if !self
                .locked_floors
                .allows(dep_row.crate_name.as_str(), dep_row.version.as_semver())
            {
                return Some((
                    dep_row.crate_name.as_str().to_owned(),
                    format!("downgrades-lockfile:{}", dep_row.version),
                ));
            }
            if let Some(miss) = self.first_uncached_recursive(dep_row, visited) {
                return Some(miss);
            }
        }
        None
    }

    fn closure_is_cached_recursive(
        &self,
        candidate: &'a ArtifactIndexRow,
        visited: &mut HashSet<&'a str>,
    ) -> bool {
        if !visited.insert(candidate.c_metadata.as_str()) {
            return true;
        }
        for entry in candidate.dependency_c_metadata_json.entries() {
            let Some(dep_row) =
                self.lookup_dep_row(entry.crate_name.as_str(), entry.c_metadata.as_str())
            else {
                return false;
            };
            if !self
                .locked_floors
                .allows(dep_row.crate_name.as_str(), dep_row.version.as_semver())
            {
                return false;
            }
            if !self.closure_is_cached_recursive(dep_row, visited) {
                return false;
            }
        }
        true
    }

    /// Pin a candidate plus every (transitively-pinned) `dep_c_metadata`,
    /// returning false on a (name → different `c_metadata`) conflict or a
    /// lookup miss — and restoring `pinned` on the way out.
    fn try_extend_closure(
        &self,
        pinned: &mut BTreeMap<(String, String), ResolverPin>,
        candidate: &'a ArtifactIndexRow,
        state: &mut SearchState,
        mut diag: Option<&mut Vec<String>>,
    ) -> bool {
        let pin_key = (
            candidate.crate_name.as_str().to_owned(),
            candidate.c_metadata.as_str().to_owned(),
        );
        if pinned.contains_key(&pin_key) {
            return true;
        }
        let deps = dep_pairs(candidate);
        let features = features_set(candidate);
        pinned.insert(
            pin_key.clone(),
            ResolverPin {
                version: candidate.version.to_string(),
                features,
                c_metadata: candidate.c_metadata.as_str().to_owned(),
                deps: deps.clone(),
            },
        );
        for (dep_name, dep_c_metadata) in &deps {
            if !state.step() {
                pinned.remove(&pin_key);
                if let Some(d) = diag.as_deref_mut() {
                    d.push("budget exhausted".to_owned());
                }
                return false;
            }
            // Pinning is keyed on (name, c_metadata), so two
            // SemVer-incompatible versions of the same crate can coexist.
            // We only short-circuit when this exact (name, c_metadata)
            // pair is already pinned — distinct c_metadata for the same
            // name is a legitimate diamond.
            let lookup_dep_key = (dep_name.clone(), dep_c_metadata.clone());
            if pinned.contains_key(&lookup_dep_key) {
                continue;
            }
            let Some(dep_row) = self.lookup_dep_row(dep_name, dep_c_metadata) else {
                pinned.remove(&pin_key);
                if let Some(d) = diag.as_deref_mut() {
                    d.push(format!(
                        "lookup miss for {} c={} (referenced from {})",
                        dep_name, dep_c_metadata, candidate.crate_name
                    ));
                }
                return false;
            };
            if !self
                .locked_floors
                .allows(dep_row.crate_name.as_str(), dep_row.version.as_semver())
            {
                pinned.remove(&pin_key);
                if let Some(d) = diag.as_deref_mut() {
                    d.push(format!(
                        "downgrade below Cargo.lock for {} {} (referenced from {})",
                        dep_row.crate_name, dep_row.version, candidate.crate_name
                    ));
                }
                return false;
            }
            // The dep_row's actual crate_name might differ from `dep_name`
            // (a renamed-dep alias). Pin under the row's real name;
            // subsequent (alias, c_metadata) lookups land here too because
            // pin_key uses c_metadata which is unique.
            if !self.try_extend_closure(pinned, dep_row, state, diag.as_deref_mut()) {
                pinned.remove(&pin_key);
                return false;
            }
        }
        true
    }
}

/// The `(crate_name, c_metadata)` pairs a row's
/// `dependency_c_metadata_json` declares — already sorted, deduplicated,
/// and shape-validated by the index decoder.
fn dep_pairs(row: &ArtifactIndexRow) -> Vec<(String, String)> {
    row.dependency_c_metadata_json
        .entries()
        .iter()
        .map(|entry| {
            (
                entry.crate_name.as_str().to_owned(),
                entry.c_metadata.as_str().to_owned(),
            )
        })
        .collect()
}

/// The row's canonical feature list as a set.
fn features_set(row: &ArtifactIndexRow) -> BTreeSet<String> {
    row.features_json.features().iter().cloned().collect()
}

/// Resolve `direct` to a synthesized `Cargo.lock` pinning only cached
/// artifacts, or report the deps no cached closure could satisfy.
///
/// `rows` is the whole verified slice for the caller's
/// `(target, rustc_version)` — the index cache's decoded rows.
///
/// # Errors
///
/// Returns an error only when the synthesized lockfile fails to
/// serialize; every resolvable-vs-not outcome is data in the response.
#[cfg(test)]
pub fn resolve_lockfile(
    rows: &[ArtifactIndexRow],
    direct: &[DirectDependency],
) -> stow_types::error::Result<LockfileResolution> {
    resolve_lockfile_slices(rows, None, direct, &LockedVersionFloors::default())
}

/// [`resolve_lockfile`] over a primary slice plus an optional host slice,
/// without cloning or concatenating the two row tables.
///
/// `locked_floors` bounds every direct and transitive package on the same
/// semver breaking line to `>= locked`, so resolving against a dense cache
/// never downgrades a crate pinned in the workspace's existing `Cargo.lock`.
pub fn resolve_lockfile_slices(
    rows: &[ArtifactIndexRow],
    host_rows: Option<&[ArtifactIndexRow]>,
    direct: &[DirectDependency],
    locked_floors: &LockedVersionFloors,
) -> stow_types::error::Result<LockfileResolution> {
    // Hard cap on the search budget. The in-memory index makes each step
    // cheap, but a 200k budget can still take 30+ s on a deep tree where
    // every direct dep has dozens of candidates and the closure walks each
    // 50-deep. The CLI's fall-back path runs after we return, so a too-
    // generous budget here just adds wall-clock latency to every "no seed
    // found" project. 20k still covers every realistic top-100 binary
    // closure (cargo-make resolves at ~4k); pathological cases exit
    // quickly and let the fall-back run.
    const MAX_RESOLVER_BUDGET: u32 = 20_000;

    // Empty workspace: no direct deps means nothing to accelerate, and an
    // empty lockfile would mislead the CLI into believing it can use
    // `--locked`. Return None so the CLI falls back unchanged.
    if direct.is_empty() {
        return Ok(LockfileResolution {
            lockfile_toml: None,
            uncovered_direct: Vec::new(),
            candidates_considered: 0,
            seed_diagnostics: Vec::new(),
        });
    }

    let typed_direct = match type_direct_deps(direct) {
        Ok(typed_direct) => typed_direct,
        Err(uncovered) => {
            return Ok(LockfileResolution {
                lockfile_toml: None,
                uncovered_direct: uncovered,
                candidates_considered: 0,
                seed_diagnostics: Vec::new(),
            });
        }
    };

    let index = ResolverIndex::new(rows, host_rows, typed_direct.len(), locked_floors);
    let mut state = SearchState {
        considered: 0,
        budget: MAX_RESOLVER_BUDGET,
    };
    let direct_candidates = viable_direct_candidates(&index, &typed_direct, &mut state.considered);

    // Pinned set keyed by (crate_name, c_metadata): cargo allows multiple
    // versions of the same crate name to coexist when SemVer-incompatible
    // (e.g., `log 0.3` and `log 0.4`), so a name-only key would falsely
    // reject any seed whose closure pulls two such versions through
    // different transitives.
    let mut pinned: BTreeMap<(String, String), ResolverPin> = BTreeMap::new();
    let mut seed_diagnostics = Vec::<String>::new();
    apply_seed_artifact(
        &index,
        &typed_direct,
        &mut pinned,
        &mut state,
        &mut seed_diagnostics,
    );
    let solved = if pinned.is_empty() {
        backtrack_solve(
            &index,
            &typed_direct,
            &direct_candidates,
            0,
            &mut pinned,
            &mut state,
        )
    } else {
        true
    };

    if !solved {
        let pinned_names: BTreeSet<&str> = pinned.keys().map(|(name, _)| name.as_str()).collect();
        let uncovered: Vec<CrateName> = typed_direct
            .into_iter()
            .filter_map(|(name, _, _)| {
                if pinned_names.contains(name.as_str()) {
                    None
                } else {
                    Some(name)
                }
            })
            .collect();
        return Ok(LockfileResolution {
            lockfile_toml: None,
            uncovered_direct: uncovered,
            candidates_considered: state.considered,
            seed_diagnostics,
        });
    }

    let lockfile_toml = render_lockfile(&pinned)?;
    Ok(LockfileResolution {
        lockfile_toml: Some(lockfile_toml),
        uncovered_direct: Vec::new(),
        candidates_considered: state.considered,
        seed_diagnostics: Vec::new(),
    })
}

/// Parse each direct dep's semver requirement once. A dep whose req
/// string does not parse cannot be satisfied from cache — it is reported
/// uncovered so the caller falls back to cargo's resolver.
fn type_direct_deps(direct: &[DirectDependency]) -> Result<Vec<TypedDirectDep>, Vec<CrateName>> {
    let mut typed_direct = Vec::with_capacity(direct.len());
    let mut uncovered = Vec::new();
    for dep in direct {
        match semver::VersionReq::parse(dep.req.as_str()) {
            Ok(req) => typed_direct.push((
                dep.crate_name.clone(),
                req,
                dep.features.iter().cloned().collect(),
            )),
            Err(_) => uncovered.push(dep.crate_name.clone()),
        }
    }
    if uncovered.is_empty() {
        Ok(typed_direct)
    } else {
        Err(uncovered)
    }
}

/// Filter each direct dep's cached rows down to candidates that satisfy
/// the version req, carry a superset of the requested features, respect
/// `locked_floors`, and have a fully-cached transitive closure. The closure
/// filter is the critical one: a candidate whose `dependency_c_metadata_json`
/// references a (name, `c_metadata`) we haven't preheated can never produce a
/// coherent closure, so it is rejected before backtracking ever touches it.
///
/// Viable candidates are ordered by version descending first (so resolution
/// converges on the latest semver-compatible release rather than downgrading
/// to an older release that happens to pull more dependencies), then by
/// cached transitive-closure size descending.
fn viable_direct_candidates<'a>(
    index: &ResolverIndex<'a>,
    typed_direct: &[TypedDirectDep],
    considered: &mut u32,
) -> Vec<Vec<&'a ArtifactIndexRow>> {
    let mut direct_candidates = Vec::with_capacity(typed_direct.len());
    for (crate_name, req, user_features) in typed_direct {
        let Some(rows) = index.by_crate.get(crate_name.as_str()) else {
            direct_candidates.push(Vec::new());
            continue;
        };
        let mut filtered: Vec<&ArtifactIndexRow> = Vec::new();
        for row in rows {
            *considered = considered.saturating_add(1);
            if !req.matches(row.version.as_semver()) {
                continue;
            }
            let features = features_set(row);
            if !features_satisfied(user_features, &features) {
                continue;
            }
            if !index.candidate_closure_is_cached(row) {
                continue;
            }
            filtered.push(*row);
        }
        filtered.sort_by(|a, b| {
            b.version.as_semver().cmp(a.version.as_semver()).then(
                b.dependency_c_metadata_json
                    .entries()
                    .len()
                    .cmp(&a.dependency_c_metadata_json.entries().len()),
            )
        });
        direct_candidates.push(filtered);
    }
    direct_candidates
}

/// Phase 1 — seed-artifact fast path. If any cached artifact's own
/// `dependency_c_metadata_json` already covers every user direct dep
/// with semver+features-compatible pins (i.e. the user's project shape
/// matches some preheated closure as a subset), extend `pinned` from it
/// directly: that closure came from a single cargo build, so it is
/// coherent by construction. This is the path that turns "user runs
/// `stow check` against bat 0.26.1's source" into 100% cache hits —
/// bat's own preheat row IS that seed.
fn apply_seed_artifact(
    index: &ResolverIndex<'_>,
    typed_direct: &[TypedDirectDep],
    pinned: &mut BTreeMap<(String, String), ResolverPin>,
    state: &mut SearchState,
    diagnostics: &mut Vec<String>,
) {
    let Some(seed_row) =
        find_seed_artifact(index, typed_direct, &mut state.considered, diagnostics)
    else {
        return;
    };
    diagnostics.push(format!(
        "seed found: {} {} ({})",
        seed_row.crate_name, seed_row.version, seed_row.c_metadata
    ));
    if index.try_extend_closure(pinned, seed_row, state, Some(diagnostics)) {
        diagnostics.push(format!(
            "extend ok, pinned {} crates pre-remove-self",
            pinned.len()
        ));
        pinned.remove(&(
            seed_row.crate_name.as_str().to_owned(),
            seed_row.c_metadata.as_str().to_owned(),
        ));
    } else {
        diagnostics.push("extend failed for selected seed".to_owned());
        pinned.clear();
    }
}

/// Precomputed name variants for a direct dependency so seed-row checks never
/// reallocate dashed/underscored keys per row.
struct DirectLookup<'a> {
    name: &'a str,
    underscored: String,
    dashed: String,
    req: &'a semver::VersionReq,
    features: &'a BTreeSet<String>,
}

impl DirectLookup<'_> {
    fn matches_entry_name(&self, entry_name: &str) -> bool {
        entry_name == self.name || entry_name == self.underscored || entry_name == self.dashed
    }
}

fn build_direct_lookups(typed_direct: &[TypedDirectDep]) -> Vec<DirectLookup<'_>> {
    let mut direct_lookups: Vec<DirectLookup<'_>> = typed_direct
        .iter()
        .map(|(name, req, features)| {
            let raw = name.as_str();
            DirectLookup {
                name: raw,
                underscored: raw.replace('-', "_"),
                dashed: raw.replace('_', "-"),
                req,
                features,
            }
        })
        .collect();
    // Deterministic order matching the previous BTreeMap<&str, ...> scan.
    direct_lookups.sort_by_key(|entry| entry.name);
    direct_lookups
}

/// Search the index for a "seed" row whose own
/// `dependency_c_metadata_json` already covers every user direct dep with
/// semver+features-compatible pins. When the user's project IS one of the
/// preheated binaries (or shares its dep shape exactly), this finds it in
/// one pass and gives the resolver a guaranteed-coherent full closure to
/// walk, with no backtracking needed.
fn find_seed_artifact<'a>(
    index: &ResolverIndex<'a>,
    typed_direct: &[TypedDirectDep],
    considered: &mut u32,
    diagnostics: &mut Vec<String>,
) -> Option<&'a ArtifactIndexRow> {
    const MAX_SEED_DIAGNOSTICS: usize = 20;

    let direct_lookups = build_direct_lookups(typed_direct);
    // Anchor on the direct dep with the fewest cached rows so non-matching
    // seed rows reject in one zero-allocation pass.
    let anchor = direct_lookups
        .iter()
        .min_by_key(|entry| index.by_crate.get(entry.name).map_or(0, Vec::len));

    let mut best: Option<(&ArtifactIndexRow, usize)> = None;
    let mut diagnostic_size_pass = 0_usize;
    let mut diagnostic_partial_match: Vec<(String, String, usize, String)> = Vec::new();
    let mut row_dep_index: HashMap<Cow<'_, str>, &str> = HashMap::new();
    for &row in &index.seeds {
        *considered = considered.saturating_add(1);
        let entries = row.dependency_c_metadata_json.entries();
        diagnostic_size_pass += 1;
        if let Some(anchor) = anchor
            && !entries
                .iter()
                .any(|entry| anchor.matches_entry_name(entry.crate_name.as_str()))
        {
            if best.is_none() && diagnostic_partial_match.len() < MAX_SEED_DIAGNOSTICS {
                diagnostic_partial_match.push((
                    row.crate_name.as_str().to_owned(),
                    row.version.to_string(),
                    0,
                    format!("name `{}` not in row_dep_index", anchor.name),
                ));
            }
            continue;
        }
        let covered_count =
            match seed_row_direct_coverage(index, &direct_lookups, entries, &mut row_dep_index) {
                Ok(covered_count) => covered_count,
                Err((covered_count, fail_reason)) => {
                    if best.is_none()
                        && (covered_count > 0
                            || diagnostic_partial_match.len() < MAX_SEED_DIAGNOSTICS)
                    {
                        diagnostic_partial_match.push((
                            row.crate_name.as_str().to_owned(),
                            row.version.to_string(),
                            covered_count,
                            fail_reason,
                        ));
                    }
                    continue;
                }
            };
        // Confirm the seed's own full transitive closure is cached and does
        // not downgrade any crate below Cargo.lock — a row with a missing or
        // downgraded transitive cannot be walked.
        if !index.seed_deps_closure_is_cached(row) {
            if best.is_none() {
                let reason = match index.first_uncached_in_closure(row) {
                    Some((name, c_metadata)) => format!("transitive uncached: {name}/{c_metadata}"),
                    None => "transitive closure walk failed".to_owned(),
                };
                diagnostic_partial_match.push((
                    row.crate_name.as_str().to_owned(),
                    row.version.to_string(),
                    covered_count,
                    reason,
                ));
            }
            continue;
        }
        // Prefer larger seeds (more transitives covered) so we lock in the
        // most amount of cache work per pin. Tie-break by version DESC.
        let dep_count = entries.len();
        let take_this = match best {
            None => true,
            Some((current, current_deps)) => match dep_count.cmp(&current_deps) {
                std::cmp::Ordering::Greater => true,
                std::cmp::Ordering::Less => false,
                std::cmp::Ordering::Equal => current.version.as_semver() < row.version.as_semver(),
            },
        };
        if take_this {
            best = Some((row, dep_count));
        }
    }
    if best.is_none() {
        diagnostic_partial_match.sort_by_key(|entry| std::cmp::Reverse(entry.2));
        diagnostics.push(format!(
            "size_pass={} user_direct={}",
            diagnostic_size_pass,
            typed_direct.len()
        ));
        for (name, version, cov, reason) in
            diagnostic_partial_match.iter().take(MAX_SEED_DIAGNOSTICS)
        {
            diagnostics.push(format!(
                "{name} {version}: covered={cov}/{total} fail={reason}",
                total = typed_direct.len()
            ));
        }
    }
    best.map(|(row, _)| row)
}

/// Whether `row`'s dep index covers every user direct dep with a cached
/// pin satisfying the req and feature subset. `Ok` carries the covered
/// count (always `direct_lookups.len()`); `Err` carries the covered-so-far
/// count plus the first failure reason, for the seed diagnostics.
fn seed_row_direct_coverage<'a>(
    index: &ResolverIndex<'a>,
    direct_lookups: &[DirectLookup<'_>],
    entries: &'a [stow_types::identity::DependencyCMetadataIdentity],
    row_dep_index: &mut HashMap<Cow<'a, str>, &'a str>,
) -> Result<usize, (usize, String)> {
    row_dep_index.clear();
    for entry in entries {
        let dep_name = entry.crate_name.as_str();
        let dep_c_metadata = entry.c_metadata.as_str();
        row_dep_index.insert(Cow::Borrowed(dep_name), dep_c_metadata);
        // Also accept normalized form (rustc underscored vs. cargo
        // dashed) so user direct deps named with dashes match a row
        // whose extern was captured with underscores.
        if dep_name.contains('_') {
            row_dep_index.insert(Cow::Owned(dep_name.replace('_', "-")), dep_c_metadata);
        }
    }
    let mut covered_count = 0_usize;
    for direct in direct_lookups {
        let user_name = direct.name;
        let hit = row_dep_index
            .get(&Cow::Borrowed(direct.name))
            .or_else(|| row_dep_index.get(&Cow::Borrowed(direct.underscored.as_str())))
            .or_else(|| row_dep_index.get(&Cow::Borrowed(direct.dashed.as_str())))
            .copied();
        let Some(c_metadata) = hit else {
            return Err((
                covered_count,
                format!("name `{user_name}` not in row_dep_index"),
            ));
        };
        let Some(pinned_row) = index
            .by_pair
            .get(&(Cow::Borrowed(direct.name), c_metadata))
            .or_else(|| {
                index
                    .by_pair
                    .get(&(Cow::Borrowed(direct.underscored.as_str()), c_metadata))
            })
            .or_else(|| {
                index
                    .by_pair
                    .get(&(Cow::Borrowed(direct.dashed.as_str()), c_metadata))
            })
            .copied()
            .or_else(|| index.by_c_metadata.get(c_metadata).copied())
        else {
            return Err((
                covered_count,
                format!("by_pair miss for `{user_name}`/{c_metadata}"),
            ));
        };
        let pinned_version = pinned_row.version.as_semver();
        if !direct.req.matches(pinned_version) {
            return Err((
                covered_count,
                format!(
                    "req `{}` does not match pinned {user_name} {pinned_version}",
                    direct.req
                ),
            ));
        }
        if !index
            .locked_floors
            .allows(pinned_row.crate_name.as_str(), pinned_version)
        {
            return Err((
                covered_count,
                format!("pinned {user_name} {pinned_version} downgrades Cargo.lock"),
            ));
        }
        let pinned_features = features_set(pinned_row);
        if !features_satisfied(direct.features, &pinned_features) {
            let user_set: Vec<&String> = direct.features.iter().collect();
            let pinned_set: Vec<&String> = pinned_features.iter().collect();
            return Err((
                covered_count,
                format!(
                    "features mismatch for {user_name}: user wants {user_set:?} but cache has {pinned_set:?}"
                ),
            ));
        }
        covered_count += 1;
    }
    Ok(covered_count)
}

/// Recursive backtracking solver running entirely on the in-memory index.
/// For each direct dep at `position`, try every viable candidate
/// (already filtered for req+features+full-closure-coverage); on conflict
/// downstream the per-candidate `pinned` snapshot is restored before
/// trying the next.
fn backtrack_solve(
    index: &ResolverIndex<'_>,
    typed_direct: &[TypedDirectDep],
    direct_candidates: &[Vec<&ArtifactIndexRow>],
    position: usize,
    pinned: &mut BTreeMap<(String, String), ResolverPin>,
    state: &mut SearchState,
) -> bool {
    if position >= typed_direct.len() {
        return true;
    }
    let (crate_name, req, user_features) = &typed_direct[position];
    // A direct dep is already satisfied only when a pinned entry for the
    // same crate actually matches both its semver requirement and requested
    // features — a different breaking line or narrower feature set pulled
    // in transitively by an earlier dep does not satisfy this one.
    let already_pinned = pinned.iter().any(|((name, _), pin)| {
        if name != crate_name.as_str() {
            return false;
        }
        let Ok(version) = semver::Version::parse(&pin.version) else {
            return false;
        };
        req.matches(&version) && features_satisfied(user_features, &pin.features)
    });
    if already_pinned {
        return backtrack_solve(
            index,
            typed_direct,
            direct_candidates,
            position + 1,
            pinned,
            state,
        );
    }
    for candidate in &direct_candidates[position] {
        if !state.step() {
            return false;
        }
        let snapshot = pinned.clone();
        if index.try_extend_closure(pinned, candidate, state, None)
            && backtrack_solve(
                index,
                typed_direct,
                direct_candidates,
                position + 1,
                pinned,
                state,
            )
        {
            return true;
        }
        *pinned = snapshot;
    }
    false
}

#[derive(Debug, Clone)]
struct ResolverPin {
    version: String,
    features: BTreeSet<String>,
    c_metadata: String,
    /// Sorted (`dep_name`, `dep_c_metadata`) pairs from the cached
    /// artifact's `dependency_c_metadata_json`. Stored verbatim so the
    /// lockfile-render step can resolve them to (name, version) via
    /// `pinned`.
    deps: Vec<(String, String)>,
}

const CRATES_IO_REGISTRY_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn render_lockfile(
    pinned: &BTreeMap<(String, String), ResolverPin>,
) -> stow_types::error::Result<String> {
    // Cargo's lockfile keys packages by (name, version, source). Two pins
    // that share (name, version) but differ on c_metadata are functionally
    // the SAME package compiled with different feature unifications;
    // cargo would build them as ONE entry with feature union. Reduce
    // multi-c_metadata pins to one canonical entry per (name, version)
    // before rendering — picking the pin with the largest feature set so
    // any user that wanted the smaller set still finds everything it
    // needs in the chosen entry's compile.
    let mut canonical: BTreeMap<(String, String), &ResolverPin> = BTreeMap::new();
    for ((name, _), pin) in pinned {
        let key = (name.clone(), pin.version.clone());
        match canonical.get(&key) {
            Some(existing) if existing.features.len() >= pin.features.len() => {}
            _ => {
                canonical.insert(key, pin);
            }
        }
    }
    // Build a `c_metadata → canonical (name, version)` index. Both pins of
    // a (name, version) duplicate land here, mapping to the same canonical
    // entry — so any dep reference by either c_metadata renders to the
    // same `(name, version)` line.
    let by_c_metadata: BTreeMap<&str, (&str, &ResolverPin)> = pinned
        .iter()
        .map(|((name, _), pin)| {
            let canonical_pin = canonical
                .get(&(name.clone(), pin.version.clone()))
                .copied()
                .unwrap_or(pin);
            (pin.c_metadata.as_str(), (name.as_str(), canonical_pin))
        })
        .collect();
    let mut entries: Vec<((&str, &str), &ResolverPin)> = canonical
        .iter()
        .map(|((name, version), pin)| ((name.as_str(), version.as_str()), *pin))
        .collect();
    entries.sort_by_key(|(name_version, _)| *name_version);
    let package = entries
        .iter()
        .map(|((name, version), pin)| {
            let mut dependencies: Vec<String> = pin
                .deps
                .iter()
                .filter_map(|(_, dep_c_metadata)| {
                    by_c_metadata
                        .get(dep_c_metadata.as_str())
                        .map(|(canonical_name, dep_pin)| {
                            format!(
                                "{} {} ({})",
                                canonical_name, dep_pin.version, CRATES_IO_REGISTRY_SOURCE
                            )
                        })
                })
                .collect();
            dependencies.sort();
            dependencies.dedup();
            RenderedLockPackage {
                name: (*name).to_owned(),
                version: (*version).to_owned(),
                source: CRATES_IO_REGISTRY_SOURCE.to_owned(),
                dependencies,
            }
        })
        .collect();
    let body = toml::to_string(&RenderedLockfile {
        version: 3,
        package,
    })
    .map_err(|error| stow_types::stow_error!("serialize synthesized lockfile: {error}"))?;
    Ok(format!(
        "# This file is automatically @generated by stow.\n# It is not intended for manual editing.\n{body}"
    ))
}

/// Serde shape of the synthesized Cargo.lock (v3).
#[derive(serde::Serialize)]
struct RenderedLockfile {
    version: u32,
    package: Vec<RenderedLockPackage>,
}

#[derive(serde::Serialize)]
struct RenderedLockPackage {
    name: String,
    version: String,
    source: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dependencies: Vec<String>,
}

#[cfg(test)]
mod tests {
    use semver::Version;
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::identity::{
        CMetadata, CrateName, CrateVersion, DependencyCMetadataIdentity, DependencyCMetadataJson,
        FeaturesJson,
    };
    use stow_types::platform::{PanicStrategy, Profile, StripLevel};

    use super::*;

    const DEP_A: &str = "aaaaaaaaaaaaaaaa";
    const DEP_B: &str = "bbbbbbbbbbbbbbbb";
    const SUITE: &str = "cccccccccccccccc";
    const DEP_A1: &str = "dddddddddddddddd";

    fn artifact(
        crate_name: &str,
        version: &str,
        c_metadata: &str,
        deps: &[(&str, &str)],
    ) -> ArtifactIndexRow {
        ArtifactIndexRow {
            output_instance: None,
            dependency_task_ids: Vec::new(),
            crate_name: CrateName::parse(crate_name).expect("name"),
            version: CrateVersion::new(Version::parse(version).expect("version")),
            features_json: FeaturesJson::canonicalize(vec!["default".to_owned()])
                .expect("features"),
            dependency_c_metadata_json: DependencyCMetadataJson::canonicalize(
                deps.iter()
                    .map(|(name, meta)| DependencyCMetadataIdentity {
                        crate_name: CrateName::parse(*name).expect("dep name"),
                        c_metadata: CMetadata::parse(*meta).expect("dep c_metadata"),
                    })
                    .collect(),
            )
            .expect("deps"),
            c_metadata: CMetadata::parse(c_metadata).expect("c_metadata"),
            compile_key: format!("{c_metadata}{c_metadata}"),
            bundle_digest:
                "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
            bundle_size: 1,
            compile_millis: 0,
            artifact_kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Rlib],
            profile: Profile {
                opt_level: "0".to_owned(),
                debuginfo: 0,
                debug_assertions: true,
                overflow_checks: true,
                panic: PanicStrategy::Unwind,
                strip: StripLevel::None,
            },
            emit: vec!["link".to_owned()],
            min_glibc: None,
            unit_shape: stow_types::public_cache::UnitShape {
                side: stow_types::public_cache::UnitSide::Target,
                invocation: stow_types::public_cache::UnitInvocation::Target,
                kind: stow_types::public_cache::UnitKind::Linked,
            },
            node_profile: stow_types::node_profile::NodeProfile::Dev,
        }
    }

    fn dep_a_direct() -> DirectDependency {
        DirectDependency {
            crate_name: CrateName::parse("dep-a").expect("name"),
            req: "^1.0.0".to_owned(),
            features: vec!["default".to_owned()],
        }
    }

    /// A seed row is never named by the user's direct deps — the resolver
    /// finds it only through its dep-identity count. The seed's dep
    /// closure then expands level-by-level over `c_metadata` lookups until
    /// the whole pinned closure is resident.
    ///
    /// The seed records dep-a `1.0.0` while the standalone `1.0.1` row
    /// is newer and therefore sorts first for backtracking — `1.0.0` in
    /// the rendered lockfile proves the seed applied.
    #[test]
    fn resolve_lockfile_seeds_from_covering_binary_row() {
        let rows = vec![
            artifact("dep-a", "1.0.0", DEP_A, &[("dep-b", DEP_B)]),
            artifact("dep-a", "1.0.1", DEP_A1, &[]),
            artifact("dep-b", "1.0.0", DEP_B, &[]),
            artifact(
                "suite",
                "1.0.0",
                SUITE,
                &[("dep-a", DEP_A), ("dep-b", DEP_B)],
            ),
        ];

        let outcome = resolve_lockfile(&rows, &[dep_a_direct()]).expect("resolve");

        let lockfile = outcome.lockfile_toml.expect("lockfile");
        assert_eq!(lock_version(&lockfile, "dep-a").as_deref(), Some("1.0.0"));
        assert_eq!(lock_version(&lockfile, "dep-b").as_deref(), Some("1.0.0"));
    }

    /// Without a covering seed the resolver walks direct-dep candidates in
    /// descending version order and expands each candidate's dep closure
    /// through the same bounded `c_metadata` lookups.
    #[test]
    fn resolve_lockfile_expands_candidate_closures_preferring_latest_version() {
        let rows = vec![
            artifact("dep-a", "1.0.0", DEP_A, &[]),
            artifact("dep-b", "1.0.0", DEP_B, &[]),
            artifact("dep-a", "1.0.1", DEP_A1, &[("dep-b", DEP_B)]),
        ];

        let outcome = resolve_lockfile(&rows, &[dep_a_direct()]).expect("resolve");

        let lockfile = outcome.lockfile_toml.expect("lockfile");
        assert_eq!(lock_version(&lockfile, "dep-a").as_deref(), Some("1.0.1"));
        assert_eq!(lock_version(&lockfile, "dep-b").as_deref(), Some("1.0.0"));
    }

    /// When no lockfile floor is given, a newer semver-compatible version still
    /// sorts ahead of an older version that happens to carry more dependencies
    /// (e.g. `chrono 0.4.38` over `chrono 0.4.19`).
    #[test]
    fn resolve_lockfile_prefers_newer_version_over_older_row_with_more_deps() {
        let rows = vec![
            artifact("chrono", "0.4.19", DEP_A, &[("dep-b", DEP_B)]),
            artifact("dep-b", "1.0.0", DEP_B, &[]),
            artifact("chrono", "0.4.38", DEP_A1, &[]),
        ];
        let direct = vec![DirectDependency {
            crate_name: CrateName::parse("chrono").expect("name"),
            req: "^0.4".to_owned(),
            features: vec!["default".to_owned()],
        }];

        let outcome = resolve_lockfile(&rows, &direct).expect("resolve");
        let lockfile = outcome.lockfile_toml.expect("lockfile");
        assert_eq!(lock_version(&lockfile, "chrono").as_deref(), Some("0.4.38"));
    }

    /// Locked floors forbid downgrading a direct dependency below its locked
    /// version on the same semver breaking line, even when only the older
    /// version is present in the cache.
    #[test]
    fn resolve_lockfile_refuses_direct_downgrade_below_locked_floor() {
        let rows = vec![artifact("chrono", "0.4.19", DEP_A, &[])];
        let direct = vec![DirectDependency {
            crate_name: CrateName::parse("chrono").expect("name"),
            req: "^0.4".to_owned(),
            features: vec!["default".to_owned()],
        }];
        let mut floors = LockedVersionFloors::default();
        floors.insert("chrono", Version::parse("0.4.38").expect("ver"));

        let outcome = resolve_lockfile_slices(&rows, None, &direct, &floors).expect("resolve");
        assert!(outcome.lockfile_toml.is_none());
    }

    /// Locked floors apply transitively and to seed rows as well: a seed or
    /// direct candidate whose transitive dependency downgrades below
    /// `Cargo.lock` is rejected.
    #[test]
    fn resolve_lockfile_refuses_transitive_downgrade_in_candidate_and_seed() {
        const DEP_B_OLD: &str = "eeeeeeeeeeeeeeee";
        let rows = vec![
            artifact("dep-a", "1.0.1", DEP_A1, &[("dep-b", DEP_B_OLD)]),
            artifact("dep-b", "1.0.0", DEP_B_OLD, &[]),
            artifact(
                "suite",
                "1.0.0",
                SUITE,
                &[("dep-a", DEP_A1), ("dep-b", DEP_B_OLD)],
            ),
        ];
        let mut floors = LockedVersionFloors::default();
        floors.insert("dep-b", Version::parse("1.2.0").expect("ver"));

        let outcome =
            resolve_lockfile_slices(&rows, None, &[dep_a_direct()], &floors).expect("resolve");
        assert!(outcome.lockfile_toml.is_none());
    }

    /// Locked floors are scoped per semver breaking line, so locking both
    /// `bitflags 1.3.2` and `bitflags 2.6.0` rejects `2.5.0` while still
    /// permitting `1.3.2` and `2.6.0`.
    #[test]
    fn locked_version_floors_track_each_breaking_line_independently() {
        let mut floors = LockedVersionFloors::default();
        floors.insert("bitflags", Version::parse("1.3.2").expect("v"));
        floors.insert("bitflags", Version::parse("2.6.0").expect("v"));

        assert!(floors.allows("bitflags", &Version::parse("1.3.2").expect("v")));
        assert!(floors.allows("bitflags", &Version::parse("1.3.3").expect("v")));
        assert!(!floors.allows("bitflags", &Version::parse("1.3.1").expect("v")));
        assert!(!floors.allows("bitflags", &Version::parse("2.5.0").expect("v")));
        assert!(floors.allows("bitflags", &Version::parse("2.6.0").expect("v")));
        assert!(floors.allows("bitflags", &Version::parse("2.7.0").expect("v")));
        assert!(!floors.allows("bitflags", &Version::parse("2.7.0-alpha.1").expect("v")));
    }

    /// Backtracking must not skip a direct dependency just because an earlier
    /// direct dependency transitively pinned a different breaking line of the
    /// same crate name.
    #[test]
    fn backtrack_does_not_skip_direct_dep_when_incompatible_version_is_pinned() {
        const BITFLAGS_1: &str = "1111111111111111";
        const BITFLAGS_2: &str = "2222222222222222";
        let rows = vec![
            artifact("dep-a", "1.0.0", DEP_A, &[("bitflags", BITFLAGS_1)]),
            artifact("bitflags", "1.3.2", BITFLAGS_1, &[]),
            artifact("bitflags", "2.6.0", BITFLAGS_2, &[]),
        ];
        let direct = vec![
            dep_a_direct(),
            DirectDependency {
                crate_name: CrateName::parse("bitflags").expect("name"),
                req: "^2.6".to_owned(),
                features: vec!["default".to_owned()],
            },
        ];

        let outcome = resolve_lockfile(&rows, &direct).expect("resolve");
        let lockfile = outcome.lockfile_toml.expect("lockfile");
        let versions: Vec<String> = lockfile
            .parse::<toml::Table>()
            .expect("toml")
            .get("package")
            .and_then(toml::Value::as_array)
            .expect("packages")
            .iter()
            .filter(|pkg| pkg.get("name").and_then(toml::Value::as_str) == Some("bitflags"))
            .filter_map(|pkg| pkg.get("version").and_then(toml::Value::as_str))
            .map(str::to_owned)
            .collect();
        assert!(
            versions.iter().any(|v| v == "2.6.0"),
            "expected bitflags 2.6.0 to be pinned alongside 1.3.2, got {versions:?}"
        );
    }

    /// A direct dep whose semver req does not parse can never be satisfied
    /// from cache — it reports uncovered so the caller falls back.
    #[test]
    fn resolve_lockfile_reports_unparseable_requirements_uncovered() {
        let rows = vec![artifact("dep-a", "1.0.0", DEP_A, &[])];
        let outcome = resolve_lockfile(
            &rows,
            &[DirectDependency {
                crate_name: CrateName::parse("dep-a").expect("name"),
                req: "not-a-req".to_owned(),
                features: Vec::new(),
            }],
        )
        .expect("resolve");

        assert!(outcome.lockfile_toml.is_none());
        assert_eq!(
            outcome.uncovered_direct,
            vec![CrateName::parse("dep-a").expect("name")]
        );
    }

    /// An empty direct-dep list resolves to no lockfile — the CLI falls
    /// back to cargo's own resolver rather than taking an empty pin set
    /// as "fully cached".
    #[test]
    fn resolve_lockfile_empty_direct_deps_resolve_to_none() {
        let outcome = resolve_lockfile(&[], &[]).expect("resolve");
        assert!(outcome.lockfile_toml.is_none());
        assert_eq!(outcome.uncovered_direct, Vec::<CrateName>::new());
        assert_eq!(outcome.candidates_considered, 0);
    }

    /// Read a package's pinned version out of the synthesized lockfile.
    fn lock_version(lockfile: &str, crate_name: &str) -> Option<String> {
        let parsed = lockfile.parse::<toml::Table>().expect("lockfile toml");
        parsed
            .get("package")?
            .as_array()?
            .iter()
            .find(|package| package.get("name").and_then(toml::Value::as_str) == Some(crate_name))
            .and_then(|package| package.get("version"))
            .and_then(toml::Value::as_str)
            .map(str::to_owned)
    }
}
