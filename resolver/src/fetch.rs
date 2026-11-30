//! Fetch a resolve input into a real directory on disk.
//!
//! The `.crate` tarball lane (`resolve_crate` parity) and the git lane
//! (a tree fetched without cloning history at any https git host,
//! `resolve_github_project` generalized per #417). Everything lands
//! under a caller-owned directory; the resolve reads the tree with
//! cargo's own manifest/config walk.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use cargo::CargoResult;
use flate2::read::GzDecoder;
use tar::Archive;
use tracing::{debug, info};

/// A project tree materialized on disk, plus the dropped-lockfile data
/// the resolve consumes.
#[derive(Debug)]
pub struct Materialized {
    /// Root manifest the resolve reads (the tree's own `Cargo.toml` —
    /// the one `select_manifest` would root the workspace at).
    pub manifest_path: PathBuf,
    /// The root `Cargo.lock`'s contents when the lane dropped it —
    /// yanked admission + git pins for [`select_ws_with_opts`].
    ///
    /// [`select_ws_with_opts`]: crate::select::select_ws_with_opts
    pub dropped_lockfile: Option<String>,
}

/// Where a `.crate` download lives on crates.io's static host.
#[must_use]
pub fn crate_tarball_url(crate_name: &str, version: &semver::Version) -> String {
    format!("https://static.crates.io/crates/{crate_name}/{crate_name}-{version}.crate")
}

/// Download and unpack one published `.crate` under `dir`, returning
/// the unpacked package directory (the tarball's single top-level
/// `name-version/` entry).
///
/// # Errors
/// Network, tarball, or filesystem failures.
pub async fn fetch_crate(
    crate_name: &str,
    version: &semver::Version,
    dir: &Path,
) -> CargoResult<PathBuf> {
    use zenwave::Client as _;

    let url = crate_tarball_url(crate_name, version);
    let mut client = zenwave::client()
        .timeout(std::time::Duration::from_mins(2))
        .follow_redirect();
    let response = client
        .get(&url)
        .map_err(|error| anyhow::anyhow!("crate download request: {error}"))?
        .await
        .map_err(|error| anyhow::anyhow!("download {url}: {error}"))?;
    let bytes = response
        .into_body()
        .into_bytes()
        .await
        .map_err(|error| anyhow::anyhow!("read {url} body: {error}"))?;

    let root = dir.join(format!("{crate_name}-{version}"));
    let decoder = GzDecoder::new(bytes.as_ref());
    let mut archive = Archive::new(decoder);
    for entry in archive.entries().context("iterate crate tarball")? {
        let mut entry = entry.context("crate tarball entry")?;
        let path = entry.path().context("crate tarball entry path")?;
        // Strip the single top-level `name-version` component.
        let mut components = path.components();
        components.next();
        let rel: PathBuf = components.as_path().to_path_buf();
        if rel.as_os_str().is_empty() {
            continue;
        }
        let dest = root.join(&rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("mkdir {}", parent.display()))?;
        }
        entry
            .unpack(&dest)
            .with_context(|| format!("unpack {}", dest.display()))?;
    }
    Ok(root)
}

/// Fetch a git repository's tree at `git_ref` into `dir`.
///
/// No history clone — a depth-1 fetch of the ref (or the remote's HEAD
/// when `git_ref` is `"HEAD"`), materializing only git submodules
/// reachable from the repository's Cargo manifests (stow#974). Any
/// https host, via the system `git` — codeload parity, plus hosts
/// codeload doesn't serve (#417).
///
/// Synchronous, like the rest of the resolve path: callers running
/// under a runtime wrap it in `spawn_blocking` (or run it on the
/// resolver's own threads).
///
/// # Errors
/// Git or filesystem failures.
pub fn fetch_git(url: &str, git_ref: &str, dir: &Path) -> CargoResult<PathBuf> {
    fetch_git_with_cache(url, git_ref, dir, None)
}

/// Fetch a git repository's tree at `git_ref` into `dir`, optionally
/// reusing bare mirrors under `cache_dir` (stow#884).
///
/// Reusing `cache_dir` avoids re-downloading unchanged repositories
/// across runs and workers. Each caller still gets a completely
/// isolated working tree under `dir` whose `origin` points at `url`
/// (so relative submodule URLs still resolve against `url`), and only
/// submodules reachable from the tree's Cargo manifests are
/// materialized (stow#974).
///
/// # Errors
/// Git or filesystem failures.
pub fn fetch_git_with_cache(
    url: &str,
    git_ref: &str,
    dir: &Path,
    cache_dir: Option<&Path>,
) -> CargoResult<PathBuf> {
    match cache_dir {
        Some(cache) => fetch_git_via_mirror(url, git_ref, dir, cache)?,
        None => fetch_git_direct(url, git_ref, dir)?,
    }
    materialize_reachable_submodules(dir)?;
    Ok(dir.to_path_buf())
}

/// Run a git command in `dir`, failing with stderr on non-zero exit.
fn run_git(dir: &Path, args: &[&str]) -> CargoResult<std::process::Output> {
    let output = std::process::Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .with_context(|| format!("git {}", args[0]))?;
    if !output.status.success() {
        anyhow::bail!(
            "git {} failed: {}",
            args[0],
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output)
}

/// Resolve a named ref or `"HEAD"` on `origin` via `ls-remote --symref`,
/// returning `(fetch_ref, remote_oid)` where `remote_oid` is the commit
/// or tag object id advertised for that ref when uniquely determined.
fn resolve_remote_ref(dir: &Path, git_ref: &str) -> CargoResult<(String, Option<String>)> {
    let output = run_git(dir, &["ls-remote", "--symref", "origin", git_ref])?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if git_ref == "HEAD" {
        let mut symref: Option<String> = None;
        let mut head_oid: Option<String> = None;
        for line in stdout.lines() {
            if let Some(target) = line
                .strip_prefix("ref: ")
                .and_then(|rest| rest.strip_suffix("\tHEAD"))
            {
                symref = Some(target.to_owned());
            } else if let Some((oid, name)) = line.split_once('\t')
                && name == "HEAD"
                && gix_hash::ObjectId::from_hex(oid.as_bytes()).is_ok()
            {
                head_oid = Some(oid.to_owned());
            }
        }
        return Ok((symref.unwrap_or_else(|| "HEAD".to_owned()), head_oid));
    }

    let mut entries: Vec<(&str, &str)> = Vec::new();
    for line in stdout.lines() {
        if line.starts_with("ref: ") {
            continue;
        }
        if let Some((oid, name)) = line.split_once('\t')
            && gix_hash::ObjectId::from_hex(oid.as_bytes()).is_ok()
        {
            entries.push((oid, name));
        }
    }
    // Prefer peeled tag commits (`refs/tags/<ref>^{}`), then exact
    // branch/tag/full-ref matches, else a unique match.
    let peeled_tag = format!("refs/tags/{git_ref}^{{}}");
    let tag_ref = format!("refs/tags/{git_ref}");
    let head_ref = format!("refs/heads/{git_ref}");
    let remote_oid = [
        peeled_tag.as_str(),
        head_ref.as_str(),
        tag_ref.as_str(),
        git_ref,
    ]
    .into_iter()
    .find_map(|wanted| {
        entries
            .iter()
            .find(|(_, name)| *name == wanted)
            .map(|(oid, _)| (*oid).to_owned())
    })
    .or_else(|| (entries.len() == 1).then(|| entries[0].0.to_owned()));
    Ok((git_ref.to_owned(), remote_oid))
}

/// If `oid_or_ref` already resolves to a commit object in `repo`,
/// return its canonical commit hex.
fn cached_commit_oid(repo: &Path, oid_or_ref: &str) -> Option<String> {
    let spec = format!("{oid_or_ref}^{{commit}}");
    let output = std::process::Command::new("git")
        .current_dir(repo)
        .args(["rev-parse", "--verify", "--quiet", &spec])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let hex = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    gix_hash::ObjectId::from_hex(hex.as_bytes())
        .is_ok()
        .then_some(hex)
}

/// Direct uncached depth-1 fetch into `dir`.
fn fetch_git_direct(url: &str, git_ref: &str, dir: &Path) -> CargoResult<()> {
    run_git(dir, &["init"])?;
    run_git(dir, &["remote", "add", "origin", url])?;
    let fetch_ref = if git_ref == "HEAD" {
        resolve_remote_ref(dir, "HEAD")?.0
    } else {
        git_ref.to_owned()
    };
    debug!(%url, %fetch_ref, "resolve fetch");
    run_git(dir, &["fetch", "--depth", "1", "origin", &fetch_ref])?;
    run_git(dir, &["checkout", "--detach", "FETCH_HEAD"])?;
    Ok(())
}

/// Cached depth-1 fetch using a per-URL bare mirror under `cache_dir`,
/// synchronized with an exclusive lock file so concurrent workers never
/// race on the same mirror while different URLs stay fully parallel.
fn fetch_git_via_mirror(url: &str, git_ref: &str, dir: &Path, cache_dir: &Path) -> CargoResult<()> {
    std::fs::create_dir_all(cache_dir)
        .with_context(|| format!("create git cache {}", cache_dir.display()))?;
    let url_key = blake3::hash(url.as_bytes()).to_hex();
    let lock_path = cache_dir.join(format!("{url_key}.lock"));
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("open git cache lock {}", lock_path.display()))?;
    lock_file
        .lock()
        .with_context(|| format!("lock git cache {}", lock_path.display()))?;

    let mirror = cache_dir.join(format!("{url_key}.git"));
    let fresh_mirror = !mirror.join("HEAD").is_file();
    if fresh_mirror {
        if mirror.exists() {
            std::fs::remove_dir_all(&mirror)
                .with_context(|| format!("clean broken mirror {}", mirror.display()))?;
        }
        std::fs::create_dir_all(&mirror)
            .with_context(|| format!("create mirror {}", mirror.display()))?;
        run_git(&mirror, &["init", "--bare"])?;
        run_git(&mirror, &["remote", "add", "origin", url])?;
    } else {
        run_git(&mirror, &["remote", "set-url", "origin", url])?;
    }

    let target_oid = match ensure_mirror_commit(&mirror, url, git_ref) {
        Ok(oid) => oid,
        Err(error) => {
            if fresh_mirror {
                let _ = std::fs::remove_dir_all(&mirror);
            }
            return Err(error);
        }
    };

    // Keep the last fetched commit per ref reachable so future fetches
    // negotiate deltas instead of re-downloading full packfiles, and
    // expose the selected commit on `refs/stow/fetch` while holding the
    // mirror lock so the local fetch below needs no network.
    let ref_key = blake3::hash(git_ref.as_bytes()).to_hex();
    let head_ref = format!("refs/stow/heads/{ref_key}");
    run_git(&mirror, &["update-ref", &head_ref, &target_oid])?;
    run_git(&mirror, &["update-ref", "refs/stow/fetch", &target_oid])?;

    let mirror_arg = mirror
        .to_str()
        .with_context(|| format!("mirror path `{}` is not UTF-8", mirror.display()))?;
    run_git(dir, &["init"])?;
    // Keep `origin` pointed at the real upstream URL so relative
    // submodule URLs resolve against it, never against the local cache.
    run_git(dir, &["remote", "add", "origin", url])?;
    run_git(
        dir,
        &["fetch", "--depth", "1", mirror_arg, "refs/stow/fetch"],
    )?;
    run_git(dir, &["checkout", "--detach", "FETCH_HEAD"])?;
    drop(lock_file);
    Ok(())
}

/// Ensure `mirror` holds the commit named by `git_ref`, returning its
/// commit SHA. Exact commit SHAs already in `mirror` skip all network
/// I/O; named refs whose remote OID is already in `mirror` skip the
/// packfile fetch.
fn ensure_mirror_commit(mirror: &Path, url: &str, git_ref: &str) -> CargoResult<String> {
    if gix_hash::ObjectId::from_hex(git_ref.as_bytes()).is_ok() {
        if let Some(oid) = cached_commit_oid(mirror, git_ref) {
            debug!(%url, %git_ref, "resolve git mirror hit (exact sha)");
            return Ok(oid);
        }
        debug!(%url, %git_ref, "resolve git mirror fetch (sha)");
        run_git(mirror, &["fetch", "--depth", "1", "origin", git_ref])?;
        return cached_commit_oid(mirror, "FETCH_HEAD")
            .context("git rev-parse FETCH_HEAD after sha fetch");
    }

    let (fetch_ref, remote_oid) = resolve_remote_ref(mirror, git_ref)?;
    if let Some(oid) = remote_oid.as_deref()
        && let Some(commit_oid) = cached_commit_oid(mirror, oid)
    {
        debug!(%url, %fetch_ref, %commit_oid, "resolve git mirror hit (unchanged ref)");
        return Ok(commit_oid);
    }
    debug!(%url, %fetch_ref, "resolve git mirror fetch (incremental)");
    run_git(mirror, &["fetch", "--depth", "1", "origin", &fetch_ref])?;
    cached_commit_oid(mirror, "FETCH_HEAD").context("git rev-parse FETCH_HEAD after ref fetch")
}

/// One declared git submodule tracked during reachability traversal.
struct SubmoduleEntry {
    /// Git repository owning this submodule (the root checkout, or a
    /// materialized outer submodule).
    owner_repo: PathBuf,
    /// Submodule path relative to `owner_repo`, forward-slash normalized.
    owner_rel_path: String,
    /// Whether `git submodule update --init --depth 1` has already run.
    materialized: bool,
}

/// One workspace's glob `members` and `exclude` patterns, normalized
/// relative to the repository root.
struct WorkspaceGlob {
    members: Vec<String>,
    exclude: Vec<String>,
}

/// Materialize only git submodules reachable from Cargo manifests
/// (stow#974).
///
/// Follows workspace members (including globs respecting `exclude`),
/// `path` dependencies (normal, dev, build, target-gated, workspace),
/// `[patch]`/`[replace]` paths, and `.cargo/config(.toml)`
/// `paths`/`patch`/`source` directory overrides, repeating to a
/// fixpoint for nested submodules. Unreachable submodules (such as
/// `src/llvm-project` or `src/gcc` in `rust-lang/rust`) are never
/// initialized or fetched.
///
/// # Errors
/// Git submodule configuration or materialization failures for a
/// reachable submodule.
pub fn materialize_reachable_submodules(repo_root: &Path) -> CargoResult<()> {
    let initial = read_gitmodules_paths(repo_root)?;
    if initial.is_empty() {
        return Ok(());
    }
    // If the repository holds no Cargo manifest at all, no submodule is
    // reachable from Cargo resolution.
    let Ok(root_manifest) = select_manifest(repo_root) else {
        return Ok(());
    };

    let mut submodules: BTreeMap<String, SubmoduleEntry> = BTreeMap::new();
    for rel in initial {
        submodules.insert(
            rel.clone(),
            SubmoduleEntry {
                owner_repo: repo_root.to_path_buf(),
                owner_rel_path: rel,
                materialized: false,
            },
        );
    }

    let mut visited_manifests: BTreeSet<PathBuf> = BTreeSet::new();
    let mut pending_manifests: VecDeque<PathBuf> = VecDeque::new();
    let mut referenced_paths: BTreeSet<String> = BTreeSet::new();
    let mut workspace_globs: Vec<WorkspaceGlob> = Vec::new();

    collect_cargo_config_paths(repo_root, &root_manifest, &mut referenced_paths);
    pending_manifests.push_back(root_manifest);

    loop {
        while let Some(manifest_path) = pending_manifests.pop_front() {
            if !visited_manifests.insert(manifest_path.clone()) {
                continue;
            }
            inspect_manifest_paths(
                repo_root,
                &manifest_path,
                &mut referenced_paths,
                &mut workspace_globs,
            );
        }

        let newly_queued = queue_available_manifests(
            repo_root,
            &referenced_paths,
            &workspace_globs,
            &visited_manifests,
            &mut pending_manifests,
        );

        let to_materialize: Vec<String> = submodules
            .iter()
            .filter(|(_, entry)| !entry.materialized)
            .filter(|(sub_path, _)| {
                referenced_paths
                    .iter()
                    .any(|p| path_reaches_submodule(p, sub_path))
                    || workspace_globs.iter().any(|ws| {
                        !is_excluded_by(&ws.exclude, sub_path)
                            && ws
                                .members
                                .iter()
                                .any(|pat| pattern_reaches_submodule(pat, sub_path))
                    })
            })
            .map(|(sub_path, _)| sub_path.clone())
            .collect();

        if to_materialize.is_empty() {
            if !newly_queued {
                break;
            }
            continue;
        }

        materialize_submodule_batch(repo_root, &mut submodules, to_materialize)?;
    }

    Ok(())
}

/// Queue any referenced literal paths or workspace glob matches whose
/// `Cargo.toml` is already on disk and unvisited.
fn queue_available_manifests(
    repo_root: &Path,
    referenced_paths: &BTreeSet<String>,
    workspace_globs: &[WorkspaceGlob],
    visited_manifests: &BTreeSet<PathBuf>,
    pending_manifests: &mut VecDeque<PathBuf>,
) -> bool {
    let mut newly_queued = false;
    for rel in referenced_paths {
        let candidate_dir = repo_root.join(rel);
        let candidate_manifest = candidate_dir.join("Cargo.toml");
        if candidate_manifest.is_file() && !visited_manifests.contains(&candidate_manifest) {
            pending_manifests.push_back(candidate_manifest);
            newly_queued = true;
            queue_ancestor_manifests(
                repo_root,
                &candidate_dir,
                visited_manifests,
                pending_manifests,
            );
        }
    }
    for ws in workspace_globs {
        for manifest in expand_workspace_globs(repo_root, ws) {
            if !visited_manifests.contains(&manifest) {
                pending_manifests.push_back(manifest);
                newly_queued = true;
            }
        }
    }
    newly_queued
}

/// Materialize one newly-reachable batch of submodules grouped by their
/// owning git repo (depth-1, without `--recursive`), then register any
/// nested `.gitmodules` entries they contain.
fn materialize_submodule_batch(
    repo_root: &Path,
    submodules: &mut BTreeMap<String, SubmoduleEntry>,
    to_materialize: Vec<String>,
) -> CargoResult<()> {
    let mut by_owner: BTreeMap<PathBuf, Vec<(String, String)>> = BTreeMap::new();
    for sub_path in to_materialize {
        let Some(entry) = submodules.get_mut(&sub_path) else {
            continue;
        };
        entry.materialized = true;
        by_owner
            .entry(entry.owner_repo.clone())
            .or_default()
            .push((sub_path, entry.owner_rel_path.clone()));
    }

    for (owner_repo, items) in by_owner {
        let mut args: Vec<&str> = vec!["submodule", "update", "--init", "--depth", "1", "--"];
        for (_, owner_rel) in &items {
            args.push(owner_rel.as_str());
        }
        debug!(
            ?owner_repo,
            submodules = ?items.iter().map(|(full, _)| full.as_str()).collect::<Vec<_>>(),
            "materialize reachable git submodules"
        );
        run_git(&owner_repo, &args)?;

        for (full_sub_path, _) in items {
            let sub_dir = repo_root.join(&full_sub_path);
            for nested_rel in read_gitmodules_paths(&sub_dir)? {
                let full_nested = format!("{full_sub_path}/{nested_rel}");
                submodules
                    .entry(full_nested)
                    .or_insert_with(|| SubmoduleEntry {
                        owner_repo: sub_dir.clone(),
                        owner_rel_path: nested_rel,
                        materialized: false,
                    });
            }
        }
    }
    Ok(())
}

/// Queue any ancestor `Cargo.toml` between `dir` and `repo_root` so a
/// path dependency inside a nested workspace picks up its workspace
/// root's `[workspace.dependencies]`.
fn queue_ancestor_manifests(
    repo_root: &Path,
    dir: &Path,
    visited: &BTreeSet<PathBuf>,
    pending: &mut VecDeque<PathBuf>,
) {
    let mut current = dir.parent();
    while let Some(parent) = current {
        if !parent.starts_with(repo_root) {
            break;
        }
        let manifest = parent.join("Cargo.toml");
        if manifest.is_file() && !visited.contains(&manifest) {
            pending.push_back(manifest);
        }
        if parent == repo_root {
            break;
        }
        current = parent.parent();
    }
}

/// Read every `submodule.<name>.path` declared in `repo/.gitmodules`,
/// normalized as forward-slash relative paths.
fn read_gitmodules_paths(repo: &Path) -> CargoResult<Vec<String>> {
    let gitmodules = repo.join(".gitmodules");
    if !gitmodules.is_file() {
        return Ok(Vec::new());
    }
    let output = std::process::Command::new("git")
        .current_dir(repo)
        .args([
            "config",
            "--file",
            ".gitmodules",
            "--null",
            "--get-regexp",
            r"^submodule\..*\.path$",
        ])
        .output()
        .context("git config --file .gitmodules")?;
    // Exit status 1 means no matching keys (e.g. an empty `.gitmodules`).
    if output.status.code() == Some(1) {
        return Ok(Vec::new());
    }
    if !output.status.success() {
        anyhow::bail!(
            "git config --file .gitmodules failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let mut paths = Vec::new();
    for record in output.stdout.split(|byte| *byte == 0) {
        if record.is_empty() {
            continue;
        }
        let Some(pos) = record.iter().position(|byte| *byte == b'\n') else {
            continue;
        };
        let value = std::str::from_utf8(&record[pos + 1..])
            .context("non-UTF-8 submodule path in .gitmodules")?;
        if let Some(normalized) = normalize_rel_path("", value)
            && !normalized.is_empty()
        {
            paths.push(normalized);
        }
    }
    Ok(paths)
}

/// Collect repository-relative paths referenced by `.cargo/config(.toml)`
/// files from `root_manifest`'s directory up to `repo_root`: `paths`,
/// `[patch.*]` path overrides, and `[source.*]` `directory`/`local-registry`.
fn collect_cargo_config_paths(
    repo_root: &Path,
    root_manifest: &Path,
    referenced_paths: &mut BTreeSet<String>,
) {
    let mut current = root_manifest.parent();
    while let Some(dir) = current {
        let base_rel = path_relative_to(repo_root, dir);
        for candidate in [".cargo/config.toml", ".cargo/config"] {
            let cfg_path = dir.join(candidate);
            if !cfg_path.is_file() {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&cfg_path) else {
                break;
            };
            let Ok(doc) = toml::from_str::<toml::Value>(&content) else {
                break;
            };
            if let Some(paths) = doc.get("paths").and_then(toml::Value::as_array) {
                for entry in paths.iter().filter_map(toml::Value::as_str) {
                    if let Some(norm) = normalize_rel_path(&base_rel, entry) {
                        referenced_paths.insert(norm);
                    }
                }
            }
            collect_patch_paths(&doc, &base_rel, referenced_paths);
            if let Some(sources) = doc.get("source").and_then(toml::Value::as_table) {
                for table in sources.values().filter_map(toml::Value::as_table) {
                    for key in ["directory", "local-registry"] {
                        if let Some(raw) = table.get(key).and_then(toml::Value::as_str)
                            && let Some(norm) = normalize_rel_path(&base_rel, raw)
                        {
                            referenced_paths.insert(norm);
                        }
                    }
                }
            }
            break;
        }
        if dir == repo_root {
            break;
        }
        current = dir.parent();
    }
}

/// Extract all reachable path references and workspace globs from one
/// `Cargo.toml` manifest.
fn inspect_manifest_paths(
    repo_root: &Path,
    manifest_path: &Path,
    referenced_paths: &mut BTreeSet<String>,
    workspace_globs: &mut Vec<WorkspaceGlob>,
) {
    let Ok(content) = std::fs::read_to_string(manifest_path) else {
        return;
    };
    let Ok(doc) = toml::from_str::<toml::Value>(&content) else {
        return;
    };
    let manifest_dir = manifest_path.parent().unwrap_or(repo_root);
    let base_rel = path_relative_to(repo_root, manifest_dir);

    if let Some(ws) = doc.get("workspace").and_then(toml::Value::as_table) {
        let exclude: Vec<String> = ws
            .get("exclude")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
            .filter_map(|raw| normalize_rel_path(&base_rel, raw))
            .collect();

        let mut glob_members = Vec::new();
        for key in ["members", "default-members"] {
            if let Some(entries) = ws.get(key).and_then(toml::Value::as_array) {
                for raw in entries.iter().filter_map(toml::Value::as_str) {
                    let Some(norm) = normalize_rel_path(&base_rel, raw) else {
                        continue;
                    };
                    if has_glob_meta(&norm) {
                        glob_members.push(norm);
                    } else if !is_excluded_by(&exclude, &norm) {
                        referenced_paths.insert(norm);
                    }
                }
            }
        }
        if !glob_members.is_empty() {
            workspace_globs.push(WorkspaceGlob {
                members: glob_members,
                exclude,
            });
        }
        if let Some(deps) = ws.get("dependencies").and_then(toml::Value::as_table) {
            collect_dep_table_paths(deps, &base_rel, referenced_paths);
        }
    }

    for table_name in [
        "dependencies",
        "dev-dependencies",
        "dev_dependencies",
        "build-dependencies",
        "build_dependencies",
    ] {
        if let Some(deps) = doc.get(table_name).and_then(toml::Value::as_table) {
            collect_dep_table_paths(deps, &base_rel, referenced_paths);
        }
    }

    if let Some(targets) = doc.get("target").and_then(toml::Value::as_table) {
        for target_table in targets.values().filter_map(toml::Value::as_table) {
            for table_name in [
                "dependencies",
                "dev-dependencies",
                "dev_dependencies",
                "build-dependencies",
                "build_dependencies",
            ] {
                if let Some(deps) = target_table.get(table_name).and_then(toml::Value::as_table) {
                    collect_dep_table_paths(deps, &base_rel, referenced_paths);
                }
            }
        }
    }

    collect_patch_paths(&doc, &base_rel, referenced_paths);
    if let Some(replace) = doc.get("replace").and_then(toml::Value::as_table) {
        collect_dep_table_paths(replace, &base_rel, referenced_paths);
    }
}

/// Extract `{ path = "..." }` entries from a dependency or replace table.
fn collect_dep_table_paths(
    deps: &toml::map::Map<String, toml::Value>,
    base_rel: &str,
    referenced_paths: &mut BTreeSet<String>,
) {
    for val in deps.values() {
        if let Some(raw) = val
            .as_table()
            .and_then(|table| table.get("path"))
            .and_then(toml::Value::as_str)
            && let Some(norm) = normalize_rel_path(base_rel, raw)
        {
            referenced_paths.insert(norm);
        }
    }
}

/// Extract `{ path = "..." }` entries from `[patch.<source>]` tables.
fn collect_patch_paths(doc: &toml::Value, base_rel: &str, referenced_paths: &mut BTreeSet<String>) {
    if let Some(patches) = doc.get("patch").and_then(toml::Value::as_table) {
        for source_table in patches.values().filter_map(toml::Value::as_table) {
            collect_dep_table_paths(source_table, base_rel, referenced_paths);
        }
    }
}

/// Expand one workspace's glob `members` patterns against `repo_root`,
/// returning matching `Cargo.toml` paths that are not excluded.
fn expand_workspace_globs(repo_root: &Path, ws: &WorkspaceGlob) -> Vec<PathBuf> {
    let mut manifests = Vec::new();
    let escaped_root = glob::Pattern::escape(&repo_root.to_string_lossy());
    let options = glob_match_options();
    for pattern in &ws.members {
        let full_pattern = format!("{escaped_root}/{pattern}/Cargo.toml");
        let Ok(entries) = glob::glob_with(&full_pattern, options) else {
            continue;
        };
        for path in entries.flatten() {
            if !path.is_file() {
                continue;
            }
            if let Some(dir) = path.parent() {
                let rel_dir = path_relative_to(repo_root, dir);
                if !is_excluded_by(&ws.exclude, &rel_dir) {
                    manifests.push(path);
                }
            }
        }
    }
    manifests
}

/// Forward-slash relative path from `repo_root` to `dir` (`""` when equal).
fn path_relative_to(repo_root: &Path, dir: &Path) -> String {
    let rel = dir.strip_prefix(repo_root).unwrap_or(dir);
    rel.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Lexically resolve `raw` relative to `base_rel` (both forward-slash
/// repo-relative paths). Returns `None` if `raw` is absolute or
/// traverses above the repository root.
fn normalize_rel_path(base_rel: &str, raw: &str) -> Option<String> {
    if raw.starts_with('/')
        || raw.starts_with('\\')
        || (raw.len() >= 2 && raw.as_bytes()[1] == b':')
    {
        return None;
    }
    let mut parts: Vec<&str> = if base_rel.is_empty() {
        Vec::new()
    } else {
        base_rel.split('/').filter(|s| !s.is_empty()).collect()
    };
    for seg in raw.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

/// True when `path` contains Cargo workspace glob metacharacters.
fn has_glob_meta(path: &str) -> bool {
    path.contains(['*', '?', '['])
}

/// Match options mirroring Cargo's workspace member globbing.
const fn glob_match_options() -> glob::MatchOptions {
    glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    }
}

/// True when literal repo-relative path `referenced` points at or
/// inside `sub_path`.
fn path_reaches_submodule(referenced: &str, sub_path: &str) -> bool {
    referenced == sub_path
        || referenced
            .strip_prefix(sub_path)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// True when a workspace `members` pattern could match `sub_path` or a
/// manifest directory inside `sub_path`.
fn pattern_reaches_submodule(pattern: &str, sub_path: &str) -> bool {
    if !has_glob_meta(pattern) {
        return path_reaches_submodule(pattern, sub_path);
    }
    let pat_segs: Vec<&str> = pattern.split('/').collect();
    let sub_segs: Vec<&str> = sub_path.split('/').collect();
    let opts = glob_match_options();

    if let Some(star_idx) = pat_segs.iter().position(|seg| *seg == "**") {
        if star_idx == 0 {
            return true;
        }
        let prefix_len = star_idx.min(sub_segs.len());
        let pat_prefix = pat_segs[..prefix_len].join("/");
        let sub_prefix = sub_segs[..prefix_len].join("/");
        return glob::Pattern::new(&pat_prefix)
            .is_ok_and(|glob_pat| glob_pat.matches_with(&sub_prefix, opts));
    }

    if pat_segs.len() < sub_segs.len() {
        return false;
    }
    let pat_prefix = pat_segs[..sub_segs.len()].join("/");
    glob::Pattern::new(&pat_prefix).is_ok_and(|glob_pat| glob_pat.matches_with(sub_path, opts))
}

/// True when `path` matches or lies beneath any workspace `exclude`
/// entry.
fn is_excluded_by(exclude: &[String], path: &str) -> bool {
    let opts = glob_match_options();
    let segs: Vec<&str> = path.split('/').collect();
    for excl in exclude {
        if !has_glob_meta(excl) {
            if path_reaches_submodule(path, excl) {
                return true;
            }
            continue;
        }
        let Ok(glob_pat) = glob::Pattern::new(excl) else {
            continue;
        };
        for depth in 1..=segs.len() {
            let prefix = segs[..depth].join("/");
            if glob_pat.matches_with(&prefix, opts) {
                return true;
            }
        }
    }
    false
}

/// Pick the root manifest of a materialized tree — selection only.
///
/// A caller runs it on the project's own checkout *before* any
/// supplemental source lands (stow#558): an imported tree carrying a
/// `Cargo.toml`+`Cargo.lock` pair can never outrank the manifest the
/// project itself selects.
///
/// `select_manifest` parity: the shallowest `Cargo.lock` whose
/// directory also carries a `Cargo.toml` roots the workspace it pins;
/// absent any lockfile the tree's own shallowest `Cargo.toml` does.
///
/// # Errors
/// No manifest found, or filesystem failures.
pub fn select_manifest(root: &Path) -> CargoResult<PathBuf> {
    // `select_manifest` parity: the shallowest `Cargo.lock` whose
    // directory also carries `Cargo.toml` roots the workspace it pins —
    // else the shallowest `Cargo.toml` at all. Lock dirs sort
    // shallowest-first, lexicographic within a depth.
    let files = walk(root);
    let mut manifest_dirs: Vec<(PathBuf, PathBuf)> = files
        .iter()
        .filter(|path| path.file_name().and_then(|name| name.to_str()) == Some("Cargo.toml"))
        .filter_map(|path| path.parent().map(|dir| (dir.to_path_buf(), path.clone())))
        .collect();
    manifest_dirs.sort_by(|a, b| {
        a.0.components()
            .count()
            .cmp(&b.0.components().count())
            .then_with(|| a.0.cmp(&b.0))
    });
    let mut lock_dirs: Vec<PathBuf> = files
        .iter()
        .filter(|path| path.file_name().and_then(|name| name.to_str()) == Some("Cargo.lock"))
        .filter_map(|path| path.parent().map(Path::to_path_buf))
        .collect();
    lock_dirs.sort_by(|a, b| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.cmp(b))
    });
    for dir in &lock_dirs {
        if let Some((_, manifest)) = manifest_dirs.iter().find(|(dir2, _)| dir2 == dir) {
            return Ok(manifest.clone());
        }
    }
    manifest_dirs
        .first()
        .map(|(_, manifest)| manifest.clone())
        .with_context(|| format!("no Cargo.toml under {}", root.display()))
}

/// The post-selection half of tree preparation.
///
/// The lockfile semantics of the selected manifest's workspace root:
/// when `drop_lockfile`, every `Cargo.lock` under the workspace root —
/// including any a prepared source just brought in — is deleted and
/// the root one's contents returned for the resolve's
/// whitelist/git-pin handling.
///
/// # Errors
/// Filesystem failures.
///
/// # Panics
/// A manifest path's parent always exists — selection only yields
/// children of the walked root.
pub fn prepare_selected_manifest(
    manifest_path: &Path,
    drop_lockfile: bool,
) -> CargoResult<Materialized> {
    let ws_root = manifest_path
        .parent()
        .expect("manifest path has a parent")
        .to_path_buf();

    let mut dropped_lockfile = None;
    if drop_lockfile {
        let root_lock = ws_root.join("Cargo.lock");
        if root_lock.exists() {
            dropped_lockfile =
                Some(std::fs::read_to_string(&root_lock).context("read dropped Cargo.lock")?);
        }
        for entry in walk(&ws_root) {
            if entry.file_name().and_then(|name| name.to_str()) == Some("Cargo.lock") {
                std::fs::remove_file(&entry)
                    .with_context(|| format!("drop {}", entry.display()))?;
            }
        }
        info!(
            ?ws_root,
            dropped = dropped_lockfile.is_some(),
            "lockfile dropped"
        );
    }

    Ok(Materialized {
        manifest_path: manifest_path.to_path_buf(),
        dropped_lockfile,
    })
}

/// Pick the root manifest of a materialized tree and apply its
/// workspace's lockfile handling — [`select_manifest`] then
/// [`prepare_selected_manifest`], for callers whose tree needs no
/// supplemental sources.
///
/// # Errors
/// No manifest found, or filesystem failures.
pub fn prepare_project_tree(root: &Path, drop_lockfile: bool) -> CargoResult<Materialized> {
    let manifest_path = select_manifest(root)?;
    prepare_selected_manifest(&manifest_path, drop_lockfile)
}

/// Remove every dev-dependency table from each `Cargo.toml` under
/// `root` — `[dev-dependencies]`, the legacy `dev_dependencies`
/// spelling, and both spellings inside every `[target.<cfg>]` table.
///
/// The fetched-crate lanes call this before resolving: a consumer that
/// depends on the published crate never resolves those tables — the
/// registry's dependency metadata does not carry them, and `cargo
/// install` resolves the package's own manifest with them pruned
/// (`require_optional_deps` off). Left in place they resolve anyway,
/// since the unpacked package is the workspace root and a member's
/// dev-dependencies join its resolve: a dev-dependency whose
/// requirement cannot resolve (a yanked-only release) fails a lane no
/// consumer would ever fail, and a resolvable one's requirement still
/// unifies with the normal dependencies, pinning shared nodes below
/// the version a consumer computes. The project's own lanes —
/// `resolve_git`, `resolve_project_dir` — keep theirs: a project's
/// own lockfile legitimately includes its dev-dependencies.
///
/// A `[features]` entry may still name a dev-dependency through
/// `dep/feature` or `dep?/feature` — hashbrown 0.15.5's
/// `nightly = ["bumpalo/allocator_api"]` names a dev-only `bumpalo`.
/// The manifest is legal, and for a consumer the entry is inert —
/// cargo resolves a dependency's features without its
/// dev-dependencies — but with the table removed the same entry fails
/// manifest validation outright. The strip therefore also removes
/// every feature entry naming a key only a removed dev table declared
/// (stow#831); a feature left empty stays defined, since a consumer
/// may still request it.
///
/// The edit is structural (`toml_edit`), and a manifest carrying no
/// dev-dependency table is never rewritten — a caller's tree without
/// them survives byte-for-byte.
///
/// # Errors
/// A manifest that fails to parse, or filesystem failures.
pub fn strip_dev_dependencies(root: &Path) -> CargoResult<()> {
    for path in walk(root) {
        if path.file_name().and_then(|name| name.to_str()) != Some("Cargo.toml") {
            continue;
        }
        let source =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let mut document = source
            .parse::<toml_edit::DocumentMut>()
            .with_context(|| format!("parse {}", path.display()))?;
        if strip_dev_tables(&mut document) {
            std::fs::write(&path, document.to_string())
                .with_context(|| format!("write {}", path.display()))?;
        }
    }
    Ok(())
}

/// `strip_dev_dependencies`' single-document half; returns whether the
/// document changed — a removed dev table, or a `[features]` entry
/// purged for naming a key only a removed table declared (a feature
/// edit alone still requires the manifest's rewrite).
fn strip_dev_tables(document: &mut toml_edit::DocumentMut) -> bool {
    let root = document.as_table_mut();
    // What a `name/feature` entry names is the dependency's table key —
    // never its `package =` rename target.
    let mut removed_keys = BTreeSet::new();
    let mut changed = strip_dev_keys(root, &mut removed_keys);
    if let Some(targets) = root
        .get_mut("target")
        .and_then(toml_edit::Item::as_table_like_mut)
    {
        for (_cfg, target) in targets.iter_mut() {
            let Some(target) = target.as_table_like_mut() else {
                continue;
            };
            changed |= strip_dev_keys(target, &mut removed_keys);
        }
    }
    if removed_keys.is_empty() {
        return changed;
    }

    // A removed key that a surviving normal or build table also
    // declares — at the root or under any target — stays a valid
    // feature target (a crate may be both kinds of dependency).
    let mut remaining_keys = BTreeSet::new();
    let mut collect_keys = |table: &dyn toml_edit::TableLike| {
        for name in ["dependencies", "build-dependencies", "build_dependencies"] {
            if let Some(deps) = table.get(name).and_then(toml_edit::Item::as_table_like) {
                remaining_keys.extend(deps.iter().map(|(key, _)| key.to_owned()));
            }
        }
    };
    collect_keys(root);
    if let Some(targets) = root.get("target").and_then(toml_edit::Item::as_table_like) {
        for (_cfg, target) in targets.iter() {
            if let Some(target) = target.as_table_like() {
                collect_keys(target);
            }
        }
    }

    let Some(features) = root
        .get_mut("features")
        .and_then(toml_edit::Item::as_table_like_mut)
    else {
        return changed;
    };
    for (_feature, item) in features.iter_mut() {
        let Some(entries) = item.as_array_mut() else {
            continue;
        };
        // `dep/feature` and `dep?/feature` name a dependency — the
        // only entries the purge touches. A `dep:name` entry cannot
        // name a dev-dependency and a bare word is a feature, and a
        // feature whose array empties stays defined for the consumers
        // requesting it.
        let mut index = 0;
        while index < entries.len() {
            let purge = entries
                .get(index)
                .and_then(toml_edit::Value::as_str)
                .is_some_and(|entry| {
                    let Some((name, _)) = entry.split_once('/') else {
                        return false;
                    };
                    let name = name.strip_suffix('?').unwrap_or(name);
                    removed_keys.contains(name) && !remaining_keys.contains(name)
                });
            if purge {
                entries.remove(index);
                changed = true;
            } else {
                index += 1;
            }
        }
    }
    changed
}

/// Remove `table`'s dev-dependency tables (`dev-dependencies` and the
/// legacy `dev_dependencies`), collecting their dependency keys into
/// `removed_keys`; returns whether any table was removed.
fn strip_dev_keys(
    table: &mut dyn toml_edit::TableLike,
    removed_keys: &mut BTreeSet<String>,
) -> bool {
    let mut removed = false;
    for name in ["dev-dependencies", "dev_dependencies"] {
        let Some(item) = table.remove(name) else {
            continue;
        };
        removed = true;
        if let Some(deps) = item.as_table_like() {
            removed_keys.extend(deps.iter().map(|(key, _)| key.to_owned()));
        }
    }
    removed
}

/// Files (not directories) under `root`, shallowest first. The `.git`
/// dir of a fetched checkout is skipped — a resolve never reads it.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                if path.file_name().is_some_and(|name| name == ".git") {
                    continue;
                }
                stack.push(path);
            } else if meta.is_file() {
                out.push(path);
            }
        }
    }
    out.sort_by_key(|path| path.components().count());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// stow#831: `dep/feature` and `dep?/feature` entries naming a
    /// removed dev-dependency key — root or target-gated — are purged;
    /// entries whose name a surviving table still declares, `dep:`
    /// entries, and bare feature names are untouched, and a feature
    /// whose array empties stays defined.
    #[test]
    fn the_strip_purges_only_entries_naming_removed_dev_keys() {
        let mut document = r#"
[dependencies]
dep = "1"
shared = "1"

[dev-dependencies]
devdep = "1"
shared = "1"

[target.'cfg(unix)'.dev-dependencies]
cfgdev = "1"

[features]
nightly = ["devdep/x", "dep/x", "plain", "dep:dep"]
weak = ["devdep?/x"]
target = ["cfgdev/f", "other"]
both = ["shared/s", "devdep/z"]
emptied = ["devdep/y"]
"#
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
        assert!(strip_dev_tables(&mut document));

        assert!(document.get("dev-dependencies").is_none());
        assert!(
            document["target"]["cfg(unix)"]
                .as_table_like()
                .unwrap()
                .get("dev-dependencies")
                .is_none()
        );
        assert!(
            document["dependencies"]
                .as_table_like()
                .unwrap()
                .get("dep")
                .is_some(),
            "the normal dependency table survives"
        );

        let entries = |name: &str| -> Vec<String> {
            document["features"][name]
                .as_array()
                .unwrap_or_else(|| panic!("`{name}` stays a defined feature"))
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(entries("nightly"), ["dep/x", "plain", "dep:dep"]);
        assert_eq!(entries("weak"), Vec::<String>::new());
        assert_eq!(entries("target"), ["other"]);
        assert_eq!(entries("both"), ["shared/s"]);
        assert_eq!(entries("emptied"), Vec::<String>::new());
    }

    /// A manifest without dev-dependency tables reports unchanged —
    /// the caller never rewrites it.
    #[test]
    fn the_strip_reports_unchanged_without_dev_tables() {
        let mut document = r#"
[dependencies]
dep = "1"

[features]
f = ["dep/x"]
"#
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
        let before = document.to_string();
        assert!(!strip_dev_tables(&mut document));
        assert_eq!(document.to_string(), before);
    }

    #[test]
    fn normalize_rel_path_resolves_dot_and_rejects_escapes() {
        assert_eq!(
            normalize_rel_path("", "./libs/sub/").as_deref(),
            Some("libs/sub")
        );
        assert_eq!(
            normalize_rel_path("crates/a", "../b/./c").as_deref(),
            Some("crates/b/c")
        );
        assert_eq!(normalize_rel_path("crates/a", "../../.."), None);
        assert_eq!(normalize_rel_path("", "/etc/passwd"), None);
        assert_eq!(normalize_rel_path("", r"C:\vendor\sub"), None);
    }

    #[test]
    fn pattern_reaches_submodule_respects_globs_and_excludes() {
        assert!(pattern_reaches_submodule("libs/sub", "libs/sub"));
        assert!(pattern_reaches_submodule("libs/sub/crates/a", "libs/sub"));
        assert!(!pattern_reaches_submodule("libs", "libs/sub"));
        assert!(pattern_reaches_submodule("crates/*", "crates/foo"));
        assert!(pattern_reaches_submodule("crates/*/inner", "crates/foo"));
        assert!(!pattern_reaches_submodule("compiler/*", "src/llvm-project"));
        assert!(pattern_reaches_submodule("crates/**/inner", "crates/a/b"));
        assert!(!pattern_reaches_submodule("crates/**/inner", "vendor/a"));

        let exclude = vec!["src/llvm-project".to_owned(), "vendor/*".to_owned()];
        assert!(is_excluded_by(&exclude, "src/llvm-project"));
        assert!(is_excluded_by(&exclude, "src/llvm-project/clang"));
        assert!(is_excluded_by(&exclude, "vendor/gcc"));
        assert!(is_excluded_by(&exclude, "vendor/gcc/nested"));
        assert!(!is_excluded_by(&exclude, "src/tools/cargo"));
    }

    #[test]
    fn fetch_git_with_cache_reuses_mirror_and_tracks_updates() {
        let work = tempfile::tempdir().unwrap();
        let origin = work.path().join("origin");
        std::fs::create_dir_all(&origin).unwrap();
        run_git(&origin, &["init", "-b", "main"]).unwrap();
        run_git(&origin, &["config", "user.email", "stow@test"]).unwrap();
        run_git(&origin, &["config", "user.name", "stow"]).unwrap();
        std::fs::write(origin.join("marker.txt"), "v1").unwrap();
        run_git(&origin, &["add", "-A"]).unwrap();
        run_git(&origin, &["commit", "-qm", "v1"]).unwrap();
        let sha1 = cached_commit_oid(&origin, "HEAD").unwrap();

        let url = url::Url::from_file_path(&origin).unwrap();
        let cache = work.path().join("git-cache");

        // First fetch populates the mirror.
        let out1 = work.path().join("out1");
        std::fs::create_dir_all(&out1).unwrap();
        fetch_git_with_cache(url.as_str(), "main", &out1, Some(&cache)).unwrap();
        assert_eq!(
            std::fs::read_to_string(out1.join("marker.txt")).unwrap(),
            "v1"
        );

        // Advance origin to v2 — the cached mirror pulls incrementally.
        std::fs::write(origin.join("marker.txt"), "v2").unwrap();
        run_git(&origin, &["add", "-A"]).unwrap();
        run_git(&origin, &["commit", "-qm", "v2"]).unwrap();
        let out2 = work.path().join("out2");
        std::fs::create_dir_all(&out2).unwrap();
        fetch_git_with_cache(url.as_str(), "main", &out2, Some(&cache)).unwrap();
        assert_eq!(
            std::fs::read_to_string(out2.join("marker.txt")).unwrap(),
            "v2"
        );

        // Delete origin completely: an exact SHA already in the mirror
        // still materializes offline with zero remote access.
        std::fs::remove_dir_all(&origin).unwrap();
        let out3 = work.path().join("out3");
        std::fs::create_dir_all(&out3).unwrap();
        fetch_git_with_cache(url.as_str(), &sha1, &out3, Some(&cache)).unwrap();
        assert_eq!(
            std::fs::read_to_string(out3.join("marker.txt")).unwrap(),
            "v1"
        );
    }
}
