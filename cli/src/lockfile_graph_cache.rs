//! Persisted Cargo graphs and the feature evidence derived from them.
//!
//! The `cargo <subcommand> --unit-graph` re-run is the single most
//! expensive thing on the cold path of `stow check` after the edge
//! round-trip — and its output is a pure function of cargo's own
//! inputs: the selected manifest, the invocation directory, subcommand
//! and forwarded args, `Cargo.lock`, every manifest cargo resolves, the
//! cargo config documents, rustflags/target/profile env vars, the
//! resolved target and rustc version. The key hashes the pre-query
//! inputs; the manifests cargo actually consulted — members and local
//! path-packages alike — ride the entry as recorded hashes and verify
//! on load (stow#551).
//!
//! The cache miss path simply runs the resolver (no behavior change). The
//! cache hit path skips the `--unit-graph` subprocess entirely.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use blake3::Hasher;
use stow_types::env_name;
use stow_types::error::Context;

use crate::config::StowConfig;
use crate::session_env::SessionEnv;
use crate::state_db::{db_int, duration_millis, now_millis};
use crate::workspace_deps::ExpandedDependencyGraph;

/// 24h: long enough to survive a working day, short enough to not pin truly
/// stale data forever. Cache invalidation is otherwise driven by the
/// fingerprint key (lock changes always miss).
const CACHE_TTL: Duration = Duration::from_hours(24);

/// The forwarded args as cargo's unit-graph answer sees them:
/// [`crate::workspace_deps::unit_graph_args`] first rewrites each
/// wrapped action's argument surface into what its `cargo <subcommand>
/// --unit-graph` re-run reads — clippy's own options, `nextest`'s
/// subcommand word and run options, and `bench`'s bare positional
/// filters leave it (stow#1456, stow#1846). Everything after `--` then
/// selects libtest cases, and for `test`/`bench` any remaining bare
/// positional is a test-name filter — neither changes the graph, so
/// neither may split the key, while every valued Cargo option in
/// [`crate::workspace_deps::CARGO_VALUED_OPTIONS`] retains its operand.
pub fn normalized_args(action: &str, cargo_args: &[OsString]) -> Vec<Vec<u8>> {
    let translated = crate::workspace_deps::unit_graph_args(action, cargo_args);
    let args = translated
        .iter()
        .take_while(|arg| arg.as_encoded_bytes() != b"--")
        .map(|arg| arg.as_encoded_bytes().to_vec())
        .collect::<Vec<_>>();
    let mut normalized = Vec::with_capacity(args.len());
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_slice();
        index += 1;
        if (action == "test" || action == "bench") && !arg.starts_with(b"-") {
            continue;
        }
        // Output, display, and scheduling flags never change which units or
        // dependency versions Cargo resolves (stow#617).
        if is_graph_invariant_valued_flag(arg) {
            index += 1;
            continue;
        }
        if is_graph_invariant_inline_flag(arg) {
            continue;
        }
        normalized.push(arg.to_vec());
        if crate::workspace_deps::CARGO_VALUED_OPTIONS.contains(&arg) && index < args.len() {
            normalized.push(args[index].clone());
            index += 1;
        }
    }
    normalized
}

const fn is_graph_invariant_valued_flag(arg: &[u8]) -> bool {
    matches!(
        arg,
        b"--target-dir" | b"-j" | b"--jobs" | b"--color" | b"--message-format"
    )
}

fn is_graph_invariant_inline_flag(arg: &[u8]) -> bool {
    if matches!(
        arg,
        b"--timings" | b"--verbose" | b"-q" | b"--quiet" | b"--keep-going"
    ) {
        return true;
    }
    if arg.len() >= 2 && arg[0] == b'-' && arg[1..].iter().all(|&byte| byte == b'v') {
        return true;
    }
    if arg.starts_with(b"-j") && arg.len() > 2 {
        return true;
    }
    arg.starts_with(b"--target-dir=")
        || arg.starts_with(b"--timings=")
        || arg.starts_with(b"--jobs=")
        || arg.starts_with(b"--color=")
        || arg.starts_with(b"--message-format=")
}

/// Fingerprint key for one wrapped cargo invocation — every input the
/// `--unit-graph` re-run reads is hashed (stow#551).
///
/// v10: hashes the canonical manifest path and invocation directory —
/// sibling members select different graphs (`stow build` in `a/` is not
/// `b/`); the resolved target and whether cargo was given one;
/// normalized args with full Cargo valued-option operand preservation
/// (`-F`, `--test`, `--bin`, `--example`, `--bench`, etc., stow#1846);
/// the config documents as cargo reads them (files and `--config`
/// values alike); and `CARGO_UNSTABLE_*` alongside the other env
/// inputs. Member manifests leave the key — the entry's recorded
/// local-manifest hashes verify them on load.
pub fn cache_key(
    project: &crate::cargo_cmd::ProjectFacts,
    env: &SessionEnv,
) -> stow_types::error::Result<String> {
    key_of(&KeyInputs {
        action: &project.action,
        cargo_args: &project.cargo_args,
        current_dir: &project.current_dir,
        manifest_path: &project.manifest_path,
        workspace_root: &project.workspace_root,
        target: &project.target,
        host_target: &project.host_target,
        target_given: project.target_given,
        rustc_version: &project.rustc_version,
        env,
    })
}

/// The invocation fields [`cache_key`] hashes, borrowed for one
/// computation. A `ProjectFacts` supplies them for the live build;
/// the miss-journal drain rebuilds them from the journal's context
/// sidecar so it can recompute the same key over the project's
/// *current* files — the same function of the same inputs is the same
/// graph, a different key is a changed project (stow#588).
pub struct KeyInputs<'a> {
    pub action: &'a str,
    pub cargo_args: &'a [OsString],
    pub current_dir: &'a Path,
    pub manifest_path: &'a Path,
    pub workspace_root: &'a Path,
    pub target: &'a str,
    pub host_target: &'a str,
    pub target_given: bool,
    pub rustc_version: &'a str,
    /// The environment the unit-graph run reads — the build's own for a
    /// live build, the drain's process environment for a drain; a test
    /// hands its own. `key_of` picks the variables cargo's own inputs
    /// map to, and the cargo home the config documents are read from.
    pub env: &'a SessionEnv,
}

/// [`cache_key`] over a borrowed input set — the single function both
/// the build and the drain's memo check call.
pub fn key_of(project: &KeyInputs<'_>) -> stow_types::error::Result<String> {
    let mut hasher = Hasher::new();
    hasher.update(b"stow-lockfile-graph-cache-v15");
    hasher.update(project.action.as_bytes());
    hasher.update(&[0]);
    for arg in normalized_args(project.action, project.cargo_args) {
        hasher.update(&arg);
        hasher.update(&[0]);
    }
    let cargo_dir = project
        .current_dir
        .canonicalize()
        .wrap_err("canonicalize cargo project dir")?;
    let manifest_path = project
        .manifest_path
        .canonicalize()
        .wrap_err("canonicalize cargo manifest path")?;
    hasher.update(manifest_path.as_os_str().as_encoded_bytes());
    hasher.update(&[0]);
    hasher.update(cargo_dir.as_os_str().as_encoded_bytes());
    hasher.update(&[0]);
    hasher.update(project.host_target.as_bytes());
    hasher.update(&[0]);
    hasher.update(project.target.as_bytes());
    hasher.update(&[u8::from(project.target_given)]);
    hasher.update(project.rustc_version.as_bytes());
    hasher.update(&[0]);
    let workspace_root = project.workspace_root;
    hash_file_if_present(&mut hasher, &workspace_root.join("Cargo.lock"))?;
    let root_manifest = workspace_root.join("Cargo.toml");
    if root_manifest != manifest_path {
        hash_file_if_present(&mut hasher, &root_manifest)?;
    }
    hasher.update(crate::workspace_deps::manifest_fingerprint(&manifest_path)?.as_bytes());
    // Hash what `cargo <action> --unit-graph` reads, by name: the
    // effective rustflags, the rustc binary, the resolved target, the
    // resolver's settings and the profile — so a change misses rather
    // than serving a stale graph. The output directories change where artifacts land, never
    // which units exist, so `CARGO_TARGET_DIR` and every
    // `CARGO_BUILD_*` other than the named inputs stay out (stow#617).
    for (key, value) in project.env.environ() {
        let Some(key) = key.to_str() else { continue };
        // The hashed name is one spelling per variable — the listed
        // name for an exact match, the uppercase convention for a
        // prefixed one — so the same variables key the same however the
        // host spelled them (Windows stores `Path`, cargo reads `PATH`).
        let listed = env_name::matching(
            key,
            &[
                "RUSTFLAGS",
                "CARGO_ENCODED_RUSTFLAGS",
                "RUSTC",
                "RUSTC_WRAPPER",
                "RUSTC_WORKSPACE_WRAPPER",
                "RUSTUP_TOOLCHAIN",
                "RUSTUP_HOME",
                "RUSTC_BOOTSTRAP",
                "CARGO_BUILD_TARGET",
                "CARGO_BUILD_RUSTFLAGS",
                "CARGO_BUILD_RUSTC",
                "CARGO_BUILD_RUSTC_WRAPPER",
                "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            ],
        )
        .or_else(|| env_name::matching(key, &stow_types::node_profile::DeploymentTargets::NAMES))
        .map(str::to_owned);
        let prefixed = (env_name::starts_with(key, "CARGO_TARGET_")
            && !env_name::eq(key, "CARGO_TARGET_DIR"))
            || env_name::starts_with_any(
                key,
                &["CARGO_RESOLVER_", "CARGO_PROFILE_", "CARGO_UNSTABLE_"],
            );
        let Some(key) = listed.or_else(|| prefixed.then(|| env_name::canonical(key))) else {
            continue;
        };
        hasher.update(key.as_bytes());
        hasher.update(&[0]);
        hasher.update(value.as_encoded_bytes());
        hasher.update(&[0]);
    }
    // Every config document cargo reads — files in merge order plus
    // each `--config` value — hashed as cargo sees them (source label
    // + parsed form).
    let mut conditional = false;
    for (name, document) in crate::mold::cargo_config_documents(
        project.current_dir,
        project.cargo_args,
        project.env.cargo_home(),
    ) {
        conditional |= crate::workspace_deps::conditional_target(&document);
        hasher.update(name.as_bytes());
        hasher.update(&[0]);
        hasher.update(document.to_string().as_bytes());
        hasher.update(&[0]);
    }
    if conditional {
        // The same wrapper spelling can select different flags between
        // sessions. Key the compiler's answer, including for a drain.
        let inputs = crate::workspace_deps::project_inputs(
            project.current_dir,
            project.cargo_args,
            project.env,
            project.target,
        )?;
        serde_json::to_writer(&mut hasher, &inputs).wrap_err("hash Cargo compiler inputs")?;
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn hash_file_if_present(hasher: &mut Hasher, path: &Path) -> stow_types::error::Result<()> {
    match std::fs::read(path) {
        Ok(bytes) => {
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            hasher.update(&u64::MAX.to_le_bytes());
            Ok(())
        }
        Err(error) => Err(error)
            .wrap_err_with(|| format!("read {} for lockfile graph cache key", path.display())),
    }
}

/// Only derived data belongs to a CLI release. The miss journal keeps
/// the Cargo input key so an upgrade can still rederive its graph.
pub fn analysis_key(key: &str) -> String {
    format!("{}-{key}", env!("CARGO_PKG_VERSION"))
}

/// Timestamp (`inserted_at_ms`) of a non-expired cached expanded graph entry
/// without reading or deserializing its JSON payload (stow#705).
///
/// # Errors
///
/// Returns an error if the state database cannot be queried.
pub async fn inserted_at(config: &StowConfig, key: &str) -> stow_types::error::Result<Option<i64>> {
    let pool = config.state_db_read_pool().await?;
    let now_ms: i64 = db_int(now_millis(), "lockfile graph cache current time")?;
    let ttl_ms: i64 = db_int(duration_millis(CACHE_TTL), "lockfile graph cache TTL")?;
    let row: Option<(i64,)> = sqlx::query_as(
        "SELECT inserted_at_ms FROM lockfile_graph_cache \
         WHERE cache_key = ? AND ? - inserted_at_ms < ?",
    )
    .bind(analysis_key(key))
    .bind(now_ms)
    .bind(ttl_ms)
    .fetch_optional(&pool)
    .await?;
    Ok(row.map(|(inserted_at_ms,)| inserted_at_ms))
}

/// Look up a cached expanded graph by fingerprint key. Returns `None` on
/// miss or expired TTL.
#[tracing::instrument(name = "stow.lockfile_graph_cache.load", skip_all)]
pub async fn load(
    config: &StowConfig,
    key: &str,
) -> stow_types::error::Result<Option<ExpandedDependencyGraph>> {
    let pool = config.state_db_read_pool().await?;
    let now_ms: i64 = db_int(now_millis(), "lockfile graph cache current time")?;
    let ttl_ms: i64 = db_int(duration_millis(CACHE_TTL), "lockfile graph cache TTL")?;
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT expanded_json FROM lockfile_graph_cache \
         WHERE cache_key = ? AND ? - inserted_at_ms < ?",
    )
    .bind(analysis_key(key))
    .bind(now_ms)
    .bind(ttl_ms)
    .fetch_optional(&pool)
    .await?;
    let Some((json,)) = row else {
        return Ok(None);
    };
    // The decode and the manifest hashes below both grow with the
    // workspace, so they run on a blocking thread (stow#624).
    smol::unblock(move || {
        let graph: ExpandedDependencyGraph =
            serde_json::from_str(&json).wrap_err("decode cached lockfile graph")?;
        // The post-query half of the key: every local (path-source)
        // manifest cargo consulted must still hash the same — workspace
        // member edits and path dependencies outside the root are covered
        // without walking them into the key (stow#551).
        Ok(graph
            .local_manifests
            .iter()
            .all(super::workspace_deps::LocalManifestHash::verify)
            .then_some(graph))
    })
    .await
}

/// Store an expanded graph under a fingerprint key.
#[tracing::instrument(name = "stow.lockfile_graph_cache.store", skip_all)]
pub async fn store(
    config: &StowConfig,
    key: &str,
    graph: &ExpandedDependencyGraph,
) -> stow_types::error::Result<()> {
    let pool = config.state_db_pool().await?;
    // The encode grows with the workspace like the decode above, so it
    // runs on a blocking thread too (stow#624).
    let graph = graph.clone();
    let json = smol::unblock(move || serde_json::to_string(&graph))
        .await
        .wrap_err("encode lockfile graph")?;
    let now_ms: i64 = db_int(now_millis(), "lockfile graph cache current time")?;
    let ttl_ms: i64 = db_int(duration_millis(CACHE_TTL), "lockfile graph cache TTL")?;
    sqlx::query("DELETE FROM lockfile_graph_cache WHERE ? - inserted_at_ms >= ?")
        .bind(now_ms)
        .bind(ttl_ms)
        .execute(&pool)
        .await?;
    sqlx::query(
        "INSERT OR REPLACE INTO lockfile_graph_cache (cache_key, inserted_at_ms, expanded_json) \
         VALUES (?, ?, ?)",
    )
    .bind(analysis_key(key))
    .bind(now_ms)
    .bind(json)
    .execute(&pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::{cache_key, normalized_args};
    use crate::cargo_cmd::{MetadataArgs, ProjectFacts};
    use crate::session_env::SessionEnv;
    use crate::workspace_deps::ExpandedDependencyGraph;

    fn project(dir: &std::path::Path, manifest: &std::path::Path) -> ProjectFacts {
        ProjectFacts {
            action: "check".to_owned(),
            cargo_args: Vec::new(),
            workspace_root: dir.to_path_buf(),
            current_dir: dir.to_path_buf(),
            current_dir_relative: PathBuf::new(),
            manifest_path: manifest.to_path_buf(),
            metadata_args: MetadataArgs::default(),
            target: "x86_64-unknown-linux-gnu".to_owned(),
            target_given: false,
            host_target: "x86_64-unknown-linux-gnu".to_owned(),
            rustc_version: "1.99.0".to_owned(),
            rustc_full_version: "rustc 1.99.0 (000000000 2026-01-01)".to_owned(),
        }
    }

    #[test]
    fn inherited_features_and_discovered_targets_change_the_graph() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let member = root.join("member");
        std::fs::create_dir(&member).unwrap();
        let manifest = member.join("Cargo.toml");
        std::fs::write(
            &manifest,
            "[package]\nname='member'\nversion='1.0.0'\n[dependencies]\ndep.workspace=true",
        )
        .unwrap();
        let mut project = project(&member, &manifest);
        project.workspace_root = root.to_owned();
        let env = SessionEnv::of_this_process().unwrap();
        let key = || cache_key(&project, &env).unwrap();
        let workspace = root.join("Cargo.toml");
        std::fs::write(&workspace, "[workspace.dependencies]\ndep='1'").unwrap();
        let initial = key();
        std::fs::write(
            workspace,
            "[workspace.dependencies]\ndep={version='1',features=['extra']}",
        )
        .unwrap();
        let inherited = key();
        assert_ne!(initial, inherited);
        std::fs::write(member.join("build.rs"), "fn main() {}").unwrap();
        assert_ne!(inherited, key());
        std::fs::remove_file(member.join("build.rs")).unwrap();
        assert_eq!(inherited, key());
    }

    /// `stow build` run in member `a/` and in member `b/` resolves a
    /// different manifest — the key must separate them or `b` would be
    /// served `a`'s graph (stow#551).
    #[test]
    fn sibling_members_key_separately() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::write(root.join("Cargo.lock"), "").expect("lockfile");
        for member in ["a", "b"] {
            let member_dir = root.join(member);
            std::fs::create_dir(&member_dir).expect("member dir");
            std::fs::write(
                member_dir.join("Cargo.toml"),
                "[package]\nname = \"member\"\nversion = \"0.1.0\"\n",
            )
            .expect("manifest");
        }
        let a = project(&root.join("a"), &root.join("a/Cargo.toml"));
        let b = project(&root.join("b"), &root.join("b/Cargo.toml"));
        let env = SessionEnv::of_this_process().expect("the test process's environment");
        assert_ne!(
            cache_key(&a, &env).expect("key a"),
            cache_key(&b, &env).expect("key b"),
            "the canonical manifest and invocation dir separate the keys"
        );
    }

    /// A `KeyInputs` over `project`'s fields with explicit args and
    /// environment — the test-side mirror of `cache_key`.
    fn key_inputs<'a>(
        project: &'a ProjectFacts,
        cargo_args: &'a [OsString],
        env: &'a SessionEnv,
    ) -> super::KeyInputs<'a> {
        super::KeyInputs {
            action: &project.action,
            cargo_args,
            current_dir: &project.current_dir,
            manifest_path: &project.manifest_path,
            workspace_root: &project.workspace_root,
            target: &project.target,
            host_target: &project.host_target,
            target_given: project.target_given,
            rustc_version: &project.rustc_version,
            env,
        }
    }

    #[test]
    #[cfg(unix)]
    fn conditional_flags_key_the_compilers_answer_at_the_same_path() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let manifest = root.join("Cargo.toml");
        std::fs::write(&manifest, "[workspace]").unwrap();
        let project = project(root, &manifest);
        let home = root.join(".cargo");
        std::fs::create_dir(&home).unwrap();
        std::fs::write(
            home.join("config.toml"),
            include_str!("../tests/fixtures/conditional-flags.toml"),
        )
        .unwrap();
        let compiler = root.join("rustc");
        std::fs::write(
            &compiler,
            include_bytes!("../tests/fixtures/config-probe.sh"),
        )
        .unwrap();
        std::fs::set_permissions(&compiler, std::fs::Permissions::from_mode(0o700)).unwrap();
        let env = SessionEnv::new(
            vec![
                ("RUSTC".into(), compiler.into_os_string()),
                ("CARGO_HOME".into(), home.into_os_string()),
            ],
            root.to_owned(),
        );
        let key = |session: &SessionEnv, answer| {
            std::fs::write(root.join("rustc.cfg"), answer).unwrap();
            cache_key(&project, session)
        };
        let session = || env.clone().for_project(false);
        let build = session();
        let first = key(&build, "unix\n").unwrap();
        assert_eq!(first, key(&build, "fail\n").unwrap());
        let inputs = crate::workspace_deps::project_inputs;
        let target = project.target.as_str();
        assert!(inputs(root, &[], &build, "aarch64-unknown-linux-gnu").is_err());
        assert!(inputs(&root.join("nested"), &[], &build, target).is_err());
        assert!(
            inputs(
                root,
                &["--config=build.rustflags=['-Copt-level=3']".into()],
                &build,
                target
            )
            .is_err()
        );
        assert_ne!(first, key(&session(), "windows\n").unwrap());
        assert_eq!(first, key(&session(), "unix\n").unwrap());
        assert!(key(&session(), "fail\n").is_err());
    }

    fn check_compiler_environment(key: impl Fn(&[(&str, &str)], &[&str]) -> String) {
        for name in [
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            "RUSTUP_TOOLCHAIN",
            "RUSTUP_HOME",
            "RUSTC_BOOTSTRAP",
        ] {
            assert_ne!(key(&[(name, "a")], &[]), key(&[(name, "b")], &[]));
        }
        for name in stow_types::node_profile::DeploymentTargets::NAMES {
            assert_ne!(key(&[(name, "12.0")], &[]), key(&[(name, "12.1")], &[]));
            assert_ne!(key(&[(name, "12.0")], &[]), key(&[], &[]));
        }
    }

    /// The output directory picks where artifacts land, never which
    /// units exist — `CARGO_TARGET_DIR`, `CARGO_BUILD_TARGET_DIR`,
    /// `CARGO_BUILD_JOBS` and a spelled `--target-dir` must not split
    /// the key, while the vars cargo's unit graph does read still do
    /// (stow#617).
    #[test]
    fn output_directories_do_not_split_the_key_but_graph_inputs_do() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"x\"\nversion = \"0.1.0\"\n",
        )
        .expect("manifest");
        std::fs::write(root.join("Cargo.lock"), "").expect("lockfile");
        let project = project(root, &root.join("Cargo.toml"));

        let key = |vars: &[(&str, &str)], args: &[&str]| {
            let env = SessionEnv::new(
                vars.iter()
                    .map(|(k, v)| (OsString::from(k), OsString::from(v)))
                    .collect(),
                root.to_path_buf(),
            );
            let cargo_args: Vec<OsString> = args.iter().map(OsString::from).collect();
            super::key_of(&key_inputs(&project, &cargo_args, &env)).expect("key")
        };

        // Output and scheduling inputs: different values, same key.
        for (name, first, second) in [
            ("CARGO_TARGET_DIR", "/a", "/b"),
            ("CARGO_BUILD_TARGET_DIR", "/a", "/b"),
            ("CARGO_BUILD_JOBS", "4", "8"),
        ] {
            assert_eq!(
                key(&[(name, first)], &[]),
                key(&[(name, second)], &[]),
                "{name}"
            );
        }
        assert_eq!(key(&[], &[]), key(&[("CARGO_TARGET_DIR", "/a")], &[]));
        assert_eq!(
            key(&[], &["--target-dir", "/a"]),
            key(&[], &["--target-dir", "/b"]),
        );
        assert_eq!(
            key(&[], &["--target-dir=/a"]),
            key(&[], &["--target-dir=/b"]),
        );
        for args in [
            &["--timings"][..],
            &["--timings=html"][..],
            &["-v"][..],
            &["-vv"][..],
            &["--verbose"][..],
            &["-q"][..],
            &["--quiet"][..],
            &["--keep-going"][..],
            &["-j", "4"][..],
            &["-j4"][..],
            &["--jobs", "8"][..],
            &["--jobs=8"][..],
            &["--color", "never"][..],
            &["--color=always"][..],
            &["--message-format", "short"][..],
            &["--message-format=json"][..],
        ] {
            assert_eq!(
                key(&[], &[]),
                key(&[], args),
                "display/scheduling args {args:?} must not split the graph cache key"
            );
        }

        // Graph inputs: different values, different keys.
        check_compiler_environment(key);
        assert_ne!(
            key(&[("CARGO_BUILD_TARGET", "x86_64-unknown-linux-gnu")], &[]),
            key(&[("CARGO_BUILD_TARGET", "aarch64-unknown-linux-gnu")], &[]),
            "the resolved target changes the unit graph"
        );
        assert_ne!(
            key(
                &[("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "-Cfoo")],
                &[]
            ),
            key(
                &[("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "-Cbar")],
                &[]
            ),
            "target.<triple> rustflags change the unit graph"
        );
        assert_ne!(
            key(&[("RUSTFLAGS", "-Cfoo")], &[]),
            key(&[("RUSTFLAGS", "-Cbar")], &[]),
        );
        assert_ne!(
            key(&[], &[]),
            key(&[("RUSTFLAGS", "-Cfoo")], &[]),
            "a rustflag's presence changes the graph too"
        );
    }

    /// Args after `--` and the positional test-name filter select
    /// libtest cases, not the graph — they must not split the key
    /// (stow#551).
    #[test]
    fn test_filter_and_passthrough_args_do_not_split_the_key() {
        let key = |args: &[&str]| {
            normalized_args("test", &args.iter().map(OsString::from).collect::<Vec<_>>())
                .iter()
                .map(|arg| String::from_utf8_lossy(arg).into_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            key(&["--workspace", "filter_name", "--", "--nocapture"]),
            key(&["--workspace", "other_name", "--", "--ignored"]),
        );
        assert_eq!(
            key(&["--workspace", "--features", "f"]),
            key(&["--workspace", "--features", "f", "--", "x"]),
        );
        // Selection flags do change the key.
        assert_ne!(key(&["-p", "a"]), key(&["-p", "b"]));
    }

    /// Every valued Cargo selector and option keeps its operand on `test` and
    /// `bench` while bare positional filters and `--target-dir` still drop out
    /// (stow#1846).
    #[test]
    fn valued_cargo_selectors_keep_operands_in_normalized_args() {
        let norm = |action: &str, args: &[&str]| {
            normalized_args(action, &args.iter().map(OsString::from).collect::<Vec<_>>())
                .iter()
                .map(|arg| String::from_utf8_lossy(arg).into_owned())
                .collect::<Vec<_>>()
        };

        // `-F` and target selectors separate distinct cache keys on `test`.
        assert_eq!(
            norm("test", &["-F", "stow-types/ci"]),
            vec!["-F", "stow-types/ci"]
        );
        assert_ne!(
            norm("test", &["-F", "stow-types/ci"]),
            norm("test", &["-F", "serde/derive"])
        );
        assert_eq!(
            norm("test", &["--test", "merkle"]),
            vec!["--test", "merkle"]
        );
        assert_ne!(
            norm("test", &["--test", "merkle"]),
            norm("test", &["--test", "golden_wire"])
        );
        for (flag, a, b) in [
            ("--bin", "app-a", "app-b"),
            ("--example", "ex-a", "ex-b"),
            ("--bench", "bench-a", "bench-b"),
            ("-p", "pkg-a", "pkg-b"),
            ("--features", "feat-a", "feat-b"),
            ("--lockfile-path", "a.lock", "b.lock"),
            ("-C", "dir-a", "dir-b"),
            ("--artifact-dir", "out-a", "out-b"),
            ("--out-dir", "out-a", "out-b"),
            ("-m", "a/Cargo.toml", "b/Cargo.toml"),
        ] {
            assert_eq!(norm("test", &[flag, a]), vec![flag, a]);
            assert_ne!(norm("test", &[flag, a]), norm("test", &[flag, b]));
        }

        // Bare positional test filters still strip around valued selectors.
        assert_eq!(
            norm("test", &["--test", "merkle", "my_case_filter"]),
            vec!["--test", "merkle"]
        );
        assert_eq!(
            norm(
                "test",
                &[
                    "leading_filter",
                    "-F",
                    "stow-types/ci",
                    "--test",
                    "merkle",
                    "trailing_filter",
                    "--",
                    "--nocapture",
                ]
            ),
            vec!["-F", "stow-types/ci", "--test", "merkle"]
        );

        // `bench` preserves selector operands while still stripping `--target-dir`
        // and bare positional benchmark filters.
        assert_eq!(
            norm(
                "bench",
                &["--target-dir", "t2", "--features", "ci", "filter_name"]
            ),
            vec!["--features", "ci"]
        );
        assert_eq!(
            norm(
                "bench",
                &[
                    "--target-dir=t2",
                    "-F",
                    "stow-types/ci",
                    "--bench",
                    "throughput",
                    "filter_name",
                    "--",
                    "--nocapture",
                ]
            ),
            vec!["-F", "stow-types/ci", "--bench", "throughput"]
        );
        assert_ne!(
            norm("bench", &["-F", "stow-types/ci"]),
            norm("bench", &["-F", "serde/derive"])
        );

        // `nextest` drops `--target-dir` in normalization even though
        // `unit_graph_args` keeps it for Cargo.
        assert_eq!(
            norm(
                "nextest",
                &["run", "--target-dir", "t2", "-F", "ci", "filt"]
            ),
            vec!["-F", "ci"]
        );
        assert_eq!(
            norm("nextest", &["run", "--target-dir=t2", "-F", "ci", "filt"]),
            vec!["-F", "ci"]
        );
    }

    /// Non-UTF8 `OsString` operands stay intact in `normalized_args` while
    /// positional filters and `--target-dir` still strip (stow#1846).
    #[cfg(unix)]
    #[test]
    fn non_utf8_operands_normalize_without_dropping_values() {
        use std::os::unix::ffi::OsStringExt as _;

        let raw_path = b"/tmp/\xff/Cargo.toml".to_vec();
        let raw_target = b"/tmp/\xfe/target".to_vec();

        assert_eq!(
            normalized_args(
                "test",
                &[
                    OsString::from("--manifest-path"),
                    OsString::from_vec(raw_path.clone()),
                    OsString::from("my_filter"),
                ]
            ),
            vec![b"--manifest-path".to_vec(), raw_path]
        );
        assert_eq!(
            normalized_args(
                "bench",
                &[
                    OsString::from("--target-dir"),
                    OsString::from_vec(raw_target),
                    OsString::from("-F"),
                    OsString::from("ci"),
                    OsString::from("bench_filter"),
                ]
            ),
            vec![b"-F".to_vec(), b"ci".to_vec()]
        );
    }

    /// Timing harness (not a test): `cargo test -p stow-cli --profile
    /// dist zed_cache -- --ignored --nocapture` measures the key
    /// computation and the cache-hit validation (JSON decode +
    /// local-manifest hashing) over zed's ~250-member workspace
    /// (stow#551).
    #[test]
    #[ignore = "manual timing harness"]
    fn zed_cache_key_and_validation_cost() {
        let zed = PathBuf::from("/home/ubuntu/scratch/zed");
        let manifest = zed.join("Cargo.toml");
        let project = project(&zed, &manifest);
        let env = SessionEnv::of_this_process().expect("the test process's environment");
        let mut key_ms = Vec::new();
        for _ in 0..5 {
            let start = std::time::Instant::now();
            let key = cache_key(&project, &env).expect("key");
            key_ms.push(start.elapsed().as_millis());
            assert_eq!(key.len(), 64, "blake3 hex key");
        }
        key_ms.sort_unstable();
        eprintln!("cache_key median {} ms (runs {key_ms:?})", key_ms[2]);

        let graph = smol::block_on(crate::workspace_deps::resolve_exact_dependency_graph(
            &manifest,
            "build",
            &[],
            Some("x86_64-unknown-linux-gnu"),
            &zed,
            "x86_64-unknown-linux-gnu",
            &stow_types::identity::WireRustcVersion::parse("1.91.1").unwrap(),
            &env,
        ))
        .expect("resolve zed");
        let json = serde_json::to_string(&graph).expect("encode");
        eprintln!(
            "expanded_json {} KiB over {} local manifests",
            json.len() / 1024,
            graph.local_manifests.len()
        );
        let mut decode_ms = Vec::new();
        let mut verify_ms = Vec::new();
        for _ in 0..5 {
            let start = std::time::Instant::now();
            let decoded: ExpandedDependencyGraph = serde_json::from_str(&json).expect("decode");
            decode_ms.push(start.elapsed().as_millis());
            let start = std::time::Instant::now();
            assert!(
                decoded
                    .local_manifests
                    .iter()
                    .all(crate::workspace_deps::LocalManifestHash::verify)
            );
            verify_ms.push(start.elapsed().as_millis());
        }
        decode_ms.sort_unstable();
        verify_ms.sort_unstable();
        eprintln!("decode median {} ms (runs {decode_ms:?})", decode_ms[2]);
        eprintln!("verify median {} ms (runs {verify_ms:?})", verify_ms[2]);
    }
}
