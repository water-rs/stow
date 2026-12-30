//! A session no driver opened: the build of a plain `cargo build` through
//! the wrappers `stow setup` installed.
//!
//! The first wrapper of a cargo to find no session sends the environment
//! it runs in. Nothing here was settled before cargo started, so
//! [`BuildFacts`] come from that environment and from the request the
//! wrapper was holding: the configuration it loads, the toolchain of the
//! rustc it names and the directories cargo lays that unit's outputs
//! under. The session lives as long as the cargo that started it.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use stow_types::cargo_layout::UnitDir;

use super::facts::BuildFacts;
use super::invocation::{OutputRoots, RefusalPolicy};
use super::{Origin, SessionId};
use crate::config::StowConfig;
use crate::daemon::table::SessionTable;
use crate::daemon::wrapper::{BuildEnvironment, InvocationEnv, Request};
use crate::session_env::SessionEnv;
use crate::state_db::StateDb;
use crate::toolchain::BuildToolchain;
use crate::{artifact_cache, miss_journal, rustc_args};

/// What a cargo sets for one unit or one build script run, which the
/// session must not carry: they describe the process that opened it, not
/// the build.
///
/// The list is cargo's documented "environment variables Cargo sets for
/// crates" and "for build scripts". The jobserver variables are among
/// them: a process the daemon starts with the build's jobserver would take
/// job tokens from cargo. `OUT_DIR` and `TARGET` are read for the output
/// directories before they are dropped.
const UNIT_VARIABLES: &[&str] = &[
    "CARGO_MANIFEST_DIR",
    "CARGO_MANIFEST_LINKS",
    "CARGO_PRIMARY_PACKAGE",
    "CARGO_CRATE_NAME",
    "CARGO_BIN_NAME",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_TARGET_TMPDIR",
    "CARGO_MAKEFLAGS",
    "MAKEFLAGS",
    "MFLAGS",
    "OUT_DIR",
    "TARGET",
    "HOST",
    "PROFILE",
    "DEBUG",
    "OPT_LEVEL",
    "NUM_JOBS",
    "CARGO_RUSTC_CURRENT_DIR",
];

/// The prefixes of the variables cargo sets one of per package, feature,
/// cfg, binary or dependency.
const UNIT_VARIABLE_PREFIXES: [&str; 5] = [
    "CARGO_PKG_",
    "CARGO_CFG_",
    "CARGO_FEATURE_",
    "CARGO_BIN_EXE_",
    "DEP_",
];

/// The environment a session carries: the opener's, less what describes
/// only that opener.
fn session_variables(environ: Vec<(OsString, OsString)>) -> Vec<(OsString, OsString)> {
    environ
        .into_iter()
        .filter(|(name, _)| {
            let is = |other: &str| stow_types::env_name::eq(name, other);
            !UNIT_VARIABLES.iter().any(|unit| is(unit))
                && !name.to_str().is_some_and(|name| {
                    UNIT_VARIABLE_PREFIXES
                        .iter()
                        .any(|prefix| name.starts_with(prefix))
                })
        })
        .collect()
}

/// The origin of a session a cargo's own wrapper opened.
#[derive(Debug, Default)]
pub struct Cargo {
    /// The manifest directory of the package cargo was asked to build,
    /// from the first unit that says so: what the drain re-derives the
    /// build's dependency graph from.
    consumer_manifest_dir: OnceLock<PathBuf>,
    /// The cargo home of the build: what its registry and git checkouts
    /// live under, whose packages are not the workspace's.
    home: Option<PathBuf>,
    /// The manifest directories of the local packages the build's units
    /// belong to — the workspace members and path dependencies — which
    /// attribute the build directory to its workspace (stow#1540). One
    /// entry per package, however many units it has.
    local_manifest_dirs: std::sync::Mutex<std::collections::BTreeSet<PathBuf>>,
}

impl Cargo {
    /// The origin of a cargo whose home is `cargo_home`.
    #[must_use]
    pub fn new(cargo_home: Option<PathBuf>) -> Self {
        Self {
            home: cargo_home,
            ..Self::default()
        }
    }

    /// The origin of a cargo seeded with candidate directories from the
    /// opening process (`cargo`'s own working directory, the opener's `cwd`,
    /// or the parent of a local `target/` directory) so `build_directories`
    /// records the workspace manifest as soon as the session opens, even if
    /// the build aborts before compiling a workspace member.
    #[must_use]
    pub fn with_initial_dirs(
        cargo_home: Option<PathBuf>,
        candidates: impl IntoIterator<Item = PathBuf>,
    ) -> Self {
        let cargo = Self::new(cargo_home);
        {
            let mut dirs = cargo
                .local_manifest_dirs
                .lock()
                .expect("local manifest dirs mutex");
            for candidate in candidates {
                if let Some(dir) = cargo.nearest_local_manifest_dir(&candidate) {
                    dirs.insert(dir);
                }
            }
        }
        cargo
    }

    /// Walk `start` and its ancestors for the nearest local package/workspace
    /// directory holding `Cargo.toml` outside `$CARGO_HOME/{registry,git}`.
    fn nearest_local_manifest_dir(&self, start: &Path) -> Option<PathBuf> {
        for dir in start.ancestors() {
            if !self.is_local(dir) {
                return None;
            }
            if dir.join("Cargo.toml").is_file() {
                return Some(dir.to_path_buf());
            }
        }
        None
    }

    /// Whether a package at `manifest_dir` is local: not a checkout of a
    /// registry or git source under the cargo home.
    fn is_local(&self, manifest_dir: &Path) -> bool {
        self.home.as_ref().is_none_or(|home| {
            !manifest_dir.starts_with(home.join("registry"))
                && !manifest_dir.starts_with(home.join("git"))
        })
    }
}

impl Origin for Cargo {
    fn planned(&self, env: &InvocationEnv) {
        let Ok(Some(manifest_dir)) = env.manifest_dir() else {
            return;
        };
        if env.primary_package {
            // The first unit that names it wins; later ones name the same.
            let _ = self.consumer_manifest_dir.set(manifest_dir.clone());
        }
        if env.primary_package || self.is_local(&manifest_dir) {
            self.local_manifest_dirs
                .lock()
                .expect("local manifest dirs mutex")
                .insert(manifest_dir);
        }
    }

    fn manifests(&self) -> Vec<PathBuf> {
        self.local_manifest_dirs
            .lock()
            .expect("local manifest dirs mutex")
            .iter()
            .map(|dir| dir.join("Cargo.toml"))
            .collect()
    }

    fn journal(
        &self,
        build: &BuildFacts,
        id: SessionId,
        observations: &[artifact_cache::ObservedUnit],
    ) -> bool {
        let Some(target_dir) = build.roots.dirs().first() else {
            return false;
        };
        let consumer = miss_journal::JournalConsumer {
            build_host: &build.toolchain.host_target,
            manifest_dir: self.consumer_manifest_dir.get().map(PathBuf::as_path),
            rustc_version: &build.toolchain.release,
            // The consumer's own target is the one its environment names;
            // without one every unit's own `--target` stands for it.
            target: build
                .public_cache_target
                .as_deref()
                .unwrap_or(&build.toolchain.host_target),
            target_given: false,
            key: None,
        };
        miss_journal::journal_session(
            id,
            build.toolchain.launcher.as_os_str(),
            &consumer,
            observations,
            target_dir,
            "",
            &[],
        )
    }
}

/// The request a wrapper was holding when it found no session: what shows
/// which rustc and which output directory the build uses.
#[derive(Debug)]
pub enum Opener {
    /// A rustc invocation of a unit.
    Rustc {
        /// The executable cargo ran the wrapper for.
        executable: OsString,
        /// Its arguments.
        args: Vec<OsString>,
    },
    /// A C/C++ compiler invocation of a build script.
    Cc,
}

impl Opener {
    /// The opener a held request is.
    ///
    /// # Errors
    ///
    /// The request is not one a build's first wrapper request can be, or
    /// its encoding does not decode.
    pub fn of(request: &Request) -> Result<Self, String> {
        match request {
            Request::Plan(plan) => Ok(Self::Rustc {
                executable: plan.executable()?,
                args: plan.args()?,
            }),
            Request::CcPolicy
            | Request::CcPlan(_)
            | Request::CcLookup(_)
            | Request::BuildScriptPlan(_) => Ok(Self::Cc),
            Request::CcPreprocessed(_)
            | Request::CcCompiled(_)
            | Request::Compiled(_)
            | Request::DepInfoProbed(_)
            | Request::Describe(_) => {
                Err("a wrapper's first request must ask for a decision, not report one".to_owned())
            }
        }
    }
}

/// The facts of the build `opener` belongs to, from the environment it ran
/// in.
///
/// # Errors
///
/// The environment does not decode, the configuration or the toolchain
/// does not load, or the opener's output directory is outside cargo's
/// layout.
pub async fn open_facts(
    opener: &Opener,
    environment: &BuildEnvironment,
    table: &SessionTable,
) -> Result<BuildFacts, String> {
    let (environ, cwd) = environment.decode()?;
    let gate = table.exec_write_gate();
    let opener_env =
        SessionEnv::new(environ.clone(), cwd.clone()).with_exec_write_gate(gate.clone());
    let roots = output_roots(opener, &opener_env)?;
    let env =
        SessionEnv::new(session_variables(environ.clone()), cwd.clone()).with_exec_write_gate(gate);
    let blocking_env = env.clone();
    let opener_manifest_dir = opener_env.var_os("CARGO_MANIFEST_DIR").map(PathBuf::from);
    let root_dirs = roots.dirs().to_vec();
    let (config, isolation, wrapper, registry_sources, rustc_extra_args) =
        tokio::task::spawn_blocking(move || {
            let (config, isolation) = StowConfig::load_for_build(&blocking_env, StateDb::default())
                .map_err(|error| format!("load the build's configuration: {error:#}"))?;
            let cargo_config = load_cargo_config(&blocking_env)?;
            let wrapper = cargo_config.build.rustc_workspace_wrapper.clone();
            let registry_sources = crate::RegistrySources::from_cargo_config(&blocking_env)
                .map_err(|error| format!("read the build's registry sources: {error:#}"))?;
            let rustc_extra_args = if config.bucket.is_some() {
                let workspace_root = infer_workspace_root(
                    &blocking_env,
                    opener_manifest_dir.as_deref(),
                    root_dirs.first().map(PathBuf::as_path),
                );
                let (target_dir, build_dir) =
                    infer_remap_output_dirs(&blocking_env, &cargo_config, &root_dirs);
                let rustup_home = blocking_env.rustup_home();
                rustc_args::build_rustc_remap_args(
                    Some(workspace_root.as_path()),
                    blocking_env.cargo_home(),
                    target_dir.as_deref(),
                    build_dir.as_deref(),
                    rustup_home.as_deref(),
                )?
            } else {
                Vec::new()
            };
            Ok::<_, String>((
                config,
                isolation,
                wrapper,
                registry_sources,
                rustc_extra_args,
            ))
        })
        .await
        .map_err(|error| format!("join the build's configuration load: {error}"))??;
    let rustc = rustc_of(opener, &opener_env, wrapper.as_deref())?;
    let toolchain = probe_toolchain(&rustc, wrapper, &env, table).await?;
    let public_cache_disabled =
        !crate::cargo_cmd::PublicCacheMode::for_build(toolchain.release(), config.cache)
            .is_enabled();
    Ok(BuildFacts {
        environ: env.environ().to_vec(),
        cwd,
        toolchain: toolchain.facts(),
        public_cache_target: rustc_args::configured_public_cache_target(&env),
        config: Some(config),
        isolation,
        public_cache_disabled,
        roots,
        // A refused request fails its own wrapper, which fails the build:
        // no driver is needed for that.
        refusal_policy: RefusalPolicy::of_this_build(),
        registry_sources,
        rustc_extra_args,
    })
}

/// Load the build's Cargo configuration from the same chain Cargo reads it from.
fn load_cargo_config(env: &SessionEnv) -> Result<cargo_config2::Config, String> {
    let options = cargo_config2::ResolveOptions::default()
        .cargo_home(env.cargo_home().map(Path::to_path_buf))
        .env(env.environ().iter().cloned());
    cargo_config2::Config::load_with_options(env.cwd(), options)
        .map_err(|error| format!("load the build's cargo configuration: {error}"))
}

/// Infer the workspace root of an implicit plain `cargo` session from its
/// local manifest directory, working directory, or target parent directory.
fn infer_workspace_root(
    env: &SessionEnv,
    opener_manifest_dir: Option<&Path>,
    target_dir: Option<&Path>,
) -> PathBuf {
    let cargo_home = env.cargo_home();
    let is_local = |dir: &Path| {
        cargo_home.is_none_or(|home| {
            !dir.starts_with(home.join("registry")) && !dir.starts_with(home.join("git"))
        })
    };
    let mut candidates = Vec::with_capacity(3);
    if let Some(manifest_dir) = opener_manifest_dir {
        let resolved = if manifest_dir.is_absolute() {
            manifest_dir.to_path_buf()
        } else {
            env.cwd().join(manifest_dir)
        };
        if is_local(&resolved) {
            candidates.push(resolved);
        }
    }
    if is_local(env.cwd()) {
        candidates.push(env.cwd().to_path_buf());
    }
    if let Some(parent) = target_dir.and_then(Path::parent)
        && is_local(parent)
    {
        candidates.push(parent.to_path_buf());
    }

    for candidate in candidates {
        let mut nearest_manifest_dir = None;
        let mut workspace_dir = None;
        for dir in candidate.ancestors() {
            if !is_local(dir) {
                break;
            }
            let manifest_path = dir.join("Cargo.toml");
            if !manifest_path.is_file() {
                continue;
            }
            if nearest_manifest_dir.is_none() {
                nearest_manifest_dir = Some(dir.to_path_buf());
            }
            if let Ok(text) = std::fs::read_to_string(&manifest_path)
                && let Ok(parsed) = text.parse::<toml::Table>()
                && parsed.contains_key("workspace")
            {
                workspace_dir = Some(dir.to_path_buf());
                break;
            }
        }
        if let Some(root) = workspace_dir.or(nearest_manifest_dir) {
            return root;
        }
    }
    env.cwd().to_path_buf()
}

/// Resolve the target directory and optional distinct build directory to remap
/// in an implicit plain `cargo` session.
fn infer_remap_output_dirs(
    env: &SessionEnv,
    cargo_config: &cargo_config2::Config,
    root_dirs: &[PathBuf],
) -> (Option<PathBuf>, Option<PathBuf>) {
    let observed = root_dirs.first().cloned();
    let configured_target = env
        .var_os("CARGO_TARGET_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .map(|path| {
            if path.is_absolute() {
                path
            } else {
                env.cwd().join(path)
            }
        })
        .or_else(|| cargo_config.build.target_dir.clone());
    match (configured_target, observed) {
        (Some(target), Some(obs)) if target != obs => (Some(target), Some(obs)),
        (Some(target), _) => (Some(target), root_dirs.get(1).cloned()),
        (None, Some(obs)) => (Some(obs), root_dirs.get(1).cloned()),
        (None, None) => (None, None),
    }
}

/// The rustc the build compiles with: the executable cargo ran the
/// wrapper for, or — when that is the configured workspace wrapper — the
/// rustc it was handed as its first argument; for a build script's C
/// compiler, the `RUSTC` cargo told the script.
fn rustc_of(
    opener: &Opener,
    env: &SessionEnv,
    workspace_wrapper: Option<&Path>,
) -> Result<OsString, String> {
    match opener {
        Opener::Rustc { executable, args } => {
            let is_wrapper = workspace_wrapper.is_some_and(|wrapper| {
                let identify = |program: &OsStr| {
                    env.resolve_program(program, env.cwd())
                        .ok()
                        .and_then(|path| same_file::Handle::from_path(path).ok())
                };
                identify(wrapper.as_os_str()).is_some_and(|wrapper| {
                    identify(executable).is_some_and(|executable| executable == wrapper)
                })
            }) || env
                .resolve_program(executable, env.cwd())
                .is_ok_and(|path| crate::toolchain::is_clippy_driver_executable(&path));
            if is_wrapper {
                args.first().cloned().ok_or_else(|| {
                    "the workspace wrapper was run without the rustc it wraps".to_owned()
                })
            } else {
                Ok(executable.clone())
            }
        }
        Opener::Cc => env
            .var_os("RUSTC")
            .map(OsStr::to_owned)
            .ok_or_else(|| "the build script's environment names no RUSTC".to_owned()),
    }
}

/// The session table and the on-disk probes use the same compiler key.
async fn probe_toolchain(
    rustc: &OsStr,
    workspace_wrapper: Option<PathBuf>,
    env: &SessionEnv,
    table: &SessionTable,
) -> Result<BuildToolchain, String> {
    let key = rustc_args::RustcProbeKey::resolve(rustc, env).await;
    let remembered = match key {
        Some(key) => table.toolchain_probe(key).await,
        None => None,
    };
    let vv = if let Some(vv) = remembered {
        vv
    } else {
        let vv = std::sync::Arc::new(rustc_args::rustc_vv_for_key(rustc, env, key).await?);
        if let Some(key) = key {
            table.remember_toolchain_probe(key, std::sync::Arc::clone(&vv));
        }
        vv
    };
    BuildToolchain::for_opener(rustc, workspace_wrapper, &vv, env).await
}

/// The directories the build's compiler outputs live under, from the
/// output directory of the unit that opened the session, by cargo's
/// layout: every unit directory lies under `<target>[/<triple>]/<profile>`.
fn output_roots(opener: &Opener, env: &SessionEnv) -> Result<OutputRoots, String> {
    let (out_dir, target) = match opener {
        Opener::Rustc { args, .. } => {
            let expanded = stow_types::rustc::expand_response_files(args, Some(env.cwd()))?;
            (
                rustc_out_dir(&expanded)
                    .ok_or_else(|| "the opening rustc invocation names no --out-dir".to_owned())?,
                rustc_target(&expanded),
            )
        }
        Opener::Cc => (
            env.var_os("OUT_DIR")
                .map(PathBuf::from)
                .ok_or_else(|| "the build script's environment names no OUT_DIR".to_owned())?,
            env.var_os("TARGET")
                .and_then(OsStr::to_str)
                .map(str::to_owned),
        ),
    };
    let out_dir = env.cwd().join(out_dir);
    let root = target_directory(&out_dir, target.as_deref())?;
    Ok(OutputRoots::new(root, None))
}

/// The target directory an output directory of cargo's layout lies in.
///
/// # Errors
///
/// `out_dir` is not a unit directory of either of cargo's layouts.
fn target_directory(out_dir: &Path, target: Option<&str>) -> Result<PathBuf, String> {
    let unit = UnitDir::new(out_dir).map_err(|error| error.to_string())?;
    let mut root = unit.profile_dir().parent();
    // Cargo uses a JSON target's file stem for the extra directory.
    // Host units share its parent and have no target component.
    let component = target.and_then(|target| {
        if stow_types::rustc::is_custom_target_json(target) {
            Path::new(target).file_stem()
        } else {
            Some(OsStr::new(target))
        }
    });
    if let Some(component) = component
        && root.is_some_and(|root| root.file_name() == Some(component))
    {
        root = root.and_then(Path::parent);
    }
    root.map(Path::to_path_buf)
        .ok_or_else(|| format!("{} lies in no target directory", out_dir.display()))
}

/// The value of `--out-dir`, in either spelling.
fn rustc_out_dir(args: &[OsString]) -> Option<PathBuf> {
    option_value(args, "--out-dir").map(PathBuf::from)
}

/// The value of `--target`, in either spelling.
fn rustc_target(args: &[OsString]) -> Option<String> {
    option_value(args, "--target")?.to_str().map(str::to_owned)
}

fn option_value(args: &[OsString], option: &str) -> Option<OsString> {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == option {
            return args.next().cloned();
        }
        if let Some(value) = arg
            .to_str()
            .and_then(|arg| arg.strip_prefix(option))
            .and_then(|rest| rest.strip_prefix('='))
        {
            return Some(OsString::from(value));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use super::{session_variables, target_directory};

    #[cfg(unix)]
    #[tokio::test]
    async fn a_stable_proxy_does_not_pin_the_selected_rustc() {
        use std::fs;
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let rustup = root.join("rustup");
        let proxy = root.join("rustc");
        let selection = root.join("selection");
        let probes = root.join("calls");
        let first = root.join("one");
        let second = root.join("two");
        fs::write(
            &rustup,
            include_str!("../../../tests/fixtures/rustup-probe.sh"),
        )
        .unwrap();
        fs::set_permissions(&rustup, fs::Permissions::from_mode(0o755)).unwrap();
        fs::hard_link(&rustup, &proxy).unwrap();
        fs::write(&first, b"1.90.0\n").unwrap();
        fs::write(&second, b"1.91.0\n").unwrap();
        let select = |path: &Path| {
            let mut file = fs::File::create(&selection).unwrap();
            writeln!(file, "{}", path.display()).unwrap();
        };
        select(&first);
        let env = crate::session_env::SessionEnv::for_tests([
            ("PATH", root.as_os_str()),
            ("STOW_CACHE_DIR", root.as_os_str()),
            ("SELECTION", selection.as_os_str()),
            ("PROBES", probes.as_os_str()),
        ]);
        let table = super::SessionTable::start();
        let rustc = proxy.as_os_str();
        let open = || super::probe_toolchain(rustc, None, &env, &table);
        let print = || crate::rustc_args::rustc_sysroot(rustc, &env);
        let link_dir = root.join("elsewhere");
        fs::create_dir(&link_dir).unwrap();
        let link = link_dir.join("rustc");
        std::os::unix::fs::symlink(&proxy, &link).unwrap();
        let link_key = || crate::rustc_args::RustcProbeKey::from_executable(&link, &env).unwrap();
        let original_key = link_key();
        assert_eq!(open().await.unwrap().release(), "1.90.0");
        assert_eq!(open().await.unwrap().release(), "1.90.0");
        assert_eq!(print().await.unwrap(), first);
        assert_eq!(print().await.unwrap(), first);
        assert_eq!(fs::read_to_string(&probes).unwrap().lines().count(), 2);
        select(&second);
        assert_ne!(link_key(), original_key);
        assert_eq!(open().await.unwrap().release(), "1.91.0");
        assert_eq!(print().await.unwrap(), second);
        let modified = second.metadata().unwrap().modified().unwrap();
        fs::write(&second, b"1.92.0\n").unwrap();
        fs::File::options()
            .write(true)
            .open(&second)
            .unwrap()
            .set_modified(modified)
            .unwrap();
        assert_eq!(open().await.unwrap().release(), "1.92.0");
        assert_eq!(fs::read_to_string(&probes).unwrap().lines().count(), 5);
    }

    #[test]
    fn a_units_output_directory_names_its_target_directory_in_either_layout() {
        let target = Path::new("/proj/target");
        for (out_dir, triple) in [
            // cargo's shared layout.
            ("/proj/target/debug/deps", None),
            ("/proj/target/release-lto/deps", None),
            ("/proj/target/debug/examples", None),
            ("/proj/target/debug/build/serde-0123456789abcdef", None),
            ("/proj/target/debug/build/serde-0123456789abcdef/out", None),
            (
                "/proj/target/wasm32-unknown-unknown/debug/deps",
                Some("wasm32-unknown-unknown"),
            ),
            (
                "/proj/target/aarch64-apple-darwin/debug/build/cc-0123456789abcdef/out",
                Some("aarch64-apple-darwin"),
            ),
            // A host unit of a `--target` build has no triple to strip.
            ("/proj/target/debug/deps", Some("wasm32-unknown-unknown")),
            // cargo 1.100's build-unit layout: the out-dir its smoke run
            // refused, every unit's out-dir and a build script's OUT_DIR.
            (
                "/proj/target/debug/build/smoke-crate/95898b630903615e/out",
                None,
            ),
            (
                "/proj/target/release/build/serde/0123456789abcdef/out",
                None,
            ),
            (
                "/proj/target/aarch64-apple-darwin/debug/build/cc/0123456789abcdef/out",
                Some("aarch64-apple-darwin"),
            ),
            (
                "/proj/target/debug/build/cc/0123456789abcdef/out",
                Some("aarch64-apple-darwin"),
            ),
        ] {
            assert_eq!(
                target_directory(Path::new(out_dir), triple),
                Ok(PathBuf::from(target)),
                "{out_dir}"
            );
        }
    }

    #[test]
    fn a_directory_outside_cargos_layout_is_refused_by_name() {
        for out_dir in [
            "/tmp/out",
            "/proj/target",
            "/",
            "/proj/target/debug/other",
            "/proj/target/debug/build/serde/0123456789abcdef/fingerprint",
        ] {
            let error = target_directory(Path::new(out_dir), None).expect_err(out_dir);
            assert!(error.contains(out_dir), "{error}");
        }
    }

    #[test]
    fn a_session_carries_neither_the_jobserver_nor_the_units_variables() {
        let kept = |name: &str| (OsString::from(name), OsString::from("v"));
        let environ = vec![
            kept("PATH"),
            kept("CARGO"),
            kept("RUSTUP_TOOLCHAIN"),
            kept("STOW_CACHE_DIR"),
            kept("CARGO_MAKEFLAGS"),
            kept("MAKEFLAGS"),
            kept("MFLAGS"),
            kept("CARGO_PKG_NAME"),
            kept("CARGO_CFG_TARGET_OS"),
            kept("CARGO_FEATURE_STD"),
            kept("DEP_Z_ROOT"),
            kept("OUT_DIR"),
            kept("CARGO_MANIFEST_DIR"),
        ];
        let names: Vec<_> = session_variables(environ)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names,
            ["PATH", "CARGO", "RUSTUP_TOOLCHAIN", "STOW_CACHE_DIR"]
                .map(OsString::from)
                .to_vec()
        );
    }

    #[test]
    fn cargo_with_initial_dirs_attributes_local_workspace_while_ignoring_registry() {
        use super::{Cargo, Origin as _};

        let temp = tempfile::tempdir().expect("tempdir");
        let cargo_home = temp.path().join(".cargo");
        let registry_pkg = cargo_home.join("registry/src/index.crates.io-1/serde-1.0.0");
        std::fs::create_dir_all(&registry_pkg).expect("registry dir");
        std::fs::write(
            registry_pkg.join("Cargo.toml"),
            b"[package]\nname=\"serde\"\n",
        )
        .expect("registry manifest");

        let ws = temp.path().join("worktree");
        let nested = ws.join("crates/member/src");
        std::fs::create_dir_all(&nested).expect("nested");
        std::fs::write(ws.join("Cargo.toml"), b"[workspace]\n").expect("ws manifest");

        let origin = Cargo::with_initial_dirs(Some(cargo_home), [registry_pkg, nested]);
        assert_eq!(origin.manifests(), vec![ws.join("Cargo.toml")]);
    }

    #[test]
    fn a_cross_target_opener_admits_host_units_only_in_its_own_build_directory() {
        use super::{Opener, output_roots};
        use crate::session_env::SessionEnv;

        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("build-dir/workspace");
        let target = root.join("helios.v1/release/deps");
        let host = root.join("release/build/compiler_builtins/a5ed9d1343ca7cbe/out");
        let macros = root.join("release/deps");
        let other = temp.path().join("build-dir/other/release/deps");
        for path in [&target, &host, &macros, &other] {
            std::fs::create_dir_all(path).expect("create output");
        }
        let env = SessionEnv::new(Vec::new(), temp.path().to_path_buf());
        for spec in [
            OsString::from("helios.v1"),
            OsString::from("targets/helios.v1.json"),
            temp.path().join("targets/helios.v1.json").into_os_string(),
        ] {
            let opener = Opener::Rustc {
                executable: OsString::from("rustc"),
                args: vec![
                    "--target".into(),
                    spec,
                    "--out-dir".into(),
                    target.clone().into_os_string(),
                ],
            };
            let roots = output_roots(&opener, &env).expect("session roots");
            for path in [&target, &host, &macros] {
                roots
                    .admit(&path.canonicalize().expect("resolve"))
                    .expect("same build");
            }
            assert!(
                roots
                    .admit(&other.canonicalize().expect("resolve"))
                    .is_err()
            );
        }
    }

    #[test]
    fn output_roots_expands_rustc_response_files() {
        use super::{Opener, output_roots};
        use crate::session_env::SessionEnv;

        let temp = tempfile::tempdir().expect("tempdir");
        let target_dir = temp.path().join("target");
        let out_dir = target_dir
            .join("x86_64-pc-windows-msvc")
            .join("debug")
            .join("deps");
        let rsp = temp.path().join("rustc.rsp");
        std::fs::write(
            &rsp,
            format!(
                "--crate-name\nwaterui_macros_tests\n--target\nx86_64-pc-windows-msvc\n--out-dir\n{}\n",
                out_dir.display()
            ),
        )
        .expect("write response file");

        let mut rsp_arg = OsString::from("@");
        rsp_arg.push(rsp.as_os_str());
        let opener = Opener::Rustc {
            executable: OsString::from("rustc"),
            args: vec![rsp_arg],
        };
        let env = SessionEnv::new(Vec::new(), temp.path().to_path_buf());
        let roots = output_roots(&opener, &env).expect("expand @response_file");
        assert_eq!(roots.dirs(), &[target_dir]);
    }
}
