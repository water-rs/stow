use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_fs::create_dir_all;
use async_process::Command;
use heel::{Access, Sandbox, SandboxConfigBuilder};
use sha2::Digest as _;
use stow_types::api::BuildTaskPayload;
use stow_types::capture::CapturedRustcArtifact;
use stow_types::env_name;
pub use stow_types::wrapper::WRAPPER_PACKAGE_NAME;
use stow_types::wrapper::{REGISTRY_SOURCE, pinned_lockfile, wrapper_manifest};
use tempfile::TempDir;
use zenwave::{Client, ResponseExt};

use crate::capture::{
    CaptureCollector, STOW_BUILD_CAPTURE_DIR_ENV, STOW_BUILD_CAPTURE_IPC_ENV,
    STOW_BUILD_CONSUME_STORE_ENV, STOW_BUILD_TARGET_DIR_REMAP_ENV,
    STOW_BUILD_WRAPPER_CRATE_NAME_ENV,
};
use crate::consume;
use crate::dep_scan;
use crate::workspace_mirror;
use stow_oci::retry::retry_with_backoff;
use stow_shim as wrapper_shim;

mod nested;

const STOW_BUILD_WORKSPACE_ROOT_ENV: &str = "STOW_BUILD_WORKSPACE_ROOT";
const STOW_BUILD_CARGO_SUBCOMMAND_ENV: &str = "STOW_BUILD_CARGO_SUBCOMMAND";
/// Whether this build runs against an unshipped pre-release toolchain from
/// `dev-static.rust-lang.org` (`"1"`/`"true"`, else `"0"`/`"false"`/unset,
/// stow#282). Provisional builds consume `provisional-index.*` and stamp
/// `BuildRecords::provisional = true`.
pub const STOW_PROVISIONAL_BUILD_ENV: &str = "STOW_PROVISIONAL_BUILD";
/// Optional pinned full `rustc --version` string (including commit hash) that
/// `probe_run_toolchain` enforces before any build or publish runs (stow#282).
pub const STOW_EXPECTED_RUSTC_FULL_VERSION_ENV: &str = "STOW_EXPECTED_RUSTC_FULL_VERSION";
/// Test hook forwarded verbatim into the sandbox: a probe build script reads
/// the path it names to prove the sandbox denies it. Never set in production.
const STOW_PROBE_FORBIDDEN_PATH_ENV: &str = "STOW_PROBE_FORBIDDEN_PATH";

pub struct BuildWorkspace {
    _tempdir: Option<TempDir>,
    _mirror_lock: Option<std::fs::File>,
    manifest_path: PathBuf,
    workspace_root: PathBuf,
    capture_dir: PathBuf,
    /// The task crate's bundled `Cargo.lock` verbatim, carried from the
    /// crate download to the post-`cargo fetch` fidelity check. `Some` only
    /// under `preserve_lockfile`.
    bundled_lockfile: Option<String>,
}

impl BuildWorkspace {
    pub fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn capture_dir(&self) -> &Path {
        &self.capture_dir
    }

    pub fn bundled_lockfile(&self) -> Option<&str> {
        self.bundled_lockfile.as_deref()
    }
}

/// A workspace whose cargo phases have run inside the sandbox.
///
/// Owns the run directory holding each phase's `CARGO_TARGET_DIR` — kept
/// outside the workspace root because the sandbox working dir denies
/// execution on every backend — plus the capture records the host collected
/// over IPC and the phase×invocation unit graphs the phases compiled.
/// The scan reads both: a capture's `target_dir` names the phase and
/// invocation it ran under, and that graph's units carry the resolved
/// feature set the published row is labelled with (stow#611).
pub struct BuiltWorkspace {
    pub staged: consume::StagedBundles,
    local_programs: Vec<stow_types::records::LocalProcMacro>,
    workspace: BuildWorkspace,
    run_dir: TempDir,
    captures: Vec<CapturedRustcArtifact>,
    unit_graphs: Vec<PhaseUnitGraph>,
}

impl BuiltWorkspace {
    pub fn local_programs(&self) -> &[stow_types::records::LocalProcMacro] {
        &self.local_programs
    }
    pub const fn workspace(&self) -> &BuildWorkspace {
        &self.workspace
    }

    pub fn captures(&self) -> &[CapturedRustcArtifact] {
        &self.captures
    }

    /// The directory every phase's `CARGO_TARGET_DIR` sits under —
    /// [`PhaseUnitGraph::target_dir`] derives the per-phase dirs from it.
    pub fn run_dir(&self) -> &Path {
        self.run_dir.path()
    }

    /// The unit graph of every phase×invocation the build ran.
    pub fn unit_graphs(&self) -> &[PhaseUnitGraph] {
        &self.unit_graphs
    }
}

pub async fn create_workspace(
    task: &BuildTaskPayload,
) -> stow_types::error::Result<BuildWorkspace> {
    let (tempdir, workspace_root) = create_workspace_root().await?;
    let (manifest_path, bundled_lockfile) = create_wrapper_workspace(task, &workspace_root).await?;
    let workspace_root = workspace_root.join("wrapper");
    let capture_dir = workspace_root.join(".stow-rustc-capture");
    create_dir_all(&capture_dir).await?;

    tracing::info!(
        task_id = %task.task_id,
        crate_name = %task.crate_name,
        version = %task.version,
        target = %task.target,
        manifest_path = %manifest_path.display(),
        workspace_root = %workspace_root.display(),
        "created CI build workspace"
    );

    Ok(BuildWorkspace {
        _tempdir: tempdir,
        _mirror_lock: None,
        manifest_path,
        workspace_root,
        capture_dir,
        bundled_lockfile,
    })
}

/// A `BuildWorkspace` view of a directory the caller already owns —
/// the publisher's pristine resolution workspace (stow#588). Its
/// manifest is `create_resolution_workspace`'s return, its workspace
/// root the manifest's parent, and it has no capture dir or bundled
/// lockfile to check.
pub const fn resolution_build_workspace(
    manifest_path: PathBuf,
    workspace_root: PathBuf,
) -> BuildWorkspace {
    BuildWorkspace {
        _tempdir: None,
        _mirror_lock: None,
        manifest_path,
        workspace_root,
        capture_dir: PathBuf::new(),
        bundled_lockfile: None,
    }
}

impl BuildWorkspace {
    /// Set the capture directory — sandboxed-phase tests build the
    /// resolution workspace then run a phase, which needs a real one
    /// (the sandbox grants `capture_dir` and rejects an empty path).
    #[cfg(test)]
    pub fn with_capture_dir(mut self, capture_dir: PathBuf) -> Self {
        self.capture_dir = capture_dir;
        self
    }
}

/// Write the generated wrapper package that makes the task crate a
/// registry dependency: an empty lib target plus a manifest whose only
/// dependency is `name = "=version"` carrying the task's exact feature
/// selection. Cargo then compiles the task crate out of
/// `CARGO_HOME/registry/src/…/<name>-<version>` — under `--cap-lints allow`
/// and with the dependency-side `-C metadata` a real dependent computes,
/// which is the only identity a client lookup can ever key on.
///
/// Returns the wrapper manifest path and, under `preserve_lockfile`, the
/// crate's bundled `Cargo.lock` verbatim for the post-fetch fidelity check.
async fn write_wrapper_package(
    task: &BuildTaskPayload,
    wrapper_root: &Path,
    crate_checksum: &str,
    bundled_lockfile: Option<String>,
) -> stow_types::error::Result<(PathBuf, Option<String>)> {
    let manifest_path = wrapper_root.join("Cargo.toml");
    async_fs::create_dir_all(wrapper_root.join("src")).await?;
    async_fs::write(&manifest_path, wrapper_manifest(task)?).await?;
    async_fs::write(wrapper_root.join("src/lib.rs"), "").await?;
    if task.host_side {
        // Cargo only compiles `[build-dependencies]` when the package
        // has a build script to compile them for, so a host-side
        // wrapper needs one for the task crate's unit to exist.
        async_fs::write(wrapper_root.join("build.rs"), "fn main() {}\n").await?;
    }
    async_fs::write(
        wrapper_root.join("Cargo.lock"),
        wrapper_lockfile(task, crate_checksum, bundled_lockfile.as_deref())?,
    )
    .await?;
    Ok((
        manifest_path,
        bundled_lockfile.filter(|_| task.preserve_lockfile),
    ))
}

/// `.crate` download attempts: crates.io serves through a CDN where one
/// connection can die — an unroutable IPv6 path, a reset, a 5xx from an
/// edge node — while the next attempt succeeds immediately.
const DOWNLOAD_MAX_ATTEMPTS: u32 = 5;
const DOWNLOAD_RETRY_BASE_DELAY: Duration = Duration::from_secs(1);

/// Whether a failed download attempt is transient: transport and TLS
/// failures, timeouts, mid-body stream truncation, and 5xx responses all
/// clear on a fresh connection. A 4xx is the registry's permanent answer —
/// the crate or version does not exist — and request-construction errors
/// cannot heal either.
fn is_retryable_download_error(error: &zenwave::Error) -> bool {
    error.is_network_error()
        || error.is_timeout()
        || error.is_server_error()
        || matches!(error, zenwave::Error::BodyParse(_) | zenwave::Error::Io(_))
}

/// Cargo can need a sparse row to pin a yanked transitive dependency. Only
/// a complete response is evidence. A failed read discards the whole body.
async fn resolution_index_at(
    index_base: &str,
    name: &stow_types::identity::CrateName,
    timeout: Duration,
) -> stow_types::error::Result<String> {
    use stow_types::transient::{Backoff, is_transient_status, retry_after_hint};

    let url = stow_types::wrapper::index_url_at(index_base, name);
    let mut backoff = Backoff::new();
    loop {
        let read = async {
            let mut client = zenwave::client().follow_redirect();
            let response = client.get(&url)?.await?.error_for_status().await?;
            let bytes = response.into_body().into_bytes().await?;
            Ok(bytes)
        };
        let deadline = async {
            smol::Timer::after(timeout).await;
            Err(zenwave::Error::Timeout)
        };
        let error = match smol::future::or(read, deadline).await {
            Ok(bytes) => {
                return String::from_utf8(bytes.to_vec()).map_err(|error| {
                    stow_types::stow_error!("decode crates.io index {url}: {error}")
                });
            }
            Err(error) => error,
        };
        let wait = match error.response() {
            Some(response) if is_transient_status(response.status().as_u16()) => {
                backoff.next_wait(retry_after_hint(response.headers()))
            }
            None if is_retryable_download_error(&error) => backoff.next_wait(None),
            _ => None,
        };
        let Some(wait) = wait else {
            return Err(stow_types::stow_error!(
                "fetch crates.io index {url}: {error}"
            ));
        };
        tracing::warn!(url, %error, "sparse index request failed, retrying");
        smol::Timer::after(wait).await;
    }
}

/// The sparse index's `dl` root (`index.crates.io/config.json`): the CDN
/// cargo itself downloads from. The API's `/download` redirect lands on
/// the same file but is rate-limited per IP under the crawler policy.
const CRATE_DOWNLOAD_BASE: &str = "https://static.crates.io/crates";

/// The `.crate` tarball bytes for the task crate.
async fn download_crate_archive(task: &BuildTaskPayload) -> stow_types::error::Result<Vec<u8>> {
    let name = &task.crate_name;
    let version = &task.version;
    let url = format!("{CRATE_DOWNLOAD_BASE}/{name}/{name}-{version}.crate");
    retry_with_backoff(
        "crate download",
        DOWNLOAD_MAX_ATTEMPTS,
        DOWNLOAD_RETRY_BASE_DELAY,
        || async {
            let mut client = zenwave::client().follow_redirect();
            let response = client.get(&url)?.await?.error_for_status().await?;
            let body = response.into_body().into_bytes().await?;
            Ok(body.to_vec())
        },
        is_retryable_download_error,
    )
    .await
    .map_err(|error| {
        stow_types::stow_error!(
            "download crate {} {} from {url} after {DOWNLOAD_MAX_ATTEMPTS} attempts: {error}",
            task.crate_name,
            task.version
        )
    })
}

/// The seeded `Cargo.lock` for the generated wrapper package.
///
/// The wrapper root, the task crate (with the `.crate` tarball checksum, so
/// even a yanked task version resolves through the lock rather than the
/// index, exactly as a real dependent's `cargo update`-generated lockfile
/// allows) and every node of the task's dependency subgraph are
/// synthesized, with the edges the task names (`pinned_lockfile`). A
/// dependency's entry carries no checksum: the task does not carry one, and
/// cargo fills it in from the registry on fetch.
///
/// Under `preserve_lockfile` the wrapper root and the task crate are the
/// only synthesized entries, and the crate's bundled lockfile supplies every
/// other entry: the pins `cargo install --locked` would honor seed the
/// resolve verbatim (bundled dev-dependency entries survive in the file;
/// cargo prunes what the wrapper graph cannot reach when it rewrites the
/// lock, and the post-fetch check below proves nothing pinned moved).
fn wrapper_lockfile(
    task: &BuildTaskPayload,
    crate_checksum: &str,
    bundled_lockfile: Option<&str>,
) -> stow_types::error::Result<String> {
    let Some(text) = bundled_lockfile.filter(|_| task.preserve_lockfile) else {
        return pinned_lockfile(task, Some(crate_checksum));
    };
    let mut lock: toml::Table = toml::from_str(text).map_err(|error| {
        stow_types::stow_error!(
            "parse bundled Cargo.lock of {} {}: {error}",
            task.crate_name,
            task.version
        )
    })?;
    lock.entry("version".to_owned())
        .or_insert(toml::Value::Integer(4));

    let packages = lock
        .entry("package".to_owned())
        .or_insert_with(|| toml::Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| {
            stow_types::stow_error!(
                "bundled Cargo.lock of {} {} has a non-array [[package]] key",
                task.crate_name,
                task.version
            )
        })?;
    // The bundled lockfile lists the task crate as the source-less root
    // package; in the wrapper graph it is a registry dependency, so its
    // entry is rewritten with source and checksum below.
    packages.retain(|package| !(is_lock_package(package, task) && package.get("source").is_none()));
    packages.push(wrapper_lock_entry(task));
    packages.push(task_lock_entry(task, crate_checksum));
    toml::to_string(&lock)
        .map_err(|error| stow_types::stow_error!("serialize generated Cargo.lock: {error}"))
}

/// Whether a `[[package]]` lockfile entry names the task crate.
fn is_lock_package(package: &toml::Value, task: &BuildTaskPayload) -> bool {
    package.get("name").and_then(toml::Value::as_str) == Some(task.crate_name.as_str())
        && package
            .get("version")
            .and_then(toml::Value::as_str)
            .and_then(|version| semver::Version::parse(version).ok())
            .as_ref()
            == Some(task.version.as_semver())
}

/// The wrapper root's lockfile entry: name, version, and its single
/// dependency spelled `name version (source)` — the qualified form cargo
/// writes, unambiguous even when the lock holds several versions of the
/// dependency name.
fn wrapper_lock_entry(task: &BuildTaskPayload) -> toml::Value {
    let mut package = toml::Table::new();
    package.insert(
        "name".to_owned(),
        toml::Value::String(WRAPPER_PACKAGE_NAME.to_owned()),
    );
    package.insert(
        "version".to_owned(),
        toml::Value::String("0.0.0".to_owned()),
    );
    package.insert(
        "dependencies".to_owned(),
        toml::Value::Array(vec![toml::Value::String(format!(
            "{} {} ({REGISTRY_SOURCE})",
            task.crate_name, task.version
        ))]),
    );
    toml::Value::Table(package)
}

/// The task crate's lockfile entry as a registry package.
fn task_lock_entry(task: &BuildTaskPayload, crate_checksum: &str) -> toml::Value {
    let mut package = toml::Table::new();
    package.insert(
        "name".to_owned(),
        toml::Value::String(task.crate_name.as_str().to_owned()),
    );
    package.insert(
        "version".to_owned(),
        toml::Value::String(task.version.to_string()),
    );
    package.insert(
        "source".to_owned(),
        toml::Value::String(REGISTRY_SOURCE.to_owned()),
    );
    package.insert(
        "checksum".to_owned(),
        toml::Value::String(crate_checksum.to_owned()),
    );
    toml::Value::Table(package)
}

/// One `[[package]]` entry of a lockfile, for the preserve-fidelity diff.
#[derive(serde::Deserialize)]
struct LockfilePackage {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
}

#[derive(serde::Deserialize)]
struct Lockfile {
    package: Vec<LockfilePackage>,
}

/// After `cargo fetch`, the rewritten `Cargo.lock` must prove the bundled
/// lockfile was honored exactly: every package in it other than the
/// generated wrapper root must be a bundled package with identical name
/// and version, and every field the bundled entry pinned — `source`,
/// `checksum` — must still read the same. Fields the bundled entry left
/// open stay open: the task crate's own source-less root entry legitimately
/// gains its registry `source` and `checksum`. Anything beyond that — a
/// moved pin, an added package — means the bundled lockfile is inconsistent
/// with the crate's manifests, the same failure `cargo install --locked`
/// reports, and the build fails instead of silently resolving a different
/// graph.
fn verify_preserved_lockfile(
    bundled_lockfile: &str,
    resolved_lockfile: &str,
    task: &BuildTaskPayload,
) -> stow_types::error::Result<()> {
    let bundled = lockfile_packages(bundled_lockfile, task, "bundled")?;
    let resolved = lockfile_packages(resolved_lockfile, task, "resolved")?;
    let bundled_by_key = bundled
        .iter()
        .map(|package| ((package.name.as_str(), package.version.as_str()), package))
        .collect::<BTreeMap<_, _>>();
    for package in &resolved {
        if package.name == WRAPPER_PACKAGE_NAME {
            continue;
        }
        let key = (package.name.as_str(), package.version.as_str());
        let Some(bundled_package) = bundled_by_key.get(&key) else {
            return Err(stow_types::stow_error!(
                "resolved Cargo.lock contains {} {}, which the bundled lockfile of {} {} does not pin — the bundled lockfile is inconsistent with the crate's manifests",
                package.name,
                package.version,
                task.crate_name,
                task.version
            ));
        };
        for (field, bundled_value, resolved_value) in [
            ("source", &bundled_package.source, &package.source),
            ("checksum", &bundled_package.checksum, &package.checksum),
        ] {
            if bundled_value.is_some() && bundled_value != resolved_value {
                return Err(stow_types::stow_error!(
                    "resolved Cargo.lock moved {} {} {} from {:?} to {:?} — the bundled lockfile of {} {} is inconsistent with the crate's manifests",
                    package.name,
                    package.version,
                    field,
                    bundled_value,
                    resolved_value,
                    task.crate_name,
                    task.version
                ));
            }
        }
    }
    Ok(())
}

fn lockfile_packages(
    lockfile: &str,
    task: &BuildTaskPayload,
    which: &str,
) -> stow_types::error::Result<Vec<LockfilePackage>> {
    toml::from_str::<Lockfile>(lockfile)
        .map(|lockfile| lockfile.package)
        .map_err(|error| {
            stow_types::stow_error!(
                "parse {which} Cargo.lock of {} {}: {error}",
                task.crate_name,
                task.version
            )
        })
}

/// The consumption prefetch (stow#299): pull the signed index slices and
/// stage the verified bundles this task's dependency closure could be
/// served, so each sandboxed rustc unit compiles only what the cache
/// cannot vouch for. A bundle that never arrived is skipped and its unit
/// compiles. The store stays out of `output_dir`: that directory is the
/// publish job's hand-off, and staged bundles are not its contents.
///
/// The returned consumption owns the store for the lifetime of the build.
///
/// A task with dependencies was dispatched because every one of them is
/// published, so a slice, config or registry failure here is not a cold
/// cache. Building on would compile the whole dependency closure and fail
/// much later on the foreign-unit check, far from the cause (stow#817);
/// the build fails with the failure instead. A bundle the signed index
/// vouches for that does not verify fails it too: it says the published
/// artifact and the signature over it disagree, on the machine whose
/// output every user installs.
async fn stage_consumption_store(
    network: &consume::Prefetch,
    task: &BuildTaskPayload,
    unit_graphs: &[PhaseUnitGraph],
) -> stow_types::error::Result<consume::Consumption> {
    let scripts = consumption_scripts(unit_graphs)?;
    if task.dependency_subgraph.nodes.is_empty() && scripts.is_empty() {
        return Ok(consume::Consumption::default());
    }
    let provisional = provisional_build_from_env()?;
    let verified = probe_run_toolchain(task).await?;
    consume::prefetch(network, task, scripts, provisional, &verified.full_version)
        .await
        .map_err(|error| error.wrap_err("stage cache consumption"))
}

/// One projection of Cargo's phase graph shared by capture, dependency
/// verification and publication. Keep ownership with the units it describes.
#[derive(Clone)]
pub struct PhaseUnitGraph {
    metadata_replay: bool,
    phase: CargoSubcommand,
    invocation: CargoInvocation,
    /// The spelled `--target`, `None` for the native spelling.
    target: Option<String>,
    units: std::sync::Arc<[stow_types::unit_graph::TaskUnit]>,
    shared_host_library: bool,
}

impl PhaseUnitGraph {
    /// The `CARGO_TARGET_DIR` this phase ran under — the value a capture
    /// of one of its units records as `target_dir`, which is how the scan
    /// tells which phase and invocation a record belongs to.
    pub(crate) fn target_dir(&self, run_dir: &Path) -> PathBuf {
        phase_target_dir(run_dir, self.phase, self.invocation, self.metadata_replay)
    }

    // Cargo links host units during both check and build. A target library
    // with a reachable macro only emits check metadata once. The spelling
    // comes from the verified graph, not the submitted task.
    fn metadata_replay(
        &self,
        spelling: stow_types::public_cache::ExplicitSpelling,
    ) -> Option<Self> {
        (self.phase == CargoSubcommand::Check
            && spelling == stow_types::public_cache::ExplicitSpelling::KeysApart
            && !matches!(self.invocation, CargoInvocation::ExplicitCompileTime))
        .then(|| Self {
            metadata_replay: true,
            ..self.clone()
        })
    }

    /// Phase and invocation spelling, for diagnostics.
    pub(crate) fn label(&self) -> String {
        format!("{} {}", self.phase.as_str(), self.invocation.spelling())
    }

    /// The phase this graph answers for — the closure reads `check`/`build`
    /// graphs into the publishable set and ignores `test` ones.
    pub(crate) const fn phase(&self) -> CargoSubcommand {
        self.phase
    }

    /// The target spelling cargo was given (`None` native).
    pub(crate) fn target(&self) -> Option<&str> {
        self.target.as_deref()
    }

    pub(crate) const fn task_units(&self) -> &std::sync::Arc<[stow_types::unit_graph::TaskUnit]> {
        &self.units
    }

    fn project(
        task: &BuildTaskPayload,
        phase: CargoSubcommand,
        invocation: CargoInvocation,
        target: Option<String>,
        graph: &stow_cli::ExpandedDependencyGraph,
    ) -> stow_types::error::Result<Self> {
        let projected = graph
            .task_units_with_origins(target.as_deref(), runner_host_triple(task)?)
            .map_err(|error| {
                stow_types::stow_error!(
                    "task {} {} ({}): {} {} unit graph does not convert: {error}",
                    task.crate_name.as_str(),
                    task.version,
                    task.target,
                    phase.as_str(),
                    invocation.spelling(),
                )
            })?;
        let (units, origins): (Vec<_>, Vec<_>) = projected.into_iter().unzip();
        // A check-mode target and a linked host are separate. During a
        // native build the linked library may be Cargo's only copy.
        let shared_host_library = target.is_none()
            && phase != CargoSubcommand::Check
            && verify_native_sharing(task, &units, &origins)?;
        Ok(Self {
            metadata_replay: false,
            phase,
            invocation,
            target,
            units: units.into(),
            shared_host_library,
        })
    }

    pub(crate) fn host_library_env(
        &self,
        task: &BuildTaskPayload,
    ) -> stow_types::error::Result<Option<(&'static str, String)>> {
        self.invocation
            .host_library_env(task, self.phase, self.shared_host_library)
    }
}

/// The host triple of the runner family that builds `task`'s target —
/// the platform a unit cargo gives no `--target` compiles for.
///
/// # Errors
/// Returns an error when no runner family builds the task's target.
pub fn runner_host_triple(task: &BuildTaskPayload) -> stow_types::error::Result<&'static str> {
    Ok(stow_types::api::runner_family(task.target.as_str())
        .ok_or_else(|| {
            stow_types::stow_error!(
                "task {} {} targets {} — no runner family names its host triple",
                task.crate_name.as_str(),
                task.version,
                task.target
            )
        })?
        .host_triple())
}

/// The triple a unit compiled without `--target` is built for in this
/// build: the host rustc reports — or, in a mock-compile build, the
/// runner host the task is dispatched to, the triple its sandboxed
/// phases' rustc answers as.
///
/// # Errors
/// Returns an error when rustc cannot be asked, or the mock finds no
/// runner for the task's target.
#[cfg_attr(
    not(feature = "mock-compile"),
    expect(
        unused_variables,
        reason = "only the mock reads the task: a real build's host is rustc's"
    )
)]
pub async fn compile_host(task: &BuildTaskPayload) -> stow_types::error::Result<String> {
    #[cfg(feature = "mock-compile")]
    if crate::mock_compile::enabled() {
        return Ok(crate::mock_compile::runner_host(task.target.as_str())?.to_owned());
    }
    Ok(
        crate::capture::detect_rustc_toolchain(&OsString::from("rustc"))
            .await?
            .host_target,
    )
}

/// The units this build's workspace will compile, read from cargo's own
/// unit graphs — the consumable set (stow#589). Each graph is computed
/// with the same argv a phase runs (`cargo_phase_args`, minus the
/// subcommand, plus `--unit-graph`) under every invocation spelling the
/// task's phases use — native and `--target` for a host-side task, the
/// task spelling otherwise — because the spelling changes which units
/// cargo compiles, on which side, at which feature set.
///
/// Scheduler pins name only the task's direct dep edges, and a row's
/// recorded dep edges reach only lib `--extern`s — the graph covers the
/// whole resolved closure, build-script deps and transitives included,
/// at the identities cargo will actually compile them at.
pub async fn phase_unit_graphs(
    cargo_home: &Path,
    task: &BuildTaskPayload,
    workspace: &BuildWorkspace,
    cargo_subcommand: CargoSubcommand,
) -> stow_types::error::Result<Vec<PhaseUnitGraph>> {
    phase_unit_graphs_in(
        cargo_home,
        task,
        workspace,
        cargo_subcommand,
        std::env::vars_os().collect(),
    )
    .await
}

pub async fn phase_unit_graphs_in(
    cargo_home: &Path,
    task: &BuildTaskPayload,
    workspace: &BuildWorkspace,
    cargo_subcommand: CargoSubcommand,
    mut runner: Vec<(OsString, OsString)>,
) -> stow_types::error::Result<Vec<PhaseUnitGraph>> {
    // A mock-compile resolve plans under the runner host the sandboxed
    // phases' cargo sees, or the two would disagree on every cfg-gated
    // host dependency. The wrapper script lives as long as the resolves.
    #[cfg(feature = "mock-compile")]
    let mock_wrapper = if crate::mock_compile::enabled() {
        let dir = TempDir::new()
            .map_err(|error| stow_types::stow_error!("create mock host wrapper dir: {error}"))?;
        let wrapper =
            crate::mock_compile::unit_graph_wrapper(dir.path(), runner_host_triple(task)?).await?;
        Some((dir, wrapper))
    } else {
        None
    };
    // The query answers from the task's own cargo home, not the runner's.
    let rustflags = phase_rustflags(
        &stow_types::wrapper::task_rustflags(task),
        task.target.as_str(),
    );
    // Cargo gives environment overrides precedence over the task's manifest.
    // The sandbox never inherits the runner's profile or compiler selection.
    runner.retain(|(key, _)| {
        !env_name::starts_with_any(key, &["CARGO_PROFILE_", "CARGO_BUILD_"])
            && !env_name::eq_any(
                key,
                &[
                    "CARGO_INCREMENTAL",
                    "CARGO_TARGET_DIR",
                    "CARGO_ENCODED_RUSTFLAGS",
                    "RUSTC",
                    "RUSTC_WRAPPER",
                    "RUSTC_WORKSPACE_WRAPPER",
                    "RUSTC_BOOTSTRAP",
                ],
            )
            && !env_name::eq_any(key, &stow_types::node_profile::DeploymentTargets::NAMES)
    });
    let env = stow_cli::SessionEnv::new(runner, std::env::current_dir()?)
        .with_var("CARGO_HOME", cargo_home)
        .with_var("RUSTFLAGS", &rustflags);
    let env = task
        .profile
        .deployment()
        .iter()
        .fold(env, |env, (name, value)| env.with_var(name, value));

    let mut graphs = Vec::new();
    for &phase in cargo_phases(cargo_subcommand) {
        let mut invocations = std::collections::VecDeque::from(phase_invocations(task).to_vec());
        while let Some(invocation) = invocations.pop_front() {
            let passes_target = invocation_passes_target(task, invocation).await?;
            #[cfg_attr(not(feature = "mock-compile"), allow(unused_mut))]
            let mut phase_args =
                cargo_phase_args(workspace, task, phase, invocation, passes_target)?;
            #[cfg(feature = "mock-compile")]
            if let Some((_, wrapper)) = &mock_wrapper {
                phase_args.push("--config".to_owned());
                phase_args.push(format!(
                    "build.rustc-wrapper={}",
                    toml::Value::String(wrapper.to_string_lossy().into_owned())
                ));
            }
            let graph = stow_cli::resolve_exact_dependency_graph(
                workspace.manifest_path(),
                phase.as_str(),
                &phase_args[1..]
                    .iter()
                    .map(OsString::from)
                    .collect::<Vec<_>>(),
                passes_target.then(|| task.target.as_str()),
                workspace.workspace_root(),
                runner_host_triple(task)?,
                &task.rustc_version,
                &env,
            )
            .await?;
            let planned = PhaseUnitGraph::project(
                task,
                phase,
                invocation,
                passes_target.then(|| task.target.as_str().to_owned()),
                &graph,
            )?;
            // Library-key equivalence does not imply build-script-key
            // equivalence. Cargo's compile-time-only mode produces the
            // explicit script without recompiling the equivalent library.
            if phase == CargoSubcommand::Check
                && matches!(invocation, CargoInvocation::Task)
                && !passes_target
                && !task.host_side
                && planned.task_units().iter().any(|unit| {
                    unit.key.kind == stow_types::unit_graph::TaskUnitKind::BuildScript
                        && unit.name == task.crate_name.as_str()
                        && unit.version == task.version.to_string()
                })
            {
                invocations.push_back(CargoInvocation::ExplicitCompileTime);
            }
            graphs.push(planned);
        }
    }
    Ok(graphs)
}

/// The crates.io build scripts across every phase×invocation unit graph.
fn consumption_scripts(
    unit_graphs: &[PhaseUnitGraph],
) -> stow_types::error::Result<Vec<dep_scan::ConsumablePackage>> {
    let mut scripts = BTreeSet::new();
    for unit_graph in unit_graphs {
        for unit in unit_graph.task_units().iter() {
            if unit.is_crates_io
                && unit.key.kind == stow_types::unit_graph::TaskUnitKind::BuildScript
            {
                scripts.insert(dep_scan::ConsumablePackage {
                    crate_name: unit.name.clone(),
                    version: semver::Version::parse(&unit.version)?,
                    features: unit.features.iter().cloned().collect(),
                });
            }
        }
    }
    Ok(scripts.into_iter().collect())
}

/// Only a graph that actually mints the task can proceed to compilation.
/// A linked-output exclusion is handed to an independent publisher.
#[must_use]
pub enum Projection<T> {
    Build(T),
    Local(Vec<stow_types::artifact::RustCrateType>),
}

/// The compiled dependency-context gate (stow#588): every phase×invocation
/// unit graph must resolve the task's own node to the same `task_id` the
/// dispatch claims — the wrapper's pins reproduce the transitive feature
/// context, so the task node mints only when the compiled graph carries
/// the dispatched subgraph.
///
/// For a host-side task the explicit (`--target <host triple>`) spelling
/// defines identity: it is the resolve shape the resolver minted the
/// dispatch from. The native spelling compiles the same task unit
/// context — the pinned manifest makes cross-side feature unification
/// impossible (host pins live in `[build-dependencies]`, target pins in
/// `[dependencies]`, each at an exact set) — and dedup-shadow edges let
/// a shared unit serve both sides at one identity, so the task node id
/// must agree there too. A disagreement is cargo compiling the task
/// under a context nobody dispatched, and publishing its artifact under
/// `task_id` would mislabel the cache.
pub fn verify_dependency_context(
    task: &BuildTaskPayload,
    unit_graphs: &[PhaseUnitGraph],
) -> stow_types::error::Result<Projection<Vec<PhaseUnitGraph>>> {
    if unit_graphs.is_empty() {
        return Err(stow_types::stow_error!(
            "no unit graphs for {}",
            task.task_id
        ));
    }
    let mut replays = Vec::new();
    let mut excluded = None;
    let expected = task.verified_dependency_graph()?;
    for (phase_index, unit_graph) in unit_graphs.iter().enumerate() {
        let units = unit_graph.task_units();
        let actual = stow_types::unit_graph::resolved_task_graph(units, &task.rustc_version)
            .map_err(|error| {
                stow_types::stow_error!(
                    "task {} {} ({}): {} {} unit graph does not resolve: {error}",
                    task.crate_name.as_str(),
                    task.version,
                    task.target,
                    unit_graph.phase.as_str(),
                    unit_graph.invocation.spelling(),
                )
            })?;
        let identity = task.task_node_identity();
        let found = actual
            .nodes()
            .iter()
            .enumerate()
            .filter(|(_, node)| node.identity == identity)
            .collect::<Vec<_>>();
        if found.is_empty()
            && let Some(kinds) = stow_types::unit_graph::excluded_root_outputs(units, task)?
        {
            if phase_index != 0 && excluded.as_ref() != Some(&kinds) {
                return Err(stow_types::stow_error!(
                    "inconsistent output requirements for {}",
                    task.task_id
                ));
            }
            excluded = Some(kinds);
            continue;
        }
        if excluded.is_some() {
            return Err(stow_types::stow_error!(
                "inconsistent output eligibility for {}",
                task.task_id
            ));
        }
        if found.is_empty() {
            return Err(stow_types::stow_error!(
                "task {} {} ({}): {} {} unit graph has no node with the task identity \
                 (crate {} version {} features {:?} target {} rustc {} host_side {})",
                task.crate_name.as_str(),
                task.version,
                task.target,
                unit_graph.phase.as_str(),
                unit_graph.invocation.spelling(),
                task.crate_name.as_str(),
                task.version,
                task.features_json.features(),
                task.target,
                task.rustc_version,
                task.host_side,
            ));
        }
        if let Some((_, node)) = found
            .iter()
            .find(|(index, _)| actual.task_id(*index) == Some(task.task_id.as_str()))
        {
            replays.extend(unit_graph.metadata_replay(node.explicit_spelling));
            continue;
        }
        let difference = first_context_difference(&expected, &actual);
        return Err(stow_types::stow_error!(
            "task {} {} ({}): {} {} unit graph compiles a different dependency context — {difference}",
            task.crate_name.as_str(),
            task.version,
            task.target,
            unit_graph.phase.as_str(),
            unit_graph.invocation.spelling(),
        ));
    }
    if let Some(kinds) = excluded {
        require_linked_phases(task, unit_graphs)?;
        return Ok(Projection::Local(kinds));
    }
    Ok(Projection::Build(replays))
}

// A check-only invocation cannot attest to a missing linked output.
// Script-only checks and metadata replays are not library builds.
fn require_linked_phases(
    task: &BuildTaskPayload,
    graphs: &[PhaseUnitGraph],
) -> stow_types::error::Result<()> {
    for &invocation in phase_invocations(task) {
        for &phase in cargo_phases(CargoSubcommand::Build) {
            let count = graphs
                .iter()
                .filter(|g| g.invocation == invocation && g.phase == phase && !g.metadata_replay)
                .count();
            if count != 1 {
                return Err(stow_types::stow_error!(
                    "expected one {} {} graph for {}, got {count}",
                    phase.as_str(),
                    invocation.spelling(),
                    task.task_id
                ));
            }
        }
    }
    Ok(())
}

/// stow#723: cargo's own sharing verdict on every same-feature
/// host/target twin pair in a native-spelled unit graph — a pair
/// re-split out of one cargo unit shared, a pair emitted from two did
/// not — must equal the `self_twin_edges` predicate the resolver's ids
/// were minted on. A divergence fails the build naming the crate.
fn verify_native_sharing(
    task: &BuildTaskPayload,
    units: &[stow_types::unit_graph::TaskUnit],
    origins: &[u32],
) -> stow_types::error::Result<bool> {
    use stow_types::unit_graph::{TaskUnitKey, TaskUnitKind, TaskUnitSide};
    let mut shared_host_library = false;
    let version = task.version.to_string();
    let by_key: std::collections::BTreeMap<&TaskUnitKey, (&stow_types::unit_graph::TaskUnit, u32)> =
        units
            .iter()
            .zip(origins)
            .map(|(unit, origin)| (&unit.key, (unit, *origin)))
            .collect();
    let kept_apart: std::collections::BTreeSet<TaskUnitKey> =
        stow_types::unit_graph::self_twin_edges(units)
            .map_err(|error| stow_types::stow_error!("evaluate the sharing predicate: {error}"))?
            .into_iter()
            .map(|(host, _)| host.key.clone())
            .collect();
    for (unit, origin) in units.iter().zip(origins) {
        if unit.key.kind != TaskUnitKind::Lib
            || unit.key.side != TaskUnitSide::Host
            || !unit.is_crates_io
        {
            continue;
        }
        let target_key = TaskUnitKey {
            side: TaskUnitSide::Target,
            ..unit.key.clone()
        };
        let Some((twin, twin_origin)) = by_key.get(&target_key) else {
            continue;
        };
        if twin
            .features
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            != unit
                .features
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
        {
            continue;
        }
        let cargo_shared = origin == twin_origin;
        if cargo_shared
            && task.host_side
            && unit.name == task.crate_name.as_str()
            && unit.version == version
        {
            shared_host_library = true;
        }
        let predicate_shared =
            unit.profile.host_can_share_target(&twin.profile) && !kept_apart.contains(&unit.key);
        if cargo_shared != predicate_shared {
            return Err(stow_types::stow_error!(
                "cargo {} the `{}` {} host/target twin pair but the sharing predicate {} — a probe input the builder does not model disagreed",
                if cargo_shared { "shared" } else { "kept apart" },
                unit.name,
                unit.version,
                if predicate_shared {
                    "shared"
                } else {
                    "kept them apart"
                },
            ));
        }
    }
    Ok(shared_host_library)
}

/// The first node where the dispatched and compiled graphs disagree:
/// its expected and actual task ids plus the children ids on both
/// sides, so the mismatch names the crate that resolved differently.
fn first_context_difference(
    expected: &stow_types::task_graph::ResolvedTaskGraph,
    actual: &stow_types::task_graph::ResolvedTaskGraph,
) -> String {
    for (index, node) in expected.nodes().iter().enumerate() {
        let expected_children = node
            .dependencies
            .iter()
            .filter_map(|dep| expected.task_id(*dep))
            .collect::<std::collections::BTreeSet<_>>();
        let mut named = None;
        let mut diverged = None;
        for (other_index, other) in actual.nodes().iter().enumerate() {
            if other.identity != node.identity {
                continue;
            }
            let actual_children = other
                .dependencies
                .iter()
                .filter_map(|dep| actual.task_id(*dep))
                .collect::<std::collections::BTreeSet<_>>();
            if actual_children == expected_children {
                named = Some(other_index);
                break;
            }
            diverged.get_or_insert(other_index);
        }
        if named.is_some() {
            continue;
        }
        let expected_id = expected
            .task_id(index)
            .map_or_else(|| "<unresolved>".to_owned(), str::to_owned);
        let expected_kids = expected_children.into_iter().collect::<Vec<_>>().join(", ");
        return diverged.map_or_else(
            || {
                format!(
                    "node {} {} ({}): expected id `{}` children [{}]; the compiled graph has no such node",
                    node.identity.crate_name.as_str(),
                    node.identity.version,
                    node.identity.target,
                    expected_id,
                    expected_kids,
                )
            },
            |other_index| {
                let actual_children = actual.nodes()[other_index]
                    .dependencies
                    .iter()
                    .filter_map(|dep| actual.task_id(*dep))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "node {} {} ({}): expected id `{}` children [{}]; actual id `{}` children [{}]",
                    node.identity.crate_name.as_str(),
                    node.identity.version,
                    node.identity.target,
                    expected_id,
                    expected_kids,
                    actual.task_id(other_index).unwrap_or("<unresolved>"),
                    actual_children,
                )
            },
        );
    }
    "the dispatched subgraph's every node resolved identically; the task id still differs"
        .to_owned()
}

trait CompilationMode: Sync {
    fn workspace(
        &self,
        task: &BuildTaskPayload,
        cargo_home: &Path,
    ) -> impl std::future::Future<Output = stow_types::error::Result<BuildWorkspace>> + Send;
    fn consumption(
        &self,
        task: &BuildTaskPayload,
        graphs: &[PhaseUnitGraph],
    ) -> impl std::future::Future<Output = stow_types::error::Result<consume::Consumption>> + Send;
    fn wrapper<'a>(&self, setup: &'a PhaseSetup<'_>) -> Option<&'a Path>;
}

struct CachedCompilation<'a>(&'a consume::Prefetch);

impl CompilationMode for CachedCompilation<'_> {
    async fn workspace(
        &self,
        task: &BuildTaskPayload,
        cargo_home: &Path,
    ) -> stow_types::error::Result<BuildWorkspace> {
        let mirror_key = workspace_mirror::MirrorTaskKey {
            task_id: task.task_id.clone(),
            preserve_lockfile: task.preserve_lockfile,
        };
        let workspace = stabilize_workspace(
            create_workspace(task).await?,
            &mirror_key,
            workspace_mirror::stable_workspace_base(),
        )
        .await?;
        fetch_workspace_dependencies(cargo_home, task, &workspace).await?;
        Ok(workspace)
    }

    async fn consumption(
        &self,
        task: &BuildTaskPayload,
        graphs: &[PhaseUnitGraph],
    ) -> stow_types::error::Result<consume::Consumption> {
        stage_consumption_store(self.0, task, graphs).await
    }

    fn wrapper<'a>(&self, setup: &'a PhaseSetup<'_>) -> Option<&'a Path> {
        Some(&setup.wrappers.rustc_wrapper)
    }
}

struct CleanCompilation<'a> {
    lockfile: &'a str,
}

impl CompilationMode for CleanCompilation<'_> {
    async fn workspace(
        &self,
        task: &BuildTaskPayload,
        cargo_home: &Path,
    ) -> stow_types::error::Result<BuildWorkspace> {
        let workspace = create_workspace(task).await?;
        let lock_path = workspace.workspace_root().join("Cargo.lock");
        async_fs::write(&lock_path, self.lockfile).await?;
        let status = Command::new("cargo")
            .args(["fetch", "--locked", "--manifest-path"])
            .arg(workspace.manifest_path())
            .env("CARGO_HOME", cargo_home)
            .env("RUSTUP_TOOLCHAIN", run_toolchain(task))
            .status()
            .await?;
        if !status.success() {
            return Err(stow_types::stow_error!(
                "fetch frozen replay dependencies: {status}"
            ));
        }
        if async_fs::read_to_string(lock_path).await? != self.lockfile {
            return Err(stow_types::stow_error!(
                "replay changed the frozen lockfile"
            ));
        }
        Ok(workspace)
    }

    fn consumption(
        &self,
        _task: &BuildTaskPayload,
        _graphs: &[PhaseUnitGraph],
    ) -> impl std::future::Future<Output = stow_types::error::Result<consume::Consumption>> + Send
    {
        std::future::ready(Ok(consume::Consumption::default()))
    }

    fn wrapper<'a>(&self, _setup: &'a PhaseSetup<'_>) -> Option<&'a Path> {
        None
    }
}

#[derive(Debug)]
pub enum Stop {
    Source(Box<crate::failure::FailureCandidate>),
    Dependency(Box<crate::dependency::Witness>),
}

#[derive(Debug)]
enum PhaseStop {
    Evidence(Stop),
    RegistryLookup(stow_types::error::Error),
}

pub async fn build(
    network: &consume::Prefetch,
    task: &BuildTaskPayload,
) -> stow_types::error::Result<Result<Projection<BuiltWorkspace>, Stop>> {
    compile_task(task, &CachedCompilation(network)).await
}

pub async fn verify_source_failure(
    task: &BuildTaskPayload,
    candidate: crate::failure::FailureCandidate,
) -> stow_types::error::Result<stow_types::build_failure::VerifiedSourceFailure> {
    if candidate.observation.inputs.task != *task
        || candidate.observation.inputs.lock_sha256
            != hex::encode(sha2::Sha256::digest(candidate.lockfile.as_bytes()))
    {
        return Err(stow_types::stow_error!(
            "failure evidence does not match dispatched inputs"
        ));
    }
    let replay = compile_task(
        task,
        &CleanCompilation {
            lockfile: &candidate.lockfile,
        },
    )
    .await?;
    candidate
        .observation
        .verify_replay(match &replay {
            Err(Stop::Source(failure)) => Some(&failure.observation),
            _ => None,
        })
        .ok_or_else(|| {
            stow_types::stow_error!("cache-free replay did not reproduce the source failure")
        })
}

struct PhaseCaptures {
    records: Vec<CapturedRustcArtifact>,
    run_dir: TempDir,
}

async fn capture_phases(
    task: &BuildTaskPayload,
    mode: &impl CompilationMode,
    setup: &PhaseSetup<'_>,
    msvc: &MsvcToolchain,
    unit_graphs: &[PhaseUnitGraph],
) -> stow_types::error::Result<Result<PhaseCaptures, Stop>> {
    let attempt = || capture_attempt(task, mode, setup, msvc, unit_graphs);
    let result = match attempt().await? {
        Err(PhaseStop::RegistryLookup(error)) => {
            // Both modes retry the same verified graph once. The runner,
            // IPC channel and phase outputs have already been dropped.
            tracing::info!(%error, "checking the package lock for nested Cargo metadata");
            nested::prepare(task, setup.cargo_home, setup.workspace).await?;
            prepare_capture_dir(setup.workspace.capture_dir()).await?;
            attempt().await?
        }
        result => result,
    };
    match result {
        Ok(captured) => Ok(Ok(captured)),
        Err(PhaseStop::Evidence(stop)) => Ok(Err(stop)),
        Err(PhaseStop::RegistryLookup(error)) => Err(error),
    }
}

async fn capture_attempt(
    task: &BuildTaskPayload,
    mode: &impl CompilationMode,
    setup: &PhaseSetup<'_>,
    msvc: &MsvcToolchain,
    unit_graphs: &[PhaseUnitGraph],
) -> stow_types::error::Result<Result<PhaseCaptures, PhaseStop>> {
    // The phase targets must execute build scripts, which the workspace
    // forbids. Hold their separate directory until the final scan.
    let run_dir = sandbox_tempdir().await?;
    // Share one runner across all phases. Repeating the recursive Windows
    // ACL pass over the registry and toolchains took minutes (stow#431).
    let (sandbox, mut collector) = phase_sandbox(setup, run_dir.path(), msvc).await?;
    let ipc_endpoint = sandbox
        .ipc_endpoint()
        .ok_or_else(|| stow_types::stow_error!("IPC-configured sandbox exposed no endpoint"))?;
    let run = PhaseRun {
        setup,
        sandbox: &sandbox,
        ipc_endpoint,
        msvc,
    };
    let mut verification = Vec::new();
    for graph in unit_graphs {
        let target_dir = graph.target_dir(run_dir.path());
        if let Some(failure) = run_phase(
            &run,
            task,
            (graph.phase, graph.invocation),
            graph.host_library_env(task)?,
            &target_dir,
            &mut collector,
            mode,
        )
        .await?
        {
            if graph.metadata_replay {
                return Err(stow_types::stow_error!(
                    "metadata replay failed for {}",
                    task.task_id
                ));
            }
            return Ok(Err(failure));
        }
        if graph.metadata_replay {
            let original = phase_target_dir(run_dir.path(), graph.phase, graph.invocation, false);
            verification.push((original, target_dir));
        }
    }
    let captures = collector.into_records()?;
    for (original, repeat) in verification {
        dep_scan::require_metadata_repeat(task, &captures, &original, &repeat)?;
    }

    Ok(Ok(PhaseCaptures {
        records: captures,
        run_dir,
    }))
}

async fn compile_task(
    task: &BuildTaskPayload,
    mode: &impl CompilationMode,
) -> stow_types::error::Result<Result<Projection<BuiltWorkspace>, Stop>> {
    // Resolve and verify the run toolchain once per task — a name whose
    // rustc reports a different release than the pinned `rustc_version`
    // is refused here, before any phase runs cargo.
    let compiler = probe_run_toolchain(task).await?;
    let cargo_home = cargo_home()?;
    let workspace = mode.workspace(task, &cargo_home).await?;

    let cargo_subcommand = cargo_subcommand()?;
    // Cargo's own unit graphs are computed once for the whole build:
    // the dependency-context check must see exactly what every phase
    // and spelling will compile (stow#588), and consumption reads the
    // same answers — a graph that cannot be produced fails the build,
    // not just the cache path.
    let mut unit_graphs =
        phase_unit_graphs(&cargo_home, task, &workspace, cargo_subcommand).await?;
    let replays = match verify_dependency_context(task, &unit_graphs)? {
        Projection::Build(replays) => replays,
        Projection::Local(kinds) => return Ok(Ok(Projection::Local(kinds))),
    };
    let consume::Consumption {
        store_dir,
        local_programs,
        artifacts: staged,
    } = mode.consumption(task, &unit_graphs).await?;

    let rustflags = stow_types::wrapper::task_rustflags(task);

    let capture_wrapper = std::env::current_exe().map_err(|error| {
        stow_types::stow_error!("resolve current stow-build executable: {error}")
    })?;
    let runtime_wrapper = sibling_runtime_wrapper(&capture_wrapper)?;
    let wrappers = wrapper_shim::materialize_wrapper_shims(
        &wrapper_shim::tools_dir()?,
        &runtime_wrapper,
        &capture_wrapper,
    )?;

    #[cfg(windows)]
    let msvc = {
        let target = task.target.clone();
        smol::unblock(move || MsvcToolchain::resolve(target.as_str())).await?
    };
    #[cfg(not(windows))]
    let msvc = MsvcToolchain::resolve(task.target.as_str())?;
    let setup = PhaseSetup {
        workspace: &workspace,
        cargo_home: &cargo_home,
        wrappers: &wrappers,
        runtime_wrapper: &runtime_wrapper,
        capture_wrapper: &capture_wrapper,
        rustflags: &rustflags,
        target: task.target.as_str(),
        consume_store: store_dir.as_ref().map(|store| PhaseStore {
            dir: store.path(),
            artifacts: &staged,
            compiler: &compiler.full_version,
        }),
    };
    // Replays use the same staged dependencies and always run last.
    if mode.wrapper(&setup).is_some() {
        unit_graphs.extend(replays);
    }
    let captured = match capture_phases(task, mode, &setup, &msvc, &unit_graphs).await? {
        Ok(captured) => captured,
        Err(failure) => return Ok(Err(failure)),
    };

    tracing::info!(
        task_id = %task.task_id,
        crate_name = %task.crate_name,
        version = %task.version,
        target = %task.target,
        cargo_subcommand = cargo_subcommand.as_str(),
        "cargo phases finished"
    );

    Ok(Ok(Projection::Build(BuiltWorkspace {
        staged,
        local_programs,
        workspace,
        run_dir: captured.run_dir,
        captures: captured.records,
        unit_graphs,
    })))
}

/// The rustup *name* the phases run `cargo` under — a different fact
/// from `task.rustc_version`, which records the release the task's
/// identity pins, not a toolchain name. `RUSTUP_TOOLCHAIN` already
/// carries a name when the caller set one — the build workflow's
/// toolchain step exports it, and a test run inherits the name of the
/// toolchain executing the suite — and the pinned release is the name
/// production's no-export env still resolves (`rustup toolchain
/// install 1.99.0` answers to `1.99.0`). It never asks `rustup show`:
/// a runner's *default* toolchain is not the task's.
pub fn run_toolchain(task: &BuildTaskPayload) -> String {
    std::env::var("RUSTUP_TOOLCHAIN").unwrap_or_else(|_| task.rustc_version.as_str().to_owned())
}

/// Whether [`STOW_PROVISIONAL_BUILD_ENV`] marks this run as a pre-release
/// provisional build (stow#282). Unset, empty, `"0"`, or `"false"` is live;
/// `"1"` or `"true"` is provisional; any other value fails fast.
pub fn provisional_build_from_env() -> stow_types::error::Result<bool> {
    match std::env::var(STOW_PROVISIONAL_BUILD_ENV) {
        Ok(raw) => parse_provisional_flag(&raw),
        Err(std::env::VarError::NotPresent) => Ok(false),
        Err(std::env::VarError::NotUnicode(_)) => Err(stow_types::stow_error!(
            "{STOW_PROVISIONAL_BUILD_ENV} is not valid UTF-8"
        )),
    }
}

fn parse_provisional_flag(raw: &str) -> stow_types::error::Result<bool> {
    match raw.trim() {
        "" | "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        other => Err(stow_types::stow_error!(
            "{STOW_PROVISIONAL_BUILD_ENV} must be 0, 1, false, or true, got `{other}`"
        )),
    }
}

/// Optional pinned full `rustc --version` string from
/// [`STOW_EXPECTED_RUSTC_FULL_VERSION_ENV`] (stow#282).
pub fn expected_rustc_full_version_from_env() -> stow_types::error::Result<Option<String>> {
    match std::env::var(STOW_EXPECTED_RUSTC_FULL_VERSION_ENV) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            stow_types::identity::parse_rustc_full_version(trimmed).map_err(|error| {
                stow_types::stow_error!("{STOW_EXPECTED_RUSTC_FULL_VERSION_ENV}: {error}")
            })?;
            Ok(Some(trimmed.to_owned()))
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(stow_types::stow_error!(
            "{STOW_EXPECTED_RUSTC_FULL_VERSION_ENV} is not valid UTF-8"
        )),
    }
}

/// Result of probing the task's rustc toolchain via `rustc -vV`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToolchain {
    /// The `RUSTUP_TOOLCHAIN` name verified.
    pub toolchain: String,
    /// Exact first line of `rustc -vV` / `rustc --version` (e.g.
    /// `"rustc 1.99.0 (a1b2c3d4e 2026-08-17)"`).
    pub full_version: String,
}

/// `run_toolchain`'s name, verified once per task against the release
/// its `rustc` actually reports — the same check `Resolver::setup`
/// makes. The ambient name is still just a name: a misconfigured
/// workflow step (or a runner whose `stable` moved past the dispatch's
/// pin) would otherwise compile the whole task under the wrong release
/// and only surface at `validate`, which rejects the scanned artifacts
/// after the build already burned. This refuses before any cargo
/// invocation, naming the toolchain, its reported release, and the
/// task's `rustc_version`. `RUSTUP_AUTO_INSTALL=0` keeps a missing name
/// a refusal instead of a network install.
pub async fn verified_run_toolchain(task: &BuildTaskPayload) -> stow_types::error::Result<String> {
    probe_run_toolchain(task)
        .await
        .map(|verified| verified.toolchain)
}

/// Probe `rustc -vV` for `task`, verifying both the numeric `release:` line
/// against `task.rustc_version` and (when set) the full `rustc --version`
/// header against [`STOW_EXPECTED_RUSTC_FULL_VERSION_ENV`] (stow#282).
pub async fn probe_run_toolchain(
    task: &BuildTaskPayload,
) -> stow_types::error::Result<VerifiedToolchain> {
    let toolchain = run_toolchain(task);
    let output = Command::new("rustc")
        .arg("-vV")
        .env("RUSTUP_TOOLCHAIN", &toolchain)
        .env("RUSTUP_AUTO_INSTALL", "0")
        .output()
        .await
        .map_err(|error| stow_types::stow_error!("probe run toolchain {toolchain}: {error}"))?;
    if !output.status.success() {
        return Err(stow_types::stow_error!(
            "run toolchain {toolchain}: rustc -vV failed with {}",
            output.status
        ));
    }
    let verbose = String::from_utf8_lossy(&output.stdout);
    let expected_full = expected_rustc_full_version_from_env()?;
    verify_rustc_vv(
        &toolchain,
        &verbose,
        task.rustc_version.as_str(),
        expected_full.as_deref(),
    )
}

fn verify_rustc_vv(
    toolchain: &str,
    verbose: &str,
    expected_release: &str,
    expected_full_version: Option<&str>,
) -> stow_types::error::Result<VerifiedToolchain> {
    let full_version = verbose
        .lines()
        .next()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .ok_or_else(|| {
            stow_types::stow_error!("run toolchain {toolchain}: empty rustc -vV output")
        })?;
    let release = verbose
        .lines()
        .find_map(|line| line.strip_prefix("release: "))
        .unwrap_or("<unparsable rustc -vV output>");
    if release != expected_release {
        return Err(stow_types::stow_error!(
            "run toolchain {toolchain} reports rustc {release}, \
             not the task's pinned {expected_release}"
        ));
    }
    if let Some(expected_full) = expected_full_version
        && full_version != expected_full
    {
        return Err(stow_types::stow_error!(
            "run toolchain {toolchain} reports `{full_version}`, \
             not the pinned `{expected_full}`"
        ));
    }
    Ok(VerifiedToolchain {
        toolchain: toolchain.to_owned(),
        full_version: full_version.to_owned(),
    })
}

/// Phase 0 runs on the host: `cargo fetch` resolves the dependency graph
/// and populates the registry cache, so the sandboxed phases can run
/// `--frozen` — no lockfile writes, no index access — with outbound
/// network access denied in the kernel so an impure build script fails
/// instead of publishing (stow#999). Feature flags don't exist on
/// `fetch`: it downloads the full dependency closure for every feature
/// and every target.
pub async fn fetch_workspace_dependencies(
    cargo_home: &Path,
    task: &BuildTaskPayload,
    workspace: &BuildWorkspace,
) -> stow_types::error::Result<()> {
    let mut fetch = Command::new("cargo");
    fetch
        .arg("fetch")
        .arg("--manifest-path")
        .arg(workspace.manifest_path())
        .env("CARGO_HOME", path_arg(cargo_home)?);
    // Fetch never takes `--locked`: the generated wrapper's seeded lockfile
    // is not one cargo can be held to — it must still prune bundled entries
    // the wrapper graph cannot reach and fill in the dep edges. Under
    // `preserve_lockfile` the lock's fidelity is proven by the diff check
    // below instead of by the flag.
    fetch
        .env("RUSTUP_TOOLCHAIN", run_toolchain(task))
        .args(["--color", "never"]);
    loop {
        let output = fetch
            .output()
            .await
            .map_err(|error| stow_types::stow_error!("run cargo fetch: {error}"))?;
        if output.status.success() {
            break;
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let path = workspace.workspace_root().join("Cargo.lock");
        if let Some(updated) = stow_types::wrapper::extend_resolution_lock(
            task,
            &stderr,
            &async_fs::read_to_string(&path).await?,
            async |name| {
                use stow_types::wrapper::{INDEX_BASE, INDEX_TIMEOUT};
                resolution_index_at(INDEX_BASE, name, INDEX_TIMEOUT).await
            },
        )
        .await?
        {
            async_fs::write(path, updated).await?;
            continue;
        }
        return Err(stow_types::stow_error!(
            "cargo fetch failed for {} {} on {} with status {}: {}",
            task.crate_name,
            task.version,
            task.target,
            output.status,
            stderr.trim()
        ));
    }
    if let Some(bundled_lockfile) = workspace.bundled_lockfile() {
        let resolved_lockfile =
            async_fs::read_to_string(workspace.workspace_root().join("Cargo.lock"))
                .await
                .map_err(|error| {
                    stow_types::stow_error!(
                        "read resolved Cargo.lock under {}: {error}",
                        workspace.workspace_root().display()
                    )
                })?;
        verify_preserved_lockfile(bundled_lockfile, &resolved_lockfile, task)?;
    }
    Ok(())
}

/// The read-only directory and its authenticated contents travel together.
pub struct PhaseStore<'a> {
    dir: &'a Path,
    artifacts: &'a consume::StagedBundles,
    compiler: &'a str,
}

/// The per-run state every sandboxed phase shares.
pub struct PhaseSetup<'a> {
    pub workspace: &'a BuildWorkspace,
    /// The cargo home the sandboxed phases see: its caches are granted
    /// read-only and it is exported to them as `CARGO_HOME`. Callers pass
    /// [`cargo_home`]'s answer; a test passes the home its fixture built.
    pub cargo_home: &'a Path,
    pub wrappers: &'a wrapper_shim::WrapperShimPaths,
    pub runtime_wrapper: &'a Path,
    pub capture_wrapper: &'a Path,
    pub rustflags: &'a str,
    /// The task's target triple: which cross toolchain's variables and
    /// install trees the sandbox is given.
    pub target: &'a str,
    /// The prefetch-staged verified bundle store, when consumption staged
    /// anything: granted read-only to every phase.
    pub consume_store: Option<PhaseStore<'a>>,
}

impl PhaseSetup<'_> {
    async fn dependency_stop(
        &self,
        conflicts: Vec<crate::dependency::Capture>,
        status: Option<i32>,
        inputs: stow_types::build_failure::CompilationInputs,
        invocation: stow_types::public_cache::UnitInvocation,
    ) -> stow_types::error::Result<Stop> {
        // Cargo reports a compilation failure with exit status 101.
        if status != Some(101) {
            return Err(stow_types::stow_error!(
                "dependency conflict without a failed Cargo compilation"
            ));
        }
        let store = self
            .consume_store
            .as_ref()
            .ok_or_else(|| stow_types::stow_error!("conflict outside a cached build"))?;
        let witness = crate::dependency::Witness::bind(
            conflicts,
            inputs,
            store.compiler,
            invocation,
            store.artifacts,
            self.workspace.capture_dir(),
        )
        .await?;
        Ok(Stop::Dependency(Box::new(witness)))
    }
}

/// The shared resources one sandboxed phase run draws on — the phase
/// inputs plus the build's one sandbox (phases share it because creating
/// one pays the grant-ACL walk over every granted tree, stow#431).
pub struct PhaseRun<'a> {
    pub setup: &'a PhaseSetup<'a>,
    pub sandbox: &'a Sandbox<heel::DenyAll>,
    /// heel's IPC socket, exported to sandboxed processes so shimmed
    /// commands reach the host.
    pub ipc_endpoint: &'a Path,
    pub msvc: &'a MsvcToolchain,
}

struct PhaseFiles<'a> {
    root: &'a Path,
    lockfile: String,
    manifest: Vec<u8>,
}

impl<'a> PhaseFiles<'a> {
    async fn read(workspace: &'a BuildWorkspace) -> std::io::Result<Self> {
        let root = workspace.workspace_root();
        let (lockfile, manifest) = tokio::try_join!(
            async_fs::read_to_string(root.join("Cargo.lock")),
            async_fs::read(workspace.manifest_path()),
        )?;
        Ok(Self {
            root,
            lockfile,
            manifest,
        })
    }

    fn inputs(
        &self,
        task: &BuildTaskPayload,
        args: &[String],
        rustflags: &str,
    ) -> stow_types::build_failure::CompilationInputs {
        let root = self.root.to_string_lossy();
        stow_types::build_failure::CompilationInputs {
            rustflags: rustflags.to_owned(),
            task: task.clone(),
            lock_sha256: hex::encode(sha2::Sha256::digest(self.lockfile.as_bytes())),
            manifest_sha256: hex::encode(sha2::Sha256::digest(&self.manifest)),
            cargo_args: args
                .iter()
                .map(|arg| arg.replace(root.as_ref(), "<workspace>"))
                .collect(),
        }
    }
}

/// Run one cargo phase inside the build's sandbox, then absorb the capture
/// records it delivered. A duplicate identity is fatal, and so is cargo
/// exiting non-zero — the build compiles one crate, and a phase that
/// cannot finish means the task failed.
#[cfg(test)]
pub async fn run_sandboxed_phase(
    run: &PhaseRun<'_>,
    task: &BuildTaskPayload,
    phase: CargoSubcommand,
    invocation: CargoInvocation,
    target_dir: &Path,
    collector: &mut CaptureCollector,
) -> stow_types::error::Result<Option<Stop>> {
    match run_phase(
        run,
        task,
        (phase, invocation),
        None,
        target_dir,
        collector,
        &CachedCompilation(&consume::Prefetch::default()),
    )
    .await?
    {
        Some(PhaseStop::Evidence(stop)) => Ok(Some(stop)),
        Some(PhaseStop::RegistryLookup(error)) => Err(error),
        None => Ok(None),
    }
}

fn compilation_args(
    workspace: &BuildWorkspace,
    task: &BuildTaskPayload,
    phase: CargoSubcommand,
    invocation: CargoInvocation,
    passes_target: bool,
) -> stow_types::error::Result<Vec<String>> {
    let mut args = cargo_phase_args(workspace, task, phase, invocation, passes_target)?;
    args.push("--message-format=json".to_owned());
    Ok(args)
}

/// A matching pair of captures must also describe a phase planned in
/// the publisher's pristine workspace. Never execute Cargo with claimed args.
pub async fn verify_phase_inputs(
    task: &BuildTaskPayload,
    workspace: &BuildWorkspace,
    graphs: &[PhaseUnitGraph],
    inputs: &stow_types::build_failure::CompilationInputs,
    invocation: stow_types::public_cache::UnitInvocation,
) -> stow_types::error::Result<()> {
    let files = PhaseFiles::read(workspace).await?;
    let flags = phase_rustflags(
        &stow_types::wrapper::task_rustflags(task),
        task.target.as_str(),
    );
    for graph in graphs {
        let explicit = graph.target.is_some();
        if graph.phase == CargoSubcommand::Test
            || explicit != (invocation == stow_types::public_cache::UnitInvocation::Target)
        {
            continue;
        }
        let args = compilation_args(workspace, task, graph.phase, graph.invocation, explicit)?;
        if &files.inputs(task, &args, &flags) == inputs {
            return Ok(());
        }
    }
    Err(stow_types::stow_error!(
        "dependency evidence disagrees with the resolved Cargo phase"
    ))
}

async fn run_phase(
    run: &PhaseRun<'_>,
    task: &BuildTaskPayload,
    (phase, invocation): (CargoSubcommand, CargoInvocation),
    host_library: Option<(&str, String)>,
    target_dir: &Path,
    collector: &mut CaptureCollector,
    mode: &impl CompilationMode,
) -> stow_types::error::Result<Option<PhaseStop>> {
    let setup = run.setup;
    create_dir_all(target_dir).await?;
    let passes_target = invocation_passes_target(task, invocation).await?;
    let args = compilation_args(setup.workspace, task, phase, invocation, passes_target)?;
    let files = PhaseFiles::read(setup.workspace).await?;
    let rustflags = phase_rustflags(setup.rustflags, task.target.as_str());
    let inputs = files.inputs(task, &args, &rustflags);

    // Cargo exposes its flags to build scripts as CARGO_ENCODED_RUSTFLAGS.
    // A script can emit them verbatim in rustc-env (av-scenechange does).
    // Keep per-run paths in the capture wrapper, outside Cargo's flags.
    let mut command = run
        .sandbox
        .command("cargo")
        .args(args)
        .envs(invocation.environment())
        .envs(host_library)
        .envs(task.profile.deployment().iter())
        .env("LANG", phase.probe_locale())
        .env("RUSTUP_TOOLCHAIN", run_toolchain(task))
        .env("RUSTFLAGS", rustflags)
        .env(
            "RUSTC_WRAPPER",
            mode.wrapper(setup)
                .map(path_arg)
                .transpose()?
                .unwrap_or_default(),
        )
        .env("RUSTC_WORKSPACE_WRAPPER", "")
        .env("CARGO_TARGET_DIR", path_arg(target_dir)?)
        .env("CARGO_BUILD_BUILD_DIR", path_arg(target_dir)?)
        .env(
            STOW_BUILD_CAPTURE_DIR_ENV,
            path_arg(setup.workspace.capture_dir())?,
        )
        .env(STOW_BUILD_CAPTURE_IPC_ENV, path_arg(run.ipc_endpoint)?)
        .env("CARGO_HOME", path_arg(run.setup.cargo_home)?)
        .env("RUSTUP_HOME", path_arg(&rustup_home()?)?)
        .current_dir(setup.workspace.workspace_root());
    if let Some(store) = &setup.consume_store {
        command = command.env(STOW_BUILD_CONSUME_STORE_ENV, path_arg(store.dir)?);
    }
    // PATH included: the MSVC bin directories come first in it, which is
    // what puts the real linker ahead of whatever else on the runner is
    // called `link`.
    for (key, value) in &run.msvc.env {
        command = command.env(os_str_arg(key)?, os_str_arg(value)?);
    }
    // The sandbox starts with no environment: a mock-compile run's switch
    // reaches the capture wrapper only through this grant.
    #[cfg(feature = "mock-compile")]
    if crate::mock_compile::enabled() {
        command = command
            .env(crate::mock_compile::STOW_BUILD_MOCK_COMPILE_ENV, "1")
            .env(
                crate::mock_compile::STOW_BUILD_MOCK_HOST_ENV,
                runner_host_triple(task)?,
            );
    }
    let output = command.output().await.map_err(|error| {
        stow_types::stow_error!("run sandboxed cargo {}: {error}", phase.as_str())
    })?;
    tracing::info!(stdout = %String::from_utf8_lossy(&output.stdout), stderr = %String::from_utf8_lossy(&output.stderr), "cargo phase output");

    // Absorb the records this phase delivered before looking at cargo's
    // exit status: a duplicate identity is fatal either way. The drain
    // stamps each record with the invocation spelling this run executed —
    // the payload the sandbox reports is untrusted, so the shape the unit
    // registers under comes from the invocation the builder ran.
    let unit_invocation = if passes_target {
        stow_types::public_cache::UnitInvocation::Target
    } else {
        stow_types::public_cache::UnitInvocation::Native
    };
    collector.drain(phase.as_str(), unit_invocation)?;

    let conflicts = collector.take_conflicts();
    if !conflicts.is_empty() {
        return setup
            .dependency_stop(conflicts, output.status.code(), inputs, unit_invocation)
            .await
            .map(PhaseStop::Evidence)
            .map(Some);
    }

    if !output.status.success() {
        return phase_failure(
            task,
            phase,
            inputs,
            files.lockfile,
            &output,
            setup.cargo_home,
        )
        .map(Some);
    }

    tracing::info!(
        task_id = %task.task_id,
        crate_name = %task.crate_name,
        version = %task.version,
        target = %task.target,
        cargo_target_dir = %target_dir.display(),
        cargo_subcommand = phase.as_str(),
        "cargo phase completed"
    );
    Ok(None)
}

fn phase_failure(
    task: &BuildTaskPayload,
    phase: CargoSubcommand,
    inputs: stow_types::build_failure::CompilationInputs,
    lockfile: String,
    output: &std::process::Output,
    cargo_home: &Path,
) -> stow_types::error::Result<PhaseStop> {
    let status = output.status.code();
    if let Some(diagnostics) =
        crate::failure::replay_diagnostics(status, &output.stdout, &output.stderr, cargo_home)?
    {
        return Ok(PhaseStop::Evidence(Stop::Source(Box::new(
            crate::failure::FailureCandidate {
                observation: stow_types::build_failure::CompilationFailure {
                    inputs,
                    diagnostics,
                },
                lockfile,
            },
        ))));
    }
    let error = stow_types::stow_error!(
        "cargo {} failed for {} {} on {} with status {}",
        phase.as_str(),
        task.crate_name,
        task.version,
        task.target,
        output.status
    );
    if status == Some(101) && crate::failure::missing_script_metadata(&output.stderr, task) {
        return Ok(PhaseStop::RegistryLookup(error));
    }
    Err(error)
}

/// How one phase's `cargo` invocation is spelled: whether `--target`
/// reaches the command line. The cargo invocation decides every unit's
/// flag set, so it is part of what the build produces, not an
/// implementation detail: a plain (no `--target`) invocation and a
/// `--target` one compile the same host crate at different unit shapes
/// (`-C debuginfo` applied or not), and consumers on each invocation
/// key on their own.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CargoInvocation {
    /// Decide from the task's target triple — `--target` only for a
    /// cross build, the spelling a non-host-side task always uses.
    Task,
    /// A plain invocation — never passes `--target`. Produces the host
    /// units a native consumer's build computes (the build-override
    /// profile: no `-C debuginfo`).
    Native,
    /// `--target <task.target>` spelled out — produces the host units a
    /// `--target` consumer's build computes (cargo applies
    /// `-C debuginfo` to the host half whenever `--target` is present,
    /// even to the host triple itself).
    Explicit,
    /// Explicit-target build scripts and their compile-time dependencies,
    /// without rebuilding target libraries whose keys equal the native ones.
    ExplicitCompileTime,
}

impl CargoInvocation {
    fn host_library_env(
        self,
        task: &BuildTaskPayload,
        phase: CargoSubcommand,
        shared: bool,
    ) -> stow_types::error::Result<Option<(&'static str, String)>> {
        // A native check only links the host. A native build with distinct
        // units must still consume the pinned target library.
        let owned = matches!(self, Self::Explicit)
            || matches!(self, Self::Native) && (phase == CargoSubcommand::Check || shared);
        if !task.host_side || !owned {
            return Ok(None);
        }
        Ok(Some((
            crate::capture::STOW_BUILD_OWN_HOST_LIBRARY_ENV,
            serde_json::to_string(&(&task.crate_name, &task.version))?,
        )))
    }

    /// Cargo-only unstable options never change rustc's stable-channel probes.
    fn environment(self) -> impl Iterator<Item = (&'static str, &'static str)> {
        [
            (STOW_BUILD_WRAPPER_CRATE_NAME_ENV, WRAPPER_PACKAGE_NAME),
            (
                STOW_BUILD_TARGET_DIR_REMAP_ENV,
                stow_types::rustc::STOW_VIRTUAL_TARGET,
            ),
        ]
        .into_iter()
        .chain(
            matches!(self, Self::ExplicitCompileTime)
                .then_some((stow_cli::CARGO_CHANNEL_OVERRIDE, "nightly")),
        )
    }

    /// The argv spelling, for error messages.
    const fn spelling(self) -> &'static str {
        match self {
            Self::Task => "task-spelled",
            Self::Native => "native",
            Self::Explicit => "explicit --target",
            Self::ExplicitCompileTime => "explicit --target compile-time dependencies",
        }
    }
}

/// The invocations a task's phases each run under. A host-side task
/// compiles its crate as a host unit, and consumers reach that unit
/// from both invocation spellings — a native build and any `--target`
/// build compute different compile keys for it — so the task runs each
/// phase under both and publishes both artifacts (stow#349). A
/// `KeysApart` target-side task at the runner's host triple does the
/// same: a proc-macro in its `--extern` closure keys the unit
/// differently per spelling, so it publishes the target-side shapes of
/// both (stow#736).
fn phase_invocations(task: &BuildTaskPayload) -> &'static [CargoInvocation] {
    if let Some(settings) = task.profile.effective() {
        return match settings.invocation() {
            stow_types::public_cache::UnitInvocation::Native => &[CargoInvocation::Native],
            stow_types::public_cache::UnitInvocation::Target => &[CargoInvocation::Explicit],
        };
    }
    let runs_both_spellings = task.host_side
        || (task.explicit_spelling == stow_types::public_cache::ExplicitSpelling::KeysApart
            && stow_types::api::runner_family(task.target.as_str())
                .is_some_and(|family| family.host_triple() == task.target.as_str()));
    if runs_both_spellings {
        &[CargoInvocation::Native, CargoInvocation::Explicit]
    } else {
        &[CargoInvocation::Task]
    }
}

/// The `cargo` argv for one sandboxed phase.
fn cargo_phase_args(
    workspace: &BuildWorkspace,
    task: &BuildTaskPayload,
    phase: CargoSubcommand,
    invocation: CargoInvocation,
    passes_target: bool,
) -> stow_types::error::Result<Vec<String>> {
    let mut args = vec![
        phase.as_str().to_owned(),
        // The host already fetched: no network, no lockfile changes.
        "--frozen".to_owned(),
        "--manifest-path".to_owned(),
        path_arg(workspace.manifest_path())?,
    ];
    if matches!(invocation, CargoInvocation::ExplicitCompileTime) {
        args.extend(["--compile-time-deps", "-Z", "unstable-options"].map(str::to_owned));
    }
    if phase == CargoSubcommand::Test {
        args.push("--no-run".to_owned());
    }
    // The node's named profile decides the cargo profile every unit builds
    // under; the host side keeps that profile's own build-override.
    args.extend(task.profile.cargo_args().iter().map(|&arg| arg.to_owned()));
    // Task feature flags never reach the cargo command line: the wrapper
    // package's dependency declaration already encodes the selection, and
    // the generated package declares no features of its own for them to
    // mean.
    //
    // Only cross-compiles pass `--target`. Passing it for a host build
    // splits cargo's unit graph into host and target halves and changes
    // the flags it gives the host half — build scripts, proc macros and
    // everything they depend on gain `-C debuginfo`, which the lookup
    // side normalizes differently. Users run plain `cargo build`, so a
    // host build here has to be a plain `cargo build` too or the entire
    // proc-macro graph is keyed differently from theirs, and every crate
    // deriving through it misses. A host-side task does both spellings —
    // it produces the host units of both invocation shapes, so its
    // `Explicit` run passes `--target` even though its target is the
    // host triple.
    if passes_target {
        args.push("--target".to_owned());
        args.push(task.target.as_str().to_owned());
    }
    Ok(args)
}

/// Whether this phase's cargo command line carries `--target` — the
/// spelling that splits cargo's unit graph at the host/target boundary.
/// Cross-spelled invocations mirror a cross-compiling consumer; native
/// ones mirror a plain `cargo build`.
async fn invocation_passes_target(
    task: &BuildTaskPayload,
    invocation: CargoInvocation,
) -> stow_types::error::Result<bool> {
    Ok(match invocation {
        CargoInvocation::Task => !target_is_host(task.target.as_str()).await?,
        CargoInvocation::Native => false,
        CargoInvocation::Explicit | CargoInvocation::ExplicitCompileTime => true,
    })
}

/// Build the `heel` sandbox every cargo phase of one build runs in.
///
/// The child starts with no environment and no home directory; every path it
/// can touch is an explicit grant below, and outbound network access is
/// denied in the kernel (`heel::DenyAll`, stow#999) so a build script that
/// reaches the network fails rather than publishing an impure artifact. The
/// grants are what stop a build script from reaching the runner's
/// credentials, the cargo registry sources, or this process's environment.
/// `run_dir` is the parent of every phase's `CARGO_TARGET_DIR`: granting it
/// once covers them all, since a directory grant reaches children created
/// after the sandbox exists.
pub async fn phase_sandbox(
    setup: &PhaseSetup<'_>,
    run_dir: &Path,
    msvc: &MsvcToolchain,
) -> stow_types::error::Result<(Sandbox<heel::DenyAll>, CaptureCollector)> {
    let (collector, capture_command) = CaptureCollector::channel();
    let PhaseSetup {
        workspace,
        wrappers,
        runtime_wrapper,
        capture_wrapper,
        target,
        consume_store,
        ..
    } = setup;
    let mut builder = SandboxConfigBuilder::default()
        .process_isolation(heel::ProcessIsolation::Subreaper)
        .broker_sync_wake_up(false)
        .network(heel::DenyAll)
        .filesystem_strict(true)
        // The IPC router is what the sandboxed rustc wrapper streams capture
        // records through. The wrapper links `heel::IpcClient` and connects
        // itself, so the router is served directly: no shims, no `heel`
        // binary.
        .direct_ipc(heel::IpcRouter::new().register(capture_command))
        // `cargo`/`rustc` resolve through the host PATH (and through it the
        // rustup proxies under CARGO_HOME/bin).
        .env_passthrough("PATH")
        // Probe-test hook: names a path a test build script tries to read.
        .env_passthrough(STOW_PROBE_FORBIDDEN_PATH_ENV)
        // Toolchain configuration for cross builds: `CARGO_TARGET_*_LINKER`
        // points cargo at the NDK/GNU cross linker, the `cc`-crate `CC_*`/
        // `AR_*`/`CFLAGS_*` forms pick its compiler, and the SDK/NDK root
        // variables let tools locate their own install trees — the Android
        // ones only when the task's target is Android, since a runner image
        // exports them whatever it builds. These carry paths and flags only
        // — the filesystem grants below still decide what a build script
        // can actually read or exec.
        .env_passthroughs(toolchain_env_names(
            target,
            std::env::vars_os().filter_map(|(name, _)| name.into_string().ok()),
        ));

    // heel takes resolved paths only: it resolves each grant here, refusing a
    // link a build script could have planted inside a writable grant.
    let requests = sandbox_grants(
        setup.cargo_home,
        workspace,
        run_dir,
        wrappers,
        runtime_wrapper,
        capture_wrapper,
        msvc,
        consume_store.as_ref().map(|store| store.dir),
        target,
    )?
    .into_iter()
    .map(|(path, access, reason)| {
        let request = if access.can_write() {
            heel::PathRequest::writable(path)
        } else {
            heel::PathRequest::readable(path)
        };
        (request, Some((access, reason)))
    });
    // Heel grants writes to its working directory. Restrict those writes
    // to the output snapshots. Cargo still runs from the wrapper root, but
    // no phase can rewrite the manifest or lock used for a subsequent fetch.
    let working_dir = (heel::PathRequest::writable(workspace.capture_dir()), None);
    for (path, grant) in heel::resolve_paths(std::iter::once(working_dir).chain(requests))
        .map_err(|error| stow_types::stow_error!("resolve the phase sandbox paths: {error}"))?
    {
        let Some((access, reason)) = grant else {
            builder = builder.working_dir(path.as_path());
            continue;
        };
        tracing::debug!(path = %path.as_path().display(), ?access, reason, "sandbox grant");
        builder = builder.grant(path, access);
    }

    let mut sandbox = Sandbox::with_config(builder.build())
        .await
        .map_err(|error| stow_types::stow_error!("create cargo phase sandbox: {error}"))?;
    // The scan still needs the captured outputs after the sandbox drops.
    sandbox.keep_working_dir();
    Ok((sandbox, collector))
}

/// The filesystem grant set for one phase — nothing else on the host is
/// reachable. Every entry names the tool that needs it and why, because each
/// one is a hole in the boundary this task exists to close.
#[allow(clippy::too_many_arguments)]
fn sandbox_grants(
    cargo_home: &Path,
    workspace: &BuildWorkspace,
    run_dir: &Path,
    wrappers: &wrapper_shim::WrapperShimPaths,
    runtime_wrapper: &Path,
    capture_wrapper: &Path,
    msvc: &MsvcToolchain,
    consume_store: Option<&Path>,
    target: &str,
) -> stow_types::error::Result<Vec<(PathBuf, Access, &'static str)>> {
    let rustup_home = rustup_home()?;
    ensure_package_cache_lock(cargo_home)?;

    let tools_dir = wrappers
        .rustc_wrapper
        .parent()
        .ok_or_else(|| {
            stow_types::stow_error!(
                "wrapper shim {} has no parent directory",
                wrappers.rustc_wrapper.display()
            )
        })?
        .to_path_buf();

    let mut grants = vec![
        (
            cargo_home.join(".package-cache"),
            Access::READ | Access::WRITE,
            "cargo's package-cache lock — taken on every invocation, --frozen included",
        ),
        (
            cargo_home.join("registry"),
            Access::READ,
            "registry sources and .crate cache — read-only so a build script cannot rewrite another crate's source",
        ),
        (
            tools_dir,
            Access::READ | Access::EXEC,
            "the wrapper shims cargo invokes as RUSTC_WRAPPER, plus the stow-runtime/stow-capture symlinks",
        ),
        (
            runtime_wrapper.to_path_buf(),
            Access::READ | Access::EXEC,
            "the rustc/cc shims resolve to the runtime wrapper binary",
        ),
        (
            capture_wrapper.to_path_buf(),
            Access::READ | Access::EXEC,
            "the capture shim resolves to this binary, which streams records over IPC",
        ),
        (
            run_dir.to_path_buf(),
            Access::WRITE | Access::EXEC,
            "parent of every phase's CARGO_TARGET_DIR — build scripts and proc macros are compiled here and must execute; kept outside the working dir, which never executes",
        ),
        (
            workspace.workspace_root().to_path_buf(),
            Access::READ,
            "frozen wrapper package and its resolved lockfile",
        ),
    ];

    // Verified bundles the wrapper serves for a cache-hit unit. Read-only
    // so sandboxed code cannot plant an entry of its own — the only writer
    // is the host prefetch, which digest-checks and cosign-verifies every
    // byte before it lands.
    if let Some(store_dir) = consume_store {
        grants.push((
            store_dir.to_path_buf(),
            Access::READ,
            "the verified consume-store the capture wrapper injects cache-hit units from",
        ));
    }

    conditional_grants(cargo_home, &rustup_home, target, &mut grants);

    grants.extend(compiler_search_grants());
    grants.extend(msvc.grants());

    // Under a root Windows opens to every AppContainer — %SystemRoot%,
    // %ProgramFiles%, %ProgramFiles(x86)% — the container already has read
    // and execute; granting again only re-ACLs the whole tree, which was
    // the multi-minute stall each sandbox paid per creation (stow#431).
    // Write grants are kept: the roots give no write access.
    grants.retain(|(path, access, _)| access.can_write() || !in_windows_system_tree(path));

    Ok(grants)
}

/// Whether `path` sits under a directory Windows already opens to every
/// `AppContainer`: `%SystemRoot%`, `%ProgramFiles%`, `%ProgramFiles(x86)%`.
/// This is heel's own `in_system_directory` premise — the one its ancestor
/// traversal relies on — checked the same way, case-insensitively on
/// either separator.
fn in_windows_system_tree(path: &Path) -> bool {
    let path = path.to_string_lossy().to_lowercase();
    ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)"]
        .iter()
        .filter_map(|variable| std::env::var(variable).ok())
        .any(|root| {
            let root = root.to_lowercase();
            path == root
                || path.starts_with(&format!("{root}\\"))
                || path.starts_with(&format!("{root}/"))
        })
}

/// The existence-conditional grants — a bare `cargo_home` may carry no
/// `git` database, a rustup-managed toolchain may put `RUSTUP_HOME`
/// anywhere, `/usr/include` exists only on a host with C headers. Each is
/// pushed only when its path exists: a grant must resolve to a real path.
fn conditional_grants(
    cargo_home: &Path,
    rustup_home: &Path,
    target: &str,
    grants: &mut Vec<(PathBuf, Access, &'static str)>,
) {
    if cargo_home.join("git").exists() {
        grants.push((
            cargo_home.join("git"),
            Access::READ,
            "git dependency database and checkouts fetched on the host in phase 0; read-only like the registry",
        ));
    }
    if rustup_home.exists() {
        grants.push((
            rustup_home.to_path_buf(),
            Access::READ | Access::EXEC,
            "toolchain binaries and the Rust std library sources under the toolchain lib dir",
        ));
    }
    if cargo_home.join("bin").exists() {
        grants.push((
            cargo_home.join("bin"),
            Access::READ | Access::EXEC,
            "the rustup proxy shims `cargo`/`rustc` when PATH leads there",
        ));
    }
    for config_path in [cargo_home.join("config.toml"), cargo_home.join("config")] {
        if config_path.exists() {
            grants.push((
                config_path,
                Access::READ,
                "cargo config: registry sources and [net]/[build] settings the build honours",
            ));
        }
    }
    if cargo_home.join(".global-cache").exists() {
        grants.push((
            cargo_home.join(".global-cache"),
            Access::READ,
            "cargo's shared HTTP cache — consulted even under --frozen",
        ));
    }

    // The distro C header root every build script's `cc`/`c++` reads.
    // heel's system rules cover the exec trees under `/usr` (bin, lib,
    // libexec) but not `/usr/include`, so a `cc` probe dies on
    // `/usr/include/stdc-predef.h: Permission denied`. Read-only like the
    // registry: a sandboxed build must not be able to touch system headers.
    let usr_include = Path::new("/usr/include");
    if usr_include.exists() {
        grants.push((
            usr_include.to_path_buf(),
            Access::READ,
            "the system C header root — outside heel's exec rules, which cover /usr/{bin,lib,libexec} but not include",
        ));
    }

    // Nix-provisioned host/cross toolchains (GCC 12, binutils, mold) live in
    // the immutable content-addressed store under `/nix/store`. heel's system
    // rules cover `/usr` and `/lib*` only, so grant `/nix/store` read+exec
    // when present so the compiler drivers, their dynamic loaders, shared
    // libraries, and sub-binaries stay reachable inside the sandbox.
    push_nix_store_grant(Path::new("/nix/store"), grants);

    // Cross toolchain install trees named by the toolchain env vars —
    // an NDK under `~/Library/Android` or `/opt`, a sysroot a `SDKROOT`
    // points at. Where the runner image puts them under `/usr` these
    // duplicate heel's system grants and cost nothing.
    for dir in toolchain_grant_dirs(target, std::env::vars_os()) {
        grants.push((
            dir,
            Access::READ | Access::EXEC,
            "cross toolchain install tree named by a toolchain env var",
        ));
    }
}

/// Grant the immutable Nix store read+exec when present on the host so
/// Nix-provisioned toolchains (`gcc-12`, `binutils`, `mold`, and their
/// `/nix/store` dynamic loaders and libraries) execute inside `heel`.
fn push_nix_store_grant(nix_store: &Path, grants: &mut Vec<(PathBuf, Access, &'static str)>) {
    if nix_store.exists() {
        grants.push((
            nix_store.to_path_buf(),
            Access::READ | Access::EXEC,
            "immutable Nix store holding provisioned host and cross toolchains",
        ));
    }
}

/// The compilers and their search paths, as the host environment resolves
/// them.
///
/// `cargo`/`rustc` come off PATH (rustup proxies, a homebrew rust, a CI
/// image toolchain). On Windows `link.exe` joins them: for the host
/// architecture rustc's MSVC lookup takes the developer-prompt environment
/// as it stands and runs the `link.exe` PATH resolves, so that one has to
/// be MSVC's and reachable — Git for Windows' msys `link`, earlier on a
/// runner's PATH, cannot start inside an `AppContainer` at all. `LIB` and
/// `INCLUDE` are the CRT and Windows SDK search lists that linker reads.
fn compiler_search_grants() -> Vec<(PathBuf, Access, &'static str)> {
    let mut grants = Vec::new();
    let path_tools: &[&str] = if cfg!(windows) {
        &["cargo", "rustc", "link.exe"]
    } else {
        &["cargo", "rustc"]
    };
    for tool in path_tools {
        if let Some(dir) = resolve_on_path(tool) {
            grants.push((
                dir,
                Access::READ | Access::EXEC,
                "the directory PATH resolves this tool from",
            ));
        }
    }
    for name in ["LIB", "INCLUDE"] {
        let Some(value) = std::env::var_os(name) else {
            continue;
        };
        for dir in std::env::split_paths(&value).filter(|dir| dir.is_dir()) {
            grants.push((
                dir,
                Access::READ,
                "an MSVC library or include directory named by LIB/INCLUDE",
            ));
        }
    }
    grants
}

// Child processes run in another directory. Resolve parent components
// through the filesystem before the sandbox denies traversal of unrelated
// directories. Cargo can still create the trailing directories on first use.
pub fn phase_home(path: &Path) -> stow_types::error::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let Some(parent) = absolute.ancestors().find(|p| p.ends_with("..")) else {
        return Ok(absolute);
    };
    let suffix = absolute
        .strip_prefix(parent)
        .expect("ancestor of this home");
    Ok(parent
        .canonicalize()
        .map_err(|error| {
            stow_types::stow_error!("resolve build home {}: {error}", parent.display())
        })?
        .join(suffix))
}

fn tool_home(variable: &str, default_dir: &str) -> stow_types::error::Result<PathBuf> {
    let path = std::env::var_os(variable)
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|home| home.join(default_dir)))
        .ok_or_else(|| stow_types::stow_error!("cannot determine {variable}"))?;
    phase_home(&path)
}

pub fn cargo_home() -> stow_types::error::Result<PathBuf> {
    tool_home("CARGO_HOME", ".cargo")
}

pub fn rustup_home() -> stow_types::error::Result<PathBuf> {
    tool_home("RUSTUP_HOME", ".rustup")
}

/// Create cargo's package-cache lock file before the sandbox starts.
///
/// Cargo takes a lock on this file on every invocation, `--frozen`
/// included, so it has to exist and be writable inside the sandbox.
fn ensure_package_cache_lock(cargo_home: &Path) -> stow_types::error::Result<()> {
    create_dir_all_sync(cargo_home)?;
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(cargo_home.join(".package-cache"))
        .map_err(|error| {
            stow_types::stow_error!(
                "create cargo package-cache lock {}: {error}",
                cargo_home.join(".package-cache").display()
            )
        })?;
    Ok(())
}

/// The Android SDK and NDK roots. A runner image exports these whatever
/// it is about to build, so they are passed through and their trees
/// granted only to a task that targets Android: granting them to
/// every task made each Windows build rewrite the access control list
/// of the whole SDK, and of each NDK inside it again — minutes per
/// build for a tree no Windows task reads (stow#718).
const ANDROID_ROOT_VARS: &[&str] = &[
    "ANDROID_HOME",
    "ANDROID_SDK_ROOT",
    "ANDROID_NDK",
    "ANDROID_NDK_HOME",
    "ANDROID_NDK_ROOT",
    "ANDROID_NDK_LATEST_HOME",
];

/// Whether `target` builds for Android — a triple whose operating-system
/// component starts with `android` (`aarch64-linux-android`,
/// `armv7-linux-androideabi`, `x86_64-linux-android`, `i686-linux-android`).
fn targets_android(target: &str) -> bool {
    target
        .rsplit('-')
        .next()
        .is_some_and(|os| os.starts_with("android"))
}

/// Environment variable names that configure the cross toolchain, selected
/// out of `names` — the caller passes the parent environment's names at
/// sandbox-build time, and the task's `target` decides which apply.
///
/// Exact names cover the compiler drivers the `cc` crate and rustc invoke
/// and the SDK roots those tools locate their install trees through. The
/// Android SDK/NDK roots (`ANDROID_ROOT_VARS`) count only for a task that
/// targets Android; the runner image exports them whatever the job
/// builds. The prefixed forms are the `cc` crate's per-target overrides
/// (`CC_<target>`, `AR_<target>`, `CFLAGS_<target>`), cargo's per-target
/// configuration (`CARGO_TARGET_<TRIPLE>_LINKER`, `_AR`, `_RUNNER`,
/// `_RUSTFLAGS`), and the `pkg-config` crate's configuration in both its
/// plain and its per-target spelling — the aarch64 job names its cross
/// pkg-config in `PKG_CONFIG_aarch64_unknown_linux_gnu`, so a build
/// script compiling for the host keeps the native one (stow#729).
/// `CARGO_TARGET_DIR` is deliberately not a prefix match here —
/// `CARGO_TARGET_DIR` is set explicitly per phase.
fn toolchain_env_names(target: &str, names: impl Iterator<Item = String>) -> Vec<String> {
    const EXACT: &[&str] = &[
        "CC",
        "CXX",
        "AR",
        "RANLIB",
        "CFLAGS",
        "CXXFLAGS",
        "CPPFLAGS",
        "LDFLAGS",
        "SDKROOT",
        "DEVELOPER_DIR",
        // The glibc sysroot root the Linux build job installs:
        // passthrough is what `toolchain_grant_dirs` keys on to grant
        // the whole tree (its bin/ holds the PATH-resolved driver shims).
        "STOW_GLIBC_SYSROOT",
        // The signed Nix host toolchain supplies bindgen's shared library.
        "LIBCLANG_PATH",
        // The lock-extracted system-library root (stow#850): the
        // sandbox passes it through and `toolchain_grant_dirs` grants
        // read+exec on the tree. `CMAKE_PREFIX_PATH` is how CMake's
        // find_* modules reach the same root.
        "STOW_SYSTEM_LIBS",
        "CMAKE_PREFIX_PATH",
        // The MSVC developer environment. `LIB` and `INCLUDE` are how the
        // linker and the `cc` crate find the CRT and the Windows SDK; the
        // install-root variables and `VSCMD_ARG_TGT_ARCH` are how rustc,
        // `cc` and a build script locate the toolchain of another
        // architecture for themselves. A runner already in a developer
        // prompt passes them through; otherwise `MsvcToolchain` sets them.
        "LIB",
        "INCLUDE",
        "VCINSTALLDIR",
        "VSINSTALLDIR",
        "VisualStudioVersion",
        "VSCMD_ARG_TGT_ARCH",
        "VCToolsInstallDir",
        "WindowsSdkDir",
        "WindowsSdkBinPath",
        "WindowsSdkVerBinPath",
        "WindowsSDKVersion",
        "WindowsSDKLibVersion",
        "UniversalCRTSdkDir",
        "UCRTVersion",
    ];
    const PREFIXES: &[&str] = &[
        "CARGO_TARGET_",
        "CC_",
        "CXX_",
        "AR_",
        "RANLIB_",
        "CFLAGS_",
        "CXXFLAGS_",
        "CPPFLAGS_",
        "LDFLAGS_",
        "PKG_CONFIG_",
        // bindgen's extra clang args, global and per-target spellings —
        // they carry the system-library root's -isystem include dirs.
        "BINDGEN_EXTRA_CLANG_ARGS",
    ];
    let android = targets_android(target);
    names
        .filter(|name| {
            !env_name::eq(name, "CARGO_TARGET_DIR")
                && (env_name::eq_any(name, EXACT)
                    || (target.ends_with("-windows-msvc")
                        && env_name::eq_any(
                            name,
                            &[
                                "CMAKE_GENERATOR",
                                "CMAKE_GENERATOR_INSTANCE",
                                "CMAKE_TOOLCHAIN_FILE",
                            ],
                        ))
                    || (android && env_name::eq_any(name, ANDROID_ROOT_VARS))
                    || env_name::starts_with_any(name, PREFIXES))
        })
        .collect()
}

/// Directories a cross toolchain lives under, selected out of `vars` — the
/// same environment `toolchain_env_names` filters for names, with the
/// task's `target` deciding which roots apply. The SDK roots name whole
/// install trees (`ANDROID_ROOT_VARS` only for a task that targets
/// Android); linker and compiler variables name executables, whose parent
/// directory is granted the way `resolve_on_path` grants the
/// `cargo`/`rustc` directory. On Linux runners these resolve under `/usr`
/// — already covered by heel's system rules — so the grants matter where
/// the toolchain lives in a user-owned location, like the macOS
/// `~/Library/Android` SDK an Android task builds against.
fn toolchain_grant_dirs(
    target: &str,
    vars: impl Iterator<Item = (OsString, OsString)>,
) -> Vec<PathBuf> {
    const TOOLCHAIN_ROOT_VARS: &[&str] = &[
        "SDKROOT",
        "DEVELOPER_DIR",
        // The glibc-2.28 sysroot the Linux build job extracts under the
        // runner's home: sandboxed compiles read its headers and link
        // inputs through it.
        "STOW_GLIBC_SYSROOT",
        // The system-library root extracted from the lock's debs
        // (stow#850): sandboxed pkg-config, compile and link probes
        // read its headers, .pc files and libraries.
        "STOW_SYSTEM_LIBS",
    ];
    let android = targets_android(target);
    let mut dirs: Vec<PathBuf> = vars
        .filter_map(|(name, value)| {
            if env_name::eq_any(&name, TOOLCHAIN_ROOT_VARS)
                || (android && env_name::eq_any(&name, ANDROID_ROOT_VARS))
            {
                return Some(PathBuf::from(value));
            }
            if env_name::toolchain_executable(&name) {
                return PathBuf::from(value).parent().map(Path::to_path_buf);
            }
            None
        })
        .filter(|dir| dir.is_absolute() && dir.is_dir())
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs
}

/// The MSVC toolchain a sandboxed Windows build sees, resolved out here
/// on the host: the variables a Visual Studio developer prompt for the
/// host architecture sets, and the directories the lookup that follows
/// them reads or runs from.
///
/// rustc's and the `cc` crate's own MSVC lookup runs `vswhere.exe` from a
/// Program Files tree the sandbox does not grant, so inside the container
/// it finds nothing on its own; rustc would link with the first `link.exe`
/// on PATH, which on a GitHub Windows runner is Git for Windows' msys
/// `link`, and `cc` would compile with the first `cl.exe` on PATH. Both
/// read the developer-prompt variables instead (`find_msvc_tools`): with
/// `VCINSTALLDIR` set, a tool asked for an architecture other than
/// `VSCMD_ARG_TGT_ARCH` gets that architecture's tool directory, `LIB`,
/// `INCLUDE` and `PATH` derived from `VSINSTALLDIR` and placed ahead of
/// the inherited ones. The host's variables therefore serve every
/// host-side link — build scripts and proc macros — while a link or a C
/// compile for the task's target, a `cdylib`'s DLL or a build script's
/// `cc` call, sees the target's own tools and libraries.
///
/// The target's `cl.exe`, `lib.exe` and `link.exe` are resolved here as
/// well, so a task whose target toolchain is not installed fails naming
/// the missing tool rather than building for the wrong machine.
#[derive(Debug, Default)]
pub struct MsvcToolchain {
    /// The developer-prompt variables — `PATH`, `LIB`, `INCLUDE`, the
    /// install roots, `VSCMD_ARG_TGT_ARCH` and the Windows SDK location —
    /// composed with this process's own values. Empty when this process
    /// already runs in a developer prompt, whose variables the sandbox
    /// then passes through.
    pub env: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    /// The directories the host's and the target's lookups read or run
    /// from.
    grants: Vec<(PathBuf, Access, &'static str)>,
}

impl MsvcToolchain {
    /// Look the toolchain up for a task on `target`.
    ///
    /// The environment and the grants come from `stow_cli::msvc`, the
    /// code the CLI's own sandbox uses. When `target` spells
    /// `-windows-msvc` its `cl.exe`, `lib.exe` and `link.exe` must exist
    /// — a task whose target toolchain is not installed fails here naming
    /// the tool, because its C sources and its DLLs would otherwise come
    /// out for the wrong machine — and the grants cover the directories
    /// of the target's lookup as well as the host's. Empty on every
    /// non-Windows host; on a Windows host with no MSVC installation for
    /// the host architecture a non-MSVC task still only warns.
    ///
    /// # Errors
    ///
    /// A `-windows-msvc` target missing one of its tools, or a host
    /// linker outside the Visual Studio 2017+ layout.
    #[cfg(windows)]
    pub fn resolve(target: &str) -> stow_types::error::Result<Self> {
        let mut lookups = vec![std::env::consts::ARCH];
        if target.ends_with("-windows-msvc") {
            for tool in ["cl.exe", "lib.exe", "link.exe"] {
                if find_msvc_tools::find_tool(target, tool).is_none() {
                    return Err(stow_types::stow_error!(
                        "no MSVC toolchain for {target} is installed on this builder: \
                         {tool} was not found; its C sources and its linked outputs \
                         would be built for the host's machine"
                    ));
                }
            }
            lookups.push(target);
        }
        let mut env = stow_cli::msvc::developer_environment()?;
        let mut grants = stow_cli::msvc::toolchain_grants(&lookups);
        for (name, path) in &env {
            if stow_types::env_name::eq(name, "CMAKE_TOOLCHAIN_FILE") {
                grants.push((
                    PathBuf::from(path),
                    Access::READ,
                    "the host Visual Studio generator instance",
                ));
            }
        }
        // clang-sys loads the host DLL even for ARM64 bindings. The
        // resource headers live beside bin, outside the MSVC search paths.
        if let Some(bin) = resolve_on_path("libclang.dll") {
            if let Some(root) = bin.parent()
                && let resources = root.join("lib/clang")
                && resources.is_dir()
            {
                grants.push((resources, Access::READ, "Clang resource headers"));
            }
            env.push(("LIBCLANG_PATH".into(), bin.clone().into_os_string()));
            grants.push((bin, Access::READ | Access::EXEC, "bindgen host libclang"));
        }
        tracing::debug!(
            task_target = target,
            variables = env.len(),
            grants = grants.len(),
            "resolved the MSVC developer environment for the sandbox"
        );
        Ok(Self { env, grants })
    }

    // The signature is the Windows one's so call sites compile the same
    // on either platform.
    #[allow(clippy::unnecessary_wraps)]
    #[cfg(not(windows))]
    pub fn resolve(_target: &str) -> stow_types::error::Result<Self> {
        Ok(Self::default())
    }

    /// Directories the sandbox must reach: those the host's and the
    /// target's tool lookups read or run from, and every library or
    /// include directory the handed-in environment names.
    fn grants(&self) -> Vec<(PathBuf, Access, &'static str)> {
        let mut grants = self.grants.clone();
        for (key, value) in &self.env {
            if key != "LIB" && key != "INCLUDE" {
                continue;
            }
            for dir in std::env::split_paths(value).filter(|dir| dir.is_dir()) {
                grants.push((
                    dir,
                    Access::READ,
                    "a CRT or Windows SDK directory the MSVC linker searches",
                ));
            }
        }
        grants
    }
}

/// The directory PATH resolves `name` from, if any.
///
/// Windows spells an executable with its extension, so a bare `cargo`
/// matches nothing there; the `.exe` form is tried as well rather than
/// leaving every Windows lookup silently empty.
fn resolve_on_path(name: &str) -> Option<PathBuf> {
    let mut candidates = vec![name.to_owned()];
    if cfg!(windows) && !name.contains('.') {
        candidates.push(format!("{name}.exe"));
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .flat_map(|dir| {
            candidates
                .iter()
                .map(move |candidate| dir.join(candidate))
                .collect::<Vec<_>>()
        })
        .find(|candidate| candidate.is_file())
        .and_then(|candidate| candidate.parent().map(Path::to_path_buf))
}

/// A sandboxed env var is a string; a non-UTF-8 one is a hard error, not a
/// lossy conversion that would hand the linker a path it cannot open.
fn os_str_arg(value: &std::ffi::OsStr) -> stow_types::error::Result<&str> {
    value
        .to_str()
        .ok_or_else(|| stow_types::stow_error!("environment value {value:?} is not UTF-8"))
}

/// A sandboxed command arg is a string; a non-UTF-8 path is a hard error, not
/// a lossy conversion.
fn path_arg(path: &Path) -> stow_types::error::Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| stow_types::stow_error!("path {} is not UTF-8", path.display()))
}

fn create_dir_all_sync(path: &Path) -> stow_types::error::Result<()> {
    std::fs::create_dir_all(path)
        .map_err(|error| stow_types::stow_error!("create directory {}: {error}", path.display()))
}

/// Consumer flags and the Linux GNU linker pin for one Cargo phase.
///
/// The pin rides `RUSTFLAGS` because that is how a consumer gets it —
/// `stow setup` writes it into `target.'cfg(target_os = "linux")'.rustflags`
/// — and cargo places rustflags before the link arguments a build script
/// emits (`cargo:rustc-link-arg*`). Link arguments are keyed in argv
/// order, so a pin appended after the build script's arguments keyed such
/// a unit differently from every consumer (stow#1067). Cargo applies
/// `RUSTFLAGS` to host units only under a native invocation and to target
/// units only when `--target` is passed, which is exactly the reach a
/// consumer's target rustflags have, so no host unit of a cross-spelled
/// invocation is pinned on either side.
fn phase_rustflags(task_rustflags: &str, target: &str) -> String {
    if !target.ends_with("-linux-gnu") {
        return task_rustflags.to_owned();
    }
    if task_rustflags.is_empty() {
        return format!("-C {}", stow_types::rustc::MOLD_LINK_ARG);
    }
    format!("{task_rustflags} -C {}", stow_types::rustc::MOLD_LINK_ARG)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoSubcommand {
    Build,
    Check,
    Test,
}

impl CargoSubcommand {
    // Exercise locale-sensitive generators across independent output
    // trees. The publisher compares their manifests before signing.
    const fn probe_locale(self) -> &'static str {
        match self {
            Self::Check => "fr_FR.UTF-8",
            Self::Build | Self::Test => "en_US.UTF-8",
        }
    }
}

pub const fn cargo_phases(cargo_subcommand: CargoSubcommand) -> &'static [CargoSubcommand] {
    match cargo_subcommand {
        CargoSubcommand::Build => &[CargoSubcommand::Check, CargoSubcommand::Build],
        CargoSubcommand::Check => &[CargoSubcommand::Check],
        CargoSubcommand::Test => &[CargoSubcommand::Check, CargoSubcommand::Test],
    }
}

/// Each phase's `CARGO_TARGET_DIR`, named by phase so `check` outputs can
/// never alias `build` outputs — and by invocation, so a host-side task's
/// native and `--target` spellings keep separate unit graphs. Under the
/// run dir, not the workspace root: the sandbox working dir denies
/// `process-exec` on every backend, so anything compiled under it could
/// never run.
fn phase_target_dir(
    run_dir: &Path,
    phase: CargoSubcommand,
    invocation: CargoInvocation,
    metadata_replay: bool,
) -> PathBuf {
    let suffix = match invocation {
        CargoInvocation::Task => "",
        CargoInvocation::Native => "-native",
        CargoInvocation::Explicit => "-target",
        CargoInvocation::ExplicitCompileTime => "-target-compile-time",
    };
    // Replay in a fresh sibling with the same path width. The cc crate
    // batches MSVC archive members by absolute object path length.
    let pass = if metadata_replay { "replay" } else { "target" };
    run_dir.join(format!("{pass}-{}{suffix}", phase.as_str()))
}

impl CargoSubcommand {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Check => "check",
            Self::Test => "test",
        }
    }
}

/// Whether `target` is the triple this machine natively compiles for.
///
/// Decides whether the trusted build passes `--target`, which in turn decides
/// whether cargo splits its unit graph into host and target halves.
pub async fn target_is_host(target: &str) -> stow_types::error::Result<bool> {
    // A mock-compile build answers as the target's runner, whatever
    // machine runs it (`mock_compile` has the why).
    #[cfg(feature = "mock-compile")]
    if crate::mock_compile::enabled() {
        return Ok(crate::mock_compile::runner_host(target)? == target);
    }
    let output = Command::new("rustc")
        .arg("-vV")
        .output()
        .await
        .map_err(|error| stow_types::stow_error!("run rustc -vV to detect host triple: {error}"))?;
    let stdout = String::from_utf8(output.stdout)
        .map_err(|error| stow_types::stow_error!("rustc -vV output is not UTF-8: {error}"))?;
    let host = stdout
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .ok_or_else(|| stow_types::stow_error!("rustc -vV output has no host line"))?
        .trim();
    Ok(host == target)
}

pub fn cargo_subcommand() -> stow_types::error::Result<CargoSubcommand> {
    match std::env::var(STOW_BUILD_CARGO_SUBCOMMAND_ENV)
        .ok()
        .as_deref()
        .unwrap_or("build")
    {
        "build" => Ok(CargoSubcommand::Build),
        "check" => Ok(CargoSubcommand::Check),
        "test" => Ok(CargoSubcommand::Test),
        other => Err(stow_types::stow_error!(
            "{STOW_BUILD_CARGO_SUBCOMMAND_ENV} must be one of build/check/test, got {other}"
        )),
    }
}

async fn sandbox_tempdir() -> std::io::Result<TempDir> {
    smol::unblock(|| {
        let root = std::env::temp_dir();
        // ld resolves archives to real paths. Use the same spelling for the
        // compiler's own objects so a single -oso_prefix covers both.
        #[cfg(target_os = "macos")]
        let root = root.canonicalize()?;
        // MSBuild expands short components of its working directory on
        // startup. Do that on the host, where the user's ancestors are
        // visible, instead of granting the sandbox access to them.
        #[cfg(windows)]
        let root = normpath::PathExt::expand(root.as_path())?;
        TempDir::new_in(root)
    })
    .await
}

async fn create_workspace_root() -> stow_types::error::Result<(Option<TempDir>, PathBuf)> {
    let Some(path) = std::env::var_os(STOW_BUILD_WORKSPACE_ROOT_ENV) else {
        let tempdir = sandbox_tempdir().await?;
        let workspace_root = tempdir.path().to_path_buf();
        return Ok((Some(tempdir), workspace_root));
    };

    let workspace_root = PathBuf::from(path);
    if workspace_root.exists() {
        return Err(stow_types::stow_error!(
            "{STOW_BUILD_WORKSPACE_ROOT_ENV} path already exists: {}",
            workspace_root.display()
        ));
    }
    create_dir_all(&workspace_root).await?;
    Ok((None, workspace_root))
}

async fn stabilize_workspace(
    workspace: BuildWorkspace,
    mirror_key: &workspace_mirror::MirrorTaskKey,
    base_root: PathBuf,
) -> stow_types::error::Result<BuildWorkspace> {
    let source_root = workspace.workspace_root().to_path_buf();
    let manifest_relative = workspace
        .manifest_path()
        .strip_prefix(workspace.workspace_root())
        .map_err(|_| {
            stow_types::stow_error!(
                "manifest path {} is outside workspace root {}",
                workspace.manifest_path().display(),
                workspace.workspace_root().display()
            )
        })?
        .to_path_buf();
    let mirror_key_owned = mirror_key.clone();
    let workspace_mirror::LockedMirror {
        root: stable_root,
        lock,
    } = smol::unblock(move || {
        workspace_mirror::materialize_workspace(&source_root, &mirror_key_owned, &base_root)
    })
    .await?;
    remove_existing_phase_target_dirs(&stable_root).await?;
    let capture_dir = stable_root.join(".stow-rustc-capture");
    prepare_capture_dir(&capture_dir).await?;

    Ok(BuildWorkspace {
        _tempdir: None,
        _mirror_lock: Some(lock),
        manifest_path: stable_root.join(manifest_relative),
        workspace_root: stable_root,
        capture_dir,
        bundled_lockfile: workspace.bundled_lockfile,
    })
}

async fn prepare_capture_dir(capture_dir: &Path) -> stow_types::error::Result<()> {
    if capture_dir.exists() {
        let dir = capture_dir.to_owned();
        smol::unblock(move || stow_types::fs::remove_dir_all(&dir))
            .await
            .map_err(|error| {
                stow_types::stow_error!(
                    "remove existing capture dir {}: {error}",
                    capture_dir.display()
                )
            })?;
    }
    create_dir_all(capture_dir).await?;
    Ok(())
}

async fn remove_existing_phase_target_dirs(workspace_root: &Path) -> stow_types::error::Result<()> {
    for dir_name in ["target", "target-check", "target-test"] {
        let target_dir = workspace_root.join(dir_name);
        if !target_dir.exists() {
            continue;
        }
        let dir = target_dir.clone();
        smol::unblock(move || stow_types::fs::remove_dir_all(&dir))
            .await
            .map_err(|error| {
                stow_types::stow_error!(
                    "remove existing target dir {}: {error}",
                    target_dir.display()
                )
            })?;
    }
    Ok(())
}

pub fn sibling_runtime_wrapper(capture_wrapper: &Path) -> stow_types::error::Result<PathBuf> {
    let parent = capture_wrapper.parent().ok_or_else(|| {
        stow_types::stow_error!(
            "cannot determine parent directory of capture wrapper {}",
            capture_wrapper.display()
        )
    })?;

    let candidates = ["stow", "stow-cli"]
        .map(|name| parent.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)));
    candidates
        .iter()
        .find(|candidate| candidate.exists())
        .cloned()
        .ok_or_else(|| {
            stow_types::stow_error!(
                "no runtime wrapper next to capture wrapper {}: tried {}",
                capture_wrapper.display(),
                candidates
                    .iter()
                    .map(|candidate| candidate.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
}

/// Re-create, from the task payload alone, the generated wrapper package
/// the build job resolved the task crate in.
///
/// Resolving through the wrapper is not a detail of where the files sit —
/// it decides which packages cargo resolves. A crate resolved as the root
/// package unifies its own dev-dependencies' feature requests into the
/// normal graph, so a dev-dependency asking for `digest/dev` activates
/// `digest`'s optional `blobby` and the unit graphs carry a package the
/// build, which compiles the crate as somebody else's dependency, never
/// compiles.
/// Resolving the closure that way therefore demanded artifacts that could
/// not exist and failed the publish of `sha2`, `aes` and every other crate
/// whose dev-dependencies enable a feature of a normal one.
///
/// Nothing here trusts the build job: the tarball is downloaded again and
/// the wrapper manifest is generated from the task payload, exactly as
/// [`create_workspace`] generates it in the untrusted job.
pub async fn create_resolution_workspace(
    task: &BuildTaskPayload,
    root: &Path,
) -> stow_types::error::Result<PathBuf> {
    let (manifest_path, _) = create_wrapper_workspace(task, root).await?;
    Ok(manifest_path)
}

/// Both trust domains download their own archive and generate their own wrapper.
/// Ordinary resolution uses the task graph alone. Only preserved
/// lockfiles require extracting the source tree.
async fn create_wrapper_workspace(
    task: &BuildTaskPayload,
    root: &Path,
) -> stow_types::error::Result<(PathBuf, Option<String>)> {
    let archive = download_crate_archive(task).await?;
    write_wrapper_archive(task, root, archive).await
}

pub async fn write_wrapper_archive(
    task: &BuildTaskPayload,
    root: &Path,
    archive: Vec<u8>,
) -> stow_types::error::Result<(PathBuf, Option<String>)> {
    let archive_task = task.clone();
    let archive_root = root.to_path_buf();
    let (checksum, bundled_lockfile) =
        smol::unblock(move || wrapper_archive_inputs(&archive_task, &archive_root, &archive))
            .await?;
    write_wrapper_package(task, &root.join("wrapper"), &checksum, bundled_lockfile).await
}

fn wrapper_archive_inputs(
    task: &BuildTaskPayload,
    root: &Path,
    archive: &[u8],
) -> stow_types::error::Result<(String, Option<String>)> {
    let checksum = hex::encode(sha2::Sha256::digest(archive));
    let bundled_lockfile = if task.preserve_lockfile {
        let manifest = unpack_crate_archive(
            root,
            task.crate_name.as_str(),
            &task.version.to_string(),
            archive,
        )?;
        let bundled_path = manifest.with_file_name("Cargo.lock");
        Some(std::fs::read_to_string(&bundled_path).map_err(|error| {
            stow_types::stow_error!(
                "{} {} ships no Cargo.lock to preserve ({}): {error}",
                task.crate_name,
                task.version,
                bundled_path.display()
            )
        })?)
    } else {
        None
    };
    Ok((checksum, bundled_lockfile))
}

pub fn unpack_crate_archive(
    workspace_root: &Path,
    crate_name: &str,
    crate_version: &str,
    compressed: &[u8],
) -> stow_types::error::Result<PathBuf> {
    let decoder = flate2::read::GzDecoder::new(std::io::Cursor::new(compressed));
    let mut archive = tar::Archive::new(decoder);
    archive.unpack(workspace_root).map_err(|error| {
        stow_types::stow_error!(
            "unpack crate archive {} {}: {error}",
            crate_name,
            crate_version
        )
    })?;

    let preferred_root = workspace_root.join(format!("{crate_name}-{crate_version}"));
    let source_root = if preferred_root.exists() {
        preferred_root
    } else {
        let mut top_dirs = std::fs::read_dir(workspace_root)
            .map_err(|error| {
                stow_types::stow_error!(
                    "read unpacked workspace root {}: {error}",
                    workspace_root.display()
                )
            })?
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .map(|entry| entry.path())
            .collect::<Vec<_>>();
        top_dirs.sort();
        if top_dirs.len() != 1 {
            return Err(stow_types::stow_error!(
                "unexpected crate archive layout for {} {} under {}",
                crate_name,
                crate_version,
                workspace_root.display()
            ));
        }
        top_dirs.remove(0)
    };

    let manifest_path = source_root.join("Cargo.toml");
    if !manifest_path.exists() {
        return Err(stow_types::stow_error!(
            "downloaded crate source is missing Cargo.toml: {}",
            manifest_path.display()
        ));
    }
    Ok(manifest_path)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use flate2::Compression;
    use tempfile::TempDir;

    use stow_types::api::{BuildTaskPayload, SubgraphNode, TaskSubgraph};
    use stow_types::identity::{
        CrateName, CrateVersion, FeaturesJson, TargetTriple, WireRustcVersion,
    };

    use super::{
        BuildWorkspace, CargoInvocation, CargoSubcommand, STOW_PROBE_FORBIDDEN_PATH_ENV,
        cargo_home, phase_invocations, phase_rustflags, phase_target_dir, sandbox_grants,
        targets_android, toolchain_env_names, toolchain_grant_dirs, unpack_crate_archive,
        verify_preserved_lockfile, wrapper_lockfile, wrapper_manifest,
    };

    /// Script the sparse endpoint on loopback. Poll the listener only while
    /// the client is live, so a missing or extra attempt fails this test.
    async fn scripted_index(
        responses: &[&[u8]],
        stall: Option<usize>,
    ) -> stow_types::error::Result<String> {
        use futures_lite::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
        use std::time::Duration;

        let listener = async_net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let name = CrateName::parse("serde").unwrap();
        let mut requests = 0;
        let serve = async {
            let mut held = None;
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert!(line.starts_with("GET /se/rd/serde "));
                while line != "\r\n" {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                }
                let response = responses.get(requests).expect("unexpected retry");
                stream.write_all(response).await.unwrap();
                if stall == Some(requests) {
                    assert!(held.replace(stream).is_none());
                }
                requests += 1;
            }
        };
        let result = smol::future::or(
            super::resolution_index_at(&url, &name, Duration::from_secs(1)),
            smol::future::or(serve, async {
                smol::Timer::after(Duration::from_secs(10)).await;
                panic!("index read did not exhaust its retry budget");
            }),
        )
        .await;
        assert_eq!(requests, responses.len());
        result
    }

    #[test]
    fn sparse_index_retries_connection_loss_partial_body_and_rate_limit() {
        let body = smol::block_on(scripted_index(
            &[
                b"",
                b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\npartial",
                b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            ],
            None,
        ))
        .unwrap();
        assert_eq!(body, "{}");
    }

    #[test]
    fn sparse_index_deadline_includes_the_response_body() {
        let body = smol::block_on(scripted_index(
            &[
                b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\npartial",
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            ],
            Some(0),
        ))
        .unwrap();
        assert_eq!(body, "{}");
    }

    #[test]
    fn sparse_index_keeps_permanent_failures_final() {
        let error = smol::block_on(scripted_index(
            &[b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"],
            None,
        ))
        .unwrap_err();
        assert!(error.to_string().contains("404"), "{error}");
        let error = smol::block_on(scripted_index(
            &[b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n\xff"],
            None,
        ))
        .unwrap_err();
        assert!(
            error.to_string().contains("decode crates.io index"),
            "{error}"
        );
    }

    #[test]
    fn sparse_index_stops_after_the_shared_budget() {
        let mut budget = stow_types::transient::Backoff::new();
        let attempts = 1 + std::iter::from_fn(|| budget.next_wait(None)).count();
        let unavailable = b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n";
        let error = smol::block_on(scripted_index(
            &vec![unavailable.as_slice(); attempts],
            None,
        ))
        .unwrap_err();
        assert!(error.to_string().contains("503"), "{error}");
    }

    /// The rustc argv cargo builds for a proc-macro unit: the base
    /// arguments, then the rustflags, then the link arguments the unit's
    /// build script emitted (`cargo:rustc-link-arg`). Cargo places them in
    /// this order whatever the flags are: the rustflags are added with the
    /// base arguments and the build script's outputs after the
    /// dependencies.
    fn linking_unit_argv(rustflags: &[&str], build_script_link_args: &[&str]) -> Vec<OsString> {
        let mut argv: Vec<String> = [
            "--crate-name",
            "serde_derive",
            "--edition=2021",
            "src/lib.rs",
            "--crate-type",
            "proc-macro",
            "--emit",
            "dep-info,link",
            "-C",
            "debuginfo=2",
            "-C",
            "metadata=a52ee596848c66ca",
            "-C",
            "extra-filename=-aa4980adf969014b",
            "--out-dir",
            "/out/deps",
            "-L",
            "dependency=/out/deps",
        ]
        .map(str::to_owned)
        .to_vec();
        argv.extend(rustflags.iter().map(|flag| (*flag).to_owned()));
        for arg in build_script_link_args {
            argv.extend(["-C".to_owned(), format!("link-arg={arg}")]);
        }
        argv.into_iter().map(OsString::from).collect()
    }

    fn linux_compile_key(argv: &[OsString]) -> String {
        let parsed = stow_types::rustc::ParsedRustcArgs::parse(argv).expect("parse argv");
        stow_types::public_cache::stable_unit_identity_for_package(
            &parsed,
            "serde_derive",
            "1.0.210",
            "x86_64-unknown-linux-gnu",
            "1.98.1",
            "[]",
            "[]",
        )
        .expect("identity")
        .compile_key
    }

    /// What `stow setup` writes into the consumer's
    /// `target.'cfg(target_os = "linux")'.rustflags`, before the stow
    /// CLI's wrapper appends the workspace remap.
    const CONSUMER_RUSTFLAGS: [&str; 2] = ["-C", "link-arg=-fuse-ld=mold"];

    /// stow#1067: a unit whose build script emits link arguments keys the
    /// same on the builder and on a consumer, because the builder's mold
    /// pin sits where the consumer's rustflags put it: ahead of the build
    /// script's arguments.
    #[test]
    fn a_build_script_link_arg_keys_the_same_on_the_builder_and_the_consumer() {
        let build_script = ["-Wl,--export-dynamic", "-Wl,-z,relro"];
        let phase = phase_rustflags("", "x86_64-unknown-linux-gnu");
        let builder_flags: Vec<&str> = phase.split_whitespace().collect();
        let builder = linking_unit_argv(&builder_flags, &build_script);
        let consumer = linking_unit_argv(&CONSUMER_RUSTFLAGS, &build_script);

        let parsed = |argv: &[OsString]| {
            stow_types::rustc::ParsedRustcArgs::parse(argv).expect("parse argv")
        };
        assert_eq!(
            parsed(&builder).link_options,
            [
                "link-arg=-fuse-ld=mold",
                "link-arg=-Wl,--export-dynamic",
                "link-arg=-Wl,-z,relro",
            ]
        );
        assert_eq!(
            parsed(&builder).link_options,
            parsed(&consumer).link_options
        );
        assert_eq!(linux_compile_key(&builder), linux_compile_key(&consumer));

        // The consumer's semantic lookup splits the argv into its own
        // options and the build script's and rebuilds the order from the
        // two; that order is the builder's argv order as well.
        let own = stow_types::upload_plan::BuildScriptInputs::from_directives(&[
            "cargo:rustc-link-arg=-Wl,--export-dynamic".to_owned(),
            "cargo:rustc-link-arg=-Wl,-z,relro".to_owned(),
        ]);
        let split = stow_types::upload_plan::ConsumerInputs::of(
            &parsed(&consumer),
            &own,
            "x86_64-unknown-linux-gnu",
        );
        assert_eq!(split.link_options, ["link-arg=-fuse-ld=mold"]);
        let mut rejoined = split.link_options;
        rejoined.extend(own.link_args);
        assert_eq!(rejoined, parsed(&builder).link_options);

        // The order the pin used to have, after the build script's
        // arguments, keys differently: the miss this change removes.
        let mut after = build_script.to_vec();
        after.push("-fuse-ld=mold");
        let old_builder = linking_unit_argv(&[], &after);
        assert_ne!(
            linux_compile_key(&old_builder),
            linux_compile_key(&consumer)
        );
    }

    /// A linking unit without build-script link arguments keeps the key it
    /// was published under, whichever side of the argv the pin sat on. The
    /// literal is the key published before the pin moved into `RUSTFLAGS`.
    #[test]
    fn a_linking_unit_without_build_script_link_args_keeps_its_published_key() {
        let phase = phase_rustflags("", "x86_64-unknown-linux-gnu");
        let builder_flags: Vec<&str> = phase.split_whitespace().collect();
        let key = linux_compile_key(&linking_unit_argv(&builder_flags, &[]));
        let previous = linux_compile_key(&linking_unit_argv(&[], &["-fuse-ld=mold"]));
        assert_eq!(key, previous);
        assert_eq!(
            key,
            "f2ca0f3dc52e71c1a855ac589c178463826917982b38da46fd269112e890229e"
        );
    }

    /// The pin is part of a linux-gnu task's flags and of no other
    /// task's.
    #[test]
    fn the_mold_pin_rides_the_rustflags_of_linux_gnu_tasks_only() {
        assert_eq!(
            phase_rustflags("--cfg a", "aarch64-unknown-linux-gnu"),
            "--cfg a -C link-arg=-fuse-ld=mold"
        );
        for target in [
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-linux-android",
        ] {
            assert_eq!(phase_rustflags("--cfg a", target), "--cfg a");
        }
    }

    #[test]
    fn unpack_crate_archive_keeps_the_bundled_lockfile() {
        let workspace_root = TempDir::new().expect("create workspace root");
        let archive_bytes = build_archive(
            "demo-1.2.3/Cargo.toml",
            b"[package]\nname = \"demo\"\nversion = \"1.2.3\"\nedition = \"2021\"\n",
            "demo-1.2.3/Cargo.lock",
            b"# bundled lockfile",
        );

        let manifest_path =
            unpack_crate_archive(workspace_root.path(), "demo", "1.2.3", &archive_bytes)
                .expect("unpack crate archive");

        assert_eq!(
            manifest_path,
            workspace_root.path().join("demo-1.2.3/Cargo.toml")
        );
        assert!(
            workspace_root.path().join("demo-1.2.3/Cargo.lock").exists(),
            "unpack must not delete the bundled Cargo.lock; preserve_lockfile reads it verbatim"
        );
    }

    #[test]
    fn wrapper_archive_extracts_only_for_a_preserved_lockfile() {
        let archive = build_archive(
            "itoa-1.0.15/Cargo.toml",
            b"[package]\nname = \"itoa\"\nversion = \"1.0.15\"\n",
            "itoa-1.0.15/Cargo.lock",
            b"# bundled lockfile\n",
        );
        let mut task = task_with_features(&[]);
        let ordinary = TempDir::new().unwrap();
        let (ordinary_checksum, lockfile) =
            super::wrapper_archive_inputs(&task, ordinary.path(), &archive).unwrap();
        assert!(lockfile.is_none());
        assert_eq!(std::fs::read_dir(ordinary.path()).unwrap().count(), 0);

        task.preserve_lockfile = true;
        let preserved = TempDir::new().unwrap();
        let (preserved_checksum, lockfile) =
            super::wrapper_archive_inputs(&task, preserved.path(), &archive).unwrap();
        assert_eq!(ordinary_checksum, preserved_checksum);
        assert_eq!(lockfile.as_deref(), Some("# bundled lockfile\n"));
        assert!(preserved.path().join("itoa-1.0.15/Cargo.toml").exists());
    }

    #[test]
    fn wrapper_archive_refuses_a_missing_preserved_lockfile() {
        let archive = build_archive(
            "itoa-1.0.15/Cargo.toml",
            b"[package]\nname = \"itoa\"\nversion = \"1.0.15\"\n",
            "itoa-1.0.15/src/lib.rs",
            b"",
        );
        let mut task = task_with_features(&[]);
        task.preserve_lockfile = true;
        let root = TempDir::new().unwrap();
        let error = super::wrapper_archive_inputs(&task, root.path(), &archive).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("ships no Cargo.lock to preserve")
        );
    }

    async fn prepare_mirror(
        namespace: &TempDir,
        task: &BuildTaskPayload,
    ) -> stow_types::error::Result<BuildWorkspace> {
        let dir = TempDir::new().expect("source workspace");
        let root = dir.path().to_path_buf();
        std::fs::write(root.join("Cargo.toml"), wrapper_manifest(task).unwrap()).unwrap();
        let workspace = BuildWorkspace {
            _tempdir: Some(dir),
            _mirror_lock: None,
            manifest_path: root.join("Cargo.toml"),
            workspace_root: root,
            capture_dir: PathBuf::new(),
            bundled_lockfile: None,
        };
        super::stabilize_workspace(
            workspace,
            &crate::workspace_mirror::MirrorTaskKey {
                task_id: task.task_id.clone(),
                preserve_lockfile: task.preserve_lockfile,
            },
            namespace.path().to_path_buf(),
        )
        .await
    }

    #[test]
    fn same_node_holds_the_capture_mirror_until_staging_finishes() {
        smol::block_on(async {
            use fs2::FileExt;
            let namespace = TempDir::new().unwrap();
            let mut task = task_with_features(&[]);
            task.task_id = namespace.path().display().to_string();
            let first = prepare_mirror(&namespace, &task).await.unwrap();
            let root = first.workspace_root().to_owned();
            let snapshot = first.capture_dir().join("live-output.rmeta");
            std::fs::write(&snapshot, b"active capture").unwrap();
            let other = crate::workspace_mirror::open_mirror_probe(&root);
            assert_eq!(
                other.try_lock_exclusive().unwrap_err().raw_os_error(),
                fs2::lock_contended_error().raw_os_error()
            );
            assert_eq!(std::fs::read(&snapshot).unwrap(), b"active capture");
            drop(first);
            other.try_lock_exclusive().unwrap();
            FileExt::unlock(&other).unwrap();

            let second = prepare_mirror(&namespace, &task).await.unwrap();
            assert_eq!(second.workspace_root(), root);
            assert!(!snapshot.exists());
            assert_eq!(
                other.try_lock_exclusive().unwrap_err().raw_os_error(),
                fs2::lock_contended_error().raw_os_error()
            );
            drop(second);
            std::fs::write(root.join("target"), b"not a directory").unwrap();
            let Err(error) = prepare_mirror(&namespace, &task).await else {
                panic!("phase directory cleanup must fail on a regular file");
            };
            assert!(
                error.to_string().contains("remove existing target dir"),
                "{error}"
            );
            other.try_lock_exclusive().unwrap();
            std::fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn distinct_node_profiles_preserve_each_others_capture_snapshots() {
        smol::block_on(async {
            let namespace = TempDir::new().expect("test namespace");
            let mut dev = task_with_features(&[]);
            dev.task_id = format!("{}-dev", namespace.path().display());
            let mut release = dev.clone();
            release.profile = stow_types::node_profile::NodeProfile::Release;
            release.task_id = format!("{}-release", namespace.path().display());
            assert_eq!(
                wrapper_manifest(&dev).unwrap(),
                wrapper_manifest(&release).unwrap()
            );

            let first = prepare_mirror(&namespace, &dev).await.unwrap();
            let snapshot = first.capture_dir().join("live-output.rmeta");
            std::fs::write(&snapshot, b"first node output").unwrap();
            let second = prepare_mirror(&namespace, &release).await.unwrap();
            let survived = std::fs::read(&snapshot);
            let distinct = first.workspace_root() != second.workspace_root();
            std::fs::remove_dir_all(first.workspace_root()).unwrap();
            if distinct {
                std::fs::remove_dir_all(second.workspace_root()).unwrap();
            }
            assert_eq!(
                survived.expect("second node must not delete the live snapshot"),
                b"first node output"
            );
            assert!(
                distinct,
                "different nodes must own different mutable workspaces"
            );
        });
    }

    pub(super) fn task_with_features(features: &[&str]) -> BuildTaskPayload {
        BuildTaskPayload {
            task_id: "itoa-task".to_owned(),
            attempt: 1,
            crate_name: CrateName::parse("itoa").expect("crate name"),
            version: CrateVersion::new(semver::Version::parse("1.0.15").expect("version")),
            features_json: FeaturesJson::canonicalize(
                features
                    .iter()
                    .map(|feature| (*feature).to_owned())
                    .collect(),
            )
            .expect("features"),
            target: TargetTriple::parse("aarch64-apple-darwin").expect("target"),
            rustc_version: WireRustcVersion::parse("1.91.1").expect("rustc version"),
            preserve_lockfile: false,
            host_side: false,
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
            dependency_subgraph: TaskSubgraph {
                root_deps: Vec::new(),
                nodes: Vec::new(),
            },
            profile: stow_types::node_profile::NodeProfile::Dev,
        }
    }

    #[test]
    fn dependency_evidence_must_match_a_freshly_resolved_phase() {
        use stow_types::public_cache::UnitInvocation;
        let task = task_with_features(&[]);
        let builder = TempDir::new().unwrap();
        let publisher = TempDir::new().unwrap();
        let workspace = |dir: &TempDir| {
            let root = dir.path();
            let (path, _) = smol::block_on(super::write_wrapper_package(
                &task,
                root,
                &"ab".repeat(32),
                None,
            ))
            .unwrap();
            super::resolution_build_workspace(path, root.to_owned())
        };
        let source = workspace(&builder);
        let resolved = workspace(&publisher);
        let graph = super::PhaseUnitGraph {
            phase: CargoSubcommand::Check,
            invocation: CargoInvocation::Native,
            target: None,
            units: std::sync::Arc::default(),
            metadata_replay: false,
            shared_host_library: false,
        };
        let files = smol::block_on(super::PhaseFiles::read(&source)).unwrap();
        let args =
            super::compilation_args(&source, &task, graph.phase, graph.invocation, false).unwrap();
        let inputs = files.inputs(&task, &args, "");
        let verify = |claim, spelling| {
            smol::block_on(super::verify_phase_inputs(
                &task,
                &resolved,
                std::slice::from_ref(&graph),
                claim,
                spelling,
            ))
        };
        verify(&inputs, UnitInvocation::Native).unwrap();
        assert!(verify(&inputs, UnitInvocation::Target).is_err());
        let mut changed = inputs.clone();
        changed.cargo_args[0] = "build".to_owned();
        assert!(verify(&changed, UnitInvocation::Native).is_err());
        let mut flags = inputs.clone();
        flags.rustflags = "-Copt-level=2".to_owned();
        assert!(verify(&flags, UnitInvocation::Native).is_err());
        let mut other = inputs.clone();
        other.task.attempt += 1;
        assert!(verify(&other, UnitInvocation::Native).is_err());
        std::fs::write(resolved.manifest_path(), b"changed manifest").unwrap();
        assert!(verify(&inputs, UnitInvocation::Native).is_err());
        std::fs::write(resolved.manifest_path(), files.manifest).unwrap();
        std::fs::write(
            resolved.workspace_root().join("Cargo.lock"),
            b"changed lock",
        )
        .unwrap();
        assert!(verify(&inputs, UnitInvocation::Native).is_err());
    }

    /// stow#817: a task with published dependencies that cannot read its
    /// slice fails with the slice error — building on would compile the
    /// closure the scheduler promised it would be served.
    #[test]
    fn a_task_whose_slice_cannot_be_read_fails_naming_the_slice() {
        let mut task = task_with_features(&[]);
        task.dependency_subgraph = TaskSubgraph {
            root_deps: vec![0],
            nodes: vec![SubgraphNode {
                crate_name: CrateName::parse("cfg-if").expect("crate name"),
                version: CrateVersion::new(semver::Version::new(1, 0, 4)),
                features_json: FeaturesJson::canonicalize(Vec::new()).expect("features"),
                host_side: false,
                keys_apart: false,
                deps: Vec::new(),
                profile: stow_types::node_profile::NodeProfile::Dev,
            }],
        };

        let error = smol::block_on(crate::consume::slices_for_task_with(
            &task,
            crate::consume::ScriptSlices::default(),
            |_, _| {
                Box::pin(async {
                    Err(stow_types::stow_error!(
                        "ftp://127.0.0.1 is not a supported registry scheme"
                    ))
                })
            },
        ))
        .expect_err("an unreadable slice fails the build");
        let text = format!("{error:#}");
        assert!(
            text.contains("index slice for aarch64-apple-darwin"),
            "names the slice: {text}"
        );
        assert!(text.contains("ftp"), "carries the underlying error: {text}");
    }

    /// A task with no dependency node has nothing published to consume,
    /// which the task itself says: no config, slice or registry is asked.
    #[test]
    fn a_task_without_dependencies_consumes_nothing() {
        let cache_dir = TempDir::new().expect("cache dir");
        let consumption = smol::block_on(super::stage_consumption_store(
            &crate::consume::Prefetch::default(),
            &task_with_features(&[]),
            &[],
        ))
        .expect("nothing to consume is not a failure");
        assert!(consumption.store_dir.is_none());
        assert!(consumption.artifacts.is_empty());
        assert_eq!(consumption.local_programs, []);
        assert!(
            std::fs::read_dir(cache_dir.path())
                .expect("cache dir")
                .next()
                .is_none(),
            "no slice was fetched"
        );
    }

    /// The release the ambient run toolchain's `rustc` reports — parsed
    /// from the same `rustc -vV` probe `verified_run_toolchain` runs.
    fn active_release() -> WireRustcVersion {
        let output = std::process::Command::new("rustc")
            .arg("-vV")
            .output()
            .expect("run rustc -vV");
        let verbose = String::from_utf8_lossy(&output.stdout);
        let release = verbose
            .lines()
            .find_map(|line| line.strip_prefix("release: "))
            .expect("rustc -vV reports a release");
        WireRustcVersion::parse(release).expect("active release parses")
    }

    /// The `host:` triple the ambient toolchain compiles for — the same
    /// `rustc -vV` probe `active_release` reads its release from.
    fn host_triple() -> String {
        let output = std::process::Command::new("rustc")
            .arg("-vV")
            .output()
            .expect("run rustc -vV");
        let verbose = String::from_utf8_lossy(&output.stdout);
        verbose
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .expect("rustc -vV reports a host triple")
            .to_owned()
    }

    /// A run toolchain whose `rustc -vV` release differs from the task's
    /// pinned `rustc_version` is refused by the once-per-task check —
    /// which both `build` and `closure::resolve` run before their first
    /// cargo invocation — naming the toolchain, its release, and the
    /// pinned version.
    #[test]
    fn a_mismatched_run_toolchain_is_refused_before_any_cargo() {
        let mut task = task_with_features(&[]);
        task.rustc_version = WireRustcVersion::parse("0.0.0").expect("mismatched version parses");
        let error = smol::block_on(super::verified_run_toolchain(&task))
            .expect_err("a toolchain reporting a different release must be refused");
        let message = format!("{error}");
        assert!(
            message.contains(&super::run_toolchain(&task)),
            "the refusal must name the run toolchain: {message}"
        );
        assert!(
            message.contains("0.0.0"),
            "the refusal must name the pinned version: {message}"
        );
        assert!(
            message.contains(&format!("rustc {}", active_release().as_str())),
            "the refusal must name the reported release: {message}"
        );
    }

    /// The same check passes when the toolchain's release equals the
    /// task's pin, returning the name the phases put on `RUSTUP_TOOLCHAIN`.
    #[test]
    fn a_matching_run_toolchain_verifies_and_returns_its_name() {
        let mut task = task_with_features(&[]);
        task.rustc_version = active_release();
        let toolchain = smol::block_on(super::verified_run_toolchain(&task))
            .expect("a toolchain reporting the pinned release verifies");
        assert_eq!(toolchain, super::run_toolchain(&task));
    }

    #[test]
    fn verify_rustc_vv_enforces_pinned_full_version_commit_hash() {
        let vv = "rustc 1.99.0 (a1b2c3d4e 2026-08-17)\nbinary: rustc\ncommit-hash: a1b2c3d4e0123456789abcdef0123456789abcde\nrelease: 1.99.0\n";
        let verified = super::verify_rustc_vv(
            "1.99.0",
            vv,
            "1.99.0",
            Some("rustc 1.99.0 (a1b2c3d4e 2026-08-17)"),
        )
        .expect("matching full version passes");
        assert_eq!(verified.full_version, "rustc 1.99.0 (a1b2c3d4e 2026-08-17)");

        let err = super::verify_rustc_vv(
            "1.99.0",
            vv,
            "1.99.0",
            Some("rustc 1.99.0 (bbbbbbbbb 2026-08-19)"),
        )
        .expect_err("mismatched commit hash must be refused");
        assert!(err.to_string().contains("bbbbbbbbb"), "{err}");
    }

    #[test]
    fn provisional_flag_parses_strictly() {
        assert!(!super::parse_provisional_flag("").expect("empty"));
        assert!(!super::parse_provisional_flag("0").expect("0"));
        assert!(!super::parse_provisional_flag("false").expect("false"));
        assert!(super::parse_provisional_flag("1").expect("1"));
        assert!(super::parse_provisional_flag("true").expect("true"));
        assert!(super::parse_provisional_flag("yes").is_err());
    }

    /// A subgraph carrying only the task's direct deps as leaves —
    /// enough to exercise the wrapper manifest's pin section/alias
    /// rules; the build-stage checks a full subgraph against the
    /// toolchain's own unit graph instead.
    fn leaf_pins(nodes: Vec<SubgraphNode>) -> TaskSubgraph {
        TaskSubgraph {
            root_deps: (0..nodes.len())
                .map(|index| u32::try_from(index).expect("test node count fits u32"))
                .collect(),
            nodes,
        }
    }

    fn dependency<'a>(manifest: &'a toml::Table, name: &str) -> &'a toml::Table {
        manifest["dependencies"][name]
            .as_table()
            .expect("dependency entry is a table")
    }

    #[test]
    fn wrapper_manifest_declares_identical_pins_once_across_node_identities() {
        let mut task = task_with_features(&[]);
        let dev = SubgraphNode {
            crate_name: CrateName::parse("serde").expect("crate name"),
            version: CrateVersion::new(semver::Version::parse("1.0.229").expect("version")),
            features_json: FeaturesJson::canonicalize(vec!["std".to_owned()]).expect("features"),
            host_side: true,
            keys_apart: false,
            deps: Vec::new(),
            profile: stow_types::node_profile::NodeProfile::Dev,
        };
        let mut release = dev.clone();
        release.profile = stow_types::node_profile::NodeProfile::Release;
        let mut explicit = dev.clone();
        explicit.keys_apart = true;
        let mut contextual = dev.clone();
        contextual.deps = vec![1];
        task.dependency_subgraph = leaf_pins(vec![dev, release, explicit, contextual]);
        let original = task.dependency_subgraph.clone();
        let manifest: toml::Table =
            toml::from_str(&wrapper_manifest(&task).expect("wrapper manifest"))
                .expect("generated manifest parses");
        assert_eq!(manifest["build-dependencies"].as_table().unwrap().len(), 1);
        assert_eq!(task.dependency_subgraph, original);

        task.dependency_subgraph.nodes[1].features_json =
            FeaturesJson::canonicalize(vec!["alloc".to_owned()]).expect("features");
        let error = wrapper_manifest(&task).expect_err("different feature sets conflict");
        assert!(error.to_string().contains("conflicting declarations"));
    }

    #[test]
    fn wrapper_manifest_keeps_default_features_when_task_lists_default() {
        let task = task_with_features(&["default", "std"]);
        let manifest: toml::Table =
            toml::from_str(&wrapper_manifest(&task).expect("wrapper manifest"))
                .expect("generated manifest parses");

        let dependency = dependency(&manifest, "itoa");
        assert_eq!(
            dependency["version"].as_str(),
            Some("=1.0.15"),
            "the task crate is pinned to the exact task version"
        );
        assert_eq!(
            dependency["features"].as_array().map(Vec::as_slice),
            Some([toml::Value::String("std".to_owned())].as_slice()),
            "non-default task features become the dependency's feature list"
        );
        assert!(
            dependency.get("default-features").is_none(),
            "a task listing \"default\" must not disable default features: {dependency:?}"
        );
    }

    #[test]
    fn wrapper_manifest_declares_a_host_side_task_as_a_build_dependency() {
        let mut task = task_with_features(&["std"]);
        task.host_side = true;
        let manifest: toml::Table =
            toml::from_str(&wrapper_manifest(&task).expect("wrapper manifest"))
                .expect("generated manifest parses");

        assert!(
            manifest["dependencies"]
                .as_table()
                .is_none_or(toml::map::Map::is_empty),
            "a host-side task declares no normal dependency"
        );
        let build_dependency = manifest["build-dependencies"]["itoa"]
            .as_table()
            .expect("the task crate is the wrapper's build-dependency");
        assert_eq!(
            build_dependency["version"].as_str(),
            Some("=1.0.15"),
            "the build-dependency pins the exact task version"
        );
        assert_eq!(
            build_dependency["features"].as_array().map(Vec::as_slice),
            Some([toml::Value::String("std".to_owned())].as_slice()),
        );
        assert_eq!(build_dependency["default-features"].as_bool(), Some(false),);
    }

    /// stow#431: without the scheduler's dep pins the wrapper's own
    /// resolution can land on a narrower feature set than the dep task
    /// published — cargo compiles the dep under a key nobody published
    /// and `dep_scan` fails the build. Each pin is an exact `=` version
    /// with the dep's published feature set, in the section matching the
    /// side its consumers compile it on.
    #[test]
    fn wrapper_manifest_pins_task_dependencies_to_their_published_identities() {
        let mut task = task_with_features(&["derive"]);
        task.dependency_subgraph = leaf_pins(vec![
            SubgraphNode {
                crate_name: CrateName::parse("serde_core").expect("crate name"),
                version: CrateVersion::new(semver::Version::parse("1.0.228").expect("version")),
                features_json: FeaturesJson::canonicalize(vec![
                    "alloc".to_owned(),
                    "std".to_owned(),
                ])
                .expect("features"),
                host_side: false,
                keys_apart: false,
                deps: Vec::new(),
                profile: stow_types::node_profile::NodeProfile::Dev,
            },
            SubgraphNode {
                crate_name: CrateName::parse("syn").expect("crate name"),
                version: CrateVersion::new(semver::Version::parse("2.0.106").expect("version")),
                features_json: FeaturesJson::canonicalize(vec!["default".to_owned()])
                    .expect("features"),
                host_side: true,
                keys_apart: false,
                deps: Vec::new(),
                profile: stow_types::node_profile::NodeProfile::Dev,
            },
        ]);
        let manifest: toml::Table =
            toml::from_str(&wrapper_manifest(&task).expect("wrapper manifest"))
                .expect("generated manifest parses");

        let dep = dependency(&manifest, "serde_core-v1_0_228");
        assert_eq!(dep["version"].as_str(), Some("=1.0.228"));
        assert_eq!(
            dep["package"].as_str(),
            Some("serde_core"),
            "an aliased pin names its real package"
        );
        assert_eq!(
            dep["features"].as_array().map(Vec::as_slice),
            Some(
                [
                    toml::Value::String("alloc".to_owned()),
                    toml::Value::String("std".to_owned())
                ]
                .as_slice()
            ),
            "the dep's published feature set is pinned verbatim"
        );
        assert_eq!(dep["default-features"].as_bool(), Some(false));

        let host_dep = manifest["build-dependencies"]["syn-v2_0_106"]
            .as_table()
            .expect("a host-side dep pin lands in build-dependencies");
        assert_eq!(host_dep["version"].as_str(), Some("=2.0.106"));
        assert_eq!(host_dep["package"].as_str(), Some("syn"));
        assert!(
            host_dep.get("features").is_none() && host_dep.get("default-features").is_none(),
            "a pin whose set is [\"default\"] resolves to cargo defaults: {host_dep:?}"
        );
        assert!(
            manifest["dependencies"].get("syn-v2_0_106").is_none(),
            "a host-side pin never lands in the target-side section"
        );
    }

    /// A pinned version with build metadata keys under a name cargo
    /// accepts: the `+` left in the alias failed `cargo fetch` for every
    /// task above `toml_datetime 1.1.2+spec-1.1.0` (stow#689).
    #[test]
    fn wrapper_manifest_pins_a_version_with_build_metadata_under_a_valid_alias() {
        let mut task = task_with_features(&["derive"]);
        task.dependency_subgraph = leaf_pins(vec![SubgraphNode {
            crate_name: CrateName::parse("toml_datetime").expect("crate name"),
            version: CrateVersion::new(
                semver::Version::parse("1.1.2+spec-1.1.0").expect("version"),
            ),
            features_json: FeaturesJson::canonicalize(vec!["default".to_owned()])
                .expect("features"),
            host_side: false,
            keys_apart: false,
            deps: Vec::new(),
            profile: stow_types::node_profile::NodeProfile::Dev,
        }]);
        let manifest: toml::Table =
            toml::from_str(&wrapper_manifest(&task).expect("wrapper manifest"))
                .expect("generated manifest parses");

        let deps = manifest["dependencies"]
            .as_table()
            .expect("dependencies table");
        let pin = &deps["toml_datetime-v1_1_2__spec-1_1_0"];
        assert_eq!(pin["version"].as_str(), Some("=1.1.2+spec-1.1.0"));
        assert_eq!(pin["package"].as_str(), Some("toml_datetime"));
        for name in deps.keys() {
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "cargo rejects the dependency name {name}"
            );
        }
    }

    /// Two semver-incompatible versions of one crate in a closure — and a
    /// pin at the task crate's own name — must all survive the generated
    /// manifest: a crate-name key keeps only the last insert (stow#431).
    #[test]
    fn wrapper_manifest_keeps_duplicate_crate_names_under_distinct_aliases() {
        let mut task = task_with_features(&["derive"]);
        let pin = |version: &str, host_side: bool| SubgraphNode {
            crate_name: CrateName::parse("syn").expect("crate name"),
            version: CrateVersion::new(semver::Version::parse(version).expect("version")),
            features_json: FeaturesJson::canonicalize(vec!["default".to_owned()])
                .expect("features"),
            host_side,
            keys_apart: false,
            deps: Vec::new(),
            profile: stow_types::node_profile::NodeProfile::Dev,
        };
        task.dependency_subgraph = leaf_pins(vec![
            pin("1.0.109", false),
            pin("2.0.106", false),
            SubgraphNode {
                crate_name: task.crate_name.clone(),
                version: CrateVersion::new(semver::Version::parse("9.9.9").expect("version")),
                features_json: FeaturesJson::canonicalize(Vec::new()).expect("features"),
                host_side: false,
                keys_apart: false,
                deps: Vec::new(),
                profile: stow_types::node_profile::NodeProfile::Dev,
            },
        ]);
        let manifest: toml::Table =
            toml::from_str(&wrapper_manifest(&task).expect("wrapper manifest"))
                .expect("generated manifest parses");

        let deps = manifest["dependencies"]
            .as_table()
            .expect("dependencies table");
        for (alias, version) in [
            ("syn-v1_0_109", "=1.0.109"),
            ("syn-v2_0_106", "=2.0.106"),
            ("itoa-v9_9_9", "=9.9.9"),
        ] {
            let dep = deps
                .get(alias)
                .and_then(toml::Value::as_table)
                .unwrap_or_else(|| panic!("pin {alias} must survive in the manifest"));
            assert_eq!(dep["version"].as_str(), Some(version));
        }
        assert_eq!(
            deps["itoa-v9_9_9"]["package"].as_str(),
            Some("itoa"),
            "the same-name pin points at the task crate's package"
        );
        assert_eq!(
            deps["itoa"]["version"].as_str(),
            Some("=1.0.15"),
            "the task crate's own declaration is untouched"
        );
    }

    /// stow#723: an outcome-3 host task pins its own target twin. Cargo
    /// rejects one package declared under two names across dependency
    /// kinds, so the twin's `[dependencies]` pin keys on the task entry's
    /// own `[build-dependencies]` name.
    #[test]
    fn wrapper_manifest_keeps_both_sides_of_a_renamed_library_unaliased() {
        // rust-ini exports the library as ini. A redundant package field on
        // just one side makes Cargo see two different dependency names.
        let mut task = task_with_features(&["default"]);
        task.host_side = true;
        task.crate_name = CrateName::parse("rust-ini").unwrap();
        task.version = CrateVersion::new(semver::Version::parse("0.20.0").unwrap());
        let twin = SubgraphNode {
            crate_name: task.crate_name.clone(),
            version: task.version.clone(),
            features_json: task.features_json.clone(),
            host_side: false,
            keys_apart: true,
            deps: Vec::new(),
            profile: stow_types::node_profile::NodeProfile::Dev,
        };
        task.dependency_subgraph = leaf_pins(vec![twin]);
        let manifest: toml::Table = toml::from_str(&wrapper_manifest(&task).unwrap()).unwrap();
        for section in ["dependencies", "build-dependencies"] {
            let pins = manifest[section].as_table().unwrap();
            assert_eq!(pins.len(), 1);
            let pin = pins["rust-ini"].as_table().unwrap();
            assert_eq!(pin["version"].as_str(), Some("=0.20.0"));
            assert!(!pin.contains_key("package"));
        }

        task.dependency_subgraph.nodes[0].host_side = true;
        assert!(wrapper_manifest(&task).is_err());
    }

    #[test]
    fn host_side_task_runs_each_phase_under_both_invocations() {
        let mut task = task_with_features(&["std"]);
        task.host_side = true;
        let invocations = phase_invocations(&task);
        assert_eq!(
            invocations.len(),
            2,
            "a host-side task produces the host units of both invocation spellings"
        );
        assert!(matches!(invocations[0], CargoInvocation::Native));
        assert!(matches!(invocations[1], CargoInvocation::Explicit));
        assert!(
            invocations[0]
                .host_library_env(&task, CargoSubcommand::Build, false)
                .unwrap()
                .is_none()
        );
        let (key, owner) = invocations[1]
            .host_library_env(&task, CargoSubcommand::Build, false)
            .unwrap()
            .unwrap();
        assert_eq!(key, crate::capture::STOW_BUILD_OWN_HOST_LIBRARY_ENV);
        assert_eq!(
            serde_json::from_str::<(CrateName, CrateVersion)>(&owner).unwrap(),
            (task.crate_name.clone(), task.version.clone())
        );
        task.host_side = false;
        assert!(
            invocations[1]
                .host_library_env(&task, CargoSubcommand::Build, false)
                .unwrap()
                .is_none()
        );

        let task = task_with_features(&["std"]);
        assert_eq!(
            phase_invocations(&task).len(),
            1,
            "a target-side task keeps its single task-target invocation"
        );
    }

    /// stow#736: a `KeysApart` target-side task at the runner's host
    /// triple runs and publishes both spellings like a host-side task;
    /// `KeysApart` at a cross target — whose own spelling is already
    /// explicit — and `KeysAsNative` at the host triple keep `[Task]`.
    #[test]
    fn flagged_target_side_task_at_host_triple_runs_both_invocations() {
        let mut task = task_with_features(&["std"]);
        task.target = TargetTriple::parse("x86_64-unknown-linux-gnu").expect("target");
        task.explicit_spelling = stow_types::public_cache::ExplicitSpelling::KeysApart;
        let invocations = phase_invocations(&task);
        assert_eq!(invocations.len(), 2);
        assert!(matches!(invocations[0], CargoInvocation::Native));
        assert!(matches!(invocations[1], CargoInvocation::Explicit));

        let mut cross = task_with_features(&["std"]);
        cross.target = TargetTriple::parse("wasm32-unknown-unknown").expect("target");
        cross.explicit_spelling = stow_types::public_cache::ExplicitSpelling::KeysApart;
        assert_eq!(
            phase_invocations(&cross).len(),
            1,
            "a cross target's task spelling is already the explicit one"
        );
    }

    #[test]
    fn host_side_phase_target_dirs_separate_the_invocations() {
        let run_dir = PathBuf::from("/tmp/run");
        assert_eq!(
            phase_target_dir(
                &run_dir,
                CargoSubcommand::Build,
                CargoInvocation::Native,
                false
            ),
            run_dir.join("target-build-native")
        );
        assert_eq!(
            phase_target_dir(
                &run_dir,
                CargoSubcommand::Build,
                CargoInvocation::Explicit,
                false
            ),
            run_dir.join("target-build-target")
        );
        assert_eq!(
            phase_target_dir(
                &run_dir,
                CargoSubcommand::Check,
                CargoInvocation::Task,
                false
            ),
            run_dir.join("target-check")
        );
    }

    #[test]
    fn independent_replays_keep_the_original_directory_shape() {
        let root = Path::new("run");
        for invocation in [
            CargoInvocation::Native,
            CargoInvocation::Explicit,
            CargoInvocation::Task,
        ] {
            let dir = |repeat| phase_target_dir(root, CargoSubcommand::Check, invocation, repeat);
            let first = dir(false);
            let second = dir(true);
            assert_ne!(first, second);
            assert_eq!(first.parent(), second.parent());
            assert_eq!(first.as_os_str().len(), second.as_os_str().len());
        }
    }

    #[test]
    fn wrapper_manifest_disables_default_features_when_task_omits_default() {
        let task = task_with_features(&["std"]);
        let manifest: toml::Table =
            toml::from_str(&wrapper_manifest(&task).expect("wrapper manifest"))
                .expect("generated manifest parses");

        let dependency = dependency(&manifest, "itoa");
        assert_eq!(dependency["version"].as_str(), Some("=1.0.15"));
        assert_eq!(
            dependency["features"].as_array().map(Vec::as_slice),
            Some([toml::Value::String("std".to_owned())].as_slice())
        );
        assert_eq!(
            dependency["default-features"].as_bool(),
            Some(false),
            "a task without \"default\" means --no-default-features"
        );
    }

    fn lockfile_package<'a>(lockfile: &'a toml::Table, name: &str) -> Option<&'a toml::Table> {
        lockfile["package"].as_array()?.iter().find_map(|package| {
            let package = package.as_table()?;
            (package["name"].as_str() == Some(name)).then_some(package)
        })
    }

    #[test]
    fn wrapper_lockfile_pins_task_crate_as_a_registry_package() {
        let task = task_with_features(&["default"]);
        let lockfile: toml::Table =
            toml::from_str(&wrapper_lockfile(&task, &"ab".repeat(32), None).expect("seed lock"))
                .expect("seed lockfile parses");

        let task_entry = lockfile_package(&lockfile, "itoa").expect("task crate entry");
        assert_eq!(task_entry["version"].as_str(), Some("1.0.15"));
        assert_eq!(
            task_entry["source"].as_str(),
            Some("registry+https://github.com/rust-lang/crates.io-index"),
            "the task crate must resolve out of the registry source dir, not a workspace path"
        );
        assert_eq!(
            task_entry["checksum"].as_str(),
            Some("ab".repeat(32).as_str()),
            "the tarball checksum pins even a yanked task version through the lock"
        );

        let wrapper = lockfile_package(&lockfile, "stow-ci-wrapper").expect("wrapper root entry");
        assert_eq!(
            wrapper["dependencies"].as_array().map(Vec::as_slice),
            Some([toml::Value::String("itoa".to_owned())].as_slice()),
            "the wrapper root names the task crate as cargo spells a name the lock holds once"
        );
    }

    /// stow#1604: every subgraph node is a locked package with the edges
    /// the task names, spelled as cargo spells them: a bare name while
    /// the lock holds one version of it, `name version` once it holds
    /// two.
    #[test]
    fn wrapper_lockfile_pins_every_subgraph_node_with_its_edges() {
        let mut task = task_with_features(&["default"]);
        let node = |name: &str, version: &str, deps: Vec<u32>| SubgraphNode {
            crate_name: CrateName::parse(name).expect("crate name"),
            version: CrateVersion::new(semver::Version::parse(version).expect("version")),
            features_json: FeaturesJson::canonicalize(Vec::new()).expect("features"),
            host_side: false,
            keys_apart: false,
            deps,
            profile: stow_types::node_profile::NodeProfile::Dev,
        };
        task.dependency_subgraph = TaskSubgraph {
            root_deps: vec![0, 1],
            nodes: vec![
                node("syn", "1.0.109", vec![2]),
                node("syn", "2.0.106", vec![2]),
                node("quote", "1.0.40", Vec::new()),
            ],
        };
        let lockfile: toml::Table =
            toml::from_str(&wrapper_lockfile(&task, &"ab".repeat(32), None).expect("seed lock"))
                .expect("seed lockfile parses");
        let strings = |package: &toml::Table| -> Vec<String> {
            package["dependencies"]
                .as_array()
                .expect("dependencies")
                .iter()
                .map(|dependency| dependency.as_str().expect("string").to_owned())
                .collect()
        };

        let packages = lockfile["package"].as_array().expect("packages");
        let names: Vec<_> = packages
            .iter()
            .map(|package| {
                let package = package.as_table().expect("table");
                format!(
                    "{} {}",
                    package["name"].as_str().expect("name"),
                    package["version"].as_str().expect("version")
                )
            })
            .collect();
        assert_eq!(
            names,
            [
                "itoa 1.0.15",
                "quote 1.0.40",
                "stow-ci-wrapper 0.0.0",
                "syn 1.0.109",
                "syn 2.0.106"
            ],
            "every node is one package, in cargo's order"
        );
        let itoa = lockfile_package(&lockfile, "itoa").expect("task entry");
        assert_eq!(strings(itoa), ["syn 1.0.109", "syn 2.0.106"]);
        let quote = lockfile_package(&lockfile, "quote").expect("quote entry");
        assert_eq!(
            quote["source"].as_str(),
            Some("registry+https://github.com/rust-lang/crates.io-index")
        );
        assert!(quote.get("dependencies").is_none());
        let wrapper = lockfile_package(&lockfile, "stow-ci-wrapper").expect("wrapper entry");
        assert_eq!(
            strings(wrapper),
            ["itoa", "quote", "syn 1.0.109", "syn 2.0.106"]
        );
    }

    fn serde_conflict(name: &str, version: &str) -> (BuildTaskPayload, String) {
        let mut task = task_with_features(&[]);
        task.crate_name = name.parse().unwrap();
        task.version = version.parse().unwrap();
        task.dependency_subgraph = leaf_pins(vec![SubgraphNode {
            crate_name: "serde_core".parse().unwrap(),
            version: "1.0.229".parse().unwrap(),
            features_json: FeaturesJson::canonicalize(Vec::new()).unwrap(),
            host_side: false,
            keys_apart: false,
            deps: Vec::new(),
            profile: task.profile.clone(),
        }]);
        let release = serde_json::json!({"name":"serde","vers":"1.0.229","yanked":true,
            "deps":[{"name":"serde_core","req":"=1.0.229","kind":"normal","optional":false}]})
        .to_string();
        (task, release)
    }

    fn extend_serde_lock(
        task: &BuildTaskPayload,
        message: &str,
        body: &str,
        lock: &str,
    ) -> Option<String> {
        smol::block_on(stow_types::wrapper::extend_resolution_lock(
            task,
            message,
            lock,
            async |name| {
                assert_eq!(name.as_str(), "serde");
                Ok(body.to_owned())
            },
        ))
        .unwrap()
    }

    #[test]
    fn inactive_parent_requires_a_unique_yanked_release_bound_to_the_active_child() {
        let (mut task, release) = serde_conflict("hashbrown", "0.16.1");
        let diagnostic = r#"error: failed to select a version for `serde_core`.
    ... required by package `serde v1.0.220`
    ... which satisfies dependency `serde = "^1.0.220"` of package `hashbrown v0.16.1`
versions that meet the requirements `=1.0.220` are: 1.0.220
  previously selected package `serde_core v1.0.229`"#;
        let lock = wrapper_lockfile(&task, &"ab".repeat(32), None).unwrap();
        let updated = extend_serde_lock(&task, diagnostic, &release, &lock).unwrap();
        let parsed = toml::from_str(&updated).unwrap();
        assert_eq!(
            lockfile_package(&parsed, "serde").unwrap()["version"].as_str(),
            Some("1.0.229")
        );
        assert_eq!(
            extend_serde_lock(
                &task,
                diagnostic.strip_prefix("error: ").unwrap(),
                &release,
                &lock
            ),
            Some(updated.clone())
        );
        assert!(extend_serde_lock(&task, diagnostic, &release, &updated).is_none());
        for body in [
            release.replace("true", "false"),
            release.replace("=1.0.229", "^1.0.229"),
            release.replace("=1.0.229", "=1.0.228"),
            release.replace("normal", "dev"),
            release.replace("normal", "unknown"),
            release.replace(
                r#""kind":"normal""#,
                r#""registry":"https://example.org/index""#,
            ),
            release.replace("false", "true"),
            [
                release.clone(),
                release.replace(r#""vers":"1.0.229""#, r#""vers":"1.0.230""#),
            ]
            .join("\n"),
        ] {
            assert!(extend_serde_lock(&task, diagnostic, &body, &lock).is_none());
        }
        for invalid in [
            diagnostic.replace("hashbrown v0.16.1", "hashbrown v0.16.0"),
            diagnostic.replace("v1.0.229", "v1.0.228"),
            diagnostic.replace("^1.0.220", "^2.0.0"),
            diagnostic.replace("serde v1.0.220", "serde v2.0.0"),
        ] {
            assert!(extend_serde_lock(&task, &invalid, &release, &lock).is_none());
        }
        task.preserve_lockfile = true;
        assert!(extend_serde_lock(&task, diagnostic, &release, &lock).is_none());
    }

    #[test]
    fn inactive_chain_reaches_an_exact_locked_child_of_an_active_package() {
        let indirect = r#"error: failed to select a version for `serde_derive`.
    ... required by package `serde v1.0.200`
    ... which satisfies dependency `serde = "^1.0.200"` of package `zbus v5.19.0`
    ... which satisfies dependency `zbus = "^5.19.0"` of package `dark-light v3.0.0`
  previously selected package `serde_derive v1.0.229`
    ... which satisfies dependency `serde_derive = "=1.0.229"` (locked to 1.0.229) of package `serde_core v1.0.229`"#;
        let (nested, release) = serde_conflict("dark-light", "3.0.0");
        let nested_lock = wrapper_lockfile(&nested, &"ab".repeat(32), None).unwrap();
        let derive = r#"error: failed to select a version for the requirement `serde_derive = "=1.0.229"`
  version 1.0.229 is yanked
required by package `serde_core v1.0.229`"#;
        let locked = extend_serde_lock(&nested, derive, &release, &nested_lock).unwrap();
        let resolved = extend_serde_lock(&nested, indirect, &release, &locked).unwrap();
        let parsed = toml::from_str(&resolved).unwrap();
        for name in ["serde", "serde_core", "serde_derive"] {
            assert_eq!(
                lockfile_package(&parsed, name).unwrap()["version"].as_str(),
                Some("1.0.229")
            );
        }
        for invalid in [
            indirect.replace("dark-light v3.0.0", "dark-light v3.0.1"),
            indirect.replace("zbus v5.19.0", "zbus v5.18.0"),
            indirect.replace("serde_core v1.0.229", "serde_core v1.0.228"),
            indirect.replace("locked to 1.0.229", "locked to 1.0.228"),
            indirect.replace("=1.0.229", "^1.0.229"),
            indirect.replace("zbus =", "other ="),
        ] {
            assert!(extend_serde_lock(&nested, &invalid, &release, &locked).is_none());
        }
    }

    #[test]
    fn only_exact_yanks_of_inactive_dependencies_can_extend_a_generated_lock() {
        let mut task = task_with_features(&[]);
        let message = r#"error: failed to select a version for the requirement `serde_derive = "=1.0.229"`
  version 1.0.229 is yanked
location searched: crates.io index
required by package `itoa v1.0.15`"#;
        let lock = wrapper_lockfile(&task, &"ab".repeat(32), None).unwrap();
        let extend = |task: &BuildTaskPayload, message: &str, lock: &str| {
            smol::block_on(stow_types::wrapper::extend_resolution_lock(
                task,
                message,
                lock,
                async |_| panic!("unexpected index lookup"),
            ))
            .unwrap()
        };
        let updated = extend(&task, message, &lock).unwrap();
        assert!(extend(&task, message, &updated).is_none());
        assert_eq!(
            extend(&task, message.strip_prefix("error: ").unwrap(), &lock),
            Some(updated)
        );
        for other in [
            message.replace("=1.", "^1."),
            message.replace("serde_derive", "itoa"),
            message.replace("1.0.15", "1.0.14"),
            message.replace("is yanked", "is missing"),
            message.replace("version 1.0.229", "version 1.0.230"),
        ] {
            assert!(extend(&task, &other, &lock).is_none());
        }
        task.preserve_lockfile = true;
        assert!(extend(&task, message, &lock).is_none());
    }

    #[test]
    fn wrapper_lockfile_ignores_unrelated_registry_pins_outside_the_task_graph() {
        let mut task = task_with_features(&[]);
        task.dependency_subgraph = TaskSubgraph {
            root_deps: vec![0],
            nodes: vec![SubgraphNode {
                crate_name: CrateName::parse("syn").unwrap(),
                version: CrateVersion::new(semver::Version::new(2, 0, 119)),
                features_json: FeaturesJson::canonicalize(Vec::new()).unwrap(),
                host_side: false,
                keys_apart: false,
                deps: Vec::new(),
                profile: stow_types::node_profile::NodeProfile::Dev,
            }],
        };
        let entry = |name, version, source, checksum| {
            let mut pin = toml::Table::new();
            for (field, value) in [("name", name), ("version", version), ("source", source)] {
                pin.insert(field.to_owned(), toml::Value::String(String::from(value)));
            }
            pin.insert(
                "dependencies".to_owned(),
                toml::Value::Array(vec![toml::Value::String("bogus".to_owned())]),
            );
            if checksum {
                pin.insert("checksum".to_owned(), toml::Value::String("ab".repeat(32)));
            }
            pin
        };
        let bundled = toml::to_string(&std::collections::BTreeMap::from([(
            "package",
            vec![
                entry("syn", "1.0.109", super::REGISTRY_SOURCE, true),
                entry("serde_derive", "1.0.229", super::REGISTRY_SOURCE, true),
                entry("private", "1.0.0", "git+https://example.org/private", true),
                entry("other", "1.0.0", super::REGISTRY_SOURCE, false),
            ],
        )]))
        .unwrap();
        let lock: toml::Table =
            toml::from_str(&wrapper_lockfile(&task, &"ab".repeat(32), Some(&bundled)).unwrap())
                .unwrap();
        assert_eq!(lock["package"].as_array().unwrap().len(), 3);
        assert!(lockfile_package(&lock, "serde_derive").is_none());
        assert_eq!(
            lockfile_package(&lock, "syn").unwrap()["version"].as_str(),
            Some("2.0.119")
        );
        let root = lockfile_package(&lock, super::WRAPPER_PACKAGE_NAME).unwrap();
        assert_eq!(root["dependencies"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn wrapper_lockfile_merges_the_bundled_lockfile() {
        let mut task = task_with_features(&["default"]);
        task.preserve_lockfile = true;
        let bundled = r#"
version = 4

[[package]]
name = "itoa"
version = "1.0.15"

[[package]]
name = "serde"
version = "1.0.228"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "11"

[[package]]
name = "dev-dep"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "22"
"#;
        let lockfile: toml::Table = toml::from_str(
            &wrapper_lockfile(&task, &"ab".repeat(32), Some(bundled)).expect("seed"),
        )
        .expect("merged seed parses");

        // The bundled source-less root entry for the task crate is rewritten
        // as the registry package it becomes in the wrapper graph.
        let task_entry = lockfile_package(&lockfile, "itoa").expect("task entry");
        assert_eq!(
            task_entry["source"].as_str(),
            Some("registry+https://github.com/rust-lang/crates.io-index")
        );
        assert_eq!(
            task_entry["checksum"].as_str(),
            Some("ab".repeat(32).as_str())
        );
        // Every other bundled pin seeds the resolve verbatim — dev-deps
        // included; cargo prunes what the wrapper graph cannot reach.
        assert_eq!(
            lockfile_package(&lockfile, "serde").expect("serde")["checksum"].as_str(),
            Some("11")
        );
        assert_eq!(
            lockfile_package(&lockfile, "dev-dep").expect("dev-dep")["checksum"].as_str(),
            Some("22")
        );
        assert!(lockfile_package(&lockfile, "stow-ci-wrapper").is_some());
    }

    #[test]
    fn verify_preserved_lockfile_accepts_a_pruned_wrapper_resolution() {
        let task = task_with_features(&["default"]);
        let bundled = r#"
version = 4

[[package]]
name = "itoa"
version = "1.0.15"

[[package]]
name = "serde"
version = "1.0.228"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "11"

[[package]]
name = "dev-dep"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "22"
"#;
        // What `cargo fetch` legitimately rewrites: the unreachable
        // dev-dependency is pruned, the task crate's source-less root entry
        // gains its registry source+checksum, and the wrapper root lands.
        let resolved = r#"
version = 4

[[package]]
name = "itoa"
version = "1.0.15"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ab"

[[package]]
name = "serde"
version = "1.0.228"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "11"

[[package]]
name = "stow-ci-wrapper"
version = "0.0.0"
dependencies = ["itoa"]
"#;
        verify_preserved_lockfile(bundled, resolved, &task)
            .expect("a pruned wrapper resolution preserves every bundled pin");
    }

    #[test]
    fn verify_preserved_lockfile_rejects_a_moved_or_added_pin() {
        let task = task_with_features(&["default"]);
        let bundled = r#"
version = 4

[[package]]
name = "itoa"
version = "1.0.15"

[[package]]
name = "serde"
version = "1.0.228"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "11"
"#;
        // A package the bundled lockfile never pinned — the bundled lock is
        // inconsistent with the manifests, the failure `cargo install
        // --locked` would report.
        let added = r#"
version = 4

[[package]]
name = "itoa"
version = "1.0.15"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ab"

[[package]]
name = "serde"
version = "1.0.228"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "11"

[[package]]
name = "quote"
version = "1.0.47"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "33"
"#;
        let error = verify_preserved_lockfile(bundled, added, &task)
            .expect_err("an added package means the bundled lockfile was inconsistent");
        assert!(
            error.to_string().contains("quote 1.0.47"),
            "error names the package the bundled lockfile did not pin: {error}"
        );

        // A moved pin: same name+version, different checksum.
        let moved = added.replacen("checksum = \"11\"", "checksum = \"99\"", 1);
        let error = verify_preserved_lockfile(bundled, &moved, &task)
            .expect_err("a moved checksum must fail");
        assert!(
            error.to_string().contains("serde 1.0.228"),
            "error names the package whose pin moved: {error}"
        );
    }

    pub(super) fn build_archive(
        manifest_path: &str,
        manifest_bytes: &[u8],
        lockfile_path: &str,
        lockfile_bytes: &[u8],
    ) -> Vec<u8> {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(encoder);
        append_file(&mut builder, manifest_path, manifest_bytes);
        append_file(&mut builder, lockfile_path, lockfile_bytes);
        let encoder = builder.into_inner().expect("finish tar archive");
        encoder.finish().expect("finish gzip archive")
    }

    fn append_file<W: Write>(builder: &mut tar::Builder<W>, path: &str, contents: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_size(u64::try_from(contents.len()).expect("contents length fits in u64"));
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, path, contents)
            .expect("append archive entry");
    }

    /// Run one offline phase inside the sandbox without the capture drain.
    async fn cargo_probe_output(
        root: &Path,
        target_dir: &Path,
        msvc: &super::MsvcToolchain,
        target: &str,
        (phase, cargo_args): (CargoSubcommand, &[&str]),
        extra_env: &[(String, String)],
        cargo_home: &Path,
    ) -> std::process::Output {
        // As in phase zero, resolve the lock before granting read-only access.
        if !root.join("Cargo.lock").exists() {
            let status = async_process::Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(root)
                .env("CARGO_HOME", cargo_home)
                .status()
                .await
                .expect("prepare probe lockfile");
            assert!(status.success());
        }
        let capture_dir = root.join(".stow-rustc-capture");
        std::fs::create_dir_all(&capture_dir).expect("capture dir");
        let tools_dir = TempDir::new().expect("tools dir");
        let workspace = BuildWorkspace {
            _tempdir: None,
            _mirror_lock: None,
            manifest_path: root.join("Cargo.toml"),
            workspace_root: root.to_path_buf(),
            capture_dir,
            bundled_lockfile: None,
        };
        let exe = std::env::consts::EXE_SUFFIX;
        let wrappers = stow_shim::WrapperShimPaths {
            rustc_wrapper: tools_dir.path().join(format!("stow-rustc-wrapper{exe}")),
            cc_launcher: tools_dir.path().join(format!("stow-cc-launcher{exe}")),
            cc_compiler: tools_dir.path().join(format!("stow-cc{exe}")),
            cxx_compiler: tools_dir.path().join(format!("stow-cxx{exe}")),
            bs_launcher: tools_dir.path().join(format!("stow-bs-launcher{exe}")),
            test_runner: tools_dir.path().join(format!("stow-test-runner{exe}")),
        };
        let wrapper = std::env::current_exe().expect("current exe");
        let setup = super::PhaseSetup {
            workspace: &workspace,
            cargo_home,
            wrappers: &wrappers,
            runtime_wrapper: &wrapper,
            capture_wrapper: &wrapper,
            rustflags: "",
            target,
            consume_store: None,
        };
        let (sandbox, _collector) = super::phase_sandbox(&setup, target_dir, msvc)
            .await
            .expect("phase sandbox");

        let mut command = sandbox
            .command("cargo")
            .args([phase.as_str(), "--offline", "--quiet"])
            .args(cargo_args.iter().copied())
            // The phase command pins both, and cargo then ignores what
            // the cargo home configures for them. With no shim to name,
            // the empty wrapper is cargo's spelling of "none".
            .env("RUSTFLAGS", setup.rustflags)
            .env("RUSTC_WRAPPER", "")
            .env(
                "CARGO_TARGET_DIR",
                super::path_arg(target_dir).expect("utf8 target dir"),
            )
            .env(
                "CARGO_BUILD_BUILD_DIR",
                super::path_arg(target_dir).expect("utf8 target dir"),
            )
            .env(
                "CARGO_HOME",
                super::path_arg(cargo_home).expect("utf8 cargo home"),
            )
            .env(
                "RUSTUP_HOME",
                super::path_arg(&super::rustup_home().expect("rustup home"))
                    .expect("utf8 rustup home"),
            )
            .current_dir(root);
        for (key, value) in &msvc.env {
            command = command.env(
                super::os_str_arg(key).expect("utf8 env key"),
                super::os_str_arg(value).expect("utf8 env value"),
            );
        }
        for (key, value) in extra_env {
            command = command.env(key, value);
        }
        command.output().await.expect("sandboxed cargo phase")
    }

    async fn cargo_build_probe(
        root: &Path,
        target_dir: &Path,
        msvc: &super::MsvcToolchain,
        target: &str,
        cargo_args: &[&str],
        extra_env: &[(String, String)],
        cargo_home: &Path,
    ) {
        let output = cargo_probe_output(
            root,
            target_dir,
            msvc,
            target,
            (CargoSubcommand::Build, cargo_args),
            extra_env,
            cargo_home,
        )
        .await;
        assert!(
            output.status.success(),
            "cargo build failed inside the sandbox ({}):\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// A build script is a host binary, so compiling one runs the linker
    /// inside the sandbox. Windows checks the same thing in
    /// `the_target_c_compiler_runs_inside_the_phase_sandbox`, whose
    /// build script does this and more: a sandbox of its own would
    /// grant the machine's toolchain trees to one more container, and
    /// that takes minutes there.
    #[cfg(not(windows))]
    #[test]
    fn a_build_script_compiles_inside_the_phase_sandbox() {
        smol::block_on(async {
            let workspace_root = super::sandbox_tempdir().await.expect("workspace root");
            let root = workspace_root.path();
            std::fs::create_dir_all(root.join("src")).expect("src dir");
            std::fs::write(
                root.join("Cargo.toml"),
                "[package]\nname = \"stow-sandbox-probe\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[dependencies]\n",
            )
            .expect("write manifest");
            std::fs::write(root.join("src/lib.rs"), "pub fn probe() {}\n").expect("write lib");
            // The whole point: cargo compiles and runs this as a host
            // executable, which is the step that needs a working linker.
            std::fs::write(
                root.join("build.rs"),
                "fn main() { println!(\"cargo::rustc-check-cfg=cfg(probe)\"); }\n",
            )
            .expect("write build script");

            let target_dir = super::sandbox_tempdir().await.expect("target dir");
            let host = host_triple();
            let msvc = super::MsvcToolchain::resolve(&host).expect("MSVC toolchain");
            let cargo_home = cargo_home().expect("cargo home");
            cargo_build_probe(root, target_dir.path(), &msvc, &host, &[], &[], &cargo_home).await;
        });
    }

    /// stow#999: a build script that tries to reach the network fails inside
    /// the phase sandbox and never connects, so an impure crate cannot enter
    /// the public cache.
    #[cfg(not(windows))]
    #[test]
    fn a_build_script_cannot_reach_the_network_inside_the_phase_sandbox() {
        smol::block_on(async {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
            listener
                .set_nonblocking(true)
                .expect("nonblocking loopback listener");
            let addr = listener.local_addr().expect("listener addr");

            let workspace_root = super::sandbox_tempdir().await.expect("workspace root");
            let root = workspace_root.path();
            std::fs::create_dir_all(root.join("src")).expect("src dir");
            std::fs::write(
                root.join("Cargo.toml"),
                "[package]\nname = \"stow-net-probe\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[dependencies]\n",
            )
            .expect("write manifest");
            std::fs::write(root.join("src/lib.rs"), "pub fn probe() {}\n").expect("write lib");
            std::fs::write(
                root.join("build.rs"),
                format!(
                    "fn main() {{\n    std::net::TcpStream::connect(\"{addr}\").expect(\"network connect\");\n}}\n"
                ),
            )
            .expect("write build script");

            let target_dir = super::sandbox_tempdir().await.expect("target dir");
            let host = host_triple();
            let msvc = super::MsvcToolchain::resolve(&host).expect("MSVC toolchain");
            let cargo_home = cargo_home().expect("cargo home");
            let output = cargo_probe_output(
                root,
                target_dir.path(),
                &msvc,
                &host,
                (CargoSubcommand::Build, &[]),
                &[],
                &cargo_home,
            )
            .await;
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success(),
                "build script unexpectedly reached the network inside the phase sandbox"
            );
            assert!(
                stderr.contains("network connect"),
                "expected build.rs to compile, run, and fail on TcpStream::connect, got:\n{stderr}"
            );
            assert!(
                matches!(
                    listener.accept(),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
                ),
                "sandboxed build script reached the loopback listener"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_build_home_resolves_symlink_parents_before_creating_the_leaf() {
        let root = TempDir::new().unwrap();
        let parent = root.path().join("resolved");
        let child = parent.join("child");
        std::fs::create_dir_all(&child).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&child, &link).unwrap();
        for leaf in [".cargo", ".rustup"] {
            let home = super::phase_home(&link.join("..").join(leaf)).unwrap();
            assert_eq!(home, parent.canonicalize().unwrap().join(leaf));
            assert!(!home.exists());
        }
    }

    /// `std::fs::canonicalize` must work inside the phase sandbox on every
    /// platform: `aws-lc-sys`'s build script canonicalizes its working
    /// directory and panics when it cannot (stow#1419). On Windows the call
    /// ends in `GetFinalPathNameByHandleW`, which queries the mount manager
    /// device an `AppContainer` token is refused unless the sandbox opens it
    /// to the container.
    ///
    /// The build script canonicalizes the three kinds of path a real build
    /// script reaches: the crate's manifest directory, its `OUT_DIR`, and a
    /// source directory under the cargo registry, and reports every failure
    /// with its path and OS error.
    #[test]
    fn a_build_script_canonicalizes_its_paths_inside_the_phase_sandbox() {
        smol::block_on(async {
            let cargo_home = cargo_home().expect("cargo home");
            let cargo_home = super::phase_home(&cargo_home.join("registry").join("..")).unwrap();
            assert!(cargo_home.is_absolute() && !cargo_home.ends_with(".."));
            // Any unpacked registry crate stands for a dependency's source:
            // the sandbox grants the registry read-only, and the paths a
            // dependency's build script canonicalizes sit under it.
            let registry_source = registry_source_dir(&cargo_home);

            let workspace_root = super::sandbox_tempdir().await.expect("workspace root");
            let root = workspace_root.path();
            std::fs::create_dir_all(root.join("src")).expect("src dir");
            std::fs::write(
                root.join("Cargo.toml"),
                "[package]\nname = \"stow-canonicalize-probe\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[dependencies]\n",
            )
            .expect("write manifest");
            std::fs::write(root.join("src/lib.rs"), "pub fn probe() {}\n").expect("write lib");
            std::fs::write(
                root.join("build.rs"),
                r#"fn main() {
    let mut failures = Vec::new();
    for name in ["CARGO_MANIFEST_DIR", "OUT_DIR", "STOW_PROBE_REGISTRY_SOURCE"] {
        let path = std::env::var(name).unwrap_or_else(|error| panic!("{name}: {error}"));
        if let Err(error) = std::fs::canonicalize(&path) {
            failures.push(format!("{name} ({path}): {error}"));
        }
    }
    assert!(
        failures.is_empty(),
        "std::fs::canonicalize failed inside the sandbox:\n{}",
        failures.join("\n"),
    );
}
"#,
            )
            .expect("write build script");

            let target_dir = super::sandbox_tempdir().await.expect("target dir");
            let host = host_triple();
            let msvc = super::MsvcToolchain::resolve(&host).expect("MSVC toolchain");
            cargo_build_probe(
                root,
                target_dir.path(),
                &msvc,
                &host,
                &[],
                &[(
                    "STOW_PROBE_REGISTRY_SOURCE".to_owned(),
                    super::path_arg(&registry_source).expect("utf8 registry source path"),
                )],
                &cargo_home,
            )
            .await;
        });
    }

    /// An unpacked crate under `$CARGO_HOME/registry/src`, which the host's
    /// own build of this test binary has left there.
    fn registry_source_dir(cargo_home: &Path) -> PathBuf {
        let sources = cargo_home.join("registry").join("src");
        std::fs::read_dir(&sources)
            .unwrap_or_else(|error| panic!("read {}: {error}", sources.display()))
            .flatten()
            .filter_map(|index| std::fs::read_dir(index.path()).ok())
            .flat_map(std::iter::Iterator::flatten)
            .map(|entry| entry.path())
            .find(|path| path.is_dir())
            .unwrap_or_else(|| panic!("no unpacked crate under {}", sources.display()))
    }

    /// `Machine` field of the COFF file header: `IMAGE_FILE_MACHINE_AMD64`.
    #[cfg(all(windows, target_arch = "x86_64"))]
    const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

    /// `Machine` field of the COFF file header: `IMAGE_FILE_MACHINE_ARM64`.
    #[cfg(all(windows, target_arch = "x86_64"))]
    const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

    /// The `Machine` field of a PE image's COFF file header: the PE
    /// signature's offset is the `u32` at 0x3C (`e_lfanew`), and the
    /// field is the `u16` right after the four signature bytes
    /// `PE\0\0`.
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn pe_machine(path: &Path) -> u16 {
        let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("read {path:?}: {error}"));
        let offset = u32::from_le_bytes(
            bytes[0x3C..0x40]
                .try_into()
                .expect("e_lfanew is four bytes"),
        ) as usize;
        assert_eq!(
            &bytes[offset..offset + 4],
            b"PE\0\0",
            "{path:?} has no PE signature at {offset:#x}"
        );
        u16::from_le_bytes([bytes[offset + 4], bytes[offset + 5]])
    }

    /// The `Machine` field a COFF object file starts with: no DOS stub,
    /// so the file header is at offset 0.
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn coff_object_machine(path: &Path) -> u16 {
        let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("read {path:?}: {error}"));
        u16::from_le_bytes([bytes[0], bytes[1]])
    }

    /// The `find-msvc-tools` source the registry holds — what a build
    /// script depends on to ask the lookup the `cc` crate asks.
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn registry_find_msvc_tools(cargo_home: &Path) -> PathBuf {
        let mut found = Vec::new();
        for index in std::fs::read_dir(cargo_home.join("registry").join("src"))
            .expect("read the cargo registry sources")
        {
            for source in std::fs::read_dir(index.expect("registry index entry").path())
                .expect("read a registry index directory")
            {
                let source = source.expect("registry source entry").path();
                if source
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("find-msvc-tools-"))
                {
                    found.push(source);
                }
            }
        }
        found.sort();
        found
            .pop()
            .expect("the cargo registry holds no find-msvc-tools source")
    }

    #[cfg(windows)]
    #[test]
    fn bindgen_can_load_libclang_inside_the_phase_sandbox() {
        smol::block_on(async {
            let workspace = TempDir::new().unwrap();
            let root = workspace.path();
            std::fs::create_dir(root.join("src")).unwrap();
            std::fs::write(
                root.join("Cargo.toml"),
                "[package]\nname = \"clang-probe\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .unwrap();
            std::fs::write(root.join("src/lib.rs"), "").unwrap();
            std::fs::write(
                root.join("build.rs"),
                include_str!("../tests/fixtures/libclang_probe.rs"),
            )
            .unwrap();
            let target_dir = TempDir::new().unwrap();
            let host = host_triple();
            let msvc = super::MsvcToolchain::resolve(&host).unwrap();
            cargo_build_probe(
                root,
                target_dir.path(),
                &msvc,
                &host,
                &[],
                &[],
                &cargo_home().unwrap(),
            )
            .await;
        });
    }

    #[test]
    fn sandbox_passes_an_explicit_visual_studio_version() {
        assert_eq!(
            toolchain_env_names(
                "x86_64-pc-windows-msvc",
                [
                    "VisualStudioVersion",
                    "CMAKE_GENERATOR",
                    "CMAKE_GENERATOR_INSTANCE",
                    "CMAKE_TOOLCHAIN_FILE"
                ]
                .into_iter()
                .map(str::to_owned)
            ),
            [
                "VisualStudioVersion",
                "CMAKE_GENERATOR",
                "CMAKE_GENERATOR_INSTANCE",
                "CMAKE_TOOLCHAIN_FILE"
            ]
        );
    }

    // This is a diagnostic control only. Production always compares full
    // archive bytes, including the name and symbol tables.
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn check_archive_control(
        original: &(PathBuf, stow_types::upload_plan::BuildScriptInputs),
        nested: &(PathBuf, stow_types::upload_plan::BuildScriptInputs),
    ) {
        use std::io::Read;
        let members = |dir: &Path, file: &stow_types::artifact::OutDirFile| {
            let mut bytes = Vec::new();
            stow_types::native_capture::open_generated(dir, file)
                .unwrap()
                .read_to_end(&mut bytes)
                .unwrap();
            let archive = object::read::archive::ArchiveFile::parse(bytes.as_slice()).unwrap();
            let objects = archive
                .members()
                .map(|item| {
                    let member = item.unwrap();
                    blake3::hash(member.data(&bytes[..]).unwrap())
                })
                .collect::<Vec<_>>();
            assert!(!objects.is_empty());
            objects
        };
        let (first, second) = (&original.1.generated, &nested.1.generated);
        assert_eq!(first.len(), second.len());
        for (a, b) in first.iter().zip(second) {
            assert_eq!(a.relative_path, b.relative_path);
            if a.sha256 != b.sha256 {
                assert_eq!(members(&original.0, a), members(&nested.0, b));
            }
        }
    }

    // The incident's cc passes relative object names to lib.exe but still
    // divides batches by absolute path length. Pin both ends of that build
    // edge independently of the builder workspace's own dependency graph.
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn arm64_replay_preserves_native_dependency_inputs() {
        let (original, replay) = native_replay_inputs("0.47.0", "1.13.0");
        assert_eq!(original.exact_mismatch(&replay), None);
    }

    // Before cc switched to relative names, even two equal-width roots
    // changed the archive. Those bytes must still prevent a cache hit.
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn arm64_replay_rejects_absolute_archive_member_paths() {
        let (original, replay) = native_replay_inputs("0.45.0", "1.4.7");
        assert!(!original.exact_matches(&replay));
        assert_ne!(original.archives, replay.archives);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    fn native_replay_inputs(
        version: &str,
        cc: &str,
    ) -> (
        stow_types::upload_plan::BuildScriptInputs,
        stow_types::upload_plan::BuildScriptInputs,
    ) {
        use stow_types::upload_plan::BuildScriptInputs;
        const TARGET: &str = "aarch64-pc-windows-msvc";
        // Fetch before granting the registry read-only to each sandbox.
        // Concurrent tests must not unpack into a registry already in use.
        let cargo_home = TempDir::new().unwrap();
        let workspace = TempDir::new().unwrap();
        let root = workspace.path();
        let manifest = serde_json::json!({
            "package": {"name": "native-replay", "version": "0.0.0", "edition": "2024"},
            "build-dependencies": {"cc": format!("={cc}")},
            "dependencies": {"aws-lc-sys": {
                "version": format!("={version}"), "default-features": false, "features": ["prebuilt-nasm"]
            }}
        });
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(root.join("Cargo.toml"), toml::to_string(&manifest).unwrap()).unwrap();
        std::fs::write(root.join("src/lib.rs"), "extern crate aws_lc_sys;").unwrap();
        let fetched = std::process::Command::new("cargo")
            .args(["fetch", "--target", TARGET])
            .current_dir(root)
            .env("CARGO_HOME", cargo_home.path())
            .status()
            .expect("fetch the native replay fixture");
        assert!(fetched.success());
        let lock = std::fs::read_to_string(root.join("Cargo.lock")).unwrap();
        let packages = toml::from_str::<toml::Table>(&lock).unwrap();
        let archivers: Vec<_> = packages["package"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["name"].as_str() == Some("cc"))
            .map(|p| p["version"].as_str().unwrap())
            .collect();
        assert_eq!(archivers, [cc]);
        let run_dir = TempDir::new().unwrap();
        let msvc = super::MsvcToolchain::resolve(TARGET).unwrap();
        let capture = async |parent: &Path, repeat| {
            let dir = phase_target_dir(
                parent,
                CargoSubcommand::Check,
                CargoInvocation::Task,
                repeat,
            );
            std::fs::create_dir_all(&dir).unwrap();
            let output = cargo_probe_output(
                root,
                &dir,
                &msvc,
                TARGET,
                (
                    CargoSubcommand::Check,
                    &["--target", TARGET, "--release", "--message-format=json"],
                ),
                &[],
                cargo_home.path(),
            )
            .await;
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let script = cargo_metadata::Message::parse_stream(output.stdout.as_slice())
                .find_map(|message| match message.unwrap() {
                    cargo_metadata::Message::BuildScriptExecuted(script)
                        if script
                            .package_id
                            .repr
                            .ends_with(&format!("#aws-lc-sys@{version}")) =>
                    {
                        Some(script)
                    }
                    _ => None,
                })
                .expect("native build script");
            let dirs = script
                .linked_paths
                .iter()
                .filter_map(|p| p.as_str().strip_prefix("native=").map(PathBuf::from))
                .collect::<Vec<_>>();
            let inputs = stow_types::native_capture::compiler_inputs(
                "aws_lc_sys",
                Some(script.out_dir.as_std_path()),
                &dirs,
                Some(root),
            )
            .unwrap();
            let inputs = BuildScriptInputs::of(inputs.as_ref());
            assert!(!inputs.generated.is_empty() && !inputs.archives.is_empty());
            (script.out_dir.into_std_path_buf(), inputs)
        };
        smol::block_on(async {
            let original = capture(run_dir.path(), false).await;
            let replay = capture(run_dir.path(), true).await;
            assert_ne!(original.0, replay.0);
            check_archive_control(&original, &replay);
            (original.1, replay.1)
        })
    }

    /// What a cross `-windows-msvc` task sees inside the phase sandbox.
    /// It runs on an x64 host for `aarch64-pc-windows-msvc`, one
    /// sandbox for all of it because a sandbox of its own grants the
    /// machine's toolchain trees to one more container, which takes
    /// minutes there.
    ///
    /// The probe crate declares `crate-type = ["cdylib", "rlib"]`, so
    /// rustc links a DLL for ARM64 with the target's `link.exe` and its
    /// CRT and Windows SDK libraries (the failure of stow#1421: the
    /// host's `LIB` made `link.exe` take the x64 import libraries),
    /// while its build script is a host binary linked for x64 — and
    /// that build script, like the `cc` crate, asks `find_msvc_tools`
    /// for the target's `cl.exe` with no `CC_<target>` set (the failure
    /// of stow#708, where the host's `cl.exe` answered and an arm64
    /// task compiled C for x86-64) and compiles a C file with it. Both
    /// the sandbox's `PATH` and its linker environment come from
    /// `MsvcToolchain`, which also keeps Git for Windows' msys `link`
    /// — unable to start inside an `AppContainer` — from being the
    /// linker rustc picks.
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn a_cross_msvc_task_links_and_compiles_for_its_target_inside_the_phase_sandbox() {
        smol::block_on(async {
            const TARGET: &str = "aarch64-pc-windows-msvc";
            let cargo_home = cargo_home().expect("cargo home");
            let workspace_root = super::sandbox_tempdir().await.expect("workspace root");
            let root = workspace_root.path();
            std::fs::create_dir_all(root.join("src")).expect("src dir");
            std::fs::write(
                root.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"stow-sandbox-probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n\
                     [lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n\n\
                     [build-dependencies]\nfind-msvc-tools = {{ path = '{}' }}\n",
                    registry_find_msvc_tools(&cargo_home).display()
                ),
            )
            .expect("write manifest");
            std::fs::write(
                root.join("src/lib.rs"),
                "#[unsafe(no_mangle)]\npub extern \"C\" fn stow_probe() -> u32 {\n    7\n}\n",
            )
            .expect("write lib");
            for (file, contents) in [
                ("probe.c", include_str!("../tests/fixtures/msvc/probe.c")),
                ("build.rs", include_str!("../tests/fixtures/msvc/build.rs")),
                (
                    "CMakeLists.txt",
                    include_str!("../tests/fixtures/msvc/CMakeLists.txt"),
                ),
            ] {
                std::fs::write(root.join(file), contents).expect("write the MSVC probe");
            }
            let control = TempDir::new().expect("host CMake build directory");
            let host = async_process::Command::new("cmake")
                .arg("-S")
                .arg(root)
                .arg("-B")
                .arg(control.path())
                .args(["-A", "ARM64", "-Thost=x64"])
                .output()
                .await
                .expect("run CMake on the host");
            assert!(host.status.success(), "host CMake failed: {host:?}");
            let read_host = |file| {
                std::fs::read_to_string(control.path().join(file))
                    .expect("read CMake host selection")
            };
            let instance = read_host("instance");
            assert!(
                !instance.is_empty(),
                "host CMake did not select an instance"
            );

            let target_dir = super::sandbox_tempdir().await.expect("target dir");
            let probe_object = target_dir.path().join("probe.obj");
            let msvc =
                super::MsvcToolchain::resolve(TARGET).expect("resolve the arm64 MSVC toolchain");
            cargo_build_probe(
                root,
                target_dir.path(),
                &msvc,
                TARGET,
                &["--target", TARGET],
                &[
                    (
                        "STOW_PROBE_GENERATOR".to_owned(),
                        format!(
                            "{:?}",
                            find_msvc_tools::find_vs_version()
                                .expect("host Visual Studio generator")
                        ),
                    ),
                    (
                        "STOW_PROBE_CMAKE_GENERATOR".to_owned(),
                        read_host("generator"),
                    ),
                    (
                        "STOW_PROBE_OBJECT".to_owned(),
                        super::path_arg(&probe_object).expect("utf8 probe path"),
                    ),
                ],
                &cargo_home,
            )
            .await;

            assert_eq!(
                coff_object_machine(&probe_object),
                IMAGE_FILE_MACHINE_ARM64,
                "probe.obj must be an ARM64 COFF object"
            );
            assert_eq!(
                std::fs::read_to_string(target_dir.path().join("instance"))
                    .expect("sandbox CMake instance"),
                instance
            );
            assert_eq!(
                coff_object_machine(&target_dir.path().join("cmake.obj")),
                IMAGE_FILE_MACHINE_ARM64,
                "CMake must also compile for ARM64"
            );
            let dll = target_dir
                .path()
                .join(TARGET)
                .join("debug")
                .join("stow_sandbox_probe.dll");
            assert_eq!(
                pe_machine(&dll),
                IMAGE_FILE_MACHINE_ARM64,
                "the cdylib must be linked for ARM64"
            );
            // Cargo keeps a build script, a host artifact, under
            // `debug/build/` even with `--target`: in
            // `<package>-<hash>/` in its shared layout, in
            // `<package>/<hash>/out/` in its build-unit one.
            fn files_under(dir: &Path, found: &mut Vec<PathBuf>) {
                for entry in std::fs::read_dir(dir).expect("read a build directory") {
                    let path = entry.expect("build directory entry").path();
                    if path.is_dir() {
                        files_under(&path, found);
                    } else {
                        found.push(path);
                    }
                }
            }
            let build = target_dir.path().join("debug").join("build");
            let mut build_files = Vec::new();
            files_under(&build, &mut build_files);
            let build_scripts: Vec<PathBuf> = build_files
                .into_iter()
                .filter(|path| {
                    let package = path
                        .strip_prefix(&build)
                        .ok()
                        .and_then(|path| path.components().next())
                        .and_then(|component| component.as_os_str().to_str());
                    package.is_some_and(|package| package.starts_with("stow-sandbox-probe"))
                        && path.extension().is_some_and(|extension| extension == "exe")
                        && path
                            .file_name()
                            .and_then(|name| name.to_str())
                            .is_some_and(|name| name.starts_with("build_script_build"))
                })
                .collect();
            assert_eq!(
                build_scripts.len(),
                1,
                "expected one build script executable, found {build_scripts:?}"
            );
            assert_eq!(
                pe_machine(&build_scripts[0]),
                IMAGE_FILE_MACHINE_AMD64,
                "the build script is a host binary and must be linked for x64"
            );
        });
    }

    /// The sandbox starts with no environment, so a sandboxed `env` may
    /// print only the names the builder passes through — `PATH`, the
    /// probe hook, the toolchain set for the task's target — and what
    /// heel itself injects: its IPC endpoint, the temp dir it points at
    /// the working directory, and the proxy config it forwards when
    /// network access is on.
    #[cfg(unix)]
    fn assert_sandbox_env_is_isolated(env_text: &str, target: &str) {
        let mut allowed: std::collections::BTreeSet<String> = [
            "PATH",
            STOW_PROBE_FORBIDDEN_PATH_ENV,
            "HEEL_IPC_ENDPOINT",
            "TMPDIR",
            "TEMP",
            "TMP",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ]
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
        allowed.extend(toolchain_env_names(
            target,
            std::env::vars_os().filter_map(|(name, _)| name.into_string().ok()),
        ));
        let leaked: Vec<String> = env_text
            .lines()
            .filter_map(|line| line.split('=').next())
            .filter(|name| !name.is_empty() && !allowed.contains(*name))
            .map(str::to_owned)
            .collect();
        assert!(
            leaked.is_empty() && env_text.lines().any(|line| line.starts_with("PATH=")),
            "sandboxed process saw the parent environment ({leaked:?}):\n{env_text}"
        );
    }

    #[cfg(unix)]
    async fn assert_read_only_wrapper(
        sandbox: &heel::Sandbox<heel::DenyAll>,
        workspace: &BuildWorkspace,
    ) {
        for file in ["Cargo.lock", "Cargo.toml"] {
            let path = workspace.workspace_root().join(file);
            std::fs::write(&path, "original").unwrap();
            let changed = sandbox
                .command("sh")
                .args(["-c", "echo changed > \"$1\"", "sh"])
                .arg(super::path_arg(&path).unwrap())
                .output()
                .await
                .expect("attempt to replace wrapper inputs");
            assert!(!changed.status.success());
            assert_eq!(std::fs::read_to_string(path).unwrap(), "original");
        }
    }

    /// A process inside the phase sandbox must not be able to read the host
    /// checkout — where the runner's credentials and this source tree live —
    /// nor observe the parent process's environment (`ACTIONS_RUNTIME_TOKEN`
    /// and friends). The probe is a spawned process, which is exactly what a
    /// hostile `build.rs` or proc macro is.
    #[cfg(unix)]
    #[test]
    fn sandboxed_process_cannot_read_host_checkout_or_parent_env() {
        smol::block_on(async {
            let workspace_root = super::sandbox_tempdir().await.expect("workspace root");
            let target_dir = super::sandbox_tempdir().await.expect("target dir");
            let tools_dir = TempDir::new().expect("tools dir");

            let workspace = BuildWorkspace {
                _tempdir: None,
                _mirror_lock: None,
                manifest_path: workspace_root.path().join("Cargo.toml"),
                workspace_root: workspace_root.path().to_path_buf(),
                capture_dir: workspace_root.path().join(".stow-rustc-capture"),
                bundled_lockfile: None,
            };
            std::fs::create_dir_all(workspace.capture_dir()).expect("capture dir");
            let exe = std::env::consts::EXE_SUFFIX;
            let wrappers = stow_shim::WrapperShimPaths {
                rustc_wrapper: tools_dir.path().join(format!("stow-rustc-wrapper{exe}")),
                cc_launcher: tools_dir.path().join(format!("stow-cc-launcher{exe}")),
                cc_compiler: tools_dir.path().join(format!("stow-cc{exe}")),
                cxx_compiler: tools_dir.path().join(format!("stow-cxx{exe}")),
                bs_launcher: tools_dir.path().join(format!("stow-bs-launcher{exe}")),
                test_runner: tools_dir.path().join(format!("stow-test-runner{exe}")),
            };
            let wrapper = std::env::current_exe().expect("current exe");

            // The cargo caches the host-side phase 0 `cargo fetch` populates
            // — the registry, and the git dependency database and checkouts —
            // must reach the sandboxed phases, read-only so a build script
            // cannot rewrite another crate's source.
            let cargo_home = cargo_home().expect("cargo home");
            let host = host_triple();
            let msvc = super::MsvcToolchain::resolve(&host).expect("MSVC toolchain");
            let grants = sandbox_grants(
                &cargo_home,
                &workspace,
                target_dir.path(),
                &wrappers,
                &wrapper,
                &wrapper,
                &msvc,
                None,
                &host,
            )
            .expect("sandbox grants");
            for dir in ["registry", "git"] {
                let grant = grants.iter().find(|(p, _, _)| *p == cargo_home.join(dir));
                assert_eq!(
                    grant.map(|(_, access, _)| *access),
                    Some(heel::Access::READ),
                    "$CARGO_HOME/{dir} must be a read-only sandbox grant"
                );
            }

            // The path the probe tries to read is this repository's own
            // manifest — the host checkout a build script must not reach.
            let host_checkout = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
            assert!(host_checkout.exists());

            let setup = super::PhaseSetup {
                workspace: &workspace,
                cargo_home: &cargo_home,
                wrappers: &wrappers,
                runtime_wrapper: &wrapper,
                capture_wrapper: &wrapper,
                rustflags: "",
                target: &host,
                consume_store: None,
            };
            let (sandbox, _collector) = super::phase_sandbox(&setup, target_dir.path(), &msvc)
                .await
                .expect("phase sandbox");

            assert_read_only_wrapper(&sandbox, &workspace).await;

            let forbidden = sandbox
                .command("cat")
                .arg(super::path_arg(&host_checkout).expect("utf8 path"))
                .output()
                .await
                .expect("probe output");
            assert!(
                !forbidden.status.success(),
                "sandboxed process read the host checkout: {}",
                String::from_utf8_lossy(&forbidden.stdout)
            );

            let env_output = sandbox.command("env").output().await.expect("env output");
            assert_sandbox_env_is_isolated(&String::from_utf8_lossy(&env_output.stdout), &host);

            // Outbound network access is denied in the kernel (stow#999): even a
            // live loopback listener must stay unreachable from the sandbox.
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
            listener
                .set_nonblocking(true)
                .expect("nonblocking loopback listener");
            let addr = listener.local_addr().expect("listener addr");
            let net = sandbox
                .command("curl")
                .args(["--connect-timeout", "2", "-sS", &format!("http://{addr}/")])
                .output()
                .await
                .expect("network probe output");
            assert!(
                !net.status.success(),
                "sandboxed process unexpectedly reached loopback network"
            );
            assert!(
                matches!(
                    listener.accept(),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
                ),
                "sandboxed process connected to the host loopback listener"
            );
        });
    }

    /// A runner image exports the Android SDK/NDK roots whatever the job
    /// builds; their trees reach the grant set only when the task's target
    /// is Android — a Windows task must not pay the ACL rewrite of a tree
    /// it never reads (stow#718).
    #[test]
    fn an_android_root_is_granted_only_to_an_android_task() {
        let sdk = TempDir::new().expect("sdk dir");
        let ndk = TempDir::new().expect("ndk dir");
        let vars = || {
            [
                (
                    OsString::from("ANDROID_HOME"),
                    sdk.path().as_os_str().to_owned(),
                ),
                (
                    OsString::from("ANDROID_NDK_HOME"),
                    ndk.path().as_os_str().to_owned(),
                ),
            ]
            .into_iter()
        };

        assert!(
            toolchain_grant_dirs("x86_64-pc-windows-msvc", vars()).is_empty(),
            "a Windows task must not be granted the runner image's Android trees"
        );
        let dirs = toolchain_grant_dirs("aarch64-linux-android", vars());
        assert_eq!(dirs.len(), 2);
        for dir in [sdk.path(), ndk.path()] {
            assert!(
                dirs.contains(&dir.to_path_buf()),
                "an Android task must be granted {}",
                dir.display()
            );
        }
    }

    /// The same gate on the environment side: the Android variables pass
    /// into a sandboxed phase only when the task targets Android.
    #[test]
    fn an_android_variable_is_passed_only_to_an_android_task() {
        let names = || ["ANDROID_HOME", "ANDROID_NDK_LATEST_HOME"].map(str::to_owned);

        assert!(
            toolchain_env_names("x86_64-pc-windows-msvc", names().into_iter()).is_empty(),
            "a Windows task must not see the runner image's Android variables"
        );
        let passed = toolchain_env_names("aarch64-linux-android", names().into_iter());
        assert_eq!(passed, ["ANDROID_HOME", "ANDROID_NDK_LATEST_HOME"]);
    }

    #[test]
    fn cargo_output_directories_never_grant_their_parent() {
        let checkout = TempDir::new().expect("checkout");
        let output = checkout.path().join("target");
        std::fs::create_dir(&output).expect("target directory");
        let vars = [
            "CARGO_TARGET_DIR",
            "CARGO_TARGET_TMPDIR",
            "CARGO_TARGET_X_RUSTFLAGS",
        ]
        .map(|name| (OsString::from(name), output.as_os_str().to_owned()));
        assert_eq!(
            toolchain_grant_dirs("aarch64-apple-darwin", vars.into_iter()),
            [] as [PathBuf; 0]
        );
    }

    #[test]
    fn nix_store_grant_is_read_exec_only_when_present() {
        let dir = TempDir::new().expect("temp nix store");
        let present = dir.path().join("store");
        std::fs::create_dir(&present).expect("store dir");
        let missing = dir.path().join("absent");

        let mut grants = Vec::new();
        super::push_nix_store_grant(&missing, &mut grants);
        assert!(grants.is_empty(), "absent Nix store must not be granted");

        super::push_nix_store_grant(&present, &mut grants);
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].0, present);
        assert_eq!(grants[0].1, heel::Access::READ | heel::Access::EXEC);
    }

    /// The toolchain variables the build job exports for the task's own
    /// target are not Android-gated: `STOW_GLIBC_SYSROOT` and `SDKROOT`
    /// grant their trees to every task, a `CARGO_TARGET_<TRIPLE>_*`
    /// executable grants its parent directory, and `CC_<target>` passes
    /// through — while `CARGO_TARGET_DIR`, which the phases set
    /// themselves, never does.
    #[test]
    fn the_job_s_own_toolchain_variables_reach_every_task() {
        let sysroot = TempDir::new().expect("sysroot dir");
        let sdkroot = TempDir::new().expect("sdkroot dir");
        let syslibs = TempDir::new().expect("system-libs dir");
        let linker_dir = TempDir::new().expect("linker dir");
        let linker = linker_dir.path().join("aarch64-linux-gnu-ld");
        std::fs::write(&linker, b"#!/bin/sh\n").expect("linker file");

        let vars = || {
            [
                (
                    OsString::from("STOW_GLIBC_SYSROOT"),
                    sysroot.path().as_os_str().to_owned(),
                ),
                (
                    OsString::from("SDKROOT"),
                    sdkroot.path().as_os_str().to_owned(),
                ),
                (
                    OsString::from("STOW_SYSTEM_LIBS"),
                    syslibs.path().as_os_str().to_owned(),
                ),
                (
                    OsString::from("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER"),
                    linker.as_os_str().to_owned(),
                ),
            ]
            .into_iter()
        };
        let dirs = toolchain_grant_dirs("x86_64-unknown-linux-gnu", vars());
        for dir in [
            sysroot.path(),
            sdkroot.path(),
            syslibs.path(),
            linker_dir.path(),
        ] {
            assert!(
                dirs.contains(&dir.to_path_buf()),
                "{} must be granted to a non-Android task",
                dir.display()
            );
        }

        let passed = toolchain_env_names(
            "aarch64-linux-android",
            ["CC_aarch64_linux_android".to_owned()].into_iter(),
        );
        assert_eq!(passed, ["CC_aarch64_linux_android"]);
        let passed = toolchain_env_names(
            "aarch64-unknown-linux-gnu",
            [
                "PKG_CONFIG_aarch64_unknown_linux_gnu".to_owned(),
                "PKG_CONFIG_PATH".to_owned(),
                "STOW_SYSTEM_LIBS".to_owned(),
                "CMAKE_PREFIX_PATH".to_owned(),
                "BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_gnu".to_owned(),
            ]
            .into_iter(),
        );
        assert_eq!(
            passed,
            [
                "PKG_CONFIG_aarch64_unknown_linux_gnu",
                "PKG_CONFIG_PATH",
                "STOW_SYSTEM_LIBS",
                "CMAKE_PREFIX_PATH",
                "BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_gnu",
            ]
        );
        for target in ["x86_64-unknown-linux-gnu", "aarch64-linux-android"] {
            assert!(
                toolchain_env_names(target, ["CARGO_TARGET_DIR".to_owned()].into_iter()).is_empty(),
                "CARGO_TARGET_DIR must never pass through ({target})"
            );
        }
    }

    /// `targets_android` reads the triple's operating-system component:
    /// Android triples end in `android`/`androideabi`, every other CI
    /// target does not.
    #[test]
    fn only_an_android_triple_targets_android() {
        for target in [
            "aarch64-linux-android",
            "armv7-linux-androideabi",
            "x86_64-linux-android",
            "i686-linux-android",
        ] {
            assert!(targets_android(target), "{target} must target Android");
        }
        for target in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-ios",
            "wasm32-unknown-unknown",
            "x86_64-pc-windows-msvc",
        ] {
            assert!(!targets_android(target), "{target} must not target Android");
        }
    }
}
