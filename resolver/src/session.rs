//! One [`Resolver`] per process (or per worker, when callers fan out):
//! it owns the toolchain facts, the isolated `CARGO_HOME`, and the
//! per-runner-family rustc shims, and `resolve` runs the
//! select-once / project-per-target fan-out the vendored
//! `ResolveSession` ran.
//!
//! ## Host probing
//!
//! Host-side units must answer cfg questions for the runner family's
//! host triple, not this machine's. Cargo runs rustc through
//! `build.rustc-wrapper`, so each family gets a `GlobalContext` whose
//! wrapper is a copy of the session's shim executable named
//! `rustc-shim-<host>` ([`crate::shim`]): `rustc -vV` returns the real
//! output with the `host:` line rewritten to the family triple (so
//! `Rustc::host` — the `CompileKind::Host` target — is the family
//! triple), and every `--print` probe that lacks `--target` gets
//! `--target <family>` injected, so host `cfg` / file-name probing is
//! the family's own. `CompileKind::Target` probes already pass
//! `--target` explicitly and go through untouched.
//!
//! The first family's context performs version selection for the whole
//! fan-out — selection is target-independent — and each family's
//! `Workspace`/`RustcTargetData` projects it onto its targets.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use cargo::CargoResult;
use cargo::core::Workspace;
use cargo::core::compiler::{CompileKind, CompileKindFallback, RustcTargetData};
use cargo::core::resolver::features::{CliFeatures, ForceAllTargets, HasDevUnits};
use cargo::ops::Packages;
use cargo::util::GlobalContext;
use cargo_util_terminal::Shell;
use stow_types::api::{CI_TARGET_TRIPLES, EnqueueRequest, EnqueueSource, runner_family};
use stow_types::env_name;
use stow_types::identity::WireRustcVersion;
use tracing::{debug, info};

use crate::emit::emit_units;
use crate::enqueue::enqueue_requests_from_output;
use crate::profiles::ProjectTarget;
use crate::scope::ProjectResolve;
use crate::select::select_ws_with_opts;
use crate::units::{StowResolveOutput, StowUnitKind};
use stow_types::node_profile::NodeProfile;

/// Feature set + lockfile inputs for one resolve — the knobs the lanes
/// carry into `resolve_crate`/`resolve_github_project` today.
#[derive(Debug, Clone, Default)]
#[allow(clippy::struct_excessive_bools)] // Independent Cargo switches, not a state machine.
pub struct ResolveOptions {
    /// Seed features (`-F` flags); empty for the admin lanes.
    pub features: Vec<String>,
    /// `--all-features`.
    pub all_features: bool,
    /// `--no-default-features`.
    pub no_default_features: bool,
    /// Whether the workspace's members are crates.io packages — a
    /// `.crate` tarball's member *is* the published package so its
    /// units may become tasks; a project checkout's members are
    /// sources only (`members_are_crates_io`).
    pub members_are_crates_io: bool,
    /// Contents of the root `Cargo.lock` the caller dropped — yanked
    /// admission + git pins. `None` when the tree never had a lockfile.
    pub dropped_lockfile: Option<String>,
    /// Keep a published crate's bundled lockfile. For a project, also
    /// require Cargo to accept the checked-in lockfile without changes.
    pub preserve_lockfile: bool,
}

/// What an admin resolve lane learns about the source: publish-shape
/// flags plus the per-target task batch — `worker_resolver::SourceResolve`
/// parity.
#[derive(Debug, Default)]
pub struct SourceResolve {
    /// Whether the source ships a `[[bin]]` — the binaries lane's skip
    /// condition, taken from cargo's own target knowledge.
    pub has_binary: bool,
    /// Whether a workspace member publishes a library target.
    pub has_library: bool,
    /// One task batch per requested target, in request order.
    pub targets: Vec<(String, Vec<EnqueueRequest>)>,
    /// Per-package non-additive features scanned from unpacked crate sources
    /// during resolution (stow#1668).
    pub non_additive_features: std::collections::BTreeMap<
        (
            stow_types::identity::CrateName,
            stow_types::identity::CrateVersion,
        ),
        stow_types::non_additive::FeatureEvidence,
    >,
}

#[derive(Clone, Copy)]
struct GitProject<'a> {
    url: &'a str,
    git_ref: &'a str,
    locked: bool,
    preparation: Option<&'a crate::prepare::SourcePreparation>,
}

/// A native resolve session: toolchain facts, the isolated cargo home,
/// and the per-family shims, shared across however many resolves the
/// owner runs.
#[derive(Debug)]
pub struct Resolver {
    /// Session-owned scratch: shim executables and per-family rustc caches.
    dir: tempfile::TempDir,
    /// The `CARGO_HOME` every context in this session gets — isolated
    /// from the user's real cargo home so no user config leaks in, and
    /// shared across this session's resolves so index caches live
    /// across projects.
    cargo_home: PathBuf,
    /// Real rustc binary of the toolchain the session pins.
    rustc: PathBuf,
    /// The executable copied per family host as `rustc-shim-<host>` —
    /// `stow-admin`'s own binary in production, `stow-rustc-shim` in
    /// tests.
    shim_source: PathBuf,
    /// This machine's own triple — the fallback host for a target no
    /// [`runner_family`] names.
    host_triple: String,
    /// The toolchain's release version.
    version: semver::Version,
    /// The environment cargo contexts spawn with: the process env
    /// minus `CARGO*`/`RUST*` so neither user cargo config nor rustup
    /// state leaks into a resolve.
    env: HashMap<String, String>,
    /// Precomputed rustc shim executables, one per runner-family host
    /// triple plus this machine's own — copied once so concurrent
    /// resolves on a shared `Resolver` never rewrite a copy another
    /// thread may be executing.
    shims: HashMap<String, PathBuf>,
    /// Shared bare-mirror cache directory for git fetches (stow#884).
    /// Defaults to a session-owned subdirectory under `dir`; callers
    /// with a persistent resolve root point it there so mirrors survive
    /// across runs and workers.
    git_cache: PathBuf,
}

impl Resolver {
    /// A session with a fresh, session-owned `CARGO_HOME` — the default
    /// isolation the issue states ("an isolated `CARGO_HOME` per run that
    /// the process owns"). `rustc_version` names the rustup toolchain the
    /// session probes — the rustc every task the session emits pins —
    /// and `shim_source` is the executable copied per family host as
    /// `rustc-shim-<host>`: it must dispatch a `rustc-shim-*` `argv[0]`
    /// to [`crate::shim::run`].
    ///
    /// # Errors
    /// `rustc_version`'s toolchain is not installed, or probing failed.
    pub fn new(rustc_version: &WireRustcVersion, shim_source: PathBuf) -> CargoResult<Self> {
        let dir = tempfile::tempdir().context("resolver scratch dir")?;
        let cargo_home = dir.path().join("cargo-home");
        std::fs::create_dir_all(&cargo_home).context("cargo home")?;
        Self::setup(
            dir,
            cargo_home,
            rustc_version.as_str(),
            rustc_version,
            shim_source,
        )
    }

    /// A session whose `CARGO_HOME` is a caller-owned directory — still
    /// not the user's real cargo home, but persistent across runs so
    /// the sparse-index and src caches amortize over a lane's many
    /// resolves. The directory is created if absent; the caller owns
    /// its lifecycle (concurrent writers must serialize themselves —
    /// cargo's own file locks arbitrate within the directory).
    /// `rustc_version` and `shim_source` are as [`Resolver::new`]'s.
    ///
    /// # Errors
    /// Directory creation or toolchain probing failures.
    pub fn with_cargo_home(
        cargo_home: PathBuf,
        rustc_version: &WireRustcVersion,
        shim_source: PathBuf,
    ) -> CargoResult<Self> {
        std::fs::create_dir_all(&cargo_home).context("cargo home")?;
        let dir = tempfile::tempdir().context("resolver scratch dir")?;
        Self::setup(
            dir,
            cargo_home,
            rustc_version.as_str(),
            rustc_version,
            shim_source,
        )
    }

    /// Like [`Resolver::with_cargo_home`], but the toolchain is probed
    /// under `toolchain`, a rustup name that need not equal the pinned
    /// version — e.g. the name of the toolchain actually running the
    /// caller (`RUSTUP_TOOLCHAIN`, or `rustup show active-toolchain`)
    /// when that toolchain's rustc *is* the pinned release. The probed
    /// rustc's release is still verified against `rustc_version`, so a
    /// name resolving to a different compiler is refused. Production
    /// callers keep [`Resolver::new`]/[`Resolver::with_cargo_home`],
    /// which resolve the toolchain by the pinned version itself.
    ///
    /// # Errors
    /// As [`Resolver::with_cargo_home`].
    pub fn with_cargo_home_and_toolchain(
        cargo_home: PathBuf,
        toolchain: &str,
        rustc_version: &WireRustcVersion,
        shim_source: PathBuf,
    ) -> CargoResult<Self> {
        std::fs::create_dir_all(&cargo_home).context("cargo home")?;
        let dir = tempfile::tempdir().context("resolver scratch dir")?;
        Self::setup(dir, cargo_home, toolchain, rustc_version, shim_source)
    }

    fn setup(
        dir: tempfile::TempDir,
        cargo_home: PathBuf,
        toolchain: &str,
        rustc_version: &WireRustcVersion,
        shim_source: PathBuf,
    ) -> CargoResult<Self> {
        // The session probes the toolchain its tasks pin, never
        // whichever rustc happens to be active: `rustup which
        // --toolchain` resolves that toolchain's real binary, and
        // `RUSTUP_AUTO_INSTALL=0` keeps an absent toolchain a failure
        // instead of a download.
        let requested = toolchain;
        let output = std::process::Command::new("rustup")
            .args(["which", "--toolchain", requested, "rustc"])
            .env("RUSTUP_AUTO_INSTALL", "0")
            .output()
            .with_context(|| format!("run rustup which --toolchain {requested} rustc"))?;
        anyhow::ensure!(
            output.status.success(),
            "rustup has no toolchain for `{requested}` — install it with \
             `rustup toolchain install {requested}`: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        let rustc = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim().to_owned());
        anyhow::ensure!(
            rustc.is_file(),
            "rustup resolved `{requested}`'s rustc to {}, which is not a file",
            rustc.display()
        );
        let output = std::process::Command::new(&rustc)
            .arg("-vV")
            .output()
            .with_context(|| format!("run {} -vV", rustc.display()))?;
        anyhow::ensure!(
            output.status.success(),
            "rustc -vV failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        let verbose_version = String::from_utf8(output.stdout).context("rustc -vV utf8")?;
        let host_triple = verbose_version
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .map(str::trim)
            .context("rustc -vV reports no host")?
            .to_owned();
        let release = verbose_version
            .lines()
            .find_map(|line| line.strip_prefix("release: "))
            .map(str::trim)
            .context("rustc -vV reports no release")?;
        // The toolchain that answered must *be* the pinned release — a
        // custom-linked toolchain or a stale rustup dir that reports
        // anything else gives the tasks facts from a different compiler.
        anyhow::ensure!(
            release == rustc_version.as_str(),
            "rustc `{requested}` resolves to {} reporting release {release} — \
             the toolchain's release must equal the pinned version {}",
            rustc.display(),
            rustc_version.as_str()
        );
        let version = semver::Version::parse(release)
            .with_context(|| format!("rustc release `{release}` is not semver"))?;
        info!(?rustc, %host_triple, %version, ?cargo_home, "resolver session");
        let git_cache = dir.path().join("git-cache");
        let mut session = Self {
            dir,
            cargo_home,
            rustc,
            shim_source,
            host_triple,
            version,
            env: Self::sanitized_env(),
            shims: HashMap::new(),
            git_cache,
        };
        // Every host triple a resolve can probe under: each CI runner
        // family's host, plus this machine's own as the fallback for a
        // non-CI target.
        let hosts: std::collections::BTreeSet<String> = CI_TARGET_TRIPLES
            .iter()
            .filter_map(|target| {
                runner_family(target).map(|family| family.host_triple().to_owned())
            })
            .chain(std::iter::once(session.host_triple.clone()))
            .collect();
        for host in hosts {
            let path = session.write_shim(&host)?;
            session.shims.insert(host, path);
        }
        Ok(session)
    }

    /// Point git fetches at a caller-owned bare-mirror cache directory
    /// so repeated resolves across runs and workers avoid re-cloning
    /// unchanged repositories (stow#884).
    #[must_use]
    pub fn with_git_cache(mut self, git_cache: PathBuf) -> Self {
        self.git_cache = git_cache;
        self
    }

    /// The pinned toolchain's release — verified to equal the
    /// `rustc_version` the session was constructed for.
    #[must_use]
    pub const fn version(&self) -> &semver::Version {
        &self.version
    }

    /// This machine's host triple.
    #[must_use]
    pub fn host_triple(&self) -> &str {
        &self.host_triple
    }

    /// The environment a spawned process is stripped to — `CARGO*` and
    /// `RUST*` out (no user cargo config, no rustup proxying, no
    /// caller rustflags), everything else (PATH, HOME, proxies, SSL
    /// certs, git's auth helpers) through.
    fn sanitized_env() -> HashMap<String, String> {
        std::env::vars()
            .filter(|(name, _)| !env_name::starts_with_any(name, &["CARGO", "RUST"]))
            // Without an explicit value Cargo probes cfgs with the source
            // project's rustflags. Public builds use their own flags, so
            // a project-only cfg must not add or remove task edges.
            .chain(std::iter::once((
                "CARGO_ENCODED_RUSTFLAGS".to_owned(),
                String::new(),
            )))
            .collect()
    }

    /// The host triple host-side units for `target` probe as: the
    /// runner family's host when the target is a CI target, this
    /// machine's own triple otherwise.
    fn host_for(&self, target: &str) -> &str {
        runner_family(target).map_or(self.host_triple.as_str(), |family| family.host_triple())
    }

    /// The shim for `host`: a copy of the session's shim executable
    /// named `rustc-shim-<host>`, so the copy's file stem carries the
    /// family triple to [`crate::shim::run`].
    fn write_shim(&self, host: &str) -> CargoResult<PathBuf> {
        let path = self.dir.path().join(format!(
            "rustc-shim-{}{}",
            host.replace('/', "_"),
            std::env::consts::EXE_SUFFIX
        ));
        // A lazy shim copy for a non-CI host can race a sibling resolve's.
        // Each copy is staged under a name of its own and placed by a
        // no-replace rename, so the path only ever holds one whole copy of
        // `shim_source`: the first one placed, which is never replaced
        // under a cargo that may be executing it. A copy that finds the
        // path taken has nothing left to do.
        let mut source = std::fs::File::open(&self.shim_source)
            .with_context(|| format!("open shim {}", self.shim_source.display()))?;
        let mut staged = tempfile::Builder::new()
            .prefix(".rustc-shim-")
            .tempfile_in(self.dir.path())?;
        std::io::copy(&mut source, &mut staged)
            .with_context(|| format!("copy shim into {}", staged.path().display()))?;
        staged
            .as_file()
            .set_permissions(source.metadata()?.permissions())?;
        // Close the writer before another resolve can execute the shim.
        let staged = staged.into_temp_path();
        match staged.persist_noclobber(&path) {
            Ok(()) => Ok(path),
            Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(path),
            Err(error) => {
                Err(error.error).with_context(|| format!("place shim at {}", path.display()))
            }
        }
    }

    /// A `GlobalContext` for a resolve rooted at `cwd`, probing rustc
    /// through the `host` family's shim. Isolated `CARGO_HOME`,
    /// sanitized env, `build.rustc`/`build.rustc-wrapper` pinned — the
    /// highest-priority config source, so no ambient config can
    /// override them. Values go through `toml::Value`'s `Display` so
    /// Windows paths escape correctly; a non-UTF-8 path is an error.
    fn gctx(&self, cwd: &Path, host: &str, locked: bool) -> CargoResult<GlobalContext> {
        let shim = self
            .shims
            .get(host)
            .cloned()
            .map_or_else(|| self.write_shim(host), Ok)?;
        let rustc = self
            .rustc
            .to_str()
            .with_context(|| format!("rustc path `{}` is not UTF-8", self.rustc.display()))?;
        let shim = shim
            .to_str()
            .with_context(|| format!("shim path `{}` is not UTF-8", shim.display()))?;
        let mut gctx = GlobalContext::new(Shell::new(), cwd.to_path_buf(), self.cargo_home.clone());
        // cargo persists the family's rustc probe facts in
        // `<target dir>/.rustc_info.json`; the dir must exist before
        // the context is handed it, or every resolve re-probes.
        let target_dir = self.dir.path().join("target").join(host.replace('/', "_"));
        std::fs::create_dir_all(&target_dir)
            .with_context(|| format!("create target dir {}", target_dir.display()))?;
        let target_dir = Some(target_dir);
        gctx.configure(
            0,
            false,
            None,
            false,
            locked,
            false,
            &target_dir,
            &[],
            &[
                format!("build.rustc={}", toml::Value::String(rustc.to_owned())),
                format!(
                    "build.rustc-wrapper={}",
                    toml::Value::String(shim.to_owned())
                ),
            ],
        )?;
        gctx.set_env(self.env.clone());
        Ok(gctx)
    }

    /// Reclaim derived sources after an input has returned its owned graph.
    /// The caller exclusively owns this session's Cargo home; the mutable
    /// borrow excludes concurrent resolves through this session. Downloaded
    /// archives, registry indexes and Git databases remain reusable.
    ///
    /// # Errors
    /// Cargo cache tracking, locking or source removal fails.
    pub fn reclaim_sources(&mut self) -> CargoResult<()> {
        let gctx = self.gctx(self.dir.path(), &self.host_triple, false)?;
        reclaim_sources(&gctx)
    }

    /// Resolve `manifest`'s workspace once per target: the vendored
    /// `ResolveSession::prepare` + `project` semantics —
    /// `Packages::Default` specs, `HasDevUnits::No`, one selection
    /// shared across targets, host-side units probing at each runner
    /// family's host triple.
    ///
    /// Returns one [`StowResolveOutput`] per requested target, in
    /// request order.
    ///
    /// # Errors
    /// Manifest, resolve, or emission failures.
    pub fn resolve(
        &self,
        manifest: &Path,
        opts: &ResolveOptions,
        targets: &[String],
    ) -> CargoResult<Vec<(String, StowResolveOutput)>> {
        self.resolve_with(manifest, opts, targets, |_, output| Ok(output))
    }

    fn resolve_with<T>(
        &self,
        manifest: &Path,
        opts: &ResolveOptions,
        targets: &[String],
        mut emit: impl FnMut(ProjectTarget<'_, '_>, StowResolveOutput) -> CargoResult<T>,
    ) -> CargoResult<Vec<(String, T)>> {
        // `default` inside the feature list is the lanes' spelling of
        // "the package's default feature set", which
        // `uses_default_features` already carries — the callers derive
        // `no_default_features` from its absence. Cargo's `-F` grammar
        // has no implicit `default` to activate: it accepts the name
        // only when the manifest declares it, so passing the literal
        // through rejects a feature-less package that cargo itself
        // accepts (`TASK_FEATURES='["default"]'` over `itoa`).
        let features: Vec<String> = opts
            .features
            .iter()
            .filter(|feature| feature.as_str() != "default")
            .cloned()
            .collect();
        let cli_features = CliFeatures::from_command_line(
            &features,
            opts.all_features,
            !opts.no_default_features,
        )?;

        // Targets grouped by the host triple their host-side units
        // probe at — one GlobalContext + Workspace per family.
        let mut groups: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for target in targets {
            groups
                .entry(self.host_for(target))
                .or_default()
                .push(target.as_str());
        }
        let cwd = manifest.parent().context("manifest has no parent dir")?;
        // Stripping dev-dependencies from a published crate can
        // legitimately shorten its lockfile. A pinned project is intact.
        let locked = opts.preserve_lockfile && !opts.members_are_crates_io;
        let gctxs: Vec<GlobalContext> = groups
            .keys()
            .map(|host| self.gctx(cwd, host, locked))
            .collect::<CargoResult<_>>()?;
        let wss: Vec<Workspace> = gctxs
            .iter()
            .map(|gctx| Workspace::new(manifest, gctx))
            .collect::<CargoResult<_>>()?;

        let specs = Packages::Default.to_package_id_specs(&wss[0])?;
        let selection = select_ws_with_opts(
            &wss[0],
            &cli_features,
            &specs,
            HasDevUnits::No,
            false,
            opts.dropped_lockfile.as_deref(),
        )?;
        let has_binary = wss[0]
            .members()
            .any(|member| member.targets().iter().any(cargo::core::Target::is_bin));

        let force_all = if targets.is_empty() {
            ForceAllTargets::Yes
        } else {
            ForceAllTargets::No
        };
        let mut outputs = Vec::with_capacity(targets.len());
        // Every projection reads the same PackageSet. Keep Cargo's full
        // source identity until we combine the observations by release.
        let mut non_additive_cache = HashMap::new();
        for (index, (host, family_targets)) in groups.iter().enumerate() {
            for target in family_targets {
                let requested = [(*target).to_owned()];
                let kinds = CompileKind::from_requested_targets_with_fallback(
                    &gctxs[index],
                    &requested,
                    CompileKindFallback::JustHost,
                )?;
                let mut target_data = RustcTargetData::new(&wss[index], &kinds)?;
                debug!(%target, %host, "resolve target");
                let specs_and_features = selection.project(
                    &wss[index],
                    &mut target_data,
                    &kinds,
                    &cli_features,
                    force_all,
                )?;
                // An independent package selection is an independent
                // graph. Its unit keys are only unique within that graph.
                for projection in &specs_and_features {
                    let (units, roots) = emit_units(
                        &wss[index],
                        &selection.pkg_set,
                        projection,
                        &kinds,
                        host,
                        opts.members_are_crates_io,
                        &mut non_additive_cache,
                    )?;
                    let input = ProjectTarget {
                        workspace: &wss[index],
                        packages: &selection.pkg_set,
                        target,
                        host,
                        kind: kinds[0],
                        cfg: target_data.cfg(kinds[0]),
                    };
                    let graph = StowResolveOutput {
                        units,
                        roots,
                        has_binary,
                    };
                    outputs.push(((*target).to_owned(), emit(input, graph)?));
                }
            }
        }
        Ok(outputs)
    }

    /// The admin crate lane: resolve one published `.crate` into
    /// per-target task batches. The tarball's bundled `Cargo.lock` is
    /// dropped like every other lane's — its pins survive only as
    /// `dropped_lockfile` admission, and the resolve lands on the
    /// latest semver-compatible versions.
    ///
    /// # Errors
    /// Fetch, manifest, resolve, or emission failures.
    pub async fn resolve_crate(
        &self,
        crate_name: &str,
        version: &semver::Version,
        targets: &[String],
        rustc_version: &WireRustcVersion,
        downloads: u64,
    ) -> CargoResult<SourceResolve> {
        let outputs = self
            .resolve_crate_units(crate_name, version, &ResolveOptions::default(), targets)
            .await?;
        Self::source_resolve(&outputs, rustc_version, downloads)
    }

    /// Resolve one published `.crate` into its raw per-target unit
    /// outputs — the `preheat plan` lane's input, which emits
    /// `EnqueueRequest`s itself so the request lane's coverage pruning
    /// can apply. `opts.features`/`no_default_features`/`all_features`
    /// name the seed feature set; `members_are_crates_io` is forced on —
    /// a `.crate` member is the published package.
    ///
    /// The unpacked tree lives in a scratch dir this invocation alone
    /// owns (stow#540): it is released on every return — success or
    /// failure — instead of accumulating under the session dir for the
    /// session's life, and repeated or concurrent resolves of the same
    /// package never share a path. The session dir keeps only what is
    /// genuinely session-lived: shims, per-family probe caches, and the
    /// `CARGO_HOME` whose index/src caches legitimately grow with input.
    ///
    /// # Errors
    /// Fetch, manifest, resolve, or emission failures.
    pub async fn resolve_crate_units(
        &self,
        crate_name: &str,
        version: &semver::Version,
        opts: &ResolveOptions,
        targets: &[String],
    ) -> CargoResult<Vec<(String, StowResolveOutput)>> {
        let scratch = tempfile::Builder::new()
            .prefix("stow-src-crate-")
            .tempdir()
            .context("crate scratch dir")?;
        let package_dir = crate::fetch::fetch_crate(crate_name, version, scratch.path()).await?;
        self.resolve_package_dir(&package_dir, opts, targets)
    }

    /// The post-fetch half of [`Resolver::resolve_crate_units`], split
    /// out so a test can drive it on a fixture package dir: the
    /// unpacked tree's bundled `Cargo.lock` is dropped exactly like
    /// [`Resolver::resolve_git`]'s checkout — every lane resolves at
    /// the latest semver-compatible versions, the lockfile's pins
    /// surviving only as `dropped_lockfile` admission.
    ///
    /// The manifests' dev-dependency tables are removed before the
    /// resolve — along with any feature entry naming a key only those
    /// tables declared, the only in-place manifest mutation this lane
    /// makes. A consumer of the published crate never resolves them,
    /// so leaving them in place would fail this lane on
    /// dev-dependencies (yanked-only releases) no consumer computes,
    /// and unify their requirements into the crate's normal dependency
    /// graph (stow#829). A feature may name a dev-dependency as
    /// `dep/feature`; the entry is inert for a consumer — cargo
    /// resolves a dependency's features without its dev-dependencies —
    /// but invalid once the table is gone, so it is removed with it
    /// (stow#831).
    ///
    /// # Errors
    /// Manifest, resolve, or emission failures.
    pub fn resolve_package_dir(
        &self,
        package_dir: &Path,
        opts: &ResolveOptions,
        targets: &[String],
    ) -> CargoResult<Vec<(String, StowResolveOutput)>> {
        let tree = crate::fetch::prepare_project_tree(package_dir, !opts.preserve_lockfile)?;
        crate::fetch::strip_dev_dependencies(package_dir)?;
        let opts = ResolveOptions {
            members_are_crates_io: true,
            dropped_lockfile: tree.dropped_lockfile,
            ..opts.clone()
        };
        self.resolve(&tree.manifest_path, &opts, targets)
    }

    /// The admin projects lane: fetch a git tree (any https host,
    /// depth-1, reusing bare mirrors under the session's git cache and
    /// materializing only reachable submodules), classify deliberate
    /// out-of-scope projects (nightly-pinned toolchains/config under a
    /// stable wave, stow#574; missing generated vendor source
    /// replacements, stow#575), drop its `Cargo.lock`, and resolve into
    /// per-target task batches.
    ///
    /// The checkout lives in a scratch dir this invocation alone owns
    /// (stow#540): released on every return like the crate lane's, so
    /// a wave's source scratch is bounded by the resolves in flight —
    /// and the same `url` fetched at two refs, or twice concurrently,
    /// gets two independent trees rather than colliding on one dir.
    ///
    /// `preparation` pins operator-declared source trees (stow#558):
    /// the caller fetches the declared commit —
    /// [`crate::prepare::project_fetch_ref`] — and the checkout is
    /// verified against it before any extra acquisition; each declared
    /// source is fetched at its own pinned commit into its declared
    /// missing-or-empty destination, all before scope classification
    /// and [`crate::fetch::prepare_selected_manifest`] run.
    ///
    /// # Errors
    /// Fetch, manifest, resolve, or emission failures — plus a project
    /// commit, source commit, or destination that does not match its
    /// declaration.
    pub fn resolve_git(
        &self,
        url: &str,
        git_ref: &str,
        targets: &[String],
        rustc_version: &WireRustcVersion,
        downloads: u64,
        preparation: Option<&crate::prepare::SourcePreparation>,
    ) -> CargoResult<ProjectResolve> {
        self.resolve_git_project(
            GitProject {
                url,
                git_ref,
                locked: false,
                preparation,
            },
            targets,
            rustc_version,
            downloads,
        )
    }

    /// Resolve a specific checkout with the same lockfile constraint
    /// as Cargo's `--locked`. Only crates.io dependencies become nodes.
    ///
    /// # Errors
    /// As for [`Self::resolve_git`], or if the revision, source
    /// declaration or committed lockfile does not match.
    pub fn resolve_locked_git(
        &self,
        url: &str,
        revision: &crate::prepare::GitCommit,
        targets: &[String],
        rustc_version: &WireRustcVersion,
        downloads: u64,
        preparation: Option<&crate::prepare::SourcePreparation>,
    ) -> CargoResult<ProjectResolve> {
        anyhow::ensure!(
            preparation.is_none_or(|source| source.commit() == revision),
            "locked revision differs from the source-trees declaration"
        );
        self.resolve_git_project(
            GitProject {
                url,
                git_ref: &revision.to_hex(),
                locked: true,
                preparation,
            },
            targets,
            rustc_version,
            downloads,
        )
    }

    fn resolve_git_project(
        &self,
        project: GitProject<'_>,
        targets: &[String],
        rustc_version: &WireRustcVersion,
        downloads: u64,
    ) -> CargoResult<ProjectResolve> {
        let GitProject {
            url,
            git_ref,
            locked,
            preparation,
        } = project;
        let scratch = tempfile::Builder::new()
            .prefix("stow-src-git-")
            .tempdir()
            .context("git scratch dir")?;
        let root = crate::fetch::fetch_git_with_cache(
            url,
            git_ref,
            scratch.path(),
            Some(&self.git_cache),
        )?;
        // Selection runs on the project's own checkout, before any
        // declared source lands: an imported tree's manifest+lockfile
        // pair can never displace the manifest the project selects.
        let manifest_path = crate::fetch::select_manifest(&root)?;
        if locked {
            if preparation.is_none() {
                let actual = crate::prepare::rev_parse_head(&root)?;
                anyhow::ensure!(
                    actual == git_ref,
                    "locked revision {git_ref} checked out as {actual}"
                );
            }
            let lock = manifest_path.with_file_name("Cargo.lock");
            let metadata = lock.symlink_metadata().with_context(|| {
                format!("locked revision {git_ref} requires {}", lock.display())
            })?;
            anyhow::ensure!(
                metadata.is_file(),
                "{} must be a regular file",
                lock.display()
            );
        }
        if let Some(preparation) = preparation {
            crate::prepare::verify_project_commit(&root, preparation)?;
            crate::prepare::prepare_source_trees_with_cache(
                &root,
                preparation,
                Some(&self.git_cache),
            )?;
        }
        if let Some(out_of_scope) =
            crate::scope::classify_project_scope(&root, &manifest_path, targets, &self.version)?
        {
            return Ok(ProjectResolve::OutOfScope(out_of_scope));
        }
        self.project_source(&manifest_path, targets, rustc_version, downloads, locked)
    }

    /// The admin local-dirs lane: a project tree already on disk. Its
    /// `Cargo.lock` is dropped like every other lane's — the resolve
    /// lands on the latest semver-compatible versions, the lockfile's
    /// pins surviving only as `dropped_lockfile` admission. The tree is
    /// mutated: its lockfile is deleted, so callers pass a disposable
    /// copy.
    ///
    /// # Errors
    /// Manifest, resolve, or emission failures.
    pub fn resolve_project_dir(
        &self,
        dir: &Path,
        targets: &[String],
        rustc_version: &WireRustcVersion,
        downloads: u64,
    ) -> CargoResult<ProjectResolve> {
        let manifest_path = crate::fetch::select_manifest(dir)?;
        if let Some(out_of_scope) =
            crate::scope::classify_project_scope(dir, &manifest_path, targets, &self.version)?
        {
            return Ok(ProjectResolve::OutOfScope(out_of_scope));
        }
        self.project_source(&manifest_path, targets, rustc_version, downloads, false)
    }

    fn project_source(
        &self,
        manifest: &Path,
        targets: &[String],
        rustc: &WireRustcVersion,
        downloads: u64,
        preserve_lockfile: bool,
    ) -> CargoResult<ProjectResolve> {
        let tree = crate::fetch::prepare_selected_manifest(manifest, !preserve_lockfile)?;
        let options = ResolveOptions {
            preserve_lockfile,
            dropped_lockfile: tree.dropped_lockfile,
            ..ResolveOptions::default()
        };
        let mut resolved = SourceResolve::default();
        resolved.targets =
            self.resolve_with(&tree.manifest_path, &options, targets, |target, output| {
                resolved.record(&output);
                target.requests(&output.units, rustc, downloads)
            })?;
        Ok(ProjectResolve::Resolved(resolved))
    }

    // Registry preheat compiles under the consumer defaults. A
    // dependency's own workspace profiles never affect its users.
    fn source_resolve(
        outputs: &[(String, StowResolveOutput)],
        rustc_version: &WireRustcVersion,
        downloads: u64,
    ) -> CargoResult<SourceResolve> {
        let mut resolved = SourceResolve::default();
        for (target, output) in outputs {
            resolved.record(output);
            let mut requests = Vec::new();
            for profile in NodeProfile::ALL {
                requests.extend(
                    enqueue_requests_from_output(
                        &output.units,
                        rustc_version,
                        EnqueueSource::CrateUpdate,
                        downloads,
                        &profile,
                    )?
                    .0,
                );
            }
            resolved.targets.push((target.clone(), requests));
        }
        Ok(resolved)
    }
}

impl SourceResolve {
    fn record(&mut self, output: &StowResolveOutput) {
        if output.roots.iter().any(|key| key.kind == StowUnitKind::Lib) {
            self.has_library = true;
        }
        self.has_binary |= output.has_binary;
        for unit in &output.units {
            if unit.is_crates_io
                && let (Ok(name), Ok(ver)) = (
                    stow_types::identity::CrateName::parse(&unit.name),
                    unit.version.parse::<stow_types::identity::CrateVersion>(),
                )
            {
                unit.non_additive_features
                    .clone()
                    .record(self.non_additive_features.entry((name, ver)));
            }
        }
    }
}

/// Use Cargo's cache tracking and mutation lock rather than deleting directories
/// behind a reader. A zero checkout age retains entries used in the current
/// second, matching Cargo's strict timestamp comparison.
fn reclaim_sources(gctx: &GlobalContext) -> CargoResult<()> {
    use cargo::core::gc::{Gc, GcOpts};
    use cargo::ops::CleanContext;
    use cargo::util::cache_lock::CacheLockMode;

    let _lock = gctx.acquire_package_cache_lock(CacheLockMode::MutateExclusive)?;
    let mut tracker = gctx.global_cache_tracker()?;
    let result = {
        let mut gc = Gc::new(gctx, &mut tracker)?;
        gc.gc(
            &mut CleanContext::new(gctx),
            &GcOpts {
                max_src_size: Some(0),
                max_git_co_age: Some(std::time::Duration::ZERO),
                ..GcOpts::default()
            },
        )
    };
    drop(tracker);
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn feature_evidence_survives_other_targets_and_incomplete_scans() {
        use crate::units::{StowResolveOutput, StowSide, StowUnit, StowUnitKey, StowUnitKind};
        use stow_types::non_additive::FeatureEvidence;
        let output = |platform: &str, evidence: FeatureEvidence| {
            let key = StowUnitKey {
                pkg: cargo::core::PackageIdSpec::parse("example@1.0.0").unwrap(),
                platform: platform.to_owned(),
                side: StowSide::Target,
                kind: StowUnitKind::Lib,
            };
            StowResolveOutput {
                units: vec![StowUnit {
                    key: key.clone(),
                    name: "example".into(),
                    version: "1.0.0".into(),
                    unit_kind: key.kind,
                    crate_types: Vec::new(),
                    features: Vec::new(),
                    is_crates_io: true,
                    deps: Vec::new(),
                    non_additive_features: evidence,
                }],
                roots: vec![key],
                has_binary: false,
            }
        };
        let scanned = |names: &[&str]| {
            FeatureEvidence::from(
                names
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect::<std::collections::BTreeSet<_>>(),
            )
        };
        let first = output("x86_64-unknown-linux-gnu", scanned(&["one"]));
        let second = output("aarch64-apple-darwin", scanned(&["two"]));
        let missing = output("aarch64-unknown-linux-gnu", FeatureEvidence::default());
        for (a, b, expected) in [
            (&first, &second, scanned(&["one", "two"])),
            (&first, &missing, FeatureEvidence::default()),
        ] {
            for order in [[a, b], [b, a]] {
                let mut source = super::SourceResolve::default();
                for graph in order {
                    source.record(graph);
                }
                assert_eq!(source.non_additive_features.len(), 1);
                assert_eq!(
                    source.non_additive_features.values().next(),
                    Some(&expected)
                );
            }
        }
    }

    #[test]
    fn source_gc_retains_downloads_and_reclaims_derived_sources() {
        use cargo::core::global_cache_tracker::{DeferredGlobalLastUse, GitCheckout};
        use cargo::util::GlobalContext;
        use cargo::util::cache_lock::CacheLockMode;
        use cargo_util_terminal::Shell;

        let home = tempfile::tempdir().unwrap();
        let gctx = GlobalContext::new(Shell::new(), home.path().into(), home.path().into());
        let archive = home.path().join("registry/cache/local/serde-1.0.229.crate");
        let index = home.path().join("registry/index/local/config.json");
        let source = home.path().join("registry/src/local/serde-1.0.229");
        let database = home.path().join("git/db/project/objects");
        let checkout = home.path().join("git/checkouts/project/0123456");
        for path in [&source, &database, &checkout] {
            std::fs::create_dir_all(path).unwrap();
        }
        for path in [&archive, &index] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"retained download").unwrap();
        }
        std::fs::write(source.join("Cargo.toml"), b"extracted source").unwrap();
        std::fs::write(checkout.join("Cargo.toml"), b"checkout source").unwrap();
        std::fs::write(database.join("pack"), b"retained git object").unwrap();
        {
            let _lock = gctx
                .acquire_package_cache_lock(CacheLockMode::MutateExclusive)
                .unwrap();
            let mut tracker = gctx.global_cache_tracker().unwrap();
            let mut used = DeferredGlobalLastUse::new();
            // Explicit historical metadata avoids sleeping across Cargo's
            // one-second timestamp boundary.
            let old = std::time::UNIX_EPOCH + std::time::Duration::from_hours(24);
            used.mark_git_checkout_used_stamp(
                GitCheckout {
                    encoded_git_name: "project".into(),
                    short_name: "0123456".into(),
                    size: None,
                },
                Some(&old),
            );
            used.save(&mut tracker).unwrap();
        }
        for _ in 0..2 {
            super::reclaim_sources(&gctx).unwrap();
            assert!(!source.exists());
            assert!(!checkout.exists());
            assert_eq!(std::fs::read(&archive).unwrap(), b"retained download");
            assert_eq!(std::fs::read(&index).unwrap(), b"retained download");
            assert_eq!(
                std::fs::read(database.join("pack")).unwrap(),
                b"retained git object"
            );
        }
    }

    /// A `--config` value built through `toml::Value`'s `Display`
    /// parses back to the verbatim path — backslashes and quotes
    /// escape instead of breaking the dotted-key expression.
    #[test]
    fn config_path_round_trips_through_toml() {
        let path = r#"C:\Users\RUNNER~1\AppData\Local\Temp\stow "quoted"\rustc-shim-x86_64-pc-windows-msvc.exe"#;
        for key in ["build.rustc", "build.rustc-wrapper"] {
            let arg = format!("{key}={}", toml::Value::String(path.to_owned()));
            let parsed = toml::from_str::<toml::Table>(&arg).unwrap();
            let (top, leaf) = key.split_once('.').unwrap();
            assert_eq!(
                parsed.get(top).and_then(|top| top.get(leaf)),
                Some(&toml::Value::String(path.to_owned())),
            );
        }
    }
}
