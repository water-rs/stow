//! `stow-build`: the trusted CI runner behind the `build-crate` workflow.
//!
//! The runner is two stages that never share a process, an environment, or
//! a credential:
//!
//! * `stow-build build` runs in a job with read-only permissions. It downloads
//!   the crate, compiles it with the capture wrapper, scans the outputs, plans
//!   the upload, and writes everything into an output directory (see
//!   [`stage`]). Third-party build scripts and proc-macros execute here, so
//!   nothing this job produces is trusted by itself.
//! * `stow-build publish` runs in a job that holds the GHCR token and the OIDC
//!   grant keyless signing needs — and nothing else. It reads the build output,
//!   re-derives every digest, checks the plan against the task it was
//!   dispatched with and a dependency closure it resolves itself, then pushes
//!   and signs the artifacts and the task's records artifact into GHCR.
//!   Nothing in this binary ever calls the edge: completion reaches the
//!   scheduler through GitHub's `workflow_run` webhook instead
//!   (stow#455).
//!
//! `stow-build serve` is the dev-only local dispatch server, and
//! `stow-build rustc …` is the capture wrapper cargo invokes during `build`.

mod capture;
mod closure;
mod consume;
#[cfg(test)]
mod context_tests;
mod dep_scan;
mod dependency;
mod embedded;
mod failure;
mod handle_copy;
mod local_release;
mod local_server;
#[cfg(feature = "mock-compile")]
mod mock_compile;
mod object_arch;
mod plan;
mod repack;
mod repair;
mod rlib_members;
mod runners;
mod shapes;
mod stage;
mod task;
mod validate;
mod workspace_mirror;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use stow_types::api::BuildTaskPayload;
use tracing_subscriber::EnvFilter;

const GITHUB_EVENT_PATH_ENV: &str = "GITHUB_EVENT_PATH";
const GITHUB_RUN_ID_ENV: &str = "GITHUB_RUN_ID";
const GITHUB_RUN_ATTEMPT_ENV: &str = "GITHUB_RUN_ATTEMPT";
const STOW_MOCK_PRIVATE_KEY_PATH_ENV: &str = "STOW_MOCK_PRIVATE_KEY_PATH";
const STOW_MOCK_REGISTRY_ROOT_ENV: &str = "STOW_MOCK_REGISTRY_ROOT";
/// The directory of bare `<owner>/<repo>.git` repositories the dev server's
/// mock GitHub serves the release flow from (stow#1514); unset serves none.
const STOW_MOCK_GIT_ROOT_ENV: &str = "STOW_MOCK_GIT_ROOT";
/// `mock_compile::STOW_BUILD_MOCK_COMPILE_ENV`, named here for the refusal
/// a build without the feature makes.
#[cfg(not(feature = "mock-compile"))]
const MOCK_COMPILE_ENV: &str = "STOW_BUILD_MOCK_COMPILE";

#[derive(Debug, Parser)]
#[command(name = "stow-build", about, version)]
struct Cli {
    #[command(subcommand)]
    command: Stage,
}

#[derive(Debug, Subcommand)]
enum Stage {
    /// Untrusted stage: compile the task's crate and write the build output.
    Build {
        /// Directory to write the build output into (created if missing).
        #[arg(long)]
        output_dir: PathBuf,
        /// Existing signed members selected before entering the untrusted step.
        #[arg(long)]
        selection: Option<PathBuf>,
    },
    /// Independently replay a failed compilation without stow cache artifacts.
    VerifyFailure {
        #[arg(long)]
        input_dir: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
    },
    /// Trusted stage: validate a build output, then push, sign and publish
    /// its records artifact into GHCR.
    Publish {
        /// Directory a `build` stage wrote.
        #[arg(long)]
        input_dir: PathBuf,
    },
    /// Rewrite the published nodes of one rustc that still store each
    /// output as its own layer into the single-pack layout, republishing
    /// them under this workflow's identity. Idempotent; it only touches
    /// nodes still in the old layout.
    Repack {
        /// The rustc whose published nodes are swept.
        #[arg(long)]
        rustc_version: String,
        /// Tasks repacked at once. A node under 32 MiB compresses as one
        /// single-threaded zstd job, so this is what spreads the sweep over
        /// the cores; it also bounds memory. Registry writes are bounded
        /// by `STOW_GHCR_WRITES_PER_MINUTE`.
        #[arg(long)]
        concurrency: std::num::NonZeroUsize,
    },
    /// Print `true` or `false` — whether the dispatched task's signed
    /// records already exist under its `built-<rustc>-<task_id hash>`
    /// marker (stow#877). `build-crate.yml` runs this before the
    /// untrusted stage so a duplicate dispatch exits without building.
    RecordsExist {
        #[arg(long)]
        selection: Option<PathBuf>,
    },
    /// Dev-only local dispatch server standing in for GitHub Actions.
    Serve {
        /// Socket address to listen on.
        #[arg(long)]
        listen: std::net::SocketAddr,
        /// Publish unmeasured compile costs for cache-hit conformance tests.
        #[arg(long)]
        unmeasured: bool,
    },
}

fn main() -> stow_types::error::Result<()> {
    // reqwest's `rustls-no-provider` TLS path resolves
    // `CryptoProvider::get_default()`, which panics when no process-level
    // provider is installed — it has no crate-feature fallback like
    // `ClientConfig::builder()`. Install `ring` (the only provider in this
    // binary's rustls feature set) up front so provider selection is
    // deterministic regardless of which TLS path runs first.
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| stow_types::error::Error::msg("install ring CryptoProvider"))?;
    install_tracing();
    let args = std::env::args_os().collect::<Vec<_>>();
    if capture::is_rustc_wrapper_invocation(&args) {
        return smol::block_on(capture::run_rustc_capture_wrapper(&args));
    }
    let cli = Cli::parse();
    match cli.command {
        Stage::Build {
            output_dir,
            selection,
        } => smol::block_on(build_stage(&output_dir, selection.as_deref())),
        Stage::VerifyFailure {
            input_dir,
            output_dir,
        } => smol::block_on(verify_failure_stage(&input_dir, &output_dir)),
        // `RegistrySession` drives reqwest/hyper, which needs a Tokio
        // reactor; the build stage is smol-only because cargo/rustc
        // capture never touches HTTP.
        Stage::Publish { input_dir } => tokio_runtime()?.block_on(publish_stage(&input_dir)),
        Stage::Repack {
            rustc_version,
            concurrency,
        } => tokio_runtime()?.block_on(repack_stage(&rustc_version, concurrency.get())),
        Stage::RecordsExist { selection } => {
            tokio_runtime()?.block_on(records_exist_stage(selection.as_deref()))
        }
        Stage::Serve { listen, unmeasured } => {
            tokio_runtime()?.block_on(serve_stage(listen, unmeasured))
        }
    }
}

fn tokio_runtime() -> stow_types::error::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| stow_types::stow_error!("build tokio runtime: {error}"))
}

fn member_path(root: &std::path::Path, task: &BuildTaskPayload) -> PathBuf {
    root.join(hex::encode(stow_types::rebuild::key(&task.task_id)))
}

async fn build_stage(
    output_dir: &std::path::Path,
    selection: Option<&std::path::Path>,
) -> stow_types::error::Result<()> {
    let tasks = load_tasks()?;
    let network = consume::Prefetch::default();
    if let [task] = tasks.as_slice() {
        return build_one(&network, task, output_dir).await;
    }
    let selection =
        selection.ok_or_else(|| stow_types::stow_error!("missing signed rebuild selection"))?;
    let skip_build: std::collections::BTreeSet<String> =
        serde_json::from_slice(&async_fs::read(selection).await?)?;
    async_fs::create_dir_all(output_dir).await?;
    // Each Cargo invocation owns the runner's compilation parallelism. Keep
    // staging outside the upload tree until the member is complete.
    let mut completed = Vec::new();
    for task in &tasks {
        if skip_build.contains(&task.task_id) {
            continue;
        }
        let stage = tempfile::tempdir_in(
            output_dir
                .parent()
                .ok_or_else(|| stow_types::stow_error!("missing staging parent"))?,
        )?;
        match build_one(&network, task, stage.path()).await {
            Ok(()) => {
                async_fs::rename(stage.path(), member_path(output_dir, task)).await?;
                completed.push(&task.task_id);
            }
            Err(error) => tracing::error!(task_id=%task.task_id,%error,"rebuild member failed"),
        }
    }
    if completed.is_empty() && skip_build.is_empty() {
        return Err(stow_types::stow_error!("no rebuild member compiled"));
    }
    async_fs::write(
        output_dir.join("members.json"),
        serde_json::to_vec(&completed)?,
    )
    .await?;
    Ok(())
}

async fn build_one(
    network: &consume::Prefetch,
    task: &BuildTaskPayload,
    output_dir: &std::path::Path,
) -> stow_types::error::Result<()> {
    // The mock compiler exists only in a `mock-compile` build; a switch
    // that reaches any other build must not quietly compile for real.
    #[cfg(not(feature = "mock-compile"))]
    if std::env::var_os(MOCK_COMPILE_ENV).is_some() {
        return Err(stow_types::stow_error!(
            "{MOCK_COMPILE_ENV} is set, but this stow-build was built without the \
             `mock-compile` feature"
        ));
    }
    let verified = task::probe_run_toolchain(task).await?;
    async_fs::create_dir_all(output_dir).await?;
    let built = match task::build(network, task).await? {
        Ok(task::Projection::Build(built)) => built,
        Ok(task::Projection::Local(crate_types)) => {
            return stage::LinkedOutputs::new(task, verified.full_version, crate_types)
                .write(output_dir)
                .await;
        }
        Err(task::Stop::Dependency(first)) => {
            let Err(task::Stop::Dependency(second)) = task::build(network, task).await? else {
                return Err(stow_types::stow_error!(
                    "dependency inputs did not reproduce in a fresh build"
                ));
            };
            return first.stage(*second, output_dir).await;
        }
        Err(task::Stop::Source(candidate)) => {
            async_fs::write(
                output_dir.join("failure-candidate.json"),
                serde_json::to_vec(&failure::FailureReport {
                    build: build_run_from_env()?,
                    candidate: *candidate,
                })?,
            )
            .await?;
            return Err(stow_types::stow_error!(
                "compilation failed for {}; source diagnostics require independent replay",
                task.task_id
            ));
        }
    };
    let report = dep_scan::scan_artifacts(&built, task).await?;
    let dependency_task_ids = task
        .verified_dependency_graph()?
        .dependency_task_ids(0)
        .ok_or_else(|| stow_types::stow_error!("verified dependency graph has no root node"))?;
    let upload_plan = plan::build_upload_plan(
        &report.artifacts,
        &report.consumed,
        &dependency_task_ids,
        task.profile.clone(),
        &report.programs,
    )
    .await?;
    stage::write_build_output(
        output_dir,
        task,
        &report,
        &upload_plan,
        &verified.full_version,
    )
    .await?;
    tracing::info!(
        task_id = %task.task_id,
        crate_name = %task.crate_name,
        version = %task.version,
        target = %task.target,
        workspace_root = %built.workspace().workspace_root().display(),
        artifacts = report.artifacts.len(),
        upload_plan_entries = upload_plan.len(),
        "build stage completed"
    );
    Ok(())
}

async fn verify_failure_stage(
    input_dir: &std::path::Path,
    output_dir: &std::path::Path,
) -> stow_types::error::Result<()> {
    let tasks = load_tasks()?;
    let [task] = tasks.as_slice() else {
        return Err(stow_types::stow_error!(
            "source replay requires an individual dispatch"
        ));
    };
    let report: failure::FailureReport =
        serde_json::from_slice(&async_fs::read(input_dir.join("failure-candidate.json")).await?)?;
    let build = build_run_from_env()?;
    let candidate = report.for_run(build)?;
    async_fs::create_dir_all(output_dir).await?;
    let verified = task::verify_source_failure(task, candidate).await?;
    async_fs::write(
        output_dir.join("verified-source-failure.json"),
        serde_json::to_vec(&failure::VerifiedFailureReport {
            build,
            failure: verified,
        })?,
    )
    .await?;
    tracing::info!(task_id = %task.task_id, "source failure reproduced without cached artifacts");
    Ok(())
}

/// The `build-crate.yml` repack job: sweep one rustc's published nodes
/// into the single-pack layout and print the sweep's counts as JSON.
async fn repack_stage(rustc_version: &str, concurrency: usize) -> stow_types::error::Result<()> {
    let rustc_version = stow_types::identity::WireRustcVersion::parse(rustc_version)
        .map_err(|error| stow_types::stow_error!("--rustc-version: {error}"))?;
    let sweep = repack::run(&rustc_version, concurrency, build_run_from_env()?).await?;
    println!("{}", serde_json::to_string(&sweep)?);
    Ok(())
}

/// The `build-crate.yml` early-exit check: `true` on stdout when the
/// task's `built-<rustc>-<task_id hash>` marker names a records
/// manifest carrying the task-id annotation — the dispatch is a
/// duplicate and the run exits without building (stow#877).
async fn records_exist_stage(selection: Option<&std::path::Path>) -> stow_types::error::Result<()> {
    use futures_util::StreamExt as _;
    let tasks = load_tasks()?;
    let task = &tasks[0];
    let verified = task::probe_run_toolchain(task).await?;
    let provisional = task::provisional_build_from_env()?;
    let credentials = stow_oci::RegistryCredentials::from_env()?;
    let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT).await?;
    let session = stow_oci::RegistryBase::production()?.push_session(
        &stow_types::registry::cache_repository(&task.rustc_version),
        &credentials,
        &http,
        &stow_oci::WriteBudget::from_env()?,
    );
    let trust = stow_oci::verify::records_trust().await?;
    let inputs = consume::StageInputs::load().await?;
    let mut checks = futures_util::stream::iter(tasks.iter().map(|task| {
        let result = published_manifest(
            task,
            &session,
            &trust,
            &verified.full_version,
            provisional,
            &inputs,
        );
        async move { (task, result.await) }
    }))
    .buffer_unordered(std::thread::available_parallelism()?.get());
    let mut skip_build = Vec::new();
    let mut found = 0;
    while let Some((task, result)) = checks.next().await {
        match result {
            Ok(Some(prior)) if prior.complete => found += 1,
            Ok(_) => continue,
            Err(error) if tasks.len() == 1 => return Err(error),
            Err(error) => {
                // An unreadable marker permits neither reuse nor a duplicate
                // build. The publisher checks it again in its own trust domain.
                tracing::error!(task_id=%task.task_id,%error,"cannot verify rebuild marker");
            }
        }
        skip_build.push(task.task_id.as_str());
    }
    let exists = found == tasks.len();
    if tasks.len() > 1 && !exists {
        let path =
            selection.ok_or_else(|| stow_types::stow_error!("missing rebuild selection path"))?;
        async_fs::write(path, serde_json::to_vec(&skip_build)?).await?;
    }
    println!("{exists}");
    Ok(())
}

/// Whether an existing `built-` marker's records match this build's compiler
/// commit and provisional state (stow#282). On a release respin the stale
/// pre-release marker carries a different `rustc_full_version`, so it must not
/// short-circuit the rebuild.
fn marker_matches_build(
    records: &stow_types::records::BuildRecords,
    current_full_version: &str,
    current_provisional: bool,
) -> bool {
    records.provisional == current_provisional
        && records.rustc_full_version.as_deref() == Some(current_full_version)
}

/// An incomplete marker can still prove individual surviving outputs.
struct PriorBuild {
    published: stow_oci::PulledRecords,
    complete: bool,
}

async fn signed_marker(
    rustc: &str,
    task_id: &str,
    session: &stow_oci::RegistrySession,
    trust: &stow_oci::verify::Trust,
) -> stow_types::error::Result<Option<stow_oci::PulledRecords>> {
    let tag = stow_types::records::published_tag(rustc, task_id);
    let reference = session.reference(&tag)?;
    let Some(published) = stow_oci::pull_optional_records_by_tag(session, &tag).await? else {
        return Ok(None);
    };
    if published.task_id != task_id {
        return Err(stow_types::stow_error!(
            "published marker {reference} does not name a records artifact for {}",
            task_id
        ));
    }
    // Every reader verifies the signature before trusting a row: the
    // marker's manifest must carry an inline records signature bound to
    // the pinned builder identity — an unverifiable marker means build
    // normally (stow#877, stow#1627).
    let build_identity =
        stow_oci::verify::ReleaseIdentity::new(stow_types::trusted_builder::TrustedWorkflow::BUILD);
    let repository = format!("{}/{}", reference.registry(), reference.repository());
    if !published.verify_marker(trust, &repository, rustc, &build_identity) {
        return Ok(None);
    }
    Ok(Some(published))
}

async fn published_manifest(
    task: &BuildTaskPayload,
    session: &stow_oci::RegistrySession,
    trust: &stow_oci::verify::Trust,
    current_full_version: &str,
    current_provisional: bool,
    inputs: &consume::StageInputs,
) -> stow_types::error::Result<Option<PriorBuild>> {
    let Some(published) =
        signed_marker(task.rustc_version.as_str(), &task.task_id, session, trust).await?
    else {
        return Ok(None);
    };
    if !marker_matches_build(
        &published.records,
        current_full_version,
        current_provisional,
    ) {
        tracing::warn!(
            task_id = %task.task_id,
            marker_provisional = published.records.provisional,
            marker_rustc_full = ?published.records.rustc_full_version,
            current_provisional,
            current_full_version,
            "published marker does not match current toolchain state — rebuilding"
        );
        return Ok(None);
    }
    let complete = marker_complete(
        task,
        session,
        trust,
        current_full_version,
        current_provisional,
        &published,
        inputs,
    )
    .await?;
    Ok(Some(PriorBuild {
        published,
        complete,
    }))
}

async fn marker_complete(
    task: &BuildTaskPayload,
    session: &stow_oci::RegistrySession,
    trust: &stow_oci::verify::Trust,
    current_full_version: &str,
    current_provisional: bool,
    published: &stow_oci::PulledRecords,
    inputs: &consume::StageInputs,
) -> stow_types::error::Result<bool> {
    if published
        .records
        .artifacts
        .iter()
        .any(|a| inputs.withdrawals.excludes_record(a))
    {
        tracing::warn!(task_id=%task.task_id,"published marker references withdrawn bytes, rebuilding");
        return Ok(false);
    }
    if let Some(gap) = shapes::published_records_gap(task, &published.records)? {
        tracing::warn!(
            task_id = %task.task_id,
            "published records are no proof the node is built: {}",
            gap.refusal(task, "the published records")
        );
        return Ok(false);
    }
    let channel = if current_provisional {
        stow_types::index::IndexChannel::Provisional
    } else {
        stow_types::index::IndexChannel::Live
    };
    marker_covers_slice(
        task,
        session,
        trust,
        channel,
        current_full_version,
        &published.records,
        inputs,
    )
    .await
}

// A valid marker describes just one build. A sibling from another
// build of the same task may still owe a withdrawn key.
async fn marker_covers_slice(
    task: &BuildTaskPayload,
    session: &stow_oci::RegistrySession,
    trust: &stow_oci::verify::Trust,
    channel: stow_types::index::IndexChannel,
    current_full_version: &str,
    records: &stow_types::records::BuildRecords,
    inputs: &consume::StageInputs,
) -> stow_types::error::Result<bool> {
    let target = task.target.as_str();
    let rustc = task.rustc_version.as_str();
    let Some(slice) = stow_oci::pull_index_in(session, target, rustc, channel).await? else {
        return Ok(false);
    };
    let tag = channel.index_tag(target, rustc);
    stow_oci::verify_artifact_signature(
        session,
        trust,
        &session.reference(&tag)?,
        &stow_types::registry::cache_repository(&task.rustc_version).reference(&tag),
        &slice.manifest_digest,
        &stow_oci::verify::ReleaseIdentity::new(
            stow_types::trusted_builder::TrustedWorkflow::INDEX,
        ),
    )
    .await?;
    let index = MarkerCoverage::verified(inputs, slice).await?;
    if index.header.rustc_full_version.as_deref() != Some(current_full_version) {
        return Ok(false);
    }
    marker_supplies_missing_keys(task, records, &index.header, &index.outputs, channel)
}

// A signed rebuild has one target and compiler. Keep only the fields
// needed by marker checks for the first verified generation. A rotation
// during this short stage must use the independently verified replacement.
struct MarkerCoverage {
    digest: String,
    header: stow_types::index::ArtifactIndexHeader,
    outputs: stow_types::index::TaskOutputs,
}

impl MarkerCoverage {
    async fn verified(
        inputs: &consume::StageInputs,
        slice: stow_oci::PulledIndex,
    ) -> stow_types::error::Result<std::sync::Arc<Self>> {
        use std::sync::Arc;
        let slice = Arc::new(slice);
        let decode = || {
            let slice = Arc::clone(&slice);
            smol::unblock(move || {
                let digest = &slice.manifest_digest;
                let index = stow_types::index::ArtifactIndex::decode(&slice.bytes)
                    .map_err(|error| stow_types::stow_error!("decode index {digest}: {error}"))?;
                Ok(Arc::new(Self {
                    digest: digest.clone(),
                    header: index.header,
                    outputs: index.outputs,
                }))
            })
        };
        let first = inputs.marker.get_or_try_init(decode).await?;
        if first.digest == slice.manifest_digest {
            Ok(Arc::clone(first))
        } else {
            decode().await
        }
    }
}

fn marker_supplies_missing_keys(
    task: &BuildTaskPayload,
    records: &stow_types::records::BuildRecords,
    header: &stow_types::index::ArtifactIndexHeader,
    outputs: &stow_types::index::TaskOutputs,
    channel: stow_types::index::IndexChannel,
) -> stow_types::error::Result<bool> {
    if header.target != task.target
        || header.rustc_version != task.rustc_version
        || header.channel() != channel
    {
        return Err(stow_types::stow_error!(
            "index identity mismatch for {}",
            task.task_id
        ));
    }
    // A marker only describes the successful run which produced it.
    // A later verified conflict invalidates its coverage even without a
    // withdrawn script or library key.
    if outputs
        .local_builds
        .get(&task.task_id)
        .is_some_and(stow_types::eligibility::GeneratedConflict::is_current)
    {
        return Ok(false);
    }
    let scripts = outputs.scripts.get(&task.task_id);
    Ok(outputs.missing.get(&task.task_id).is_none_or(|keys| {
        keys.iter().all(|(key, withdrawn)| {
            let script = scripts.is_some_and(|owned| owned.contains_key(key));
            records.artifacts.iter().any(|record| {
                record.compile_key == *key
                    && record.bundle_digest != withdrawn.bundle_digest
                    && (record.artifact_kind == stow_types::artifact::ArtifactKind::BuildScript)
                        == script
            })
        })
    }))
}

async fn publish_stage(input_dir: &std::path::Path) -> stow_types::error::Result<()> {
    use futures_util::StreamExt as _;
    let tasks = load_tasks()?;
    let task = &tasks[0];
    let verified = task::probe_run_toolchain(task).await?;
    let provisional = task::provisional_build_from_env()?;
    // One client for the whole publish: the artifact push and the
    // records push share the trust-store load (stow#624), and one
    // publisher, so every signature rides one Fulcio certificate and every
    // write spends one budget.
    let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT).await?;
    let trust = stow_oci::verify::records_trust().await?;
    let publisher = stow_oci::Publisher::from_env(
        http,
        &trust,
        stow_types::trusted_builder::TrustedWorkflow::BUILD,
    )?;
    let session =
        publisher.session(&stow_types::registry::cache_repository(&task.rustc_version))?;
    let inputs = consume::StageInputs::load().await?;
    let context = PublishContext {
        publisher: &publisher,
        session: &session,
        trust: &trust,
        verified: &verified,
        provisional,
        inputs: &inputs,
    };
    let mut publications = futures_util::stream::iter(tasks.iter().map(|task| {
        let dir = if tasks.len() == 1 {
            input_dir.to_owned()
        } else {
            member_path(input_dir, task)
        };
        let context = &context;
        async move { (task, publish(task, &dir, context).await) }
    }))
    .buffer_unordered(std::thread::available_parallelism()?.get());
    let mut failed = Vec::new();
    while let Some((task, result)) = publications.next().await {
        match result {
            Ok(pushed) => tracing::info!(task_id=%task.task_id,pushed,"artifacts pushed"),
            Err(error) => {
                tracing::error!(task_id=%task.task_id,%error,"publish stage failed");
                failed.push(error);
            }
        }
    }
    if let Some(error) = failed.into_iter().next() {
        return Err(error);
    }
    Ok(())
}

struct PublishContext<'a> {
    publisher: &'a stow_oci::Publisher,
    session: &'a stow_oci::RegistrySession,
    trust: &'a stow_oci::verify::Trust,
    verified: &'a task::VerifiedToolchain,
    provisional: bool,
    inputs: &'a consume::StageInputs,
}

async fn publish(
    task: &BuildTaskPayload,
    input_dir: &std::path::Path,
    context: &PublishContext<'_>,
) -> stow_types::error::Result<u32> {
    let PublishContext {
        publisher,
        session,
        trust,
        verified,
        provisional,
        inputs,
    } = *context;
    // A run whose task's signed records already exist re-tags the
    // proven manifest under its own `records-<…>-<run_id>-<attempt>`
    // tag — the webhook's per-run check still resolves — instead of
    // validating and pushing a second build (stow#877, stow#1627).
    let prior = published_manifest(
        task,
        session,
        trust,
        &verified.full_version,
        provisional,
        inputs,
    )
    .await?;
    if let Some(prior) = &prior
        && prior.complete
    {
        stow_oci::retag_records_with(
            session,
            &task.rustc_version,
            &task.task_id,
            build_run_from_env()?,
            &prior.published.envelope.signed_manifest,
            |reference, digest| async move {
                publisher.signer().sign_detached(&reference, &digest).await
            },
        )
        .await?;
        tracing::info!(
            task_id = %task.task_id,
            "records already published — re-tagged, nothing built"
        );
        return Ok(0);
    }
    let publication = validated_build_output(
        inputs,
        task,
        input_dir,
        &task::cargo_home()?,
        prior.as_ref().map(|p| &p.published.records),
        |id: String| async move {
            Ok(
                signed_marker(task.rustc_version.as_str(), &id, session, trust)
                    .await?
                    .map(|m| m.records),
            )
        },
    )
    .await?;
    push_publication(publication, task, context).await
}

async fn push_publication(
    publication: Publication,
    task: &BuildTaskPayload,
    context: &PublishContext<'_>,
) -> stow_types::error::Result<u32> {
    let PublishContext {
        publisher,
        verified,
        provisional,
        inputs,
        ..
    } = *context;
    let (body, pushed) = match publication {
        Publication::Outputs(output, repairs, mut artifacts) => {
            let uploaded =
                stow_oci::push_artifacts(&output.plan, &task.rustc_version, publisher).await?;
            artifacts.extend(stow_types::upload_plan::build_artifact_records(
                &output.plan,
                &uploaded.published_by_reference,
                &measure_glibc_floors(&output.plan)?,
            )?);
            repairs.verify(&artifacts, &inputs.withdrawals)?;
            (
                stow_types::records::BuildRecords {
                    local_build: None,
                    artifacts,
                    local_programs: output.programs.completed,
                    rustc_full_version: Some(verified.full_version.clone()),
                    provisional,
                },
                uploaded.newly_pushed,
            )
        }
        Publication::Local(records) => (records, 0),
    };
    // The records artifact is the only record the run writes: signed by
    // this workflow's identity under
    // `records-<rustc>-<task_id hash>-<run_id>-<run_attempt>` — the run
    // identity makes the tag per-build, so a rebuilt task never
    // overwrites an earlier build's rows — and the webhook handler reads
    // this run's tag back before marking the task done.
    let records = stow_oci::push_records(
        publisher,
        &task.rustc_version,
        &task.task_id,
        build_run_from_env()?,
        &body,
    )
    .await?;
    if body.local_build.is_some() {
        tracing::info!(task_id=%task.task_id, "signed verified evidence for local compilation");
        return Ok(pushed);
    }
    tracing::info!(
        task_id = %task.task_id,
        crate_name = %task.crate_name,
        version = %task.version,
        target = %task.target,
        artifact_records = body.artifacts.len(),
        records_tag = %records.tag,
        provisional,
        rustc_full_version = %verified.full_version,
        "publish stage completed"
    );
    Ok(pushed)
}

enum Publication {
    Outputs(
        stage::BuildOutput,
        validate::ScriptRepairs,
        Vec<stow_types::api::ArtifactRecord>,
    ),
    Local(stow_types::records::BuildRecords),
}

impl Publication {
    fn local(proof: stow_types::eligibility::GeneratedConflict, provisional: bool) -> Self {
        Self::Local(stow_types::records::BuildRecords {
            rustc_full_version: Some(proof.rustc_full_version.clone()),
            local_build: Some(proof),
            provisional,
            ..Default::default()
        })
    }
}

/// Every check the trusted stage makes before anything is pushed: the
/// build output re-read with its digests re-derived, the plan bound to
/// the dispatched task and to a dependency closure resolved here, and
/// each consumption claim verified against the signed index. `publish`
/// runs it before pushing to GHCR; the local CI runs the same function
/// before writing the mock registry, so a mock build lands only what
/// production would have accepted. `cargo_home` is the cargo home the
/// closure resolves in: the job's own for `publish`, the runner's for the
/// local CI.
async fn validated_build_output<
    F: std::future::Future<
            Output = stow_types::error::Result<Option<stow_types::records::BuildRecords>>,
        >,
>(
    stage: &consume::StageInputs,
    task: &BuildTaskPayload,
    input_dir: &std::path::Path,
    cargo_home: &std::path::Path,
    previous: Option<&stow_types::records::BuildRecords>,
    marker: impl Fn(String) -> F,
) -> stow_types::error::Result<Publication> {
    let provisional = task::provisional_build_from_env()?;
    let (verified, report) =
        futures_util::try_join!(task::probe_run_toolchain(task), dependency::load(input_dir),)?;
    let closure = match closure::resolve(
        task,
        cargo_home,
        report.as_ref().map(dependency::Report::phase),
    )
    .await?
    {
        task::Projection::Build(closure) => closure,
        task::Projection::Local(crate_types) => {
            let proof = stage::LinkedOutputs::new(task, verified.full_version, crate_types)
                .verify(input_dir)
                .await?;
            return Ok(Publication::local(proof, provisional));
        }
    };
    if let Some(report) = report {
        let proof = dependency::verify(
            stage,
            task,
            &closure,
            report,
            &verified.full_version,
            provisional,
        )
        .await?;
        return Ok(Publication::local(proof, provisional));
    }
    let mut output = stage::read_for_compiler(input_dir, &verified.full_version).await?;
    // Every cache-consumption claim is only as good as the signed index
    // vouching for it — the publisher pulls the slices itself rather than
    // trusting the untrusted job's copy. The publisher's own phase graph
    // decides whether to check for missing scripts, even with zero claims.
    let previous =
        previous.filter(|prior| marker_matches_build(prior, &verified.full_version, provisional));
    let owner = closure.own_shapes().has_script() || previous.is_some();
    let (config, index_slices) = claimed_slices(
        stage,
        task,
        &output,
        owner,
        provisional,
        &verified.full_version,
    )
    .await?;
    let mut evidence = validate::ClaimIndex::new(&index_slices, &stage.withdrawals);
    if let Some(config) = config {
        evidence
            .resolve_scripts(
                &output.consumed,
                &verified.full_version,
                provisional,
                marker,
                |target| {
                    consume::confirmed_slice(
                        config,
                        target,
                        task.rustc_version.as_str(),
                        provisional,
                        &verified.full_version,
                    )
                },
            )
            .await?;
    }
    let (repairs, rows) = validate::validate_plan(
        task,
        &output.task,
        &output.plan,
        &closure,
        &output.consumed,
        &evidence,
        &output.programs,
    )?;
    let candidates = repair::candidates(
        task,
        &output.plan,
        previous,
        &index_slices,
        &stage.withdrawals,
    )?;
    let (inputs, siblings) = if let Some(config) = config {
        futures_util::try_join!(
            consume::verified_rows(config, task, rows),
            consume::verified_rows(config, task, candidates.iter().map(|c| c.row).collect())
        )?
    } else {
        (Vec::new(), Vec::new())
    };
    validate::bind_outputs(&mut output.plan, &inputs, &output.programs)?;
    let observation = match validate::observed_conflict(&output.plan, output.repeat.as_ref())? {
        Some(conflict) => Some(conflict.evidence(task, &verified.full_version, &inputs)?),
        None => output.output_evidence(task, &verified.full_version, &inputs)?,
    };
    if let Some(proof) = observation {
        return Ok(Publication::local(proof, provisional));
    }
    let retained = repair::retain(&mut output.plan, &inputs, candidates, siblings)?;
    Ok(Publication::Outputs(output, repairs, retained))
}

async fn claimed_slices<'a>(
    stage: &'a consume::StageInputs,
    task: &BuildTaskPayload,
    output: &stage::BuildOutput,
    owner: bool,
    provisional: bool,
    compiler: &str,
) -> stow_types::error::Result<(
    Option<&'a stow_cli::build_consume::ConsumeConfig>,
    Vec<stow_cli::build_consume::IndexSlice>,
)> {
    if !owner && output.consumed.is_empty() && output.programs.compiled.is_empty() {
        Ok((None, Vec::new()))
    } else {
        let config = stage.config().await?;
        let slices = consume::slices_for_task(
            config,
            task,
            consume::ScriptSlices {
                host: output
                    .consumed
                    .iter()
                    .any(|claim| claim.kind == stow_types::artifact::ArtifactKind::BuildScript),
                owner,
            },
            provisional,
            compiler,
        )
        .await
        .map_err(|error| error.wrap_err("fetch index slices to verify consumed artifact claims"))?;
        Ok((Some(config), slices))
    }
}

/// Measure every planned artifact's glibc floor from its output bytes —
/// the same files the bundle's `files/` members carry — keyed by OCI
/// reference so [`build_artifact_records`] can stamp each record. An
/// output that parses as ELF contributes its highest `GLIBC_x.y`
/// version-needed tag; anything else contributes nothing, so rlibs,
/// rmeta and JSON members all land on `None`. A floor above
/// [`GLIBC_BASELINE`] is a publish failure, not a stored value — the
/// Linux builder's sysroot job keeps every host-loaded output at or
/// below it, so a higher floor means the link escaped the sysroot.
fn measure_glibc_floors(
    plans: &[stow_types::upload_plan::PlannedArtifact],
) -> stow_types::error::Result<
    std::collections::BTreeMap<String, Option<stow_types::glibc::GlibcVersion>>,
> {
    let mut floors = std::collections::BTreeMap::new();
    for plan in plans {
        let mut floor = None;
        for output in &plan.outputs {
            // Opened without following a symlink and held to the digest the
            // plan recorded, like every other host read of a build's output.
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(
                &mut stow_types::native_capture::open_verified_nofollow(
                    &output.path,
                    &output.bundle_file.sha256,
                )?,
                &mut bytes,
            )
            .map_err(|error| {
                stow_types::stow_error!(
                    "read {} to measure its glibc floor: {error}",
                    output.path.display()
                )
            })?;
            floor = floor.max(stow_types::glibc::min_glibc_of_elf_bytes(&bytes)?);
        }
        if let Some(floor) = floor
            && floor > stow_types::glibc::GLIBC_BASELINE
        {
            return Err(stow_types::stow_error!(
                "artifact {} needs glibc {floor}, above the {baseline} baseline \
                 the index promises — refuse to publish it",
                plan.oci_reference,
                baseline = stow_types::glibc::GLIBC_BASELINE,
            ));
        }
        floors.insert(plan.oci_reference.clone(), floor);
    }
    Ok(floors)
}

async fn serve_stage(
    listen: std::net::SocketAddr,
    unmeasured: bool,
) -> stow_types::error::Result<()> {
    // One runner per core, each with a cargo home of its own beside the
    // dispatch directories the server keeps its state in.
    let runners = runners::RunnerPool::create(
        &std::env::current_dir()?.join(".tmp").join("runners"),
        std::thread::available_parallelism()
            .map_err(|error| {
                stow_types::stow_error!("read the machine's available parallelism: {error}")
            })?
            .get(),
    )?;
    let mut state = local_server::LocalServerState::new(
        env_required(STOW_MOCK_PRIVATE_KEY_PATH_ENV)?,
        env_required(STOW_MOCK_REGISTRY_ROOT_ENV)?,
        runners,
    );
    state.unmeasured = unmeasured;
    let state = match std::env::var_os(STOW_MOCK_GIT_ROOT_ENV) {
        Some(root) => state.with_release_forge(root.into()),
        None => state,
    };
    local_server::serve(listen, state).await
}

/// The task both stages act on — the one `build-crate.yml` input the
/// run was dispatched with. The task rides the `workflow_dispatch`
/// event file (`GITHUB_EVENT_PATH`), so the publish job's copy comes
/// from the scheduler, never from the build job.
fn load_tasks() -> stow_types::error::Result<Vec<BuildTaskPayload>> {
    task_from_event_file(std::path::Path::new(&env_required(GITHUB_EVENT_PATH_ENV)?))
}

/// The `workflow_dispatch` event file: only the `task` input is read.
#[derive(serde::Deserialize)]
struct DispatchEvent {
    inputs: Option<DispatchInputs>,
}

#[derive(serde::Deserialize)]
struct DispatchInputs {
    /// The JSON-encoded [`BuildTaskPayload`].
    task: Option<String>,
}

/// The task in the dispatch event file at `event_path`
/// (`.inputs.task`, a JSON-encoded [`BuildTaskPayload`]).
fn task_from_event_file(
    event_path: &std::path::Path,
) -> stow_types::error::Result<Vec<BuildTaskPayload>> {
    let raw = std::fs::read(event_path).map_err(|error| {
        stow_types::stow_error!(
            "read the dispatch event file {GITHUB_EVENT_PATH_ENV}={}: {error}",
            event_path.display()
        )
    })?;
    task_from_event(&raw, event_path)
}

/// [`task_from_event_file`] over the file's bytes, which the async local
/// CI reads itself. `event_path` only names the file in errors.
pub(crate) fn task_from_event(
    raw: &[u8],
    event_path: &std::path::Path,
) -> stow_types::error::Result<Vec<BuildTaskPayload>> {
    let event: DispatchEvent = serde_json::from_slice(raw).map_err(|error| {
        stow_types::stow_error!(
            "parse the dispatch event file {}: {error}",
            event_path.display()
        )
    })?;
    let task = event.inputs.and_then(|inputs| inputs.task).ok_or_else(|| {
        stow_types::stow_error!(
            "dispatch event file {} has no `inputs.task`",
            event_path.display()
        )
    })?;
    stow_types::rebuild::decode(&task).map_err(|error| {
        stow_types::stow_error!("parse `inputs.task` of {}: {error}", event_path.display())
    })
}

fn env_required(name: &str) -> stow_types::error::Result<String> {
    std::env::var(name).map_err(|_| stow_types::stow_error!("missing required env var {name}"))
}

/// A required environment variable parsed as a number — a missing or
/// non-numeric value errors naming the variable.
fn env_required_number<T: std::str::FromStr>(name: &str) -> stow_types::error::Result<T> {
    env_required(name)?
        .parse()
        .map_err(|_| stow_types::stow_error!("env var {name} must be a number"))
}

/// The Actions run identity the publish stage's records artifact tags
/// itself with — `GITHUB_RUN_ID` and `GITHUB_RUN_ATTEMPT`, which the
/// runner sets on every job.
fn build_run_from_env() -> stow_types::error::Result<stow_types::records::BuildRun> {
    Ok(stow_types::records::BuildRun {
        run_id: env_required_number(GITHUB_RUN_ID_ENV)?,
        run_attempt: env_required_number(GITHUB_RUN_ATTEMPT_ENV)?,
    })
}

fn install_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(stow_oci::OPERATOR_LOG_FILTER));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        // stderr, never stdout: this binary also serves as the capture `rustc` wrapper.
        .with_writer(std::io::stderr)
        .try_init();
}

/// Single-crate tasks for the tests that read one.
#[cfg(test)]
mod task_fixture {
    use stow_types::api::BuildTaskPayload;
    use stow_types::identity::{
        CrateName, CrateVersion, FeaturesJson, TargetTriple, WireRustcVersion,
    };

    pub fn task(crate_name: &str) -> BuildTaskPayload {
        BuildTaskPayload {
            task_id: format!("task-{crate_name}"),
            attempt: 1,
            crate_name: CrateName::parse(crate_name).unwrap(),
            version: CrateVersion::new(semver::Version::new(1, 0, 0)),
            features_json: FeaturesJson::default(),
            target: TargetTriple::parse("x86_64-unknown-linux-gnu").unwrap(),
            rustc_version: WireRustcVersion::parse("1.91.1").unwrap(),
            preserve_lockfile: false,
            host_side: false,
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
            dependency_subgraph: stow_types::api::TaskSubgraph {
                root_deps: Vec::new(),
                nodes: Vec::new(),
            },
            profile: stow_types::node_profile::NodeProfile::Dev,
        }
    }

    /// The encoded `inputs.task` for one name.
    pub fn encoded_task(crate_name: &str) -> String {
        serde_json::to_string(&task(crate_name)).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::{task_fixture::encoded_task, task_from_event_file};

    #[tokio::test]
    async fn marker_checks_only_share_the_same_verified_manifest() {
        use crate::consume::{StageInputs, test_support::index_slice};
        use std::sync::Arc;
        let stage = StageInputs::load().await.unwrap();
        let pull = |generation| {
            let mut slice = index_slice(vec![]);
            Arc::make_mut(&mut slice.index).header.generation = generation;
            let bytes = stow_shim::encode_index(&slice.index).unwrap();
            stow_oci::PulledIndex {
                manifest_digest: stow_types::registry::sha256_digest(&bytes),
                bytes,
                previous: None,
            }
        };
        let read = |generation| super::MarkerCoverage::verified(&stage, pull(generation));
        let (a, b) = tokio::try_join!(read(1), read(1)).unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        let next = read(2).await.unwrap();
        assert_eq!(next.header.generation, 2);
        assert_ne!(next.digest, a.digest);
        let mut broken = pull(3);
        broken.bytes.clear();
        assert!(
            super::MarkerCoverage::verified(&stage, broken)
                .await
                .is_err()
        );
    }

    fn event_file(contents: &serde_json::Value) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), serde_json::to_vec(contents).unwrap()).unwrap();
        file
    }

    fn leaf(name: &str) -> stow_types::api::BuildTaskPayload {
        let mut task = super::task_fixture::task(name);
        task.task_id = task
            .task_node_identity()
            .task_id(&stow_types::identity::DependencyIdentity::leaf().unwrap());
        task
    }

    #[test]
    fn signed_rebuild_title_preserves_ten_full_keys_and_the_runner_family() {
        use stow_types::rebuild::{encode, key, members};
        let tasks = (0..11)
            .map(|i| leaf(&format!("leaf{i}")))
            .collect::<Vec<_>>();
        let wire = encode(&tasks[..10]).unwrap().unwrap();
        let value: serde_json::Value = serde_json::from_str(&wire).unwrap();
        let name = value["task_id"].as_str().unwrap();
        let title = stow_types::records::run_title(tasks[0].rustc_version.as_str(), name);
        assert!(title.len() <= 255);
        assert_eq!(
            stow_types::ci::family_of_run_title(&title),
            stow_types::api::runner_family(tasks[0].target.as_str())
        );
        assert_eq!(
            members(name).unwrap(),
            tasks[..10]
                .iter()
                .map(|t| key(&t.task_id))
                .collect::<Vec<_>>()
        );
        assert!(members(&name[..name.len() - 1]).is_none());
        assert!(members(&format!("{name}=")).is_none());
        assert!(encode(&tasks).unwrap().is_none());
    }

    #[test]
    fn signed_rebuild_round_trips_only_independent_first_attempts() {
        use stow_types::rebuild::{decode, encode, key, members};
        let a = leaf("itoa");
        let b = leaf("ryu");
        let pair = [a.clone(), b.clone()];
        let wire = encode(&pair).unwrap().unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&wire).unwrap();
        assert_eq!(
            members(value["task_id"].as_str().unwrap()).unwrap(),
            [key(&a.task_id), key(&b.task_id)]
        );
        let event = event_file(&serde_json::json!({"inputs":{"task":wire}}));
        let tasks = task_from_event_file(event.path()).unwrap();
        assert_eq!(tasks.len(), 2);
        assert_ne!(
            super::member_path(std::path::Path::new("output"), &tasks[0]),
            super::member_path(std::path::Path::new("output"), &tasks[1])
        );
        value["rebuild"].as_array_mut().unwrap().reverse();
        assert!(decode(&value.to_string()).is_err());
        let mut ordinary = serde_json::to_value(&a).unwrap();
        ordinary["rebuild"] = value["rebuild"].take();
        assert!(decode(&ordinary.to_string()).is_err());
        ordinary["rebuild"] = serde_json::Value::Null;
        assert!(decode(&ordinary.to_string()).is_err());
        assert_eq!(
            encode(std::slice::from_ref(&a)).unwrap().unwrap(),
            a.encode_dispatch_task().unwrap()
        );
        assert!(encode(&[a.clone(), a.clone()]).is_err());
        let mut retry = b.clone();
        retry.attempt = 2;
        assert!(encode(&[a.clone(), retry]).is_err());
        let mut bad = b.clone();
        bad.task_id.push('x');
        assert!(encode(&[a.clone(), bad]).is_err());
        let mut parent = b;
        parent.dependency_subgraph.root_deps.push(0);
        parent
            .dependency_subgraph
            .nodes
            .push(stow_types::api::SubgraphNode {
                crate_name: a.crate_name.clone(),
                version: a.version.clone(),
                features_json: a.features_json.clone(),
                host_side: false,
                profile: a.profile.clone(),
                keys_apart: false,
                deps: Vec::new(),
            });
        parent.task_id = parent.task_node_identity().task_id(
            &stow_types::identity::DependencyIdentity::from_task_ids([a.task_id.as_str()]).unwrap(),
        );
        parent.verified_dependency_graph().unwrap();
        assert!(encode(&[a, parent]).is_err());
    }

    #[test]
    fn a_task_is_read_from_the_event_files_inputs() {
        let event = event_file(&serde_json::json!({
            "inputs": { "task": encoded_task("tokio") }
        }));
        let tasks = task_from_event_file(event.path()).unwrap();
        let task = &tasks[0];
        assert_eq!(task.task_id, "task-tokio");
        assert_eq!(task.crate_name.as_str(), "tokio");
        assert_eq!(task.rustc_version.as_str(), "1.91.1");
    }

    #[test]
    fn a_missing_event_file_names_the_path() {
        let error = task_from_event_file(std::path::Path::new("/nonexistent/event.json"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("/nonexistent/event.json"), "{error}");
    }

    #[test]
    fn a_missing_task_input_is_named() {
        for contents in [
            serde_json::json!({}),
            serde_json::json!({ "inputs": {} }),
            serde_json::json!({ "inputs": { "task": null } }),
        ] {
            let event = event_file(&contents);
            let error = task_from_event_file(event.path()).unwrap_err().to_string();
            assert!(error.contains("inputs.task"), "{contents}: {error}");
        }
    }

    #[test]
    fn a_malformed_task_input_is_named() {
        let event = event_file(&serde_json::json!({
            "inputs": { "task": "{not json" }
        }));
        let error = task_from_event_file(event.path()).unwrap_err().to_string();
        assert!(error.contains("inputs.task"), "{error}");
    }

    #[test]
    fn marker_rejects_mismatched_compiler_commit_or_provisional_state() {
        let compiler = "rustc 1.99.0 (aaaaaaaaa 2026-08-17)";
        let mut live = stow_types::records::BuildRecords::default();
        assert!(!super::marker_matches_build(&live, compiler, false));
        live.rustc_full_version = Some(compiler.into());
        assert!(super::marker_matches_build(&live, compiler, false));
        assert!(!super::marker_matches_build(
            &live,
            "rustc 1.99.0 (bbbbbbbbb 2026-08-19)",
            false
        ));
        let prerelease_a = stow_types::records::BuildRecords {
            local_build: None,
            artifacts: Vec::new(),
            local_programs: Vec::new(),
            rustc_full_version: Some("rustc 1.99.0 (aaaaaaaaa 2026-08-17)".to_owned()),
            provisional: true,
        };
        assert!(super::marker_matches_build(
            &prerelease_a,
            "rustc 1.99.0 (aaaaaaaaa 2026-08-17)",
            true
        ));
        assert!(
            !super::marker_matches_build(
                &prerelease_a,
                "rustc 1.99.0 (bbbbbbbbb 2026-08-19)",
                true
            ),
            "dev-static respin must invalidate provisional marker"
        );
        assert!(
            !super::marker_matches_build(
                &prerelease_a,
                "rustc 1.99.0 (bbbbbbbbb 2026-08-19)",
                false
            ),
            "shipped respin must invalidate provisional marker"
        );
        assert!(
            !super::marker_matches_build(
                &prerelease_a,
                "rustc 1.99.0 (aaaaaaaaa 2026-08-17)",
                false
            ),
            "live build must not reuse a provisional marker"
        );
    }
}
