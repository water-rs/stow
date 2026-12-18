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
mod failure;
mod handle_copy;
mod local_release;
mod local_server;
#[cfg(feature = "mock-compile")]
mod mock_compile;
mod object_arch;
mod plan;
mod repack;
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
    RecordsExist,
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
        Stage::Build { output_dir } => smol::block_on(build_stage(&output_dir)),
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
        Stage::RecordsExist => tokio_runtime()?.block_on(records_exist_stage()),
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

async fn build_stage(output_dir: &std::path::Path) -> stow_types::error::Result<()> {
    // The mock compiler exists only in a `mock-compile` build; a switch
    // that reaches any other build must not quietly compile for real.
    #[cfg(not(feature = "mock-compile"))]
    if std::env::var_os(MOCK_COMPILE_ENV).is_some() {
        return Err(stow_types::stow_error!(
            "{MOCK_COMPILE_ENV} is set, but this stow-build was built without the \
             `mock-compile` feature"
        ));
    }
    let task = load_task_payload()?;
    let verified = task::probe_run_toolchain(&task).await?;
    async_fs::create_dir_all(output_dir).await?;
    let built = match task::build(&task).await? {
        Ok(built) => built,
        Err(candidate) => {
            async_fs::write(
                output_dir.join("failure-candidate.json"),
                serde_json::to_vec(&failure::FailureReport {
                    build: build_run_from_env()?,
                    candidate,
                })?,
            )
            .await?;
            return Err(stow_types::stow_error!(
                "compilation failed for {}; source diagnostics require independent replay",
                task.task_id
            ));
        }
    };
    let report = dep_scan::scan_artifacts(&built, &task).await?;
    let dependency_task_ids = task
        .verified_dependency_graph()?
        .dependency_task_ids(0)
        .ok_or_else(|| stow_types::stow_error!("verified dependency graph has no root node"))?;
    let upload_plan = plan::build_upload_plan(
        &report.artifacts,
        &report.consumed,
        &dependency_task_ids,
        task.profile,
        &report.programs,
    )
    .await?;
    stage::write_build_output(
        output_dir,
        &task,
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
    let task = load_task_payload()?;
    let report: failure::FailureReport =
        serde_json::from_slice(&async_fs::read(input_dir.join("failure-candidate.json")).await?)?;
    let build = build_run_from_env()?;
    let candidate = report.for_run(build)?;
    async_fs::create_dir_all(output_dir).await?;
    let verified = task::verify_source_failure(&task, candidate).await?;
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

async fn publish_stage(input_dir: &std::path::Path) -> stow_types::error::Result<()> {
    let task = load_task_payload()?;
    let pushed = publish(&task, input_dir).await.map_err(|error| {
        tracing::error!(task_id = %task.task_id, %error, "publish stage failed");
        error
    })?;
    tracing::info!(task_id = %task.task_id, pushed, "artifacts pushed");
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
async fn records_exist_stage() -> stow_types::error::Result<()> {
    let task = load_task_payload()?;
    let verified = task::probe_run_toolchain(&task).await?;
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
    let exists = published_manifest(&task, &session, &trust, &verified.full_version, provisional)
        .await?
        .is_some();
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
    if records.provisional != current_provisional {
        return false;
    }
    // Records published before `rustc_full_version` existed can only match
    // non-provisional builds; provisional builds always record full version.
    records
        .rustc_full_version
        .as_deref()
        .map_or(!current_provisional, |recorded| {
            recorded == current_full_version
        })
}

/// The `built-` marker's canonical signed-manifest JSON when it names a
/// complete verified records artifact for `task` — `None` when no earlier
/// run published it or its signature/shapes do not hold. The string is the
/// value a duplicate run re-signs and puts under its own records tag.
async fn published_manifest(
    task: &BuildTaskPayload,
    session: &stow_oci::RegistrySession,
    trust: &stow_oci::verify::Trust,
    current_full_version: &str,
    current_provisional: bool,
) -> stow_types::error::Result<Option<String>> {
    let tag = stow_types::records::published_tag(task.rustc_version.as_str(), &task.task_id);
    let reference = session.reference(&tag)?;
    let Some(published) = stow_oci::pull_optional_records_by_tag(session, &tag).await? else {
        return Ok(None);
    };
    if published.task_id != task.task_id {
        return Err(stow_types::stow_error!(
            "published marker {reference} does not name a records artifact for {}",
            task.task_id
        ));
    }
    // Every reader verifies the signature before trusting a row: the
    // marker's manifest must carry an inline records signature bound to
    // the pinned builder identity — an unverifiable marker means build
    // normally (stow#877, stow#1627).
    let build_identity =
        stow_oci::verify::ReleaseIdentity::new(stow_types::trusted_builder::TrustedWorkflow::BUILD);
    let repository = format!("{}/{}", reference.registry(), reference.repository());
    if !published.verify_marker(
        trust,
        &repository,
        task.rustc_version.as_str(),
        &build_identity,
    ) {
        return Ok(None);
    }
    let withdrawals = stow_types::records::Withdrawals::load()?;
    if published
        .records
        .artifacts
        .iter()
        .any(|a| withdrawals.excludes_record(a))
    {
        tracing::warn!(task_id=%task.task_id,"published marker references withdrawn bytes, rebuilding");
        return Ok(None);
    }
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
    if let Some(gap) = shapes::published_records_gap(task, &published.records)? {
        tracing::warn!(
            task_id = %task.task_id,
            "published records are no proof the node is built: {}",
            gap.refusal(task, "the published records")
        );
        return Ok(None);
    }
    let channel = if current_provisional {
        stow_types::index::IndexChannel::Provisional
    } else {
        stow_types::index::IndexChannel::Live
    };
    if !marker_covers_slice(
        task,
        session,
        trust,
        channel,
        current_full_version,
        &published.records,
    )
    .await?
    {
        return Ok(None);
    }
    Ok(Some(published.envelope.signed_manifest))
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
    let index = stow_types::index::ArtifactIndex::decode(&slice.bytes)
        .map_err(|error| stow_types::stow_error!("decode index {tag}: {error}"))?;
    if index.header.provisional
        && index.header.rustc_full_version.as_deref() != Some(current_full_version)
    {
        return Ok(false);
    }
    marker_supplies_missing_keys(task, records, &index, channel)
}

fn marker_supplies_missing_keys(
    task: &BuildTaskPayload,
    records: &stow_types::records::BuildRecords,
    index: &stow_types::index::ArtifactIndex,
    channel: stow_types::index::IndexChannel,
) -> stow_types::error::Result<bool> {
    if index.header.target != task.target
        || index.header.rustc_version != task.rustc_version
        || index.header.channel() != channel
    {
        return Err(stow_types::stow_error!(
            "index identity mismatch for {}",
            task.task_id
        ));
    }
    Ok(index.outputs.missing.get(&task.task_id).is_none_or(|keys| {
        keys.iter().all(|(key, withdrawn)| {
            records.artifacts.iter().any(|record| {
                record.compile_key == *key && record.bundle_digest != withdrawn.bundle_digest
            })
        })
    }))
}

async fn publish(
    task: &BuildTaskPayload,
    input_dir: &std::path::Path,
) -> stow_types::error::Result<u32> {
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
    // A run whose task's signed records already exist re-tags the
    // proven manifest under its own `records-<…>-<run_id>-<attempt>`
    // tag — the webhook's per-run check still resolves — instead of
    // validating and pushing a second build (stow#877, stow#1627).
    if let Some(signed_manifest) =
        published_manifest(task, &session, &trust, &verified.full_version, provisional).await?
    {
        stow_oci::retag_records_with(
            &session,
            &task.rustc_version,
            &task.task_id,
            build_run_from_env()?,
            &signed_manifest,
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
    let output = validated_build_output(task, input_dir, &task::cargo_home()?).await?;
    let upload_outcome =
        stow_oci::push_artifacts(&output.plan, &task.rustc_version, &publisher).await?;
    let artifact_records = stow_types::upload_plan::build_artifact_records(
        &output.plan,
        &upload_outcome.published_by_reference,
        &measure_glibc_floors(&output.plan)?,
    )?;
    // The records artifact is the only record the run writes: signed by
    // this workflow's identity under
    // `records-<rustc>-<task_id hash>-<run_id>-<run_attempt>` — the run
    // identity makes the tag per-build, so a rebuilt task never
    // overwrites an earlier build's rows — and the webhook handler reads
    // this run's tag back before marking the task done.
    let records = stow_oci::push_records(
        &publisher,
        &task.rustc_version,
        &task.task_id,
        build_run_from_env()?,
        &stow_types::records::BuildRecords {
            artifacts: artifact_records.clone(),
            local_programs: output.programs.completed.clone(),
            rustc_full_version: Some(verified.full_version.clone()),
            provisional,
        },
    )
    .await?;

    tracing::info!(
        task_id = %task.task_id,
        crate_name = %task.crate_name,
        version = %task.version,
        target = %task.target,
        artifact_records = artifact_records.len(),
        records_tag = %records.tag,
        provisional,
        rustc_full_version = %verified.full_version,
        "publish stage completed"
    );
    Ok(upload_outcome.newly_pushed)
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
async fn validated_build_output(
    task: &BuildTaskPayload,
    input_dir: &std::path::Path,
    cargo_home: &std::path::Path,
) -> stow_types::error::Result<stage::BuildOutput> {
    let verified = task::probe_run_toolchain(task).await?;
    let provisional = task::provisional_build_from_env()?;
    let mut output = stage::read_build_output(input_dir).await?;
    if output.rustc_full_version != verified.full_version {
        return Err(stow_types::stow_error!(
            "build output was compiled with `{}` but publish toolchain reports `{}`",
            output.rustc_full_version,
            verified.full_version
        ));
    }
    let closure = closure::resolve(task, cargo_home).await?;
    // Every cache-consumption claim is only as good as the signed index
    // vouching for it — the publisher pulls the slices itself rather than
    // trusting the untrusted job's copy. No claims means the old failure
    // surface: never require the network the publish path did not need
    // before.
    let index_slices = if output.consumed.is_empty() && output.programs.compiled.is_empty() {
        Vec::new()
    } else {
        let config = stow_cli::build_consume::ConsumeConfig::load()
            .map_err(|error| error.wrap_err("load config to verify consumed artifact claims"))?;
        consume::slices_for_task(
            &config,
            task,
            output
                .consumed
                .iter()
                .any(|claim| claim.kind == stow_types::artifact::ArtifactKind::BuildScript),
            provisional,
            &verified.full_version,
        )
        .await
        .map_err(|error| error.wrap_err("fetch index slices to verify consumed artifact claims"))?
    };
    validate::validate_plan(
        task,
        &output.task,
        &output.plan,
        &closure,
        &output.consumed,
        &index_slices,
        &output.programs,
    )?;
    let inputs = consume::verified_inputs(task, &output.consumed, &index_slices).await?;
    validate::bind_outputs(&mut output.plan, &inputs, &output.programs)?;
    Ok(output)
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
fn load_task_payload() -> stow_types::error::Result<BuildTaskPayload> {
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
) -> stow_types::error::Result<BuildTaskPayload> {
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
) -> stow_types::error::Result<BuildTaskPayload> {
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
    serde_json::from_str(&task).map_err(|error| {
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

    fn event_file(contents: &serde_json::Value) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), serde_json::to_vec(contents).unwrap()).unwrap();
        file
    }

    #[test]
    fn a_task_is_read_from_the_event_files_inputs() {
        let event = event_file(&serde_json::json!({
            "inputs": { "task": encoded_task("tokio") }
        }));
        let task = task_from_event_file(event.path()).unwrap();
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
        let prerelease_a = stow_types::records::BuildRecords {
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
