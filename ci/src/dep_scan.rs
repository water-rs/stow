use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use async_process::Command;
use cargo_metadata::{Metadata, Package, Target, TargetKind};
use futures_util::StreamExt;
use sha2::Digest as _;
use stow_types::api::BuildTaskPayload;
use stow_types::artifact::{ArtifactKind, NativeArtifacts, RustCrateType};
use stow_types::platform::Profile;
use stow_types::rustc::{ProcMacroDebug, macro_files::MacroFiles};
use stow_types::unit_graph::{TaskUnitKind, TaskUnitSide};

use crate::task::{BuildWorkspace, BuiltWorkspace};
use stow_types::capture::{
    CapturedDependencyIdentity, CapturedRustcArtifact, CapturedRustcOutput, CapturedRustcOutputKind,
};

/// The scan output plus the completeness invariant the build stage records:
/// how many restorable records the collector delivered and the artifacts
/// planned from them. The two counts are written to `scan.json` so a lost
/// record can never masquerade as a complete scan.
#[derive(Debug, serde::Serialize)]
pub struct ScanReport {
    /// A second observation of a planned key, never another publishable artifact.
    pub repeat: Option<RepeatedInput>,
    /// A second phase produced a different output for the same unit.
    pub output_repeat: Option<OutputRepeat>,
    /// Completed local programs and signed dependencies compiled locally.
    pub programs: ProgramClaims,
    /// Restorable rustc-unit records the host collector delivered.
    pub restorable_captures: usize,
    /// One planned artifact per restorable record — enforced, not assumed.
    pub artifacts: Vec<ScannedArtifact>,
    /// Verified published artifacts the capture wrapper served instead of
    /// compiling — nothing is planned from them, but dependents resolved
    /// their `--extern` edges against their recorded outputs, and the
    /// publish stage requires the signed index to vouch for every claim
    /// before it counts toward closure coverage.
    pub consumed: Vec<ConsumedArtifact>,
}

/// The identity and dependencies of the original stay in the unique plan
/// row. Only the observed inputs differ. Paths are local to the builder.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepeatedInput {
    pub compile_key: String,
    pub invocation: stow_types::public_cache::UnitInvocation,
    pub native: NativeArtifacts,
    #[serde(skip)]
    pub generated_dir: Option<PathBuf>,
    #[serde(skip)]
    pub native_archives: BTreeMap<String, PathBuf>,
}

/// Both captures have the same stable output name. Only the
/// second file needs to travel separately from the planned output.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputRepeat {
    pub compile_key: String,
    pub invocation: stow_types::public_cache::UnitInvocation,
    pub original: String,
    pub repeated: String,
    #[serde(skip)]
    pub source: PathBuf,
}

/// Program identities carried across the build/publish boundary.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct ProgramClaims {
    /// This task's nonrelocatable proc-macro units.
    pub completed: Vec<stow_types::records::LocalProcMacro>,
    /// Dependency units compiled under a signed local-program declaration.
    pub compiled: Vec<stow_types::records::LocalProcMacro>,
    /// This task's own nonrelocatable build scripts, one per spelling
    /// that compiled one.
    pub local_scripts: Vec<LocalScript>,
}

/// A build script of the task's own crate that was compiled here and is
/// published nowhere: it reads `CARGO_MANIFEST_DIR`, so its executable is
/// tied to the builder's checkout and every consumer compiles its own.
///
/// The claim is the build job's. A script claimed local that is not leaves
/// its dependents compiling it, which their own scan refuses — the claim
/// can drop a cache entry, never serve a wrong one.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LocalScript {
    /// The spelling whose phase compiled it.
    pub invocation: stow_types::public_cache::UnitInvocation,
    /// The script unit's stable `c_metadata`.
    pub c_metadata: String,
}

/// A verified published artifact the build served instead of compiling the
/// crate: produced by no rustc invocation here, so nothing is planned from
/// it. The record exists so dependents resolve `--extern` edges against
/// the injected outputs and the publish stage can check the claim against
/// the signed index — an artifact naming a crate outside the task's
/// resolved closure is still refused.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConsumedArtifact {
    pub bundle_digest: String,
    /// Distinguishes library coverage from a served build-script output.
    pub kind: ArtifactKind,
    /// Canonical package name the capture attributed to.
    pub crate_name: String,
    /// The published artifact's crate version.
    pub crate_version: String,
    /// Blake3 compile key — the store lookup key the wrapper used.
    pub compile_key: String,
    /// The artifact's stable `-C metadata` value.
    pub c_metadata: String,
    /// The compilation target triple the artifact serves.
    pub target: String,
    /// The stable rustc version the index slice keys on.
    pub rustc_version: String,
    /// The served unit's emit set — a `link` emit is what covers the
    /// closure's library-package coverage rule exactly like a planned
    /// build-phase artifact.
    pub emit: Vec<String>,
    /// The invocation spellings whose phases were served this unit. For a
    /// build script of the task's own crate these are the shapes the claim
    /// covers: the row that vouches for it may carry any label, since a
    /// script is looked up by its key alone.
    pub invocations: std::collections::BTreeSet<stow_types::public_cache::UnitInvocation>,
}

/// A [`ConsumedArtifact`] plus every record that claimed it — one per
/// phase the unit was served in, all describing the same verified bundle.
/// Internal scan state, kept separate so the serialized claim carries only
/// the identity the publish stage verifies.
struct ConsumedCapture {
    artifact: ConsumedArtifact,
    records: Vec<CapturedRustcArtifact>,
}

/// Which kind of record owns an `--extern` output path: the artifact a
/// compiled capture planned, or the verified artifact a unit was served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputOwner {
    Compiled(usize),
    Consumed(usize),
}

/// Nonrelocatable build scripts remain local. Every other compiled
/// script reaches the own-node check, so a dependency cache miss cannot
/// silently compile a relocatable program again.
fn scannable_captures(captures: &[CapturedRustcArtifact]) -> Vec<CapturedRustcArtifact> {
    captures
        .iter()
        .filter(|captured| !is_local_script(captured))
        .cloned()
        .collect()
}

/// A compiled build script whose path or debug outputs require local execution.
fn is_local_script(captured: &CapturedRustcArtifact) -> bool {
    captured.restorable && captured.is_build_script() && captured.nonrelocatable_program
}

/// The nonrelocatable build scripts among `captures` that belong to the
/// task's own crate. They are planned nowhere, so this is the only record
/// that the node's script was compiled under each spelling that owes it.
fn own_local_scripts(
    package_index: &PackageIndex,
    captures: &[CapturedRustcArtifact],
    task: &BuildTaskPayload,
) -> stow_types::error::Result<Vec<LocalScript>> {
    let mut scripts = Vec::new();
    for captured in captures.iter().filter(|captured| is_local_script(captured)) {
        let package = package_for_capture(package_index, captured).ok_or_else(|| {
            stow_types::stow_error!(
                "dep_scan could not attribute nonrelocatable build script {} {} (c_metadata {}) to any package in cargo metadata",
                captured.package.as_deref().unwrap_or("<unknown>"),
                captured.crate_version.as_deref().unwrap_or("<unknown>"),
                captured.c_metadata
            )
        })?;
        if package.name != task.crate_name.as_str() || package.version != *task.version.as_semver()
        {
            continue;
        }
        scripts.push(LocalScript {
            invocation: captured.invocation.ok_or_else(|| {
                stow_types::stow_error!(
                    "nonrelocatable build script of {} (compile_key {}) carries no invocation stamp — the collector never saw it drain",
                    package.name,
                    captured.compile_key
                )
            })?,
            c_metadata: captured.c_metadata.clone(),
        });
    }
    scripts.sort_by(|left, right| {
        (left.invocation, &left.c_metadata).cmp(&(right.invocation, &right.c_metadata))
    });
    scripts.dedup();
    Ok(scripts)
}

pub async fn scan_artifacts(
    built: &BuiltWorkspace,
    task: &BuildTaskPayload,
) -> stow_types::error::Result<ScanReport> {
    let metadata = cargo_metadata(built.workspace()).await?;
    let rustc_version = task.rustc_version.as_str().to_owned();
    // The triple units compiled without a `--target` ran for: the
    // runner's host. `cargo` spells no `--target` for host units
    // (proc-macro and build-script subtrees) whatever the consumer's
    // spelling is, so a targetless capture's honest target is this —
    // never the task's.
    let host_target = crate::task::compile_host(task).await?;
    let package_index = package_index(&metadata, task);
    // The records the host collector received over IPC — the only capture
    // source the scan trusts. Nothing the sandbox wrote to disk qualifies.
    let captured_artifacts = scannable_captures(built.captures());
    let captured_artifacts = captured_artifacts.as_slice();
    let restorable_captures = captured_artifacts
        .iter()
        .filter(|captured| captured.restorable)
        .count();

    let selected = select_captured_artifacts(&package_index, captured_artifacts, &host_target)?;
    // Settle every deferred comparison before a merged capture can enter a plan.
    verify_output_pairs_agree(&selected.output_pairs).await?;
    let plan_eligible_captures = restorable_captures - selected.absorbed_duplicates;
    let repeat = selected.repeat;
    let output_repeat = selected.output_repeat;
    let selected = selected.artifacts;
    let consumed_captures = collect_consumed_captures(
        &built.staged,
        &package_index,
        captured_artifacts,
        &rustc_version,
    )?;
    // Every output about to be planned — and every output a served artifact
    // claims — must still be the bytes the wrapper hashed the moment rustc
    // exited or the verified bundle was injected. A build script that ran
    // later in the same phase could have rewritten an earlier unit's
    // output — or its snapshot — inside the shared target/capture dirs, so
    // anything that no longer matches its recorded digest is fatal, not
    // droppable.
    verify_output_digests(
        planned_captures(&selected, captured_artifacts).chain(
            consumed_captures
                .iter()
                .flat_map(|capture| capture.records.iter()),
        ),
    )
    .await?;
    let output_owners = output_owner_index(&selected, &consumed_captures)?;
    let own_units = phase_own_units(task, built.unit_graphs(), built.run_dir())?;
    reject_foreign_compiled_units(
        task,
        &selected,
        &consumed_captures,
        &output_owners,
        &own_units,
        built.local_programs(),
    )?;
    reject_unflagged_proc_macro_extern(task, &selected, &consumed_captures, &output_owners)?;
    let phase_units = phase_feature_sets(built)?;
    let mut resolved = BTreeMap::<usize, ResolvedArtifact>::new();
    let mut visiting = BTreeSet::<usize>::new();
    let mut cx = ResolveCx {
        task,
        selected: &selected,
        consumed: &consumed_captures,
        output_owners: &output_owners,
        phase_units: &phase_units,
        resolved: &mut resolved,
        visiting: &mut visiting,
    };

    let (mut artifacts, mut programs) = plan_selected(
        task,
        &rustc_version,
        &host_target,
        &mut cx,
        built.local_programs(),
    )
    .await?;
    programs.local_scripts = own_local_scripts(&package_index, built.captures(), task)?;
    // One artifact per restorable record is the completeness invariant the
    // whole scan exists to keep: every path that could drop one is an error
    // above, so reaching a different count is a bug in this file, not data.
    // Repeated observations of one key contribute one plan entry, even
    // when the second observation prevents publication.
    if artifacts.len()
        + programs
            .completed
            .iter()
            .map(|program| &program.compile_key)
            .collect::<BTreeSet<_>>()
            .len()
        + programs.compiled.len()
        != plan_eligible_captures
    {
        return Err(stow_types::stow_error!(
            "dep_scan received {plan_eligible_captures} restorable capture records but planned {} artifacts",
            artifacts.len()
        ));
    }
    sort_artifacts(&mut artifacts);
    let consumed = consumed_captures
        .into_iter()
        .map(|capture| capture.artifact)
        .collect();

    Ok(ScanReport {
        repeat,
        output_repeat,
        programs,
        restorable_captures,
        artifacts,
        consumed,
    })
}

fn sort_artifacts(artifacts: &mut [ScannedArtifact]) {
    for artifact in artifacts.iter_mut() {
        artifact
            .outputs
            .sort_by(|left, right| left.path.cmp(&right.path));
    }
    artifacts.sort_by(|left, right| {
        left.crate_name
            .cmp(&right.crate_name)
            .then(left.c_metadata.cmp(&right.c_metadata))
            .then(left.kind.as_str().cmp(right.kind.as_str()))
    });
}

async fn plan_selected(
    task: &BuildTaskPayload,
    rustc_version: &str,
    host_target: &str,
    cx: &mut ResolveCx<'_>,
    local_programs: &[stow_types::records::LocalProcMacro],
) -> stow_types::error::Result<(Vec<ScannedArtifact>, ProgramClaims)> {
    let selected = cx.selected;
    let mut artifacts = Vec::with_capacity(selected.len());
    let mut programs = ProgramClaims::default();
    for (index, selected_artifact) in selected.iter().enumerate() {
        if let Some(program) = local_dependency(selected_artifact, local_programs) {
            programs.compiled.push(program.clone());
            continue;
        }
        let artifact = build_scanned_artifact(task, rustc_version, host_target, cx, index).await?;
        if selected_artifact.artifact_kind == ArtifactKind::ProcMacro
            && selected_artifact.captured.nonrelocatable_program
        {
            let program = stow_types::records::LocalProcMacro {
                node: task.task_node_identity(),
                dependency_task_ids: task
                    .verified_dependency_graph()?
                    .dependency_task_ids(0)
                    .ok_or_else(|| stow_types::stow_error!("verified graph has no root"))?,
                dependency_c_metadata_json: crate::plan::dependency_c_metadata_json(
                    &artifact.dependencies,
                )?,
                compile_key: artifact.captured_compile_key,
                c_metadata: stow_types::identity::CMetadata::parse(artifact.c_metadata)?,
                unit_shape: artifact.unit_shape,
            };
            programs.completed.extend(
                program
                    .unit_shape
                    .invocation_shapes(artifact.shared_invocations)
                    .map(|unit_shape| stow_types::records::LocalProcMacro {
                        unit_shape,
                        ..program.clone()
                    }),
            );
        } else {
            artifacts.push(artifact);
        }
    }
    Ok((artifacts, programs))
}

/// One build script of the build workspace's own unit graph — a
/// consumption-prefetch candidate (stow#589). A script's row records the
/// host shape whichever side its crate's node is on, so the unit graph is
/// what names it; library rows are named by the pinned subtree's nodes
/// instead (#1415).
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConsumablePackage {
    /// Canonical package name.
    pub(crate) crate_name: String,
    /// Resolved package version.
    pub(crate) version: semver::Version,
    /// The feature set cargo activated for this unit — the identity the
    /// dep's own task published it under.
    pub(crate) features: BTreeSet<String>,
}

/// A local macro contributes one claim, but every phase runs its own
/// binary. Check each such capture, including any absorbed by selection.
fn planned_captures<'a>(
    selected: &'a [SelectedCapturedArtifact],
    captures: &'a [CapturedRustcArtifact],
) -> impl Iterator<Item = &'a CapturedRustcArtifact> {
    selected
        .iter()
        .map(|artifact| &artifact.captured)
        .filter(|record| !record.nonrelocatable_program)
        .chain(
            captures
                .iter()
                .filter(|record| record.restorable && record.nonrelocatable_program),
        )
}

/// Re-hash every output of every selected capture — the snapshot when the
/// wrapper froze one, else the file itself — and require equality with the
/// `sha256` recorded at rustc exit. A mismatch means sandboxed code modified
/// the bytes after the record crossed to the host, so the scan aborts naming
/// the file and both digests.
async fn verify_output_digests<'a>(
    records: impl Iterator<Item = &'a CapturedRustcArtifact>,
) -> stow_types::error::Result<()> {
    for artifact in records {
        let directory = if let Some(out) = &artifact.build_script_out_dir
            && !artifact.nonrelocatable_program
            && !artifact.consumed
        {
            let path = out.clone();
            Some(smol::unblock(move || stow_cli::build_consume::OutputDirectory::new(&path)).await)
        } else {
            None
        };
        for output in &artifact.outputs {
            let source_path = output.snapshot_path.as_ref().unwrap_or(&output.path);
            let bytes =
                read_verified_output(source_path, &output.sha256, &artifact.crate_name).await?;
            if directory
                .as_ref()
                .is_some_and(|dir| dir.embedded_in(&bytes))
                && (artifact.is_build_script()
                    || artifact
                        .package
                        .as_deref()
                        .and_then(|package| crate::embedded::directory_digest(package, &bytes))
                        .is_none())
            {
                return Err(stow_types::stow_error!(
                    "unshareable output for {} contains its build-script OUT_DIR",
                    artifact.crate_name
                ));
            }
        }
    }
    Ok(())
}

/// Read one recorded output's file and require its sha256 to equal
/// `recorded`, the digest the wrapper froze at rustc exit — the check
/// [`verify_output_digests`] runs per output, lifted so
/// [`verify_output_pairs_agree`] applies the same rule to the merged-away
/// halves no record still owns. Returns the verified bytes.
async fn read_verified_output(
    source_path: &Path,
    recorded: &str,
    crate_name: &str,
) -> stow_types::error::Result<Vec<u8>> {
    let path = source_path.to_owned();
    let bytes = smol::unblock(move || {
        let mut file =
            stow_types::native_capture::open_regular_nofollow(&path).map_err(|error| {
                stow_types::stow_error!(
                    "open captured output {} for digest verification: {error}",
                    path.display()
                )
            })?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut bytes).map_err(|error| {
            stow_types::stow_error!(
                "read captured output {} for digest verification: {error}",
                path.display()
            )
        })?;
        stow_types::error::Result::Ok(bytes)
    })
    .await?;
    let actual = hex::encode(sha2::Sha256::digest(&bytes));
    if actual != recorded {
        return Err(stow_types::stow_error!(
            "captured output {} for {} changed after rustc exited: recorded sha256 {}, actual sha256 {}",
            source_path.display(),
            crate_name,
            recorded,
            actual
        ));
    }
    Ok(bytes)
}

/// Bound the number of large output pairs held in memory while comparing captures.
const OUTPUT_PAIR_CONCURRENCY: usize = 8;

async fn verify_output_pairs_agree(pairs: &[OutputPair]) -> stow_types::error::Result<()> {
    let mut checks = futures_util::stream::iter(pairs)
        .map(verify_output_pair)
        .buffer_unordered(OUTPUT_PAIR_CONCURRENCY);
    while let Some(outcome) = checks.next().await {
        outcome?;
    }
    Ok(())
}

/// Hash both snapshots, including files from the capture the plan drops.
/// MSVC may emit different type indices and temporary module names in
/// PDBs for byte-identical DLLs. Each PDB must identify that exact DLL.
async fn verify_output_pair(pair: &OutputPair) -> stow_types::error::Result<()> {
    let outputs = futures_util::future::try_join(
        read_verified_output(&pair.left_path, &pair.left_sha256, &pair.crate_name),
        read_verified_output(&pair.right_path, &pair.right_sha256, &pair.crate_name),
    );
    let (left, right) = match &pair.check {
        PairCheck::Archive => outputs.await?,
        PairCheck::Msvc(images) => {
            let ((left, right), (first, second)) = futures_util::future::try_join(
                outputs,
                futures_util::future::try_join(
                    images.left.read(&pair.crate_name),
                    images.right.read(&pair.crate_name),
                ),
            )
            .await?;
            images.left.files.verify(&images.host, &first, &left)?;
            images.right.files.verify(&images.host, &second, &right)?;
            return Ok(());
        }
    };
    crate::rlib_members::same_members(&left, &right).map_err(|disagreement| {
        stow_types::stow_error!(
            "dep_scan captured two different restorable artifacts for {} — rlib {} and rlib {} disagree: {} — a duplicate identity means a forged or colliding record",
            pair.crate_name,
            pair.left_path.display(),
            pair.right_path.display(),
            disagreement
        )
    })
}

/// Attribute every restorable record to a package and a kind, keyed for
/// selection. A restorable record the scan cannot plan is a missing output:
/// every unattributable path is fatal because anything less lets a lost or
/// tampered record shrink the plan.
///
/// Returns the selected artifacts, the count of restorable records that
/// merged into an earlier one as captures of the same unit in another
/// phase, and the output pairs whose digests differed at those
/// merges — still owed to [`verify_output_pairs_agree`].
fn select_captured_artifacts(
    package_index: &PackageIndex,
    captured_artifacts: &[CapturedRustcArtifact],
    host_target: &str,
) -> stow_types::error::Result<SelectedCaptures> {
    let mut selected =
        BTreeMap::<(String, String, String, String), SelectedCapturedArtifact>::new();
    let mut repeat = None;
    let mut output_repeat = None;
    let mut absorbed_duplicates = 0usize;
    let mut output_pairs = Vec::new();
    for captured in captured_artifacts {
        // Observed units (build-script compiles, binaries, probes) exist so a
        // forged record collides with them; they carry no artifacts to plan.
        if !captured.restorable {
            continue;
        }
        let package = package_for_capture(package_index, captured).ok_or_else(|| {
            stow_types::stow_error!(
                "dep_scan could not attribute restorable capture {} {} (c_metadata {}) to any package in cargo metadata",
                captured.crate_name,
                captured.crate_version.as_deref().unwrap_or("<unknown>"),
                captured.c_metadata
            )
        })?;
        // A restorable record always produced an rlib or a dynamic library,
        // so an unrecognized crate-type list means the record is forged or
        // the parser lost the invocation's `--crate-type` — never a skip.
        let artifact_kind = artifact_kind_for_capture(captured).ok_or_else(|| {
            stow_types::stow_error!(
                "dep_scan could not classify restorable capture {} (c_metadata {}) with crate_types {:?}",
                captured.crate_name,
                captured.c_metadata,
                captured.crate_types
            )
        })?;
        if artifact_kind != ArtifactKind::BuildScript {
            let kinds = stow_types::public_cache::invocation_crate_types(&captured.crate_types)?;
            for kind in [RustCrateType::Cdylib, RustCrateType::Staticlib] {
                if kinds.contains(&kind) != package.crate_types.contains(&kind) {
                    return Err(stow_types::stow_error!(
                        "rustc and Cargo disagree on {} for {}",
                        kind.as_str(),
                        package.name
                    ));
                }
            }
        }
        let key = (
            package.name.clone(),
            captured.compile_key.clone(),
            artifact_kind.as_str().to_owned(),
            serde_json::to_string(&captured.emit)
                .expect("captured emit serialization must succeed"),
        );
        let candidate = SelectedCapturedArtifact {
            package: package.clone(),
            artifact_kind,
            captured: captured.clone(),
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        };
        match select_captured_artifact(&mut selected, key, candidate, host_target)? {
            Selection::Selected => {}
            Selection::Output(peer) => {
                output_repeat.get_or_insert(*peer);
                absorbed_duplicates += 1;
            }
            Selection::Conflict(input) => {
                repeat.get_or_insert(*input);
                absorbed_duplicates += 1;
            }
            Selection::Merged(pairs) => {
                absorbed_duplicates += 1;
                output_pairs.extend(pairs);
            }
        }
    }
    Ok(SelectedCaptures {
        repeat,
        output_repeat,
        artifacts: selected.into_values().collect(),
        absorbed_duplicates,
        output_pairs,
    })
}

/// The output of [`select_captured_artifacts`]: the artifacts the upload
/// plan may carry, how many restorable records merged into an earlier
/// one as captures of the same unit in another phase, and the output
/// pairs those merges left pending.
#[derive(Debug)]
struct SelectedCaptures {
    output_repeat: Option<OutputRepeat>,
    repeat: Option<RepeatedInput>,
    artifacts: Vec<SelectedCapturedArtifact>,
    absorbed_duplicates: usize,
    /// Pairs that still require comparison after verifying their digests.
    output_pairs: Vec<OutputPair>,
}

#[derive(Debug)]
enum PairCheck {
    Archive,
    Msvc(Box<MacroImages>),
}

#[derive(Debug)]
struct MacroImages {
    host: String,
    left: MacroImage,
    right: MacroImage,
}

#[derive(Debug)]
struct MacroImage {
    path: PathBuf,
    files: MacroFiles,
}

impl MacroImage {
    async fn read(&self, name: &str) -> stow_types::error::Result<Vec<u8>> {
        read_verified_output(&self.path, &self.files.image.sha256, name).await
    }
}

/// Snapshots from two captures of the same unit with different digests.
#[derive(Debug)]
struct OutputPair {
    check: PairCheck,
    /// The crate both records claim, for errors.
    crate_name: String,
    /// The earlier record's file to read — the snapshot when the
    /// wrapper froze one, else the live output.
    left_path: PathBuf,
    /// The sha256 the earlier record recorded for that file.
    left_sha256: String,
    /// The merged record's file to read, by the same snapshot rule.
    right_path: PathBuf,
    /// The sha256 the merged record recorded for it.
    right_sha256: String,
}

/// What [`select_captured_artifact`] decided for one candidate.
#[derive(Debug)]
enum Selection {
    /// The unit cannot publish. Require both inputs at the stage boundary.
    Conflict(Box<RepeatedInput>),
    Output(Box<OutputRepeat>),
    /// No record held the key — the candidate was selected as-is.
    Selected,
    /// The candidate is another capture of the unit already selected
    /// under the key; the carried pairs still need verification.
    Merged(Vec<OutputPair>),
}

/// Insert `candidate` under `key`, or absorb it into the record already
/// there when the two are provably captures of the same rustc unit —
/// where "provably" reaches only as far as the records carry it: an rlib
/// whose digests differ defers to the member-level check the returned
/// [`Selection::Merged`] still owes.
fn select_captured_artifact(
    selected: &mut BTreeMap<(String, String, String, String), SelectedCapturedArtifact>,
    key: (String, String, String, String),
    candidate: SelectedCapturedArtifact,
    host_target: &str,
) -> stow_types::error::Result<Selection> {
    let Some(existing) = selected.get_mut(&key) else {
        selected.insert(key, candidate);
        return Ok(Selection::Selected);
    };
    // Two restorable records under one selection key are a duplicate: the
    // key already carries every identity dimension (crate, stable
    // compile key, kind, emit), so a second record claiming it
    // is either the same rustc unit seen twice — a unit that links in
    // every cargo phase, like a build dependency or a proc macro, is
    // captured once per phase into that phase's own `CARGO_TARGET_DIR`,
    // and a split unit graph captures the host and requested-target
    // halves into sibling `deps` dirs — or a forged replay.
    // `same_captured_unit` is the proof of "same unit";
    // anything else is a collision and aborts the scan, with both
    // records in the error so the field that tells them apart is on
    // the page.
    let outcome = match same_captured_unit(&existing.captured, &candidate.captured, host_target) {
        Ok(pairs) => pairs,
        Err(reason) => {
            return Err(stow_types::stow_error!(
                "dep_scan captured two different restorable artifacts for {} {} (c_metadata {}) emit {:?} — a duplicate identity is uncacheable ({reason}):\n{}\n{}",
                candidate.captured.crate_name,
                candidate
                    .captured
                    .crate_version
                    .as_deref()
                    .unwrap_or("<unknown>"),
                candidate.captured.c_metadata,
                candidate.captured.emit,
                serde_json::to_string(&existing.captured)?,
                serde_json::to_string(&candidate.captured)?
            ));
        }
    };
    // Only the first capture enters the plan. A conflict requires a
    // separate proof and can never supply a published output.
    // The dropped half's output paths stay resolvable as
    // aliases, so a dependent whose `--extern` names the other phase's
    // `deps` dir still finds its owner.
    existing.shared_invocations |= candidate.shared_invocations
        || existing.captured.invocation != candidate.captured.invocation;
    let dropped_output_paths = candidate
        .captured
        .outputs
        .iter()
        .map(|output| output.path.clone());
    existing.extend_dependency_aliases(
        candidate
            .dependency_aliases
            .iter()
            .cloned()
            .chain(dropped_output_paths),
    );
    Ok(outcome)
}

/// Whether two records are captures of the same rustc unit — the same
/// compilation driven into a different output directory — rather than two
/// different units colliding on one selection key.
///
/// A legitimate repeat is told from a forgery by what the record itself
/// carries: `out_dir`, `target_dir`, `build_script_out_dir`, the output
/// and dependency paths, the snapshots and the alias's file name are
/// entitled to differ — they are where the unit happened to be written
/// this time, and under what invocation-specific hash cargo asked for
/// the output. Everything that identifies the unit — the full compile
/// key, target, profile, crate types, version, extra filename and
/// dependency identities — must be equal, and the outputs must be the
/// same files modulo the directory they were written to and, for the
/// alias, modulo the name cargo asked for. Local proc macros share only
/// their identity. Their binaries never enter the plan.
///
/// Archive and PDB comparisons may be deferred to [`verify_output_pairs_agree`].
/// Both files must still match their capture digests.
fn same_captured_unit(
    left: &CapturedRustcArtifact,
    right: &CapturedRustcArtifact,
    host_target: &str,
) -> Result<Selection, &'static str> {
    let same_unit = left.crate_name == right.crate_name
        && left.crate_version == right.crate_version
        && left.package == right.package
        && left.cargo_bin_name == right.cargo_bin_name
        && left.features == right.features
        && left.c_metadata == right.c_metadata
        && left.nonrelocatable_program == right.nonrelocatable_program
        && left.crate_types == right.crate_types
        && left.target.as_deref().unwrap_or(host_target)
            == right.target.as_deref().unwrap_or(host_target)
        && left.env_deps == right.env_deps
        && left.compile_key == right.compile_key
        && left.extra_filename == right.extra_filename
        && left.profile == right.profile
        && same_dependency_identities(&left.dependencies, &right.dependencies);
    if !same_unit {
        return Err("compiler inputs differ");
    }
    if left.native != right.native {
        let (Some(first), Some(second), Some(invocation)) =
            (&left.native, &right.native, right.invocation)
        else {
            return Err("incomplete repeated inputs");
        };
        if left.invocation.is_none()
            || left.target_dir == right.target_dir
            || crate::validate::witness(first, second).is_none()
        {
            return Err("unverifiable repeated inputs");
        }
        return Ok(Selection::Conflict(Box::new(RepeatedInput {
            compile_key: right.compile_key.clone(),
            invocation,
            native: second.clone(),
            generated_dir: right.build_script_out_dir.clone(),
            native_archives: right.native_archives.clone(),
        })));
    }
    if let Some(selection) = repeated_output(left, right, host_target) {
        return Ok(selection);
    }
    captured_outputs_match(left, right, host_target).map(Selection::Merged)
}

/// The scan merges repeats only after comparing inputs and outputs.
/// First require that each requested phase supplied the same library key.
/// A missing second capture cannot count as evidence of stability.
pub fn require_metadata_repeat(
    task: &BuildTaskPayload,
    captures: &[CapturedRustcArtifact],
    original: &Path,
    repeat: &Path,
) -> stow_types::error::Result<()> {
    let version = task.version.to_string();
    let key = |dir: &Path| {
        let mut records = captures.iter().filter(|record| {
            record.target_dir == dir
                && record.restorable
                && !record.consumed
                && record.package.as_deref() == Some(task.crate_name.as_str())
                && record.crate_version.as_deref() == Some(version.as_str())
                && !record.is_build_script()
                && record.emit.iter().any(|e| e == "metadata")
                && !record.emit.iter().any(|e| e == "link")
        });
        let first = records.next()?;
        stable_output(first, CapturedRustcOutputKind::Rmeta)?;
        records
            .next()
            .is_none()
            .then_some((&first.compile_key, &first.emit, first.invocation?))
    };
    let expected = key(original);
    if expected.is_none() || expected != key(repeat) {
        return Err(stow_types::stow_error!(
            "missing or mismatched Rust metadata replay for {}",
            task.task_id
        ));
    }
    Ok(())
}

fn stable_output(
    record: &CapturedRustcArtifact,
    kind: CapturedRustcOutputKind,
) -> Option<&CapturedRustcOutput> {
    let mut outputs = record.outputs.iter().filter(|out| out.kind == kind);
    let mut stable = outputs
        .clone()
        .filter(|out| stable_output_name(record, out).is_some());
    let first = stable.next()?;
    // A disagreement between a file and its Cargo alias in one capture
    // cannot demonstrate a difference between two compiles.
    (stable.next().is_none() && outputs.all(|out| out.sha256 == first.sha256)).then_some(first)
}

// Called only after comparing the complete compiler and native inputs.
// A duplicate report in the same phase must still fail as a collision.
fn repeated_output(
    left: &CapturedRustcArtifact,
    right: &CapturedRustcArtifact,
    host: &str,
) -> Option<Selection> {
    use CapturedRustcOutputKind::{DynamicLibrary, ProcMacroDebug, Rmeta};
    let invocation = right.invocation?;
    if left.invocation != Some(invocation)
        || left.target_dir == right.target_dir
        || left.emit != right.emit
        || !left.restorable
        || !right.restorable
        || left.consumer.is_none()
        || left.consumer != right.consumer
        || left.is_build_script()
        || left.consumed
        || right.consumed
    {
        return None;
    }
    let kind = if left.crate_types == ["proc-macro"] {
        if left.target.as_deref().unwrap_or(host) != host
            || !left.emit.iter().any(|e| e == "link")
            || !left
                .outputs
                .iter()
                .all(|o| matches!(o.kind, DynamicLibrary | ProcMacroDebug(_)))
        {
            return None;
        }
        DynamicLibrary
    } else if !left.nonrelocatable_program && left.emit.iter().any(|e| e == "metadata") {
        Rmeta
    } else {
        return None;
    };
    let first = stable_output(left, kind)?;
    let peer = stable_output(right, kind)?;
    if first.path.file_name() != peer.path.file_name() {
        return None;
    }
    paired_outputs(left, right).ok()?;
    // Local proc macros can embed the phase's own OUT_DIR. The build
    // records a local program, never an interchangeable image or a
    // conflicting image claim for the publisher.
    if left.nonrelocatable_program {
        return Some(Selection::Merged(Vec::new()));
    }
    if first.sha256 == peer.sha256 {
        return None;
    }
    Some(Selection::Output(Box::new(OutputRepeat {
        compile_key: left.compile_key.clone(),
        invocation,
        original: first.sha256.clone(),
        repeated: peer.sha256.clone(),
        source: frozen_path(peer),
    })))
}

/// Dependency identities equal modulo the directory each capture's
/// externs resolved through: same crate, compile key and stable metadata
/// per edge.
fn same_dependency_identities(
    left: &[CapturedDependencyIdentity],
    right: &[CapturedDependencyIdentity],
) -> bool {
    fn identities(dependencies: &[CapturedDependencyIdentity]) -> Vec<(&str, &str, &str)> {
        let mut edges = dependencies
            .iter()
            .map(|dependency| {
                (
                    dependency.crate_name.as_str(),
                    dependency.compile_key.as_str(),
                    dependency.stable_c_metadata.as_str(),
                )
            })
            .collect::<Vec<_>>();
        edges.sort_unstable();
        edges
    }
    identities(left) == identities(right)
}

fn paired_outputs<'a>(
    left: &'a CapturedRustcArtifact,
    right: &'a CapturedRustcArtifact,
) -> Result<Vec<(&'a CapturedRustcOutput, &'a CapturedRustcOutput)>, &'static str> {
    fn by_kind_and_stable_name(record: &CapturedRustcArtifact) -> Vec<&CapturedRustcOutput> {
        let mut outputs = record.outputs.iter().collect::<Vec<_>>();
        outputs.sort_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then(stable_output_name(record, a).cmp(&stable_output_name(record, b)))
        });
        outputs
    }
    let left_outputs = by_kind_and_stable_name(left);
    let right_outputs = by_kind_and_stable_name(right);
    if left_outputs.len() != right_outputs.len() {
        return Err("output sets differ");
    }
    let pairs = left_outputs
        .into_iter()
        .zip(right_outputs)
        .collect::<Vec<_>>();
    for (output, peer) in &pairs {
        if output.kind != peer.kind
            || stable_output_name(left, output) != stable_output_name(right, peer)
        {
            return Err("output sets differ");
        }
    }
    Ok(pairs)
}

/// Whether two records describe the same outputs written to different
/// directories: the same kind per output, and the same file name for the
/// stable-named outputs — the alias cargo originally asked for is
/// compared by kind and digest alone, since its name is cargo's
/// per-invocation unit hash rather than the unit's (stow#692).
/// Linked programs must match by digest. Archives can also match by
/// member, and two MSVC debug databases can identify the same program.
/// Only the first capture enters the plan, with all its original hashes.
fn captured_outputs_match(
    left: &CapturedRustcArtifact,
    right: &CapturedRustcArtifact,
    host: &str,
) -> Result<Vec<OutputPair>, &'static str> {
    let mut pending = Vec::new();
    for (output, peer) in paired_outputs(left, right)? {
        if output.sha256 == peer.sha256 {
            continue;
        }
        let check = match output.kind {
            CapturedRustcOutputKind::Rlib => PairCheck::Archive,
            CapturedRustcOutputKind::ProcMacroDebug(ProcMacroDebug::MsvcPdb) => {
                PairCheck::Msvc(Box::new(macro_images(left, right, host)?))
            }
            CapturedRustcOutputKind::Rmeta => {
                return Err("same compiler inputs produced different Rust metadata");
            }
            _ => return Err("output digests differ"),
        };
        pending.push(OutputPair {
            check,
            crate_name: left.crate_name.clone(),
            left_path: frozen_path(output),
            left_sha256: output.sha256.clone(),
            right_path: frozen_path(peer),
            right_sha256: peer.sha256.clone(),
        });
    }
    Ok(pending)
}

fn frozen_path(output: &CapturedRustcOutput) -> PathBuf {
    output
        .snapshot_path
        .as_ref()
        .unwrap_or(&output.path)
        .clone()
}

/// The stable names have already been paired. Do not accept a Cargo
/// alias as either half of a debug-file binding.
fn macro_images(
    left: &CapturedRustcArtifact,
    right: &CapturedRustcArtifact,
    host: &str,
) -> Result<MacroImages, &'static str> {
    use CapturedRustcOutputKind::{DynamicLibrary, ProcMacroDebug as DebugFile};
    use stow_types::bundle::{ArtifactBundleFile, STOW_PROC_MACRO_MEDIA_TYPE};

    let format = ProcMacroDebug::MsvcPdb;
    if ProcMacroDebug::for_host(host) != Some(format) {
        return Err("wrong host for MSVC debug output");
    }
    let resolve = |row: &CapturedRustcArtifact| {
        if row.crate_types != ["proc-macro"] || row.target.as_deref().unwrap_or(host) != host {
            return Err("MSVC debug output requires a host proc macro");
        }
        let mut image = None;
        let mut files = Vec::new();
        for output in &row.outputs {
            let media = match output.kind {
                DynamicLibrary if stable_output_name(row, output).is_some() => {
                    image = Some(frozen_path(output));
                    STOW_PROC_MACRO_MEDIA_TYPE
                }
                DebugFile(debug) => debug.media_type(),
                _ => continue,
            };
            let name = stable_output_name(row, output)
                .and_then(OsStr::to_str)
                .ok_or("missing stable macro file name")?;
            files.push(ArtifactBundleFile {
                file_name: name.to_owned(),
                sha256: output.sha256.clone(),
                media_type: media.to_owned(),
            });
        }
        let files = MacroFiles::required(Some(format), &files)
            .map_err(|_| "invalid macro debug files")?
            .ok_or("missing macro debug files")?;
        Ok(MacroImage {
            path: image.ok_or("missing linked macro image")?,
            files,
        })
    };
    let left = resolve(left)?;
    let right = resolve(right)?;
    if left.files.image != right.files.image
        || left.files.debug.file_name != right.files.debug.file_name
    {
        return Err("macro image or debug file name differs");
    }
    Ok(MacroImages {
        host: host.to_owned(),
        left,
        right,
    })
}

/// An output's file name when it is the unit's own stable name, `None`
/// for the alias cargo originally asked for. The alias's name identifies
/// nothing: it carries cargo's unit hash for this invocation, which
/// covers the profiles of the unit's whole dependency chain as that
/// invocation resolved them and so differs between two phases compiling
/// one and the same unit (stow#692).
fn stable_output_name<'a>(
    record: &CapturedRustcArtifact,
    output: &'a CapturedRustcOutput,
) -> Option<&'a OsStr> {
    bundled_name(&record.extra_filename, output)
}

pub fn bundled_name<'a>(suffix: &str, output: &'a CapturedRustcOutput) -> Option<&'a OsStr> {
    if !suffix.is_empty()
        && output
            .path
            .file_stem()
            .is_some_and(|stem| stem.to_string_lossy().ends_with(suffix))
    {
        output.path.file_name()
    } else {
        None
    }
}

/// The outputs of `record` a node's bundle carries — its stable-named
/// ones — and the paths of the copies under the names cargo asked for.
///
/// Those copies are the build's own: cargo's shared layout names them
/// with this invocation's unit hash, its build-unit layout leaves a
/// build script's, dylib's or executable's bare. Shipping them would make
/// one node's bundle depend on the layout that built it, and a consumer
/// is served at the names its own cargo asks for. They still name files
/// this unit owns.
fn bundled_outputs(record: &CapturedRustcArtifact) -> (Vec<&CapturedRustcOutput>, Vec<PathBuf>) {
    let (bundled, aliases): (Vec<_>, Vec<_>) = record
        .outputs
        .iter()
        .partition(|output| stable_output_name(record, output).is_some());
    (
        bundled,
        aliases
            .into_iter()
            .map(|alias| alias.path.clone())
            .collect(),
    )
}

/// One phase×invocation's view of the task's own unit: the crates.io
/// lib units of that phase's graph (for dep-owner attribution) and the
/// own unit's lib-dep keys — the unit the wrapper's own-crate edge
/// names on the task's side (stow#723).
#[derive(Debug)]
pub struct PhaseOwnUnit {
    pub units: std::sync::Arc<[stow_types::unit_graph::TaskUnit]>,
    pub own_deps: BTreeSet<stow_types::unit_graph::TaskUnitKey>,
}

/// The `target_dir` → [`PhaseOwnUnit`] map for every phase×invocation.
///
/// The own unit is the one the generated wrapper's own-crate dep edge
/// names on the task's side. That edge leaves the wrapper unit
/// `wrapper_manifest` declares the task crate on: a target task is a
/// `[dependencies]` entry, so the edge leaves the wrapper's lib unit;
/// a host task is a `[build-dependencies]` entry, so the edge leaves
/// the wrapper's build-script *compile* unit — cargo never gives the
/// wrapper lib unit a build-dependency edge, in any phase or spelling.
/// Any other unit of the same package — the outcome-3 target twin the
/// wrapper also pins, on the lib unit's edges — is a dependency like
/// any other: served, never compiled (stow#723).
pub fn phase_own_units(
    task: &BuildTaskPayload,
    graphs: &[crate::task::PhaseUnitGraph],
    run_dir: &Path,
) -> stow_types::error::Result<BTreeMap<PathBuf, PhaseOwnUnit>> {
    use stow_types::unit_graph::TaskUnitKind;
    let mut phases = BTreeMap::new();
    for graph in graphs {
        let own_deps = own_lib_unit(task, &graph.label(), graph.task_units())?
            .deps
            .iter()
            .filter(|dep| dep.key.kind == TaskUnitKind::Lib)
            .map(|dep| dep.key.clone())
            .collect();
        phases.insert(
            graph.target_dir(run_dir),
            PhaseOwnUnit {
                units: std::sync::Arc::clone(graph.task_units()),
                own_deps,
            },
        );
    }
    Ok(phases)
}

/// The task's own library unit in one phase×invocation graph's `units`:
/// the one the generated wrapper's own-crate dep edge names on the task's
/// side (see [`phase_own_units`]). `label` names the graph in errors.
pub fn own_lib_unit<'u>(
    task: &BuildTaskPayload,
    label: &str,
    units: &'u [stow_types::unit_graph::TaskUnit],
) -> stow_types::error::Result<&'u stow_types::unit_graph::TaskUnit> {
    use stow_types::unit_graph::{TaskUnitKind, TaskUnitSide};
    let (own_side, declaring_kind) = if task.host_side {
        (TaskUnitSide::Host, TaskUnitKind::BuildScript)
    } else {
        (TaskUnitSide::Target, TaskUnitKind::Lib)
    };
    // The wrapper is the graph's only non-registry package, and it
    // has one unit of each kind.
    let mut declaring = units
        .iter()
        .filter(|unit| unit.key.kind == declaring_kind && !unit.is_crates_io);
    let wrapper = declaring.next().ok_or_else(|| {
        stow_types::stow_error!("{label} unit graph has no wrapper {declaring_kind:?} unit")
    })?;
    if let Some(other) = declaring.next() {
        return Err(stow_types::stow_error!(
            "{label} unit graph has two non-registry {declaring_kind:?} units, {} and {}",
            wrapper.key.pkg,
            other.key.pkg,
        ));
    }
    wrapper
        .deps
        .iter()
        .find(|dep| {
            dep.key.kind == TaskUnitKind::Lib
                && dep.key.side == own_side
                && dep.name == task.crate_name.as_str()
                && dep.version == task.version.as_semver().to_string()
        })
        .and_then(|dep| units.iter().find(|unit| unit.key == dep.key))
        .ok_or_else(|| {
            stow_types::stow_error!(
                "{label} unit graph's wrapper names no {}-side unit of the task crate {} {}",
                if task.host_side { "host" } else { "target" },
                task.crate_name.as_str(),
                task.version.as_semver(),
            )
        })
}

/// Whether `artifact` is a capture of the task's own unit — the lib
/// unit the wrapper root's own-crate edge names in the phase×invocation
/// graph `artifact.target_dir` ran under. The answer is decided by
/// dependency sets: the own unit's externs resolve to its graph dep
/// units, and a same-package twin's resolve to different ones — a
/// compiled outcome-3 twin names a dep its host sibling never links
/// (stow#723).
///
/// A dep owner is attributed to a graph unit by package and version,
/// narrowed by the record's feature scan when two units of one package
/// share the graph — the only shape a kept-apart twin pair takes. An
/// owner that matches several units counts as matching whichever is in
/// the own unit's deps, so a shared dep's two identical twin units
/// never convict the own unit.
fn own_unit_record(
    task: &BuildTaskPayload,
    artifact: &SelectedCapturedArtifact,
    selected: &[SelectedCapturedArtifact],
    consumed: &[ConsumedCapture],
    output_owners: &BTreeMap<PathBuf, OutputOwner>,
    own_units: &BTreeMap<PathBuf, PhaseOwnUnit>,
) -> stow_types::error::Result<bool> {
    use stow_types::unit_graph::{TaskUnitKey, TaskUnitKind};
    let Some(phase) = own_units.get(&artifact.captured.target_dir) else {
        return Err(stow_types::stow_error!(
            "dep_scan capture of {} {} recorded target dir {}, which is no phase of this build",
            artifact.package.name,
            artifact.package.version,
            artifact.captured.target_dir.display(),
        ));
    };
    let mut possible = BTreeSet::<&TaskUnitKey>::new();
    for dependency in &artifact.captured.dependencies {
        let Some(owner) = output_owners.get(&dependency.path) else {
            return Ok(false);
        };
        let (name, version, features) = match owner {
            OutputOwner::Compiled(index) => {
                let dep = selected.get(*index).ok_or_else(|| {
                    stow_types::stow_error!("dep_scan owner index {index} is out of bounds")
                })?;
                (
                    dep.package.name.as_str(),
                    dep.package.version.to_string(),
                    &dep.captured.features,
                )
            }
            OutputOwner::Consumed(index) => {
                let capture = consumed.get(*index).ok_or_else(|| {
                    stow_types::stow_error!("dep_scan consumed index {index} is out of bounds")
                })?;
                let record = capture.records.first().ok_or_else(|| {
                    stow_types::stow_error!(
                        "dep_scan consumed capture {} carries no records",
                        capture.artifact.crate_name,
                    )
                })?;
                (
                    capture.artifact.crate_name.as_str(),
                    capture.artifact.crate_version.clone(),
                    &record.features,
                )
            }
        };
        // The task's package is never a dep of its own unit — a record
        // claiming one is not the own unit.
        if name == task.crate_name.as_str() && version == task.version.as_semver().to_string() {
            return Ok(false);
        }
        let mut candidates = phase
            .units
            .iter()
            .filter(|unit| {
                unit.key.kind == TaskUnitKind::Lib
                    && unit.is_crates_io
                    && unit.name == name
                    && unit.version == version
            })
            .map(|unit| &unit.key)
            .collect::<Vec<_>>();
        if candidates.len() > 1 {
            // Two units of one package in one graph are a kept-apart
            // twin pair; their feature sets differ.
            let matching: Vec<&TaskUnitKey> = phase
                .units
                .iter()
                .filter(|unit| {
                    candidates.contains(&&unit.key)
                        && unit.features.iter().cloned().collect::<BTreeSet<String>>() == *features
                })
                .map(|unit| &unit.key)
                .collect();
            if !matching.is_empty() {
                candidates = matching;
            }
        }
        if candidates.is_empty() || !candidates.iter().any(|key| phase.own_deps.contains(*key)) {
            return Ok(false);
        }
        possible.extend(candidates);
    }
    Ok(phase.own_deps.iter().all(|key| possible.contains(&key)))
}

/// Match a captured nonrelocatable macro to its signed dependency declaration.
fn local_dependency<'a>(
    artifact: &SelectedCapturedArtifact,
    programs: &'a [stow_types::records::LocalProcMacro],
) -> Option<&'a stow_types::records::LocalProcMacro> {
    if artifact.artifact_kind != ArtifactKind::ProcMacro
        || !artifact.captured.nonrelocatable_program
    {
        return None;
    }
    programs.iter().find(|program| {
        program.node.crate_name.as_str() == artifact.package.name
            && program.node.version.as_semver() == &artifact.package.version
            && program.compile_key == artifact.captured.compile_key
            && program.c_metadata.as_str() == artifact.captured.c_metadata
    })
}

/// The build's half of the graph contract: this task compiles its own
/// unit and is *served* every other node. A restorable record attributed
/// to any other package means cargo compiled a unit the consume store was
/// supposed to provide — the serve missed it, or the build order broke —
/// and registering its bytes would publish an artifact this task never
/// owned. Fail and name every such unit; none of it is salvage.
///
/// The task's own identity is a *unit*, not a package (stow#723): an
/// outcome-3 host task's unit graph carries the same package twice —
/// its own host unit and the target-side twin the self-twin edge pins,
/// which it is served like every other dependency. A record of the
/// task's package is the own unit only when its dependency owners are
/// the own unit's lib deps of the phase×invocation it compiled under
/// — the twin's dep set differs, so a compiled twin fails here instead
/// of registering under the task's rows.
///
/// Only restorable records reach this check — the selected set — so the
/// generated wrapper package and project binaries are excluded. Build
/// scripts belong to their named package; declared nonrelocatable macros
/// may compile in a consumer task.
fn reject_foreign_compiled_units(
    task: &BuildTaskPayload,
    selected: &[SelectedCapturedArtifact],
    consumed: &[ConsumedCapture],
    output_owners: &BTreeMap<PathBuf, OutputOwner>,
    own_units: &BTreeMap<PathBuf, PhaseOwnUnit>,
    local_programs: &[stow_types::records::LocalProcMacro],
) -> stow_types::error::Result<()> {
    let mut units = Vec::new();
    for artifact in selected {
        if local_dependency(artifact, local_programs).is_some() {
            continue;
        }
        let package = &artifact.package;
        if package.name == task.crate_name.as_str()
            && package.version == *task.version.as_semver()
            && (artifact.artifact_kind == ArtifactKind::BuildScript
                || own_unit_record(task, artifact, selected, consumed, output_owners, own_units)?)
        {
            continue;
        }
        let features = artifact
            .captured
            .features
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(",");
        let target = artifact.captured.target.as_deref().unwrap_or("host");
        // A stable compile key is the identity the unit would have been
        // served under; `compile_key == c_metadata` marks the ephemeral
        // key a record carries when no stable identity exists.
        let served = if artifact.captured.compile_key == artifact.captured.c_metadata {
            String::new()
        } else {
            format!(
                " — would have been served under compile key {}",
                artifact.captured.compile_key
            )
        };
        units.push(format!(
            "{} {} features=[{features}] target={target}{served}",
            package.name, package.version,
        ));
    }
    if units.is_empty() {
        return Ok(());
    }
    Err(stow_types::stow_error!(
        "build compiled {} unit(s) that are not the task's own crate {} {} — a build compiles one crate and is served the rest:\n  {}",
        units.len(),
        task.crate_name.as_str(),
        task.version.as_semver(),
        units.join("\n  "),
    ))
}

/// Attribute every consumed record to a registry package of the resolved
/// closure and deduplicate by compile key — a served artifact hit in
/// several phases leaves one record per phase, all describing the same
/// verified bundle.
///
/// Every rule here is structural: an artifact staged under its compile key
/// by the verified prefetch still must attribute inside the task's
/// resolved closure, and two records naming different identities under one
/// compile key is a forged or colliding record, never a merge.
fn collect_consumed_captures(
    staged: &crate::consume::StagedBundles,
    package_index: &PackageIndex,
    captured_artifacts: &[CapturedRustcArtifact],
    rustc_version: &str,
) -> stow_types::error::Result<Vec<ConsumedCapture>> {
    let mut captures = Vec::<ConsumedCapture>::new();
    let mut by_compile_key = BTreeMap::<String, usize>::new();
    for captured in captured_artifacts {
        if !captured.consumed {
            continue;
        }
        let package = package_for_capture(package_index, captured).ok_or_else(|| {
            stow_types::stow_error!(
                "dep_scan could not attribute consumed capture {} {} (compile_key {}) to any package in cargo metadata",
                captured.crate_name,
                captured.crate_version.as_deref().unwrap_or("<unknown>"),
                captured.compile_key
            )
        })?;
        // The prefetch only stages registry artifacts: a consumed record
        // naming a path member means the record, not the set, is wrong.
        if !package.registry {
            return Err(stow_types::stow_error!(
                "dep_scan consumed capture {} attributes to a non-registry package — only published registry artifacts may be served",
                captured.crate_name
            ));
        }
        let target = captured.target.as_ref().ok_or_else(|| {
            stow_types::stow_error!("consumed capture {} has no target", captured.crate_name)
        })?;
        let digest = staged
            .get(&(target.clone(), captured.compile_key.clone()))
            .ok_or_else(|| {
                stow_types::stow_error!(
                    "no verified bundle staged for {} on {target}",
                    captured.compile_key
                )
            })?;
        let index = if let Some(index) = by_compile_key.get(&captured.compile_key) {
            let existing = &captures[*index].artifact;
            let package_name = &package.name;
            if existing.bundle_digest != *digest
                || existing.target != *target
                || existing.c_metadata != captured.c_metadata
                || existing.crate_name != *package_name
                || existing.crate_version != package.version.to_string()
            {
                return Err(stow_types::stow_error!(
                    "dep_scan consumed capture {} {} (compile_key {}, c_metadata {}) conflicts with an earlier consumed record — a duplicate identity means a forged or colliding record",
                    captured.crate_name,
                    captured.crate_version.as_deref().unwrap_or("<unknown>"),
                    captured.compile_key,
                    captured.c_metadata
                ));
            }
            *index
        } else {
            let index = captures.len();
            captures.push(ConsumedCapture {
                artifact: ConsumedArtifact {
                    bundle_digest: digest.clone(),
                    kind: artifact_kind_for_capture(captured).ok_or_else(|| {
                        stow_types::stow_error!("consumed capture has no artifact kind")
                    })?,
                    crate_name: package.name.clone(),
                    crate_version: package.version.to_string(),
                    compile_key: captured.compile_key.clone(),
                    c_metadata: captured.c_metadata.clone(),
                    // Never the task's target as a stand-in: a host unit
                    // — a proc macro, a build dependency — is served from
                    // the host slice on a cross build, and labelling its
                    // claim with the task triple would send the publisher
                    // looking for a vouching row in a slice that cannot
                    // contain it. The wrapper resolves the real triple and
                    // records it; a record without one never came from the
                    // serve path.
                    target: target.clone(),
                    rustc_version: rustc_version.to_owned(),
                    emit: captured.emit.clone(),
                    invocations: std::collections::BTreeSet::new(),
                },
                records: Vec::new(),
            });
            by_compile_key.insert(captured.compile_key.clone(), index);
            index
        };
        let invocation = captured.invocation.ok_or_else(|| {
            stow_types::stow_error!(
                "consumed capture {} (compile_key {}) carries no invocation stamp — the collector never saw it drain",
                captured.crate_name,
                captured.compile_key
            )
        })?;
        captures[index].artifact.invocations.insert(invocation);
        captures[index].records.push(captured.clone());
    }
    Ok(captures)
}

async fn build_scanned_artifact(
    task: &BuildTaskPayload,
    rustc_version: &str,
    host_target: &str,
    cx: &mut ResolveCx<'_>,
    artifact_index: usize,
) -> stow_types::error::Result<ScannedArtifact> {
    let artifact = cx.selected.get(artifact_index).ok_or_else(|| {
        stow_types::stow_error!("selected artifact index {artifact_index} is out of bounds")
    })?;
    // `cargo` spells `--target` only for the task's own target: a unit
    // carrying a different one came from an invocation this build never
    // made, and registering it would write the catalog row under a
    // target that never compiled it.
    if let Some(target) = &artifact.captured.target
        && *target != task.target.as_str()
    {
        return Err(stow_types::stow_error!(
            "captured unit {} {} compiled for target {target} but the task targets {}",
            artifact.captured.crate_name,
            artifact
                .captured
                .crate_version
                .as_deref()
                .unwrap_or("<unknown>"),
            task.target
        ));
    }
    let build_script = artifact.artifact_kind == ArtifactKind::BuildScript;
    let link = artifact.captured.emit.iter().any(|mode| mode == "link");
    if !artifact
        .captured
        .consumer
        .as_ref()
        .is_some_and(|consumer| consumer.matches_node(&task.profile, link, build_script))
    {
        return Err(stow_types::stow_error!(
            "captured cfgs or codegen inputs for {} do not match the task profile",
            artifact.captured.crate_name
        ));
    }
    let resolved_artifact = resolve_artifact(cx, artifact_index)?;
    let dependencies = resolved_artifact.dependencies.clone();
    let (bundled, cargo_alias_paths) = bundled_outputs(&artifact.captured);
    let mut outputs = Vec::with_capacity(bundled.len());
    let mut artifact_size = 0u64;
    for output in bundled {
        let source_path = output
            .snapshot_path
            .clone()
            .unwrap_or_else(|| output.path.clone());
        let size_path = source_path.clone();
        let size = smol::unblock(move || {
            stow_types::native_capture::open_regular_nofollow(&size_path)?
                .metadata()
                .map(|metadata| metadata.len())
                .map_err(stow_types::error::Error::from)
        })
        .await?;
        artifact_size = artifact_size.saturating_add(size);
        outputs.push(ScannedArtifactOutput {
            kind: output.kind,
            path: output.path.clone(),
            source_path,
            sha256: output.sha256.clone(),
        });
    }
    Ok(ScannedArtifact {
        crate_name: artifact.package.name.clone(),
        crate_version: artifact.package.version.to_string(),
        // The compile key already embeds the target the unit ran for,
        // so the row registers where the key points: a unit `cargo`
        // spelled no `--target` for ran for the runner's host — a host
        // unit, whatever the task's own target says.
        target: artifact
            .captured
            .target
            .clone()
            .unwrap_or_else(|| host_target.to_owned()),
        rustc_version: rustc_version.to_owned(),
        captured_compile_key: resolved_artifact.compile_key.clone(),
        c_metadata: resolved_artifact.stable_c_metadata.clone(),
        extra_filename: format!("-{}", resolved_artifact.stable_c_metadata),
        profile: artifact.captured.profile.clone(),
        emit: artifact.captured.emit.clone(),
        features_json: resolved_artifact.features_json.clone(),
        dependencies,
        artifact_size,
        compile_millis: artifact.captured.compile_millis,
        kind: artifact.artifact_kind.clone(),
        crate_types: if build_script {
            vec![RustCrateType::Bin]
        } else {
            artifact.package.crate_types.clone()
        },
        outputs,
        cargo_alias_paths,
        // The shape the publisher's gate checks: the task's own side, the
        // invocation spelling the collector stamped on the capture, and
        // the emit set's link membership.
        unit_shape: unit_shape(task, artifact)?,
        shared_invocations: artifact.shared_invocations,
        generated_dir: artifact.captured.build_script_out_dir.clone(),
        native_archives: artifact.captured.native_archives.clone(),
        native: artifact.captured.native.clone(),
        env_deps: artifact.captured.env_deps.clone(),
    })
}

/// The shape the publisher's gate checks: the task's own side, the
/// invocation spelling the collector stamped on the capture, and the emit
/// set's link membership. A build script runs on the host and always
/// links, whichever side its crate's node is on; the spelling that
/// compiled it is still recorded, because the two spellings key one
/// script apart whenever a build dependency does.
fn unit_shape(
    task: &BuildTaskPayload,
    artifact: &SelectedCapturedArtifact,
) -> stow_types::error::Result<stow_types::public_cache::UnitShape> {
    capture_unit_shape(task, &artifact.artifact_kind, &artifact.captured)
}

/// [`unit_shape`] of one capture of a unit of `kind`.
pub fn capture_unit_shape(
    task: &BuildTaskPayload,
    kind: &ArtifactKind,
    captured: &CapturedRustcArtifact,
) -> stow_types::error::Result<stow_types::public_cache::UnitShape> {
    use stow_types::public_cache::{UnitKind, UnitShape, UnitSide};
    let invocation = captured.invocation.ok_or_else(|| {
        stow_types::stow_error!(
            "capture for {} {} carries no invocation stamp — the collector never saw it drain",
            captured.crate_name,
            captured.compile_key
        )
    })?;
    if *kind == ArtifactKind::BuildScript {
        return Ok(UnitShape {
            side: UnitSide::Host,
            invocation,
            kind: UnitKind::Linked,
        });
    }
    Ok(UnitShape {
        // Every other registered unit is the task's own crate's library
        // product — the own-node check bounds the registered set to the
        // crate the task owns, and `restorable` keeps the rest out — so
        // the unit's side is the node's side. `--target` presence cannot
        // name it: under a native invocation no unit carries one.
        side: if task.host_side {
            UnitSide::Host
        } else {
            UnitSide::Target
        },
        invocation,
        kind: UnitKind::from_emit(&captured.emit),
    })
}

/// The state resolution threads through [`resolve_artifact`] and
/// [`resolve_dependencies`]: the record sets they walk, the output-owner
/// index, the unit-graph feature sets labelling each row, and the memo
/// maps accumulating across it.
struct ResolveCx<'a> {
    /// The dispatched task — a selected artifact's side is always its.
    task: &'a BuildTaskPayload,
    /// Selected compiled artifacts, by index.
    selected: &'a [SelectedCapturedArtifact],
    /// Consumed-capture groups, by index.
    consumed: &'a [ConsumedCapture],
    /// Output path → the record that produced it.
    output_owners: &'a BTreeMap<PathBuf, OutputOwner>,
    /// Phase `CARGO_TARGET_DIR` → that phase×invocation's resolved lib-unit
    /// feature sets.
    phase_units: &'a BTreeMap<PathBuf, PhaseFeatureSets>,
    /// Resolved artifacts by selected index — the walk's memo.
    resolved: &'a mut BTreeMap<usize, ResolvedArtifact>,
    /// Selected indices on the current path — cycle detection.
    visiting: &'a mut BTreeSet<usize>,
}

/// One phase×invocation unit graph's resolved feature sets: every
/// crates.io lib unit's `(package, version, side)` → the feature set
/// cargo activated for it — the same set the task's dispatch and a
/// consumer's unit graph compute (stow#611).
struct PhaseFeatureSets {
    /// The phase and invocation spelling, for errors.
    label: String,
    lib_features: BTreeMap<(String, String, bool), BTreeSet<String>>,
}

/// Every phase×invocation's lib-unit feature sets, keyed by the phase's
/// `CARGO_TARGET_DIR` — the value a capture records as `target_dir`,
/// which is the only fact that says which graph a record compiled under.
fn phase_feature_sets(
    built: &BuiltWorkspace,
) -> stow_types::error::Result<BTreeMap<PathBuf, PhaseFeatureSets>> {
    let mut phases = BTreeMap::new();
    for graph in built.unit_graphs() {
        let mut lib_features = BTreeMap::new();
        for unit in graph.task_units().iter() {
            if unit.key.kind != TaskUnitKind::Lib || !unit.is_crates_io {
                continue;
            }
            let key = (
                unit.name.clone(),
                unit.version.clone(),
                unit.key.side == TaskUnitSide::Host,
            );
            let features = unit.features.iter().cloned().collect::<BTreeSet<_>>();
            if let Some(existing) = lib_features.get(&key)
                && *existing != features
            {
                return Err(stow_types::stow_error!(
                    "{} unit graph holds two feature sets for the {} lib unit of {} {}",
                    graph.label(),
                    if unit.key.side == TaskUnitSide::Host {
                        "host"
                    } else {
                        "target"
                    },
                    unit.name,
                    unit.version,
                ));
            }
            lib_features.insert(key, features);
        }
        phases.insert(
            graph.target_dir(built.run_dir()),
            PhaseFeatureSets {
                label: graph.label(),
                lib_features,
            },
        );
    }
    Ok(phases)
}

/// The feature set the artifact's row is labelled with: the feature set
/// cargo's resolver computed for the package's lib unit in the unit graph
/// of the phase and invocation the capture belongs to — the directory the
/// record ran under names both (stow#611).
///
/// The capture's own `features` are *not* this set: they are the
/// `--cfg feature="…"` scan of the rustc argv, which also carries
/// whatever `cargo:rustc-cfg=feature="…"` lines the crate's build script
/// printed — cargo passes them to rustc exactly like resolved features
/// (`target-lexicon`'s `rust_1_40`, `winapi`'s implied set). Those cfgs
/// stay the invocation's truth for the compile key; the semantic label
/// is the resolver's answer alone.
///
/// No match is a hard error: the row has no honest label without the
/// unit that produced it, and falling back to the captured scan is the
/// mislabel this exists to remove.
fn unit_features_json(
    cx: &ResolveCx<'_>,
    artifact: &SelectedCapturedArtifact,
) -> stow_types::error::Result<String> {
    // A build script has no unit-graph lib unit to label it: its features
    // are the `--cfg feature` set cargo compiled it under, the same set
    // its compile key was computed from.
    if artifact.artifact_kind == ArtifactKind::BuildScript {
        return stow_types::unit_graph::serialize_feature_set(&artifact.captured.features);
    }
    let Some(phase) = cx.phase_units.get(&artifact.captured.target_dir) else {
        return Err(stow_types::stow_error!(
            "dep_scan capture of {} {} recorded target dir {}, which is no phase of this build",
            artifact.package.name,
            artifact.package.version,
            artifact.captured.target_dir.display(),
        ));
    };
    // Recursive resolution also visits signed local macros compiled by
    // a target library. Their lib units always belong to the host graph.
    let host_side = artifact.artifact_kind == ArtifactKind::ProcMacro || cx.task.host_side;
    let key = (
        artifact.package.name.clone(),
        artifact.package.version.to_string(),
        host_side,
    );
    let Some(features) = phase.lib_features.get(&key) else {
        return Err(stow_types::stow_error!(
            "the {} unit graph holds no {}-side lib unit for {} {} — cannot label its row",
            phase.label,
            if host_side { "host" } else { "target" },
            artifact.package.name,
            artifact.package.version,
        ));
    };
    stow_types::unit_graph::serialize_feature_set(features)
}

fn resolve_artifact(
    cx: &mut ResolveCx<'_>,
    artifact_index: usize,
) -> stow_types::error::Result<ResolvedArtifact> {
    if let Some(existing) = cx.resolved.get(&artifact_index) {
        return Ok(existing.clone());
    }
    if !cx.visiting.insert(artifact_index) {
        return Err(stow_types::stow_error!(
            "dep_scan detected a cycle while resolving authoritative artifact index {artifact_index}"
        ));
    }

    let artifact = cx.selected.get(artifact_index).ok_or_else(|| {
        stow_types::stow_error!("selected artifact index {artifact_index} is out of bounds")
    })?;
    let dependencies = resolve_dependencies(cx, artifact_index)?;
    let features_json = unit_features_json(cx, artifact)?;
    cx.visiting.remove(&artifact_index);

    let resolved_artifact = ResolvedArtifact {
        compile_key: artifact.captured.compile_key.clone(),
        stable_c_metadata: artifact.captured.c_metadata.clone(),
        features_json,
        dependencies,
    };
    cx.resolved
        .insert(artifact_index, resolved_artifact.clone());
    Ok(resolved_artifact)
}

fn resolve_dependencies(
    cx: &mut ResolveCx<'_>,
    artifact_index: usize,
) -> stow_types::error::Result<Vec<ScannedArtifactDependency>> {
    let artifact = cx.selected.get(artifact_index).ok_or_else(|| {
        stow_types::stow_error!("selected artifact index {artifact_index} is out of bounds")
    })?;
    let mut dependencies = Vec::with_capacity(artifact.captured.dependencies.len());
    for dependency in &artifact.captured.dependencies {
        match cx.output_owners.get(&dependency.path) {
            Some(OutputOwner::Compiled(dependency_index)) => {
                let resolved_dependency = resolve_artifact(cx, *dependency_index)?;
                // The claimed identity came from an `output-identities/*.json`
                // sidecar any sandboxed process could write; the resolved one
                // came from the dependency's own IPC record. A forged sidecar
                // must collide here instead of silently re-keying the
                // dependent under a false graph.
                if dependency.compile_key != resolved_dependency.compile_key
                    || dependency.stable_c_metadata != resolved_dependency.stable_c_metadata
                {
                    return Err(stow_types::stow_error!(
                        "dep_scan dependency identity {} claimed by {} at {} (compile_key {}, c_metadata {}) does not match the resolved artifact's identity (compile_key {}, c_metadata {})",
                        dependency.crate_name,
                        artifact.captured.crate_name,
                        dependency.path.display(),
                        dependency.compile_key,
                        dependency.stable_c_metadata,
                        resolved_dependency.compile_key,
                        resolved_dependency.stable_c_metadata
                    ));
                }
                dependencies.push(ScannedArtifactDependency {
                    crate_name: dependency.crate_name.clone(),
                    path: dependency.path.clone(),
                    compile_key: resolved_dependency.compile_key,
                    stable_c_metadata: resolved_dependency.stable_c_metadata,
                });
            }
            Some(OutputOwner::Consumed(consumed_index)) => {
                let served = cx.consumed.get(*consumed_index).ok_or_else(|| {
                    stow_types::stow_error!(
                        "consumed artifact index {consumed_index} is out of bounds"
                    )
                })?;
                // The served artifact has no compile step of its own — the
                // identity the signed index vouched for is what its record
                // carries, and a forged sidecar naming its output collides
                // against that exactly like a compiled dependency's.
                if dependency.compile_key != served.artifact.compile_key
                    || dependency.stable_c_metadata != served.artifact.c_metadata
                {
                    return Err(stow_types::stow_error!(
                        "dep_scan dependency identity {} claimed by {} at {} (compile_key {}, c_metadata {}) does not match the consumed artifact's identity (compile_key {}, c_metadata {})",
                        dependency.crate_name,
                        artifact.captured.crate_name,
                        dependency.path.display(),
                        dependency.compile_key,
                        dependency.stable_c_metadata,
                        served.artifact.compile_key,
                        served.artifact.c_metadata
                    ));
                }
                dependencies.push(ScannedArtifactDependency {
                    crate_name: dependency.crate_name.clone(),
                    path: dependency.path.clone(),
                    compile_key: served.artifact.compile_key.clone(),
                    stable_c_metadata: served.artifact.c_metadata.clone(),
                });
            }
            None => {
                return Err(stow_types::stow_error!(
                    "dep_scan could not resolve authoritative dependency owner for {} at {} while scanning {}",
                    dependency.crate_name,
                    dependency.path.display(),
                    artifact.captured.crate_name
                ));
            }
        }
    }
    dependencies.sort_by(|left, right| {
        left.crate_name
            .cmp(&right.crate_name)
            .then(left.path.cmp(&right.path))
    });
    dependencies
        .dedup_by(|left, right| left.crate_name == right.crate_name && left.path == right.path);
    Ok(dependencies)
}

/// stow#736: a target-side task at the runner's host triple handed
/// `KeysAsNative` must never carry a proc-macro in its own unit's
/// `--extern` set — one `--extern` to a proc-macro is exactly what makes
/// the explicit `--target <host>` spelling key differently, and
/// publishing the native-only shapes would serve the node at a key its
/// `--target` consumers never compute. The flag is resolved upstream, so
/// its presence here means the flag and the compiled graph disagree —
/// fail naming the dep rather than publish an incomplete node.
/// Transitive flagging is the resolver's; this guard covers the direct
/// edge the task's own capture records.
fn reject_unflagged_proc_macro_extern(
    task: &BuildTaskPayload,
    selected: &[SelectedCapturedArtifact],
    consumed: &[ConsumedCapture],
    output_owners: &BTreeMap<PathBuf, OutputOwner>,
) -> stow_types::error::Result<()> {
    let applies = !task.host_side
        && task.explicit_spelling == stow_types::public_cache::ExplicitSpelling::KeysAsNative
        && stow_types::api::runner_family(task.target.as_str())
            .is_some_and(|family| family.host_triple() == task.target.as_str());
    if !applies {
        return Ok(());
    }
    let is_proc_macro = |owner: OutputOwner| -> bool {
        match owner {
            OutputOwner::Compiled(index) => selected
                .get(index)
                .is_some_and(|artifact| artifact.artifact_kind == ArtifactKind::ProcMacro),
            OutputOwner::Consumed(index) => consumed
                .get(index)
                .and_then(|capture| capture.records.first())
                .is_some_and(|record| {
                    artifact_kind_for_capture(record) == Some(ArtifactKind::ProcMacro)
                }),
        }
    };
    for artifact in selected {
        if artifact.artifact_kind == ArtifactKind::BuildScript {
            continue;
        }
        for dependency in &artifact.captured.dependencies {
            let owner = output_owners.get(&dependency.path).copied();
            if owner.is_some_and(is_proc_macro) {
                return Err(stow_types::stow_error!(
                    "task {} ({} {} for {}) was dispatched KeysAsNative but its unit's --extern \
                     {} at {} is a proc-macro — the node's explicit-spelling flag is wrong \
                     (stow#736)",
                    task.task_id,
                    task.crate_name,
                    task.version,
                    task.target,
                    dependency.crate_name,
                    dependency.path.display(),
                ));
            }
        }
    }
    Ok(())
}

fn output_owner_index(
    selected: &[SelectedCapturedArtifact],
    consumed: &[ConsumedCapture],
) -> stow_types::error::Result<BTreeMap<PathBuf, OutputOwner>> {
    let mut owners = BTreeMap::new();
    for (index, artifact) in selected.iter().enumerate() {
        for output in &artifact.captured.outputs {
            insert_output_owner(
                &mut owners,
                selected,
                consumed,
                &output.path,
                OutputOwner::Compiled(index),
            )?;
        }
        for alias in &artifact.dependency_aliases {
            insert_output_owner(
                &mut owners,
                selected,
                consumed,
                alias,
                OutputOwner::Compiled(index),
            )?;
        }
    }
    for (index, capture) in consumed.iter().enumerate() {
        for record in &capture.records {
            for output in &record.outputs {
                insert_output_owner(
                    &mut owners,
                    selected,
                    consumed,
                    &output.path,
                    OutputOwner::Consumed(index),
                )?;
            }
        }
    }
    Ok(owners)
}

fn insert_output_owner(
    owners: &mut BTreeMap<PathBuf, OutputOwner>,
    selected: &[SelectedCapturedArtifact],
    consumed: &[ConsumedCapture],
    path: &Path,
    owner: OutputOwner,
) -> stow_types::error::Result<()> {
    if let Some(existing) = owners.insert(path.to_path_buf(), owner)
        && existing != owner
    {
        return Err(stow_types::stow_error!(
            "dep_scan found duplicate authoritative output path {} claimed by {} and {}",
            path.display(),
            owner_name(selected, consumed, existing),
            owner_name(selected, consumed, owner)
        ));
    }
    Ok(())
}

/// Name an owner for a collision error — the crate the record claims.
fn owner_name(
    selected: &[SelectedCapturedArtifact],
    consumed: &[ConsumedCapture],
    owner: OutputOwner,
) -> String {
    match owner {
        OutputOwner::Compiled(index) => selected.get(index).map_or_else(
            || format!("<index {index} out of bounds>"),
            |artifact| artifact.captured.crate_name.clone(),
        ),
        OutputOwner::Consumed(index) => consumed.get(index).map_or_else(
            || format!("<index {index} out of bounds>"),
            |capture| capture.artifact.crate_name.clone(),
        ),
    }
}

async fn cargo_metadata(workspace: &BuildWorkspace) -> stow_types::error::Result<Metadata> {
    let mut command = Command::new("cargo");
    command
        .arg("metadata")
        .arg("--format-version")
        .arg("1")
        // The build already ran and wrote a lockfile; this must report that
        // exact resolution, not a fresh one. Without --locked cargo is free to
        // re-resolve, and then the versions here disagree with the versions
        // rustc actually compiled: on eza, captures of cfg_if 1.0.0 and
        // ansi_width 0.1.0 found no package at those versions and 54 captures
        // were skipped, which cascaded into 48 dropped artifacts and left the
        // project with no usable cache at all.
        .arg("--locked")
        .arg("--manifest-path")
        .arg(workspace.manifest_path());
    // Task feature flags never reach the cargo command line: the wrapper
    // package's dependency declaration already encoded the selection, and
    // the generated package declares no features for them to resolve.
    let output = command.output().await?;

    if !output.status.success() {
        return Err(stow_types::stow_error!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    serde_json::from_slice(&output.stdout).map_err(Into::into)
}

/// Indexed by library target name, then by version.
///
/// A dependency graph can legitimately contain two versions of one crate —
/// bitflags 1.3.2 alongside 2.5.0 — and they share a library target name.
/// Collapsing them into one entry per name meant every captured `bitflags`
/// unit was attributed to whichever version happened to land last, so one
/// version's compiled bytes were registered under the other's identity. The
/// client then injected bitflags 2.5.0 into a bitflags 1.3.2 unit and the
/// build failed with 126 conflicting-impl errors inside `nix`.
type PackageIndex = BTreeMap<String, BTreeMap<String, IndexedPackage>>;

fn package_index(metadata: &Metadata, task: &BuildTaskPayload) -> PackageIndex {
    let mut index = PackageIndex::new();
    for package in metadata
        .packages
        .iter()
        .filter_map(|package| indexed_package(package, task))
    {
        // rustc's `--crate-name` is always underscored, but cargo reports a
        // library target's name verbatim — `cfg-if`, `ansi-width`. Indexing by
        // the raw name meant no capture of those crates ever matched, and on
        // eza that silently lost half the graph: 54 captures skipped, 48 more
        // artifacts dropped as their dependents lost an owner, and the project
        // ended up with no usable cache at all.
        index
            .entry(stow_types::public_cache::canonical_crate_name(
                &package.lib_target_name,
            ))
            .or_default()
            .insert(package.version.to_string(), package);
    }
    index
}

/// The package a capture belongs to, by library target name and the version
/// the capture wrapper read from the invocation's source path.
///
/// Falls back to the sole candidate when the capture predates version
/// recording, and refuses to guess when several versions are in play.
fn package_for_capture<'a>(
    index: &'a PackageIndex,
    captured: &CapturedRustcArtifact,
) -> Option<&'a IndexedPackage> {
    if captured.is_build_script() {
        // `--crate-name` names no package for a build script; the
        // registry source path the wrapper read does.
        let package = captured.package.as_deref()?;
        let version = captured.crate_version.as_deref()?;
        return index.values().flat_map(BTreeMap::values).find(|candidate| {
            candidate.name == package && candidate.version.to_string() == version
        });
    }
    let by_version = index.get(captured.crate_name.as_str())?;
    match captured.crate_version.as_deref() {
        Some(version) => by_version.get(version),
        None if by_version.len() == 1 => by_version.values().next(),
        None => None,
    }
}

/// The task feature set `indexed_package` evaluates `required-features`
/// against.
fn task_feature_set(task: &BuildTaskPayload) -> BTreeSet<String> {
    task.features_json.features().iter().cloned().collect()
}

fn indexed_package(package: &Package, task: &BuildTaskPayload) -> Option<IndexedPackage> {
    let task_features = task_feature_set(task);
    let target = package
        .targets
        .iter()
        .find_map(|target| preferred_target(package, target, &task_features))
        .or_else(|| {
            package
                .targets
                .iter()
                .find_map(|target| candidate_target(target))
        });

    let (target, crate_types, _artifact_kind) = target?;

    Some(IndexedPackage {
        name: package.name.clone().into_inner(),
        version: package.version.clone(),
        lib_target_name: target.name.clone(),
        crate_types,
        registry: package
            .source
            .as_ref()
            .is_some_and(|source| source.to_string().starts_with("registry+")),
    })
}

fn preferred_target<'a>(
    package: &Package,
    target: &'a Target,
    task_features: &BTreeSet<String>,
) -> Option<(&'a Target, Vec<RustCrateType>, ArtifactKind)> {
    if package.name != target.name {
        return None;
    }
    if !target_required_features_match(target, task_features) {
        return None;
    }
    candidate_target(target)
}

fn candidate_target(target: &Target) -> Option<(&Target, Vec<RustCrateType>, ArtifactKind)> {
    let crate_types = target
        .kind
        .iter()
        .filter_map(rust_crate_type)
        .collect::<BTreeSet<_>>();
    let artifact_kind = artifact_kind(&crate_types)?;
    Some((
        target,
        crate_types.into_iter().collect::<Vec<_>>(),
        artifact_kind,
    ))
}

fn target_required_features_match(target: &Target, task_features: &BTreeSet<String>) -> bool {
    target.required_features.is_empty()
        || target
            .required_features
            .iter()
            .all(|feature| task_features.contains(feature))
}

const fn rust_crate_type(kind: &TargetKind) -> Option<RustCrateType> {
    match kind {
        TargetKind::Lib => Some(RustCrateType::Lib),
        TargetKind::RLib => Some(RustCrateType::Rlib),
        TargetKind::DyLib => Some(RustCrateType::Dylib),
        TargetKind::CDyLib => Some(RustCrateType::Cdylib),
        TargetKind::StaticLib => Some(RustCrateType::Staticlib),
        TargetKind::ProcMacro => Some(RustCrateType::ProcMacro),
        _ => None,
    }
}

fn artifact_kind(crate_types: &BTreeSet<RustCrateType>) -> Option<ArtifactKind> {
    if crate_types.contains(&RustCrateType::ProcMacro) {
        return Some(ArtifactKind::ProcMacro);
    }
    if crate_types.contains(&RustCrateType::Dylib) {
        return Some(ArtifactKind::Dylib);
    }
    if crate_types.contains(&RustCrateType::Lib) || crate_types.contains(&RustCrateType::Rlib) {
        return Some(ArtifactKind::Rlib);
    }
    None
}

fn artifact_kind_for_capture(captured: &CapturedRustcArtifact) -> Option<ArtifactKind> {
    if captured.is_build_script() {
        return Some(ArtifactKind::BuildScript);
    }
    if captured
        .crate_types
        .iter()
        .any(|crate_type| crate_type == "proc-macro")
    {
        return Some(ArtifactKind::ProcMacro);
    }
    if captured
        .crate_types
        .iter()
        .any(|crate_type| crate_type == "dylib")
    {
        return Some(ArtifactKind::Dylib);
    }
    if captured
        .crate_types
        .iter()
        .any(|crate_type| crate_type == "lib" || crate_type == "rlib")
    {
        return Some(ArtifactKind::Rlib);
    }
    None
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ScannedArtifact {
    pub crate_name: String,
    pub crate_version: String,
    pub target: String,
    pub rustc_version: String,
    pub captured_compile_key: String,
    pub c_metadata: String,
    pub extra_filename: String,
    pub profile: Profile,
    pub emit: Vec<String>,
    pub features_json: String,
    pub dependencies: Vec<ScannedArtifactDependency>,
    pub artifact_size: u64,
    /// Wall-clock milliseconds the captured rustc invocation took.
    pub compile_millis: u64,
    pub kind: ArtifactKind,
    pub crate_types: Vec<RustCrateType>,
    /// The stable-named outputs the node's bundle carries.
    pub outputs: Vec<ScannedArtifactOutput>,
    /// The copies of [`Self::outputs`] under the names cargo asked rustc
    /// for, where those differ: files this unit owns that no bundle
    /// carries.
    pub cargo_alias_paths: Vec<PathBuf>,
    /// The unit shape the builder knows by construction — the task's own
    /// side, the invocation spelling the collector stamped, and the emit
    /// set's link membership.
    pub unit_shape: stow_types::public_cache::UnitShape,
    /// Verified captures covered both outer Cargo invocations.
    pub shared_invocations: bool,
    #[serde(skip)]
    pub generated_dir: Option<PathBuf>,
    #[serde(skip)]
    pub native_archives: std::collections::BTreeMap<String, PathBuf>,
    pub native: Option<NativeArtifacts>,
    /// All `# env-dep:` environment-variable dependencies recorded in rustc's
    /// `.d` dep-info (excluding ephemeral `OUT_DIR`).
    pub env_deps: Vec<stow_types::rustc::EnvDep>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ScannedArtifactOutput {
    pub(crate) kind: ParsedFileKind,
    pub(crate) path: PathBuf,
    pub(crate) source_path: PathBuf,
    /// The digest recorded at rustc exit, which `source_path` is read against.
    pub(crate) sha256: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ScannedArtifactDependency {
    pub(crate) crate_name: String,
    pub(crate) path: PathBuf,
    pub(crate) compile_key: String,
    pub(crate) stable_c_metadata: String,
}

#[derive(Debug, Clone)]
struct IndexedPackage {
    name: String,
    version: cargo_metadata::semver::Version,
    lib_target_name: String,
    crate_types: Vec<RustCrateType>,
    /// Whether the package comes from a registry. Only a registry package
    /// has an identity the cache publishes under, so only a registry
    /// package can be served a published artifact instead of compiled.
    registry: bool,
}

#[derive(Debug)]
struct SelectedCapturedArtifact {
    package: IndexedPackage,
    artifact_kind: ArtifactKind,
    captured: CapturedRustcArtifact,
    dependency_aliases: Vec<PathBuf>,
    shared_invocations: bool,
}

impl SelectedCapturedArtifact {
    fn extend_dependency_aliases(&mut self, aliases: impl IntoIterator<Item = PathBuf>) {
        let existing_outputs = self
            .captured
            .outputs
            .iter()
            .map(|output| output.path.clone())
            .collect::<BTreeSet<_>>();
        let mut seen_aliases = self
            .dependency_aliases
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        for alias in aliases {
            if existing_outputs.contains(&alias) {
                continue;
            }
            if seen_aliases.insert(alias.clone()) {
                self.dependency_aliases.push(alias);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct ResolvedArtifact {
    compile_key: String,
    stable_c_metadata: String,
    features_json: String,
    dependencies: Vec<ScannedArtifactDependency>,
}

pub use stow_types::capture::CapturedRustcOutputKind as ParsedFileKind;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    use sha2::Digest as _;

    use stow_types::api::BuildTaskPayload;
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::platform::{PanicStrategy, Profile};
    use stow_types::public_cache::UnitInvocation;
    use stow_types::unit_graph::{TaskUnitKind, TaskUnitSide};

    use super::{
        ConsumedCapture, IndexedPackage, OutputPair, ResolvedArtifact, SelectedCapturedArtifact,
        Selection, output_owner_index, reject_unflagged_proc_macro_extern, resolve_artifact,
        select_captured_artifact, select_captured_artifacts,
    };
    use stow_types::capture::{
        CapturedDependencyIdentity, CapturedRustcArtifact, CapturedRustcOutput,
        CapturedRustcOutputKind,
    };

    #[test]
    fn same_unit_rlib_captures_from_different_phase_dirs_merge() {
        // The legitimate same-key case: one build-dependency unit captured
        // once per cargo phase, into each phase's own target dir. The
        // output set is identical modulo directory — this fixture's
        // rmeta carries nothing path-dependent, so its digest matches —
        // and the second record merges its dependency aliases plus the
        // paths of the outputs it drops instead of colliding.
        let key = (
            "aho_corasick".to_owned(),
            "ef4a079a8dc04c32".to_owned(),
            ArtifactKind::Rlib.as_str().to_owned(),
            "[\"dep-info\",\"link\"]".to_owned(),
        );
        let mut selected = BTreeMap::new();
        let package = IndexedPackage {
            name: "aho_corasick".to_owned(),
            version: semver::Version::parse("1.1.4").expect("version"),
            lib_target_name: "aho_corasick".to_owned(),
            crate_types: vec![RustCrateType::Rlib],
            registry: true,
        };
        let first = SelectedCapturedArtifact {
            package: package.clone(),
            artifact_kind: ArtifactKind::Rlib,
            captured: captured(
                "aho_corasick",
                "ef4a079a8dc04c32",
                "/tmp/workspace/target-check/debug/deps",
            ),
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        };
        let mut duplicate = first.captured.clone();
        duplicate.out_dir = PathBuf::from("/tmp/workspace/target-build/debug/deps");
        duplicate.target_dir = PathBuf::from("/tmp/workspace/target-build");
        duplicate.outputs[0].path = PathBuf::from(
            "/tmp/workspace/target-build/debug/deps/libaho_corasick-ef4a079a8dc04c32.rmeta",
        );
        let second = SelectedCapturedArtifact {
            package,
            artifact_kind: ArtifactKind::Rlib,
            captured: duplicate,
            shared_invocations: false,
            dependency_aliases: vec![PathBuf::from(
                "/tmp/workspace/target-check/debug/deps/libitoa-1234.rmeta",
            )],
        };

        select_captured_artifact(&mut selected, key.clone(), first, "aarch64-apple-darwin")
            .expect("select first");
        select_captured_artifact(&mut selected, key.clone(), second, "aarch64-apple-darwin")
            .expect("the same unit in another phase dir merges");

        let stored = selected.get(&key).expect("selected capture");
        assert!(
            stored.dependency_aliases.contains(&PathBuf::from(
                "/tmp/workspace/target-check/debug/deps/libitoa-1234.rmeta"
            )),
            "declared aliases merge"
        );
        assert!(
            stored.dependency_aliases.contains(&PathBuf::from(
                "/tmp/workspace/target-build/debug/deps/libaho_corasick-ef4a079a8dc04c32.rmeta"
            )),
            "the dropped half's output paths stay resolvable"
        );
    }

    #[test]
    fn linked_outputs_with_different_digests_cannot_share_an_identity() {
        for kind in [
            CapturedRustcOutputKind::DynamicLibrary,
            CapturedRustcOutputKind::Cdylib,
            CapturedRustcOutputKind::Executable,
        ] {
            let mut left = dylib_capture("check/probe", "check", &"ab".repeat(32));
            left.outputs[0].kind = kind;
            let mut right = left.clone();
            right.outputs[0].path = PathBuf::from("build/probe");
            assert!(
                super::captured_outputs_match(&left, &right, "aarch64-apple-darwin")
                    .unwrap()
                    .is_empty()
            );
            right.outputs[0].sha256 = "cd".repeat(32);
            assert!(matches!(
                super::captured_outputs_match(&left, &right, "aarch64-apple-darwin"),
                Err("output digests differ")
            ));
        }
    }

    #[test]
    fn same_unit_dylib_captures_from_different_phase_dirs_merge() {
        let key = (
            "equator_macro".to_owned(),
            "0c5856ca18b3a9e0".to_owned(),
            ArtifactKind::ProcMacro.as_str().to_owned(),
            "[\"dep-info\",\"link\"]".to_owned(),
        );
        let mut selected = BTreeMap::new();
        let package = IndexedPackage {
            name: "equator_macro".to_owned(),
            version: semver::Version::parse("0.4.2").expect("version"),
            lib_target_name: "equator_macro".to_owned(),
            crate_types: vec![RustCrateType::ProcMacro],
            registry: true,
        };
        let first = SelectedCapturedArtifact {
            package: package.clone(),
            artifact_kind: ArtifactKind::ProcMacro,
            captured: dylib_capture(
                "/tmp/workspace/target-check/debug/deps/libequator_macro-0c5856ca18b3a9e0.dylib",
                "/tmp/workspace/target-check/debug/deps",
                &"cd".repeat(32),
            ),
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        };
        let second = SelectedCapturedArtifact {
            package,
            artifact_kind: ArtifactKind::ProcMacro,
            captured: dylib_capture(
                "/tmp/workspace/target-build/debug/deps/libequator_macro-0c5856ca18b3a9e0.dylib",
                "/tmp/workspace/target-build/debug/deps",
                &"cd".repeat(32),
            ),
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        };

        select_captured_artifact(&mut selected, key.clone(), first, "aarch64-apple-darwin")
            .expect("select first");
        select_captured_artifact(&mut selected, key.clone(), second, "aarch64-apple-darwin")
            .expect("the same unit in another phase dir merges");

        let stored = selected.get(&key).expect("selected capture");
        assert!(
            stored.dependency_aliases.contains(&PathBuf::from(
                "/tmp/workspace/target-build/debug/deps/libequator_macro-0c5856ca18b3a9e0.dylib"
            )),
            "the dropped half's dylib path stays resolvable"
        );
    }

    /// A proc-macro capture record: one `link` emit, one dylib output at
    /// `dylib_path` with the given recorded digest.
    fn dylib_capture(dylib_path: &str, out_dir: &str, sha256: &str) -> CapturedRustcArtifact {
        let out_dir = PathBuf::from(out_dir);
        CapturedRustcArtifact {
            crate_name: "equator_macro".to_owned(),
            crate_version: Some("0.4.2".to_owned()),
            crate_types: vec!["proc-macro".to_owned()],
            emit: vec!["dep-info".to_owned(), "link".to_owned()],
            features: BTreeSet::new(),
            target: Some("aarch64-apple-darwin".to_owned()),
            compile_key: "ab".repeat(32),
            c_metadata: "0c5856ca18b3a9e0".to_owned(),
            extra_filename: "-0c5856ca18b3a9e0".to_owned(),
            dependencies: Vec::new(),
            profile: debug_profile(),
            target_dir: out_dir
                .parent()
                .and_then(Path::parent)
                .map_or_else(|| out_dir.clone(), Path::to_path_buf),
            out_dir,
            build_script_out_dir: None,
            outputs: vec![CapturedRustcOutput {
                kind: CapturedRustcOutputKind::DynamicLibrary,
                path: PathBuf::from(dylib_path),
                snapshot_path: None,
                sha256: sha256.to_owned(),
            }],
            consumer: Some(stow_types::upload_plan::ConsumerInputs::stock()),
            restorable: true,
            consumed: false,
            invocation: Some(stow_types::public_cache::UnitInvocation::Target),
            compile_millis: 0,
            package: None,
            nonrelocatable_program: false,
            native: None,
            native_archives: std::collections::BTreeMap::new(),
            env_deps: Vec::new(),
            cargo_bin_name: None,
        }
    }

    fn pdb_capture(dir: &Path, dll: &str, pdb: &str) -> CapturedRustcArtifact {
        let mut row = dylib_capture("derive-0123456789abcdef.dll", dir.to_str().unwrap(), dll);
        row.crate_name = "derive".into();
        row.c_metadata = "0123456789abcdef".into();
        row.extra_filename = "-0123456789abcdef".into();
        row.target = None;
        let path = dir.join(&row.outputs[0].path);
        row.outputs[0].path = path.clone();
        row.outputs.push(CapturedRustcOutput {
            kind: CapturedRustcOutputKind::ProcMacroDebug(super::ProcMacroDebug::MsvcPdb),
            path: path.with_extension("pdb"),
            snapshot_path: None,
            sha256: pdb.to_owned(),
        });
        row
    }

    #[test]
    fn only_a_unique_stable_pdb_for_the_same_msvc_macro_can_defer_comparison() {
        let host = "x86_64-pc-windows-msvc";
        let first = pdb_capture(Path::new("native"), &"01".repeat(32), &"02".repeat(32));
        let other = pdb_capture(Path::new("explicit"), &"01".repeat(32), &"03".repeat(32));
        let compare = |a: &CapturedRustcArtifact, b: &CapturedRustcArtifact| {
            super::captured_outputs_match(a, b, host)
        };
        let pairs = compare(&first, &other).unwrap();
        assert!(matches!(&pairs[..], [pair] if matches!(pair.check, super::PairCheck::Msvc(_))));
        assert!(super::captured_outputs_match(&first, &other, "aarch64-apple-darwin").is_err());
        let mut changed = other.clone();
        changed.outputs[0].sha256 = "ff".repeat(32);
        assert!(compare(&first, &changed).is_err());
        let invalid: [fn(&mut CapturedRustcArtifact); 8] = [
            |row| row.crate_types = vec!["dylib".into()],
            |row| row.target = Some("aarch64-pc-windows-msvc".into()),
            |row| {
                row.outputs.remove(0);
            },
            |row| row.outputs.push(row.outputs[0].clone()),
            |row| row.outputs.push(row.outputs[1].clone()),
            |row| row.outputs[1].path = "alias.pdb".into(),
            |row| row.outputs[1].path = "wrong-0123456789abcdef.pdb".into(),
            |row| {
                row.outputs[1].kind =
                    CapturedRustcOutputKind::ProcMacroDebug(super::ProcMacroDebug::AppleObjects);
            },
        ];
        for change in invalid {
            let (mut a, mut b) = (first.clone(), other.clone());
            change(&mut a);
            change(&mut b);
            assert!(compare(&a, &b).is_err());
        }
    }

    #[cfg(all(windows, target_env = "msvc"))]
    #[test]
    fn msvc_proc_macro_checks_each_database_against_the_same_image() {
        use crate::capture::tests::link_msvc_macro;
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("derive.rs");
        std::fs::write(&source, "extern crate proc_macro; #[proc_macro] pub fn id(x: proc_macro::TokenStream) -> proc_macro::TokenStream { x }").unwrap();
        let host = "x86_64-pc-windows-msvc";
        let mut previous: Option<Vec<u8>> = None;
        for debug in [1, 2] {
            let native = root.path().join(format!("native-{debug}"));
            let explicit = root.path().join(format!("explicit-{debug}"));
            let snapshot = root.path().join(format!("snapshot-{debug}"));
            let (pair, image, pdb) = link_msvc_macro(&native, &source, host, debug);
            std::fs::rename(&native, &snapshot).unwrap();
            let mut first = pdb_capture(&native, &pair.image.sha256, &pair.debug.sha256);
            for file in &mut first.outputs {
                file.snapshot_path = Some(snapshot.join(file.path.file_name().unwrap()));
            }
            for dir in [&native, &explicit] {
                let (peer, _, _) = link_msvc_macro(dir, &source, host, debug);
                assert_eq!(pair.image, peer.image);
                let other = pdb_capture(dir, &peer.image.sha256, &peer.debug.sha256);
                let Selection::Merged(checks) =
                    super::same_captured_unit(&first, &other, host).unwrap()
                else {
                    panic!("matching images must merge");
                };
                assert_eq!(checks.len(), usize::from(pair.debug != peer.debug));
                smol::block_on(super::verify_output_pairs_agree(&checks)).unwrap();
                if !checks.is_empty() {
                    for file in other.outputs.iter().chain(&first.outputs) {
                        let path = super::frozen_path(file);
                        let bytes = std::fs::read(&path).unwrap();
                        std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
                        let error =
                            smol::block_on(super::verify_output_pairs_agree(&checks)).unwrap_err();
                        assert!(error.to_string().contains("changed after rustc exited"));
                        std::fs::write(&path, bytes).unwrap();
                    }
                }
            }
            if let Some(previous) = previous.as_deref() {
                assert!(pair.verify(host, &image, previous).is_err());
            }
            previous = Some(pdb);
        }
    }

    #[test]
    fn repeated_local_macros_share_only_the_program_claim() {
        let dir = tempfile::tempdir().unwrap();
        let phase = |name: &str| {
            let out = dir.path().join(name).join("debug/deps");
            std::fs::create_dir_all(&out).unwrap();
            let file = out.join("libequator_macro-0c5856ca18b3a9e0.dylib");
            std::fs::write(&file, name).unwrap();
            let mut capture = dylib_capture(
                file.to_str().unwrap(),
                out.to_str().unwrap(),
                &hex::encode(sha2::Sha256::digest(name.as_bytes())),
            );
            capture.nonrelocatable_program = true;
            capture
        };
        let captures = [phase("check"), phase("build")];
        let host = "aarch64-apple-darwin";
        let mut package = indexed("equator_macro", "0.4.2");
        package.crate_types = vec![RustCrateType::ProcMacro];
        let index = BTreeMap::from([(
            package.name.clone(),
            BTreeMap::from([(package.version.to_string(), package.clone())]),
        )]);
        let selected = select_captured_artifacts(&index, &captures, host).unwrap();
        assert_eq!(selected.absorbed_duplicates, 1);
        assert!(selected.repeat.is_none() && selected.output_repeat.is_none());
        let artifacts = &selected.artifacts;
        let owners = output_owner_index(artifacts, &[]).unwrap();
        assert_eq!(artifacts.len(), 1);
        for record in &captures {
            assert!(owners.contains_key(&record.outputs[0].path));
        }
        let verify = || {
            smol::block_on(super::verify_output_digests(super::planned_captures(
                artifacts, &captures,
            )))
        };
        verify().unwrap();
        let mut task = BuildTaskPayload {
            crate_name: stow_types::identity::CrateName::parse(&package.name).unwrap(),
            version: stow_types::identity::CrateVersion::new(package.version),
            host_side: true,
            features_json: stow_types::identity::FeaturesJson::canonicalize(Vec::new()).unwrap(),
            ..consumer_task()
        };
        task.task_id = task
            .task_node_identity()
            .task_id(&stow_types::identity::DependencyIdentity::leaf().unwrap());
        let units = phase_units(
            captures[0].target_dir.to_str().unwrap(),
            &[("equator_macro", "0.4.2", true, &[])],
        );
        let plan = |task: &BuildTaskPayload, programs: &[stow_types::records::LocalProcMacro]| {
            let mut cx = super::ResolveCx {
                task,
                selected: artifacts,
                consumed: &[],
                output_owners: &owners,
                phase_units: &units,
                resolved: &mut BTreeMap::new(),
                visiting: &mut BTreeSet::new(),
            };
            let (uploads, claims) = smol::block_on(super::plan_selected(
                task,
                task.rustc_version.as_str(),
                host,
                &mut cx,
                programs,
            ))
            .unwrap();
            assert!(uploads.is_empty());
            claims
        };
        let own = plan(&task, &[]);
        assert_eq!(own.completed.len(), 1);
        let dependency = plan(&consumer_task(), &own.completed);
        assert_eq!(dependency.compiled, own.completed);
        assert_eq!(
            dependency.completed,
            [] as [stow_types::records::LocalProcMacro; 0]
        );
        std::fs::write(&captures[1].outputs[0].path, "rewritten").unwrap();
        assert!(verify().is_err());
    }

    #[test]
    fn macro_image_conflicts_require_a_matching_pair_of_host_compilations() {
        let host = "aarch64-apple-darwin";
        let file = "libequator_macro-0c5856ca18b3a9e0.dylib";
        let phase = |dir: &str, sha: &str| {
            let dir = format!("{dir}/debug/deps");
            let mut record = dylib_capture(&format!("{dir}/{file}"), &dir, sha);
            let mut alias = record.outputs[0].clone();
            alias.path.set_file_name("equator_macro.dylib");
            record.outputs.push(alias);
            record
        };
        let first = phase("check", &"ab".repeat(32));
        let second = phase("build", &"cd".repeat(32));
        let compare = |row: &CapturedRustcArtifact| super::same_captured_unit(&first, row, host);
        let Selection::Output(peer) = compare(&second).unwrap() else {
            panic!("missing conflicting image")
        };
        assert_eq!(peer.original, first.outputs[0].sha256);
        assert_eq!(peer.repeated, second.outputs[0].sha256);
        assert_eq!(peer.source, second.outputs[0].path);
        assert!(matches!(
            compare(&phase("build", &peer.original)),
            Ok(Selection::Merged(_))
        ));
        assert!(super::same_captured_unit(&first, &second, "x86_64-unknown-linux-gnu").is_err());
        let reject = |mutate: fn(&mut CapturedRustcArtifact)| {
            let mut row = second.clone();
            mutate(&mut row);
            assert!(compare(&row).is_err());
            if !row.nonrelocatable_program {
                let mut local = first.clone();
                local.nonrelocatable_program = true;
                row.nonrelocatable_program = true;
                assert!(super::same_captured_unit(&local, &row, host).is_err());
            }
        };
        reject(|r| r.outputs[1].sha256 = "ff".repeat(32));
        reject(|r| r.outputs[1].path = r.outputs[0].path.clone());
        reject(|r| r.outputs[0].path.set_file_name("foreign.dylib"));
        reject(|r| r.target_dir = "check".into());
        reject(|r| r.consumer.as_mut().unwrap().embed_bitcode = false);
        reject(|r| r.consumer = None);
        reject(|r| r.invocation = Some(stow_types::public_cache::UnitInvocation::Native));
        reject(|r| r.consumed = true);
        reject(|r| r.nonrelocatable_program = true);
        reject(|r| r.restorable = false);
        reject(|r| r.profile.debuginfo += 1);
        reject(|r| r.emit.clear());
        reject(|r| r.compile_key = "ff".repeat(32));
        for kind in ["dylib", "cdylib", "bin"] {
            let mut a = first.clone();
            let mut b = second.clone();
            a.crate_types = vec![kind.to_owned()];
            b.crate_types.clone_from(&a.crate_types);
            assert!(super::same_captured_unit(&a, &b, host).is_err());
        }
    }

    #[test]
    fn separate_phases_can_witness_divergent_metadata_only_for_the_same_unit() {
        let mut first = captured("demo", "0123456789abcdef", "first/debug/deps");
        first.target_dir = "first".into();
        first.compile_key = "a".repeat(64);
        first.emit.push("metadata".into());
        let mut second = first.clone();
        second.target_dir = "second".into();
        second.outputs[0].path = PathBuf::from("second/debug/deps/libdemo-0123456789abcdef.rmeta");
        second.outputs[0].snapshot_path = Some("snapshot".into());
        second.outputs[0].sha256 = "b".repeat(64);
        let compare = |row| super::same_captured_unit(&first, row, "aarch64-apple-darwin");
        let Selection::Output(peer) = compare(&second).unwrap() else {
            panic!("missing evidence")
        };
        assert_eq!(peer.source, PathBuf::from("snapshot"));
        assert_eq!(peer.original, first.outputs[0].sha256);
        assert_eq!(peer.repeated, second.outputs[0].sha256);
        let mut alias = second.clone();
        alias.outputs.push(first.outputs[0].clone());
        assert!(compare(&alias).is_err());
        let mut missing = second.clone();
        let mut sibling = first.outputs[0].clone();
        sibling.kind = CapturedRustcOutputKind::Rlib;
        sibling.path.set_extension("rlib");
        missing.outputs.push(sibling);
        assert!(compare(&missing).is_err());
        let mut other = second.clone();
        other.compile_key = "c".repeat(64);
        assert!(compare(&other).is_err());
        let mut same_phase = second.clone();
        same_phase.target_dir.clone_from(&first.target_dir);
        assert!(compare(&same_phase).is_err());
    }

    #[test]
    fn same_key_records_with_different_outputs_are_a_fatal_duplicate() {
        let key = (
            "aho_corasick".to_owned(),
            "ef4a079a8dc04c32".to_owned(),
            ArtifactKind::Rlib.as_str().to_owned(),
            "[\"dep-info\",\"link\"]".to_owned(),
        );
        let mut selected = BTreeMap::new();
        let package = IndexedPackage {
            name: "aho_corasick".to_owned(),
            version: semver::Version::parse("1.1.4").expect("version"),
            lib_target_name: "aho_corasick".to_owned(),
            crate_types: vec![RustCrateType::Rlib],
            registry: true,
        };
        let first = SelectedCapturedArtifact {
            package: package.clone(),
            artifact_kind: ArtifactKind::Rlib,
            captured: captured(
                "aho_corasick",
                "ef4a079a8dc04c32",
                "/tmp/workspace/target/debug/deps",
            ),
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        };
        let mut different_outputs = first.captured.clone();
        different_outputs.outputs[0].sha256 = "ff".repeat(32);
        let second = SelectedCapturedArtifact {
            package,
            artifact_kind: ArtifactKind::Rlib,
            captured: different_outputs,
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        };

        select_captured_artifact(&mut selected, key.clone(), first, "aarch64-apple-darwin")
            .expect("select first");
        let error = select_captured_artifact(&mut selected, key, second, "aarch64-apple-darwin")
            .expect_err("different outputs under one key must fail");
        assert!(error.to_string().contains("duplicate identity"), "{error}");
        assert!(error.to_string().contains("uncacheable"), "{error}");
        assert!(
            error.to_string().contains("different Rust metadata"),
            "{error}"
        );
        // Both records travel in the error: which field tells them apart
        // is the whole diagnosis (stow#692).
        let surviving_digest = &selected.values().next().expect("first").captured.outputs[0].sha256;
        assert!(error.to_string().contains(surviving_digest), "{error}");
        assert!(error.to_string().contains(&"ff".repeat(32)), "{error}");
    }

    #[test]
    fn matching_output_bytes_cannot_hide_disagreeing_capture_inputs() {
        let original = captured("exr", "abcd", "/tmp/deps");
        let changes: [fn(&mut CapturedRustcArtifact); 6] = [
            |record| record.crate_name.push_str("_other"),
            |record| record.package = Some("other".into()),
            |record| record.cargo_bin_name = Some("other".into()),
            |record| {
                record.features.insert("rayon".into());
            },
            |record| record.c_metadata.push('1'),
            |record| record.nonrelocatable_program = true,
        ];
        for change in changes {
            let mut other = original.clone();
            change(&mut other);
            assert_eq!(
                super::same_captured_unit(&original, &other, "aarch64-apple-darwin").unwrap_err(),
                "compiler inputs differ"
            );
        }
    }

    /// An rlib digest difference under one selection key is not a
    /// verdict of its own: an rlib archiving a build script's native
    /// objects honestly differs between phases, because those objects
    /// record where and when their own compiler ran (stow#719). A
    /// build-dependency unit captured by `cargo check` and `cargo build`
    /// under the `--target` spelling — same invocation, same stable
    /// `c_metadata`, same `["dep-info","link","metadata"]` emit — merges
    /// with the differing pair pending the member-level check instead of
    /// failing at the record level.
    #[test]
    fn differing_rlib_bytes_under_one_key_defer_to_the_member_check() {
        let key = (
            "unicode_ident".to_owned(),
            "788c0f768456711f".to_owned(),
            ArtifactKind::Rlib.as_str().to_owned(),
            "[\"dep-info\",\"link\",\"metadata\"]".to_owned(),
        );
        let mut selected = BTreeMap::new();
        let package = IndexedPackage {
            name: "unicode_ident".to_owned(),
            version: semver::Version::parse("1.0.26").expect("version"),
            lib_target_name: "unicode_ident".to_owned(),
            crate_types: vec![RustCrateType::Rlib],
            registry: true,
        };
        let mut check_capture = captured(
            "unicode_ident",
            "788c0f768456711f",
            "C:\\run\\target-check-target\\debug\\deps",
        );
        check_capture.target = Some("x86_64-pc-windows-msvc".to_owned());
        check_capture.emit = vec![
            "dep-info".to_owned(),
            "link".to_owned(),
            "metadata".to_owned(),
        ];
        check_capture.outputs.push(CapturedRustcOutput {
            kind: CapturedRustcOutputKind::Rlib,
            // A `/` before the file name — the shape `Path::join` gives
            // the sibling rmeta on this host — keeps the stable-name
            // pairing working where `\` is not a separator.
            path: PathBuf::from(
                "C:\\run\\target-check-target\\debug\\deps/libunicode_ident-788c0f768456711f.rlib",
            ),
            snapshot_path: None,
            sha256: "aa".repeat(32),
        });
        let mut build_capture = check_capture.clone();
        build_capture.out_dir = PathBuf::from("C:\\run\\target-build-target\\debug\\deps");
        build_capture.target_dir = PathBuf::from("C:\\run\\target-build-target");
        build_capture.outputs.iter_mut().for_each(|output| {
            output.path = PathBuf::from(
                output
                    .path
                    .to_string_lossy()
                    .replace("target-check-target", "target-build-target"),
            );
        });
        // The second phase's rlib hashes differently — its archived
        // native objects recorded that phase's own paths — while the
        // rmeta carries nothing path-dependent and keeps its digest.
        build_capture.outputs[1].sha256 = "bb".repeat(32);
        let first = SelectedCapturedArtifact {
            package: package.clone(),
            artifact_kind: ArtifactKind::Rlib,
            captured: check_capture,
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        };
        let second = SelectedCapturedArtifact {
            package,
            artifact_kind: ArtifactKind::Rlib,
            captured: build_capture,
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        };

        select_captured_artifact(&mut selected, key.clone(), first, "aarch64-apple-darwin")
            .expect("select first");
        let outcome = select_captured_artifact(&mut selected, key, second, "aarch64-apple-darwin")
            .expect("differing rlib digests defer to the member check");
        let Selection::Merged(pairs) = outcome else {
            panic!("the second capture merges: {outcome:?}");
        };
        assert_eq!(pairs.len(), 1, "exactly the differing rlib pair pends");
        let pair = &pairs[0];
        assert_eq!(pair.crate_name, "unicode_ident");
        assert_eq!(
            pair.left_path,
            PathBuf::from(
                "C:\\run\\target-check-target\\debug\\deps/libunicode_ident-788c0f768456711f.rlib"
            )
        );
        assert_eq!(pair.left_sha256, "aa".repeat(32));
        assert_eq!(
            pair.right_path,
            PathBuf::from(
                "C:\\run\\target-build-target\\debug\\deps/libunicode_ident-788c0f768456711f.rlib"
            )
        );
        assert_eq!(pair.right_sha256, "bb".repeat(32));
    }

    /// A second record under one key whose compile key differs is a
    /// genuinely different unit, not another capture of the same one.
    #[test]
    fn same_key_records_with_different_compile_keys_are_a_fatal_duplicate() {
        let key = (
            "aho_corasick".to_owned(),
            "ef4a079a8dc04c32".to_owned(),
            ArtifactKind::Rlib.as_str().to_owned(),
            "[\"dep-info\",\"link\"]".to_owned(),
        );
        let mut selected = BTreeMap::new();
        let package = IndexedPackage {
            name: "aho_corasick".to_owned(),
            version: semver::Version::parse("1.1.4").expect("version"),
            lib_target_name: "aho_corasick".to_owned(),
            crate_types: vec![RustCrateType::Rlib],
            registry: true,
        };
        let mut first_capture = captured(
            "aho_corasick",
            "ef4a079a8dc04c32",
            "/tmp/workspace/target/debug/deps",
        );
        first_capture.compile_key = "aa".repeat(32);
        let first = SelectedCapturedArtifact {
            package: package.clone(),
            artifact_kind: ArtifactKind::Rlib,
            captured: first_capture,
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        };
        let mut different_unit = first.captured.clone();
        different_unit.out_dir =
            PathBuf::from("/tmp/workspace/target/aarch64-apple-darwin/debug/deps");
        different_unit.compile_key = "bb".repeat(32);
        let second = SelectedCapturedArtifact {
            package,
            artifact_kind: ArtifactKind::Rlib,
            captured: different_unit,
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        };

        select_captured_artifact(&mut selected, key.clone(), first, "aarch64-apple-darwin")
            .expect("select first");
        let error = select_captured_artifact(&mut selected, key, second, "aarch64-apple-darwin")
            .expect_err("a different compile key under one key must fail");
        assert!(error.to_string().contains("duplicate identity"), "{error}");
    }

    #[test]
    fn repeated_unit_requires_distinct_phases_and_contradictory_bytes() {
        use stow_types::artifact::{NativeArtifacts, OutDirFile};
        let capture = |phase, digit: &str| {
            let mut row = psm_capture(phase, "8e5bdc87bc91e8f0");
            row.native = Some(NativeArtifacts {
                static_libs: vec![],
                cargo_directives: vec![],
                dep_env_vars: BTreeMap::new(),
                original_out_dir: PathBuf::new(),
                out_dir_files: vec![OutDirFile {
                    relative_path: "input.rs".into(),
                    sha256: digit.repeat(64),
                }],
            });
            row
        };
        let first = capture("check", "1");
        let mut second = capture("build", "2");
        let select = |other: &CapturedRustcArtifact| {
            super::same_captured_unit(&first, other, "aarch64-apple-darwin")
        };
        assert!(matches!(select(&second), Ok(Selection::Conflict(_))));
        assert!(select(&capture("check", "2")).is_err());
        second.native.as_mut().unwrap().out_dir_files[0].relative_path = "different".into();
        assert!(select(&second).is_err());
        second = capture("build", "2");
        second.features.insert("other".into());
        assert!(select(&second).is_err());
    }

    /// stow#692: two captures of one host-side unit — the `psm 0.1.24`
    /// build dependency compiled by `cargo check` and `cargo build`
    /// under the native spelling — differ only in the name of the alias
    /// cargo originally asked for, which carries each invocation's own
    /// unit hash. The stable-named outputs pair by name, the aliases by
    /// kind and digest, and the records merge.
    #[test]
    fn captures_differing_only_in_the_alias_name_are_one_unit() {
        let key = psm_key();
        let mut selected = BTreeMap::new();
        let first = psm_selection(psm_capture(
            "/tmp/workspace/target-check-native",
            "8e5bdc87bc91e8f0",
        ));
        let second = psm_selection(psm_capture(
            "/tmp/workspace/target-build-native",
            "a40c71aa8d26bf90",
        ));

        select_captured_artifact(&mut selected, key.clone(), first, "aarch64-apple-darwin")
            .expect("select first");
        let merged =
            select_captured_artifact(&mut selected, key.clone(), second, "aarch64-apple-darwin")
                .expect("captures differing only in the alias name are one unit");
        let Selection::Merged(pairs) = merged else {
            panic!("the second capture merges into the first");
        };
        assert!(pairs.is_empty(), "no rlib pair is left pending: {pairs:?}");

        let stored = selected.get(&key).expect("selected capture");
        assert!(
            stored.dependency_aliases.contains(&PathBuf::from(
                "/tmp/workspace/target-build-native/debug/deps/libpsm-a40c71aa8d26bf90.rlib"
            )),
            "the dropped half's alias paths stay resolvable"
        );
    }

    /// The alias is an rlib, so differing alias bytes are one more case
    /// the record level cannot rule on: the pair defers to the
    /// member-level check, where archives of different units collide on
    /// the rustc members they carry.
    #[test]
    fn an_alias_with_different_bytes_defers_to_the_member_check() {
        let key = psm_key();
        let mut selected = BTreeMap::new();
        let first = psm_selection(psm_capture(
            "/tmp/workspace/target-check-native",
            "8e5bdc87bc91e8f0",
        ));
        let mut build_capture =
            psm_capture("/tmp/workspace/target-build-native", "a40c71aa8d26bf90");
        build_capture.outputs[2].sha256 = "ff".repeat(32);
        let second = psm_selection(build_capture);

        select_captured_artifact(&mut selected, key.clone(), first, "aarch64-apple-darwin")
            .expect("select first");
        let outcome = select_captured_artifact(&mut selected, key, second, "aarch64-apple-darwin")
            .expect("differing alias bytes defer to the member check");
        let Selection::Merged(pairs) = outcome else {
            panic!("the second capture merges: {outcome:?}");
        };
        assert_eq!(pairs.len(), 1, "exactly the differing alias pair pends");
        let pair = &pairs[0];
        assert_eq!(pair.crate_name, "psm");
        assert_eq!(
            pair.left_path,
            PathBuf::from(
                "/tmp/workspace/target-check-native/debug/deps/libpsm-8e5bdc87bc91e8f0.rlib"
            )
        );
        assert_eq!(pair.left_sha256, "aa".repeat(32));
        assert_eq!(
            pair.right_path,
            PathBuf::from(
                "/tmp/workspace/target-build-native/debug/deps/libpsm-a40c71aa8d26bf90.rlib"
            )
        );
        assert_eq!(pair.right_sha256, "ff".repeat(32));
    }

    /// Renaming a stable-named output does not turn it into an alias: a
    /// second record whose stable rlib carries a foreign hash falls out
    /// of the stable-name pairing and collides, because the stable name
    /// is the unit's identity.
    #[test]
    fn a_stable_output_under_another_name_is_still_a_collision() {
        let key = psm_key();
        let mut selected = BTreeMap::new();
        let first = psm_selection(psm_capture(
            "/tmp/workspace/target-check-native",
            "8e5bdc87bc91e8f0",
        ));
        let mut build_capture =
            psm_capture("/tmp/workspace/target-build-native", "a40c71aa8d26bf90");
        build_capture.outputs[0].path = PathBuf::from(
            "/tmp/workspace/target-build-native/debug/deps/libpsm-ffffffffffffffff.rlib",
        );
        let second = psm_selection(build_capture);

        select_captured_artifact(&mut selected, key.clone(), first, "aarch64-apple-darwin")
            .expect("select first");
        let error = select_captured_artifact(&mut selected, key, second, "aarch64-apple-darwin")
            .expect_err("a stable output under another name must fail");
        assert!(error.to_string().contains("duplicate identity"), "{error}");
    }

    /// The selection key the `psm 0.1.24` host-side captures share.
    fn psm_key() -> (String, String, String, String) {
        (
            "psm".to_owned(),
            "cc065d16221ef4be".to_owned(),
            ArtifactKind::Rlib.as_str().to_owned(),
            "[\"dep-info\",\"link\"]".to_owned(),
        )
    }

    /// One `psm 0.1.24` capture as a selection candidate.
    fn psm_selection(captured: CapturedRustcArtifact) -> SelectedCapturedArtifact {
        SelectedCapturedArtifact {
            package: IndexedPackage {
                name: "psm".to_owned(),
                version: semver::Version::parse("0.1.24").expect("version"),
                lib_target_name: "psm".to_owned(),
                crate_types: vec![RustCrateType::Rlib],
                registry: true,
            },
            artifact_kind: ArtifactKind::Rlib,
            captured,
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        }
    }

    /// A capture of the `psm 0.1.24` host-side unit: the stable-named
    /// rlib and rmeta plus the same bytes under the alias cargo
    /// originally asked for, the alias named with this invocation's own
    /// unit hash (`alias_hash`) which differs between phases (stow#692).
    fn psm_capture(target_dir: &str, alias_hash: &str) -> CapturedRustcArtifact {
        let out_dir = format!("{target_dir}/debug/deps");
        let mut capture = captured("psm", "cc065d16221ef4be", &out_dir);
        capture.crate_version = Some("0.1.24".to_owned());
        capture.invocation = Some(UnitInvocation::Native);
        capture.target_dir = PathBuf::from(target_dir);
        let output =
            |kind: CapturedRustcOutputKind, name: String, sha256: &str| CapturedRustcOutput {
                kind,
                path: PathBuf::from(format!("{out_dir}/{name}")),
                snapshot_path: None,
                sha256: sha256.to_owned(),
            };
        capture.outputs = vec![
            output(
                CapturedRustcOutputKind::Rlib,
                "libpsm-cc065d16221ef4be.rlib".to_owned(),
                &"aa".repeat(32),
            ),
            output(
                CapturedRustcOutputKind::Rmeta,
                "libpsm-cc065d16221ef4be.rmeta".to_owned(),
                &"bb".repeat(32),
            ),
            output(
                CapturedRustcOutputKind::Rlib,
                format!("libpsm-{alias_hash}.rlib"),
                &"aa".repeat(32),
            ),
            output(
                CapturedRustcOutputKind::Rmeta,
                format!("libpsm-{alias_hash}.rmeta"),
                &"bb".repeat(32),
            ),
        ];
        capture
    }

    /// A host-side task runs every phase under both invocation spellings
    /// and each produces its own unit — same crate, same metadata, same
    /// emit, different compile key. Selection must keep both: collapsing
    /// them under one key aborted every host-side build as a duplicate
    /// identity (stow#431).
    #[test]
    fn native_and_target_spelling_of_one_unit_select_separately() {
        let mut index = super::PackageIndex::new();
        index
            .entry("aho_corasick".to_owned())
            .or_default()
            .insert("1.1.4".to_owned(), indexed("aho_corasick", "1.1.4"));

        let mut native = captured(
            "aho_corasick",
            "ef4a079a8dc04c32",
            "/tmp/workspace/target-native/debug/deps",
        );
        native.crate_version = Some("1.1.4".to_owned());
        native.compile_key = "aa".repeat(32);
        native.target = None;
        native.invocation = Some(stow_types::public_cache::UnitInvocation::Native);

        let mut explicit = captured(
            "aho_corasick",
            "ef4a079a8dc04c32",
            "/tmp/workspace/target-target/debug/deps",
        );
        explicit.crate_version = Some("1.1.4".to_owned());
        explicit.compile_key = "bb".repeat(32);
        explicit.target = None;
        explicit.invocation = Some(stow_types::public_cache::UnitInvocation::Target);

        let selected =
            select_captured_artifacts(&index, &[native, explicit], "aarch64-apple-darwin")
                .expect("the two invocation spellings are two selected artifacts");
        assert_eq!(selected.artifacts.len(), 2);
        assert_eq!(selected.absorbed_duplicates, 0);
        assert!(
            selected
                .artifacts
                .iter()
                .all(|artifact| !artifact.shared_invocations)
        );
    }

    #[test]
    fn identical_host_release_units_merge_across_cargo_spellings() {
        let mut index = super::PackageIndex::new();
        index
            .entry("psm".to_owned())
            .or_default()
            .insert("0.1.24".to_owned(), indexed("psm", "0.1.24"));
        let mut native = psm_capture("/tmp/workspace/target-native", "8e5bdc87bc91e8f0");
        native.target = None;
        native.profile.debug_assertions = false;
        native.profile.overflow_checks = false;
        native.invocation = Some(UnitInvocation::Native);
        let mut explicit = psm_capture("/tmp/workspace/target-target", "a40c71aa8d26bf90");
        explicit.target = None;
        explicit.profile = native.profile.clone();
        explicit.invocation = Some(UnitInvocation::Target);

        let selected =
            select_captured_artifacts(&index, &[native, explicit], "aarch64-apple-darwin")
                .expect("identical host compilation survives both Cargo spellings");
        assert!(selected.artifacts[0].shared_invocations);
        assert_eq!(selected.artifacts.len(), 1);
        assert_eq!(selected.absorbed_duplicates, 1);
        assert!(selected.output_pairs.is_empty());
        assert!(selected.artifacts[0].dependency_aliases.iter().any(|path| {
            path.file_name()
                .is_some_and(|name| name == "libpsm-a40c71aa8d26bf90.rlib")
        }));
    }

    #[test]
    fn identical_target_release_units_merge_across_cargo_spellings() {
        let mut index = super::PackageIndex::new();
        index
            .entry("psm".to_owned())
            .or_default()
            .insert("0.1.24".to_owned(), indexed("psm", "0.1.24"));
        let mut native = psm_capture("/tmp/workspace/target-native", "8e5bdc87bc91e8f0");
        native.target = None;
        native.profile.opt_level = "3".to_owned();
        native.profile.debug_assertions = false;
        native.profile.overflow_checks = false;
        let mut explicit = native.clone();
        explicit.target = Some("aarch64-apple-darwin".to_owned());
        explicit.invocation = Some(UnitInvocation::Target);
        explicit.outputs = psm_capture("/tmp/workspace/target-target", "a40c71aa8d26bf90").outputs;

        let selected =
            select_captured_artifacts(&index, &[native, explicit], "aarch64-apple-darwin")
                .expect("identical target compilation survives both Cargo spellings");
        assert_eq!(selected.artifacts.len(), 1);
        assert_eq!(selected.absorbed_duplicates, 1);
        assert!(selected.artifacts[0].shared_invocations);
        assert!(selected.artifacts[0].dependency_aliases.iter().any(|path| {
            path.file_name()
                .is_some_and(|name| name == "libpsm-a40c71aa8d26bf90.rlib")
        }));
    }

    #[test]
    fn native_and_foreign_targets_with_one_compile_key_are_rejected() {
        let mut selected = BTreeMap::new();
        let mut native = psm_capture("/tmp/workspace/target-native", "8e5bdc87bc91e8f0");
        native.target = None;
        let mut foreign = native.clone();
        foreign.target = Some("wasm32-unknown-unknown".to_owned());
        foreign.invocation = Some(UnitInvocation::Target);
        select_captured_artifact(
            &mut selected,
            psm_key(),
            psm_selection(native),
            "aarch64-apple-darwin",
        )
        .expect("select native unit");
        let error = select_captured_artifact(
            &mut selected,
            psm_key(),
            psm_selection(foreign),
            "aarch64-apple-darwin",
        )
        .expect_err("a foreign target is a different compiler identity");
        assert!(error.to_string().contains("duplicate identity"), "{error}");
    }

    /// A package's `build.rs` compile as the wrapper records it: the
    /// crate name is always `build_script_build`, so the owning package
    /// rides on the record.
    fn build_script_capture(
        package: &str,
        version: &str,
        target_dir: &str,
        invocation: UnitInvocation,
    ) -> CapturedRustcArtifact {
        let out_dir = format!("{target_dir}/debug/build/{package}-0000/");
        let mut capture = captured("build_script_build", "aaaaaaaaaaaaaaaa", &out_dir);
        capture.target = None;
        capture.crate_version = Some(version.to_owned());
        capture.package = Some(package.to_owned());
        capture.crate_types = vec!["bin".to_owned()];
        capture.emit = vec!["dep-info".to_owned(), "link".to_owned()];
        capture.compile_key = "cc".repeat(32);
        capture.invocation = Some(invocation);
        capture.target_dir = PathBuf::from(target_dir);
        capture.outputs = vec![
            CapturedRustcOutput {
                kind: CapturedRustcOutputKind::Executable,
                path: PathBuf::from(format!("{out_dir}build_script_build-aaaaaaaaaaaaaaaa")),
                snapshot_path: None,
                sha256: "11".repeat(32),
            },
            CapturedRustcOutput {
                kind: CapturedRustcOutputKind::Executable,
                path: PathBuf::from(format!("{out_dir}build_script_build-{invocation:?}")),
                snapshot_path: None,
                sha256: "11".repeat(32),
            },
        ];
        capture
    }

    /// A build script compiled in cargo's shared layout and in its
    /// build-unit one bundles the same file: the stable-named output.
    /// The copy under cargo's name — hashed in the shared layout, bare in
    /// the build-unit one — stays a path the unit owns.
    #[test]
    fn a_build_script_bundles_the_same_output_in_either_layout() {
        let shared = build_script_capture(
            "zstd-sys",
            "2.0.16",
            "/tmp/w/target",
            UnitInvocation::Native,
        );
        let mut build_unit = shared.clone();
        let unit_out = "/tmp/w/target/debug/build/zstd-sys/0123456789abcdef/out";
        build_unit.out_dir = PathBuf::from(unit_out);
        build_unit.outputs[0].path =
            PathBuf::from(format!("{unit_out}/build_script_build-aaaaaaaaaaaaaaaa"));
        build_unit.outputs[1].path = PathBuf::from(format!("{unit_out}/build_script_build"));

        let names = |record: &CapturedRustcArtifact| {
            let (bundled, aliases) = super::bundled_outputs(record);
            assert_eq!(aliases, [record.outputs[1].path.clone()]);
            bundled
                .iter()
                .map(|output| output.path.file_name().expect("file name").to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&shared), ["build_script_build-aaaaaaaaaaaaaaaa"]);
        assert_eq!(names(&build_unit), names(&shared));
    }

    /// Native and explicit invocations may share a host script only when
    /// they produced the same executable.
    #[test]
    fn a_build_script_compiled_under_both_spellings_is_one_artifact() {
        let mut index = super::PackageIndex::new();
        index
            .entry("serde_json".to_owned())
            .or_default()
            .insert("1.0.149".to_owned(), indexed("serde_json", "1.0.149"));
        let mut native = build_script_capture(
            "serde_json",
            "1.0.149",
            "/tmp/w/target-native",
            UnitInvocation::Native,
        );
        let mut targeted = build_script_capture(
            "serde_json",
            "1.0.149",
            "/tmp/w/target-target",
            UnitInvocation::Target,
        );
        native.outputs[0].path =
            PathBuf::from("/tmp/w/target-native/stable/build_script_build-aaaaaaaaaaaaaaaa");
        targeted.outputs[0].path =
            PathBuf::from("/tmp/w/target-target/stable/build_script_build-aaaaaaaaaaaaaaaa");

        let mut different = targeted.clone();
        for output in &mut different.outputs {
            output.sha256 = "22".repeat(32);
        }
        let conflict =
            select_captured_artifacts(&index, &[native.clone(), different], "aarch64-apple-darwin");
        assert!(
            matches!(conflict, Err(error) if error.to_string().contains("output digests differ"))
        );

        let selected =
            select_captured_artifacts(&index, &[native, targeted], "aarch64-apple-darwin")
                .expect("both spellings select");
        assert_eq!(selected.artifacts.len(), 1);
        assert_eq!(selected.absorbed_duplicates, 1);
        let artifact = &selected.artifacts[0];
        assert_eq!(artifact.artifact_kind, ArtifactKind::BuildScript);
        assert_eq!(artifact.package.name, "serde_json");
        // One key, both spellings compiled it: one artifact marked shared,
        // labelled by the spelling that was captured first, which
        // publishes the host/linked shape under both spellings.
        assert!(artifact.shared_invocations);
        let shape = super::unit_shape(&consumer_task(), artifact).expect("shape");
        assert_eq!(shape, script_shape(UnitInvocation::Native));
        assert_eq!(
            shape
                .invocation_shapes(artifact.shared_invocations)
                .collect::<Vec<_>>(),
            [
                script_shape(UnitInvocation::Native),
                script_shape(UnitInvocation::Target)
            ]
        );
    }

    /// A build script's shape: a linked host executable, labelled with
    /// the spelling that compiled it.
    fn script_shape(invocation: UnitInvocation) -> stow_types::public_cache::UnitShape {
        stow_types::public_cache::UnitShape {
            side: stow_types::public_cache::UnitSide::Host,
            invocation,
            kind: stow_types::public_cache::UnitKind::Linked,
        }
    }

    /// The same script at two keys — a build dependency keys apart per
    /// spelling — is two artifacts, each labelled with its own spelling
    /// and neither shared.
    #[test]
    fn a_build_script_at_two_keys_is_two_artifacts_labelled_by_spelling() {
        let mut index = super::PackageIndex::new();
        index
            .entry("serde_json".to_owned())
            .or_default()
            .insert("1.0.149".to_owned(), indexed("serde_json", "1.0.149"));
        let native = build_script_capture(
            "serde_json",
            "1.0.149",
            "/tmp/w/target-native",
            UnitInvocation::Native,
        );
        let mut targeted = build_script_capture(
            "serde_json",
            "1.0.149",
            "/tmp/w/target-target",
            UnitInvocation::Target,
        );
        targeted.compile_key = "dd".repeat(32);
        let selected =
            select_captured_artifacts(&index, &[native, targeted], "aarch64-apple-darwin")
                .expect("two keys select");
        assert_eq!(selected.artifacts.len(), 2);
        assert_eq!(selected.absorbed_duplicates, 0);
        let task = consumer_task();
        let mut labelled = selected
            .artifacts
            .iter()
            .map(|artifact| {
                assert!(!artifact.shared_invocations);
                super::unit_shape(&task, artifact).expect("shape")
            })
            .collect::<Vec<_>>();
        labelled.sort();
        assert_eq!(
            labelled,
            [
                script_shape(UnitInvocation::Native),
                script_shape(UnitInvocation::Target)
            ]
        );
    }

    #[test]
    fn custom_named_build_script_selects_under_owning_package() {
        let mut index = super::PackageIndex::new();
        index
            .entry("xcb".to_owned())
            .or_default()
            .insert("1.7.1".to_owned(), indexed("xcb", "1.7.1"));
        let mut script =
            build_script_capture("xcb", "1.7.1", "/tmp/w/target", UnitInvocation::Native);
        script.crate_name = "build_script_main".to_owned();
        script.outputs[0].path =
            PathBuf::from("/tmp/w/target/debug/build/xcb-0000/build_script_main-aaaaaaaaaaaaaaaa");
        script.outputs[1].path =
            PathBuf::from("/tmp/w/target/debug/build/xcb-0000/build_script_main");

        let selected = select_captured_artifacts(&index, &[script], "x86_64-unknown-linux-gnu")
            .expect("custom-named script selects");
        assert_eq!(selected.artifacts.len(), 1);
        assert_eq!(
            selected.artifacts[0].artifact_kind,
            ArtifactKind::BuildScript
        );
        assert_eq!(selected.artifacts[0].package.name, "xcb");
    }

    /// Relocatable foreign scripts must reach the own-node check too.
    #[test]
    fn relocatable_build_scripts_reach_the_own_node_check() {
        let own = build_script_capture(
            "serde_json",
            "1.0.149",
            "/tmp/w/target",
            UnitInvocation::Native,
        );
        let foreign =
            build_script_capture("libc", "0.2.180", "/tmp/w/target", UnitInvocation::Native);
        let mut manifest_dir = own.clone();
        manifest_dir.nonrelocatable_program = true;
        let library = captured("serde_json", "bbbbbbbbbbbbbbbb", "/tmp/w/target/debug/deps");

        let kept = super::scannable_captures(&[
            own.clone(),
            foreign.clone(),
            manifest_dir,
            library.clone(),
        ]);
        assert_eq!(kept, vec![own, foreign, library]);
    }

    /// The task's own manifest-relative scripts are claimed once per
    /// spelling that compiled one; a dependency's are its consumer's
    /// business, and a relocatable script is planned, not claimed.
    #[test]
    fn own_manifest_relative_scripts_are_claimed_by_spelling() {
        let mut index = super::PackageIndex::new();
        for (name, version) in [("serde_json", "1.0.149"), ("libc", "0.2.180")] {
            index
                .entry(name.to_owned())
                .or_default()
                .insert(version.to_owned(), indexed(name, version));
        }
        let local = |package: &str, version: &str, invocation| {
            let mut capture = build_script_capture(package, version, "/tmp/w/target", invocation);
            capture.nonrelocatable_program = true;
            capture
        };
        let relocatable = build_script_capture(
            "serde_json",
            "1.0.149",
            "/tmp/w/target",
            UnitInvocation::Native,
        );
        let claimed = super::own_local_scripts(
            &index,
            &[
                local("serde_json", "1.0.149", UnitInvocation::Target),
                local("serde_json", "1.0.149", UnitInvocation::Native),
                local("serde_json", "1.0.149", UnitInvocation::Native),
                local("libc", "0.2.180", UnitInvocation::Native),
                relocatable,
            ],
            &consumer_task(),
        )
        .expect("own local scripts");
        assert_eq!(
            claimed
                .iter()
                .map(|script| (script.invocation, script.c_metadata.as_str()))
                .collect::<Vec<_>>(),
            [
                (UnitInvocation::Native, "aaaaaaaaaaaaaaaa"),
                (UnitInvocation::Target, "aaaaaaaaaaaaaaaa"),
            ]
        );
    }

    #[test]
    fn a_restorable_record_with_no_package_in_the_index_fails() {
        // The record claims `itoa` but no such package is in cargo's
        // metadata — nothing to attribute the outputs to, so the scan must
        // fail rather than shrink the plan.
        let index = super::PackageIndex::new();
        let mut captured = captured(
            "itoa",
            "ef4a079a8dc04c32",
            "/tmp/workspace/target/debug/deps",
        );
        captured.crate_version = Some("1.0.15".to_owned());

        let error = select_captured_artifacts(&index, &[captured], "aarch64-apple-darwin")
            .expect_err("an unattributable restorable record must fail");
        assert!(error.to_string().contains("could not attribute"), "{error}");
    }

    #[test]
    fn a_restorable_record_with_no_artifact_kind_fails() {
        // `bin` produces nothing restorable, so a record claiming restorable
        // outputs with only a `bin` crate-type is forged — classify or fail.
        let mut index = super::PackageIndex::new();
        index
            .entry("itoa".to_owned())
            .or_default()
            .insert("1.0.15".to_owned(), indexed("itoa", "1.0.15"));
        let mut captured = captured(
            "itoa",
            "ef4a079a8dc04c32",
            "/tmp/workspace/target/debug/deps",
        );
        captured.crate_version = Some("1.0.15".to_owned());
        captured.crate_types = vec!["bin".to_owned()];

        let error = select_captured_artifacts(&index, &[captured], "aarch64-apple-darwin")
            .expect_err("an unclassifiable restorable record must fail");
        assert!(error.to_string().contains("could not classify"), "{error}");
    }

    #[test]
    fn a_hyphenated_library_target_is_found_under_rustcs_crate_name() {
        // cargo reports cfg-if's library target as `cfg-if`; rustc calls it
        // `cfg_if`. Indexing by the raw name lost every such crate.
        let mut index = super::PackageIndex::new();
        index
            .entry(stow_types::public_cache::canonical_crate_name("cfg-if"))
            .or_default()
            .insert("1.0.0".to_owned(), indexed("cfg-if", "1.0.0"));

        let mut captured = captured_with_target(
            "cfg_if",
            "aaaaaaaaaaaaaaaa",
            "/tmp/workspace/target/debug/deps",
            None,
        );
        captured.crate_version = Some("1.0.0".to_owned());
        assert!(super::package_for_capture(&index, &captured).is_some());
    }

    #[test]
    fn two_versions_of_one_crate_stay_distinct_in_the_package_index() {
        // bitflags 1.3.2 and 2.5.0 coexist in plenty of real graphs and share
        // the library target name `bitflags`. Collapsing them registered one
        // version's bytes under the other's identity, and the client then
        // injected 2.5.0 into a 1.3.2 unit.
        let mut index = super::PackageIndex::new();
        for version in ["1.3.2", "2.5.0"] {
            index
                .entry("bitflags".to_owned())
                .or_default()
                .insert(version.to_owned(), indexed("bitflags", version));
        }

        let mut captured = captured_with_target(
            "bitflags",
            "aaaaaaaaaaaaaaaa",
            "/tmp/workspace/target/debug/deps",
            None,
        );
        captured.crate_version = Some("1.3.2".to_owned());
        assert_eq!(
            super::package_for_capture(&index, &captured)
                .expect("the 1.3.2 package")
                .version
                .to_string(),
            "1.3.2"
        );

        captured.crate_version = Some("2.5.0".to_owned());
        assert_eq!(
            super::package_for_capture(&index, &captured)
                .expect("the 2.5.0 package")
                .version
                .to_string(),
            "2.5.0"
        );

        // Refuse to guess rather than attribute bytes to the wrong version.
        captured.crate_version = None;
        assert!(super::package_for_capture(&index, &captured).is_none());

        // With only one version in the graph there is nothing to confuse.
        let mut single = super::PackageIndex::new();
        single
            .entry("bitflags".to_owned())
            .or_default()
            .insert("2.5.0".to_owned(), indexed("bitflags", "2.5.0"));
        assert!(super::package_for_capture(&single, &captured).is_some());
    }

    /// A `link`-phase record attributed to `name`@`version` — the shape a
    /// compiled foreign unit arrives in.
    fn foreign_lib_unit(name: &str, version: &str, features: &[&str]) -> SelectedCapturedArtifact {
        let package = indexed(name, version);
        let mut captured = raw_lib_capture(
            name,
            "ef4a079a8dc04c32",
            Vec::new(),
            PathBuf::from(format!(
                "/tmp/workspace/target/aarch64-apple-darwin/debug/deps/lib{}-ef4a.rlib",
                name.replace('-', "_")
            )),
        );
        captured.emit = vec!["dep-info".to_owned(), "link".to_owned()];
        captured.features = features
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect();
        captured.compile_key = "ab".repeat(32);
        SelectedCapturedArtifact {
            package,
            artifact_kind: ArtifactKind::Rlib,
            captured,
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        }
    }

    /// The contract the scan enforces for the whole build: the task's own
    /// crate is the only thing it may compile — every other unit is served
    /// from the cache. A restorable record attributed to any other package
    /// is a defect the build fails on, and the error names the unit plus
    /// the identity it would have been served under.
    #[test]
    fn a_build_that_compiles_a_foreign_unit_fails_naming_it() {
        let task = consumer_task();
        let own = consumer_selection(
            &PathBuf::from(
                "/tmp/workspace/target/aarch64-apple-darwin/debug/deps/libitoa-raw.rmeta",
            ),
            "",
            "leaf-raw",
        );
        let foreign = foreign_lib_unit("itoa", "1.0.18", &["std"]);
        // The task's crate at any other version is another node's
        // identity — same rule.
        let wrong_version = foreign_lib_unit("serde_json", "9.9.9", &["std"]);
        // A host unit (a proc macro compiles for the build machine) whose
        // record carries an ephemeral key has no served identity to name.
        let mut foreign_proc_macro = foreign_lib_unit("serde_derive", "1.0.219", &[]);
        foreign_proc_macro.package.crate_types = vec![RustCrateType::ProcMacro];
        foreign_proc_macro.artifact_kind = ArtifactKind::ProcMacro;
        foreign_proc_macro.captured.crate_types = vec!["proc-macro".to_owned()];
        foreign_proc_macro.captured.target = None;
        foreign_proc_macro.captured.compile_key = foreign_proc_macro.captured.c_metadata.clone();

        let leaf_output = PathBuf::from(
            "/tmp/workspace/target/aarch64-apple-darwin/debug/deps/libitoa-raw.rmeta",
        );
        let consumed = vec![consumed_capture("itoa", "1.0.18", &[], &leaf_output)];
        let itoa = lib_unit("itoa", "1.0.18", TaskUnitSide::Target, &[]);
        let selected = vec![own, foreign, wrong_version, foreign_proc_macro];
        let (owners, own_units) = own_unit_context(
            &selected,
            &consumed,
            std::slice::from_ref(&itoa),
            std::slice::from_ref(&itoa),
        );
        let error = super::reject_foreign_compiled_units(
            &task,
            &selected,
            &consumed,
            &owners,
            &own_units,
            &[],
        )
        .expect_err("compiled foreign units fail the build");
        let message = error.to_string();
        assert!(message.contains("3 unit(s)"), "{message}");
        assert!(message.contains("itoa 1.0.18"), "{message}");
        assert!(message.contains("features=[std]"), "{message}");
        assert!(message.contains("target=aarch64-apple-darwin"), "{message}");
        assert!(
            message.contains(&format!("served under compile key {}", "ab".repeat(32))),
            "{message}"
        );
        assert!(message.contains("serde_json 9.9.9"), "{message}");
        assert!(message.contains("serde_derive 1.0.219"), "{message}");
        assert!(message.contains("target=host"), "{message}");
        assert_eq!(
            message.matches("served under compile key").count(),
            2,
            "a unit with no stable identity reports none: {message}"
        );
        assert!(
            !message.contains("serde_json 1.0.149 features"),
            "the task's own crate is not a defect: {message}"
        );
    }

    /// A build whose compiled units are all the task's own crate — its
    /// check-phase metadata unit and its build-phase link unit — is
    /// exactly the shape the cache exists for.
    #[test]
    fn a_build_that_compiles_only_its_own_crate_passes() {
        let task = consumer_task();
        let check_unit = consumer_selection(
            &PathBuf::from(
                "/tmp/workspace/target/aarch64-apple-darwin/debug/deps/libitoa-raw.rmeta",
            ),
            "",
            "leaf-raw",
        );
        let mut link_capture = check_unit.captured.clone();
        link_capture.c_metadata = "bd2c39b1e4a05d77".to_owned();
        link_capture.compile_key = "cd".repeat(32);
        link_capture.emit = vec!["dep-info".to_owned(), "link".to_owned()];
        link_capture.outputs = vec![CapturedRustcOutput {
            kind: CapturedRustcOutputKind::Rlib,
            path: PathBuf::from(
                "/tmp/workspace/target/aarch64-apple-darwin/debug/deps/libserde_json-bd2c.rlib",
            ),
            snapshot_path: None,
            sha256: "00".repeat(32),
        }];
        let link_unit = SelectedCapturedArtifact {
            package: check_unit.package.clone(),
            artifact_kind: ArtifactKind::Rlib,
            captured: link_capture,
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        };
        let leaf_output = PathBuf::from(
            "/tmp/workspace/target/aarch64-apple-darwin/debug/deps/libitoa-raw.rmeta",
        );
        let consumed = vec![consumed_capture("itoa", "1.0.18", &[], &leaf_output)];
        let itoa = lib_unit("itoa", "1.0.18", TaskUnitSide::Target, &[]);
        let selected = vec![check_unit, link_unit];
        let (owners, own_units) = own_unit_context(
            &selected,
            &consumed,
            std::slice::from_ref(&itoa),
            std::slice::from_ref(&itoa),
        );
        super::reject_foreign_compiled_units(&task, &selected, &consumed, &owners, &own_units, &[])
            .expect("a build compiling only the task's own crate is legal");
        super::reject_foreign_compiled_units(&task, &[], &consumed, &owners, &own_units, &[])
            .expect("an empty compiled set carries no foreign unit");
    }

    /// stow#723: the task's own identity is a unit, not a package — a
    /// host task's same-package target twin is a served dependency like
    /// any other. A compiled unit of the task's package whose dep set is
    /// the twin's fails as foreign; the own unit passes.
    #[test]
    fn a_compiled_same_package_twin_fails_as_foreign() {
        let mut task = consumer_task();
        task.host_side = true;
        let dep_path = PathBuf::from(
            "/tmp/workspace/target/aarch64-apple-darwin/debug/deps/libitoa-leaf.rmeta",
        );
        let twin_dep_path = PathBuf::from(
            "/tmp/workspace/target/aarch64-apple-darwin/debug/deps/libitoa-std.rmeta",
        );
        let make = |dep_path: &Path, output_name: &str| {
            let package = indexed("serde_json", "1.0.149");
            let mut captured = raw_lib_capture(
                "serde_json",
                "twin-raw",
                vec![CapturedDependencyIdentity {
                    crate_name: "itoa".to_owned(),
                    path: dep_path.to_owned(),
                    compile_key: "served".to_owned(),
                    stable_c_metadata: "served-meta".to_owned(),
                }],
                PathBuf::from(format!(
                    "/tmp/workspace/target/aarch64-apple-darwin/debug/deps/{output_name}"
                )),
            );
            captured.features = ["default".to_owned(), "std".to_owned()]
                .into_iter()
                .collect();
            captured.target = None;
            SelectedCapturedArtifact {
                package,
                artifact_kind: ArtifactKind::Rlib,
                captured,
                dependency_aliases: Vec::new(),
                shared_invocations: false,
            }
        };
        let mut twin = make(&twin_dep_path, "libserde_json-twin.rlib");
        twin.captured.c_metadata = "twin-meta".to_owned();
        twin.captured.compile_key = "ef".repeat(32);
        // The dep owners: two served `itoa` units, the own side's `[]`
        // leaf and the twin's `["std"]` one.
        let consumed = vec![
            consumed_capture("itoa", "1.0.18", &[], &dep_path),
            consumed_capture("itoa", "1.0.18", &["std"], &twin_dep_path),
        ];
        let itoa_host = lib_unit("itoa", "1.0.18", TaskUnitSide::Host, &[]);
        let itoa_target = lib_unit("itoa", "1.0.18", TaskUnitSide::Target, &["std"]);
        let (owners, own_units) = own_unit_context(
            &[make(&dep_path, "libserde_json-own.rlib"), twin],
            &consumed,
            &[itoa_host.clone(), itoa_target],
            &[itoa_host],
        );
        let error = super::reject_foreign_compiled_units(
            &task,
            &[
                make(&dep_path, "libserde_json-own.rlib"),
                make(&twin_dep_path, "libserde_json-twin.rlib"),
            ],
            &consumed,
            &owners,
            &own_units,
            &[],
        )
        .expect_err("a compiled twin unit is foreign");
        assert!(error.to_string().contains("serde_json"), "{error}");
        super::reject_foreign_compiled_units(
            &task,
            &[make(&dep_path, "libserde_json-own.rlib")],
            &consumed,
            &owners,
            &own_units,
            &[],
        )
        .expect("the own unit passes");
    }

    /// A lib `TaskUnit` for own-unit context fabrication.
    fn lib_unit(
        name: &str,
        version: &str,
        side: TaskUnitSide,
        features: &[&str],
    ) -> stow_types::unit_graph::TaskUnit {
        stow_types::unit_graph::TaskUnit {
            crate_types: vec![stow_types::artifact::RustCrateType::Lib],
            key: stow_types::unit_graph::TaskUnitKey {
                pkg: format!(
                    "registry+https://github.com/rust-lang/crates.io-index#{name}@{version}"
                ),
                platform: "aarch64-apple-darwin".to_owned(),
                side,
                kind: TaskUnitKind::Lib,
            },
            name: name.to_owned(),
            version: version.to_owned(),
            features: features
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect(),
            is_crates_io: true,
            deps: Vec::new(),
            profile: stow_types::node_profile::NodeProfile::Dev,
        }
    }

    /// A served dep's consumed capture: one record owning `path`.
    fn consumed_capture(
        name: &str,
        version: &str,
        features: &[&str],
        path: &Path,
    ) -> super::ConsumedCapture {
        let mut record = raw_lib_capture(name, "served-meta", Vec::new(), path.to_owned());
        record.features = features
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect();
        record.consumed = true;
        super::ConsumedCapture {
            artifact: super::ConsumedArtifact {
                bundle_digest: stow_types::registry::sha256_digest(b"test"),
                kind: ArtifactKind::Rlib,
                crate_name: name.to_owned(),
                crate_version: version.to_owned(),
                compile_key: "served".to_owned(),
                c_metadata: "served-meta".to_owned(),
                target: "aarch64-apple-darwin".to_owned(),
                rustc_version: "1.91.1".to_owned(),
                emit: vec!["dep-info".to_owned(), "link".to_owned()],
                invocations: [stow_types::public_cache::UnitInvocation::Native].into(),
            },
            records: vec![record],
        }
    }

    /// The `(output_owners, own_units)` pair `reject_foreign_compiled_units`
    /// runs on, for records under `/tmp/workspace/target`: `units` is the
    /// phase graph's lib units, `own_deps` the own unit's dep units.
    fn own_unit_context(
        selected: &[SelectedCapturedArtifact],
        consumed: &[super::ConsumedCapture],
        units: &[stow_types::unit_graph::TaskUnit],
        own_deps: &[stow_types::unit_graph::TaskUnit],
    ) -> (
        BTreeMap<PathBuf, super::OutputOwner>,
        BTreeMap<PathBuf, super::PhaseOwnUnit>,
    ) {
        let owners = super::output_owner_index(selected, consumed).expect("output owner index");
        let own_units = BTreeMap::from([(
            PathBuf::from("/tmp/workspace/target"),
            super::PhaseOwnUnit {
                units: units.into(),
                own_deps: own_deps.iter().map(|unit| unit.key.clone()).collect(),
            },
        )]);
        (owners, own_units)
    }

    fn indexed(name: &str, version: &str) -> super::IndexedPackage {
        super::IndexedPackage {
            name: name.to_owned(),
            version: semver::Version::parse(version).expect("version"),
            // As cargo reports it: verbatim, hyphens and all.
            lib_target_name: name.to_owned(),
            crate_types: vec![RustCrateType::Lib],
            registry: true,
        }
    }

    /// A two-unit selection — the `itoa` leaf plus the `serde_json` unit
    /// that depends on it — and the `serde_json` task to resolve against.
    /// `claimed_*` is the identity the consumer's dependency sidecar
    /// attributes to the leaf, which the resolver must cross-check.
    fn leaf_and_consumer(
        claimed_compile_key: &str,
        claimed_stable_c_metadata: &str,
    ) -> (Vec<SelectedCapturedArtifact>, BuildTaskPayload) {
        let leaf_output = PathBuf::from(
            "/tmp/workspace/target/aarch64-apple-darwin/debug/deps/libitoa-raw.rmeta",
        );
        let leaf = leaf_selection(&leaf_output);
        let consumer =
            consumer_selection(&leaf_output, claimed_compile_key, claimed_stable_c_metadata);
        (vec![leaf, consumer], consumer_task())
    }

    /// The `itoa` leaf unit: one rmeta output and no dependencies.
    fn leaf_selection(leaf_output: &Path) -> SelectedCapturedArtifact {
        SelectedCapturedArtifact {
            package: indexed("itoa", "1.0.18"),
            artifact_kind: ArtifactKind::Rlib,
            captured: raw_lib_capture("itoa", "leaf-raw", Vec::new(), leaf_output.to_owned()),
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        }
    }

    /// The `serde_json` unit whose dependency sidecar claims `claimed_*`
    /// as the identity of the `itoa` leaf.
    fn consumer_selection(
        leaf_output: &Path,
        claimed_compile_key: &str,
        claimed_stable_c_metadata: &str,
    ) -> SelectedCapturedArtifact {
        let package = indexed("serde_json", "1.0.149");
        let mut captured = raw_lib_capture(
            "serde_json",
            "consumer-raw",
            vec![CapturedDependencyIdentity {
                crate_name: "itoa".to_owned(),
                path: leaf_output.to_owned(),
                compile_key: claimed_compile_key.to_owned(),
                stable_c_metadata: claimed_stable_c_metadata.to_owned(),
            }],
            PathBuf::from(
                "/tmp/workspace/target/aarch64-apple-darwin/debug/deps/libserde_json-raw.rmeta",
            ),
        );
        captured.features = ["default".to_owned(), "std".to_owned()]
            .into_iter()
            .collect();
        SelectedCapturedArtifact {
            package,
            artifact_kind: ArtifactKind::Rlib,
            captured,
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        }
    }

    /// A metadata-phase capture of one lib unit in the shared dev-profile
    /// `out_dir`, with a single rmeta output at `output_path`.
    fn raw_lib_capture(
        crate_name: &str,
        c_metadata: &str,
        dependencies: Vec<CapturedDependencyIdentity>,
        output_path: PathBuf,
    ) -> CapturedRustcArtifact {
        CapturedRustcArtifact {
            crate_name: crate_name.to_owned(),
            crate_version: None,
            crate_types: vec!["lib".to_owned()],
            emit: vec!["dep-info".to_owned(), "metadata".to_owned()],
            features: BTreeSet::new(),
            target: Some("aarch64-apple-darwin".to_owned()),
            compile_key: String::new(),
            c_metadata: c_metadata.to_owned(),
            extra_filename: format!("-{c_metadata}"),
            dependencies,
            profile: debug_profile(),
            out_dir: PathBuf::from("/tmp/workspace/target/aarch64-apple-darwin/debug/deps"),
            target_dir: PathBuf::from("/tmp/workspace/target"),
            build_script_out_dir: None,
            outputs: vec![CapturedRustcOutput {
                kind: CapturedRustcOutputKind::Rmeta,
                path: output_path,
                snapshot_path: None,
                sha256: "00".repeat(32),
            }],
            consumer: Some(stow_types::upload_plan::ConsumerInputs::stock()),
            restorable: true,
            consumed: false,
            invocation: Some(stow_types::public_cache::UnitInvocation::Target),
            compile_millis: 0,
            package: None,
            nonrelocatable_program: false,
            native: None,
            native_archives: std::collections::BTreeMap::new(),
            env_deps: Vec::new(),
            cargo_bin_name: None,
        }
    }

    /// The `serde_json` task matching `consumer_selection`.
    fn consumer_task() -> BuildTaskPayload {
        BuildTaskPayload {
            task_id: "task".to_owned(),
            attempt: 1,
            crate_name: stow_types::identity::CrateName::parse("serde_json").unwrap(),
            version: stow_types::identity::CrateVersion::new(
                semver::Version::parse("1.0.149").unwrap(),
            ),
            features_json: stow_types::identity::FeaturesJson::canonicalize(vec![
                "default".to_owned(),
                "std".to_owned(),
            ])
            .unwrap(),
            target: stow_types::identity::TargetTriple::parse("aarch64-apple-darwin").unwrap(),
            rustc_version: stow_types::identity::WireRustcVersion::parse("1.91.1").unwrap(),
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

    /// The label lookup's view of the phase graphs these tests run: one
    /// phase target dir holding `(package, version, host-side, resolved
    /// features)` lib units — the unit-graph answer the row label reads.
    fn phase_units(
        dir: &str,
        units: &[(&str, &str, bool, &[&str])],
    ) -> BTreeMap<PathBuf, super::PhaseFeatureSets> {
        let lib_features = units
            .iter()
            .map(|(name, version, host_side, features)| {
                (
                    ((*name).to_owned(), (*version).to_owned(), *host_side),
                    features
                        .iter()
                        .map(|feature| (*feature).to_owned())
                        .collect(),
                )
            })
            .collect();
        BTreeMap::from([(
            PathBuf::from(dir),
            super::PhaseFeatureSets {
                label: "check task-spelled".to_owned(),
                lib_features,
            },
        )])
    }

    fn resolve_consumer(
        selected: &[SelectedCapturedArtifact],
    ) -> stow_types::error::Result<ResolvedArtifact> {
        let task = consumer_task();
        let output_owners = output_owner_index(selected, &[]).expect("build output owner index");
        let phase_units = phase_units(
            "/tmp/workspace/target",
            &[
                ("itoa", "1.0.18", false, &[]),
                ("serde_json", "1.0.149", false, &["default", "std"]),
            ],
        );
        let mut resolved = BTreeMap::<usize, ResolvedArtifact>::new();
        let mut visiting = BTreeSet::<usize>::new();
        let mut cx = super::ResolveCx {
            task: &task,
            selected,
            consumed: &[],
            output_owners: &output_owners,
            phase_units: &phase_units,
            resolved: &mut resolved,
            visiting: &mut visiting,
        };
        resolve_artifact(&mut cx, 1)
    }

    #[test]
    fn a_forged_dependency_identity_sidecar_fails_resolution() {
        // The claimed identity came from an `output-identities/*.json` file
        // any sandboxed process could write; it must collide with the
        // dependency's own record, not silently re-key the dependent.
        let (selected, _task) =
            leaf_and_consumer("wrong-captured-compile-key", "wrong-captured-stable");
        let error = resolve_consumer(&selected).expect_err("a forged sidecar identity must fail");
        assert!(
            error
                .to_string()
                .contains("does not match the resolved artifact's identity"),
            "{error}"
        );
    }

    #[test]
    fn a_matching_dependency_identity_resolves() {
        // The leaf's own record carries compile_key "" and c_metadata
        // "leaf-raw"; a sidecar claiming exactly that is honest.
        let (selected, _task) = leaf_and_consumer("", "leaf-raw");
        let consumer = resolve_consumer(&selected).expect("resolve consumer");
        assert_eq!(consumer.dependencies.len(), 1);
        assert_eq!(consumer.dependencies[0].stable_c_metadata, "leaf-raw");
    }

    #[test]
    fn local_proc_macro_dependency_requires_the_host_unit_of_its_phase() {
        let (mut selected, task) = leaf_and_consumer("", "leaf-raw");
        assert!(!task.host_side);
        selected[0].package = indexed("sqlparser_derive", "0.7.0");
        selected[0].artifact_kind = ArtifactKind::ProcMacro;
        selected[0].captured.crate_name = "sqlparser_derive".to_owned();
        selected[0].captured.crate_types = vec!["proc-macro".to_owned()];
        selected[1].captured.dependencies[0].crate_name = "sqlparser_derive".to_owned();
        let owners = output_owner_index(&selected, &[]).unwrap();
        let resolve = |host: bool| {
            let mut units = vec![
                ("serde_json", "1.0.149", false, &["std"][..]),
                ("sqlparser_derive", "0.7.0", false, &["target_only"][..]),
            ];
            if host {
                units.push(("sqlparser_derive", "0.7.0", true, &[]));
            }
            let mut cx = super::ResolveCx {
                task: &task,
                selected: &selected,
                consumed: &[],
                output_owners: &owners,
                phase_units: &phase_units("/tmp/workspace/target", &units),
                resolved: &mut BTreeMap::new(),
                visiting: &mut BTreeSet::new(),
            };
            let parent = resolve_artifact(&mut cx, 1)?;
            assert_eq!(parent.features_json, r#"["std"]"#);
            assert_eq!(cx.resolved[&0].features_json, "[]");
            Ok::<_, stow_types::error::Error>(())
        };
        resolve(true).unwrap();
        assert!(
            resolve(false)
                .unwrap_err()
                .to_string()
                .contains("no host-side lib unit for sqlparser_derive")
        );
    }

    /// stow#611: the row's `features_json` is the feature set of the
    /// artifact's unit in the build's own cargo unit graph — the set
    /// cargo's resolver, stow-resolver and a consumer's unit graph all
    /// compute. For tokio on a non-Windows target the unit graph holds
    /// `{fs, net}` while `windows-sys` — the implicit feature of an
    /// optional dep only `cfg(windows)` compiles — stays out, because
    /// the graph is per target (stow#579).
    #[test]
    fn the_resolved_artifact_is_labelled_with_its_units_feature_set() {
        let task = consumer_task();
        let mut capture = captured("tokio", "1797fe20bc19a8bf", "/tmp/workspace/target/deps");
        capture.features = ["fs".to_owned(), "net".to_owned()].into_iter().collect();
        let selected = [SelectedCapturedArtifact {
            package: indexed("tokio", "1.53.2"),
            artifact_kind: ArtifactKind::Rlib,
            captured: capture,
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        }];
        let phase_units = phase_units(
            "/tmp/workspace/target",
            &[("tokio", "1.53.2", false, &["fs", "net"])],
        );
        let output_owners = output_owner_index(&selected, &[]).expect("owners");
        let mut resolved = BTreeMap::new();
        let mut visiting = BTreeSet::new();
        let mut cx = super::ResolveCx {
            task: &task,
            selected: &selected,
            consumed: &[],
            output_owners: &output_owners,
            phase_units: &phase_units,
            resolved: &mut resolved,
            visiting: &mut visiting,
        };
        let artifact = resolve_artifact(&mut cx, 0).expect("resolve");
        assert_eq!(artifact.features_json, "[\"fs\",\"net\"]");
    }

    /// stow#611: a build script's `cargo:rustc-cfg=feature="…"` output
    /// reaches the invocation's `--cfg` set exactly like a resolved
    /// feature — `target-lexicon 0.13.5` compiles with
    /// `--cfg feature="rust_1_40"` — but the label is the unit's resolved
    /// set alone, `["default","std"]`, the only identity a consumer's
    /// unit graph computes.
    #[test]
    fn a_build_script_cfg_feature_never_reaches_the_label() {
        let task = consumer_task();
        let mut capture = captured(
            "target-lexicon",
            "1797fe20bc19a8bf",
            "/tmp/workspace/target/deps",
        );
        capture.features = [
            "default".to_owned(),
            "rust_1_40".to_owned(),
            "std".to_owned(),
        ]
        .into_iter()
        .collect();
        let selected = [SelectedCapturedArtifact {
            package: indexed("target-lexicon", "0.13.5"),
            artifact_kind: ArtifactKind::Rlib,
            captured: capture,
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        }];
        let phase_units = phase_units(
            "/tmp/workspace/target",
            &[("target-lexicon", "0.13.5", false, &["default", "std"])],
        );
        let output_owners = output_owner_index(&selected, &[]).expect("owners");
        let mut resolved = BTreeMap::new();
        let mut visiting = BTreeSet::new();
        let mut cx = super::ResolveCx {
            task: &task,
            selected: &selected,
            consumed: &[],
            output_owners: &output_owners,
            phase_units: &phase_units,
            resolved: &mut resolved,
            visiting: &mut visiting,
        };
        let artifact = resolve_artifact(&mut cx, 0).expect("resolve");
        assert_eq!(artifact.features_json, "[\"default\",\"std\"]");
    }

    /// A selected artifact whose package has no lib unit on the task's
    /// side in its phase's graph cannot be labelled honestly — the
    /// capture claims a unit cargo never resolved, so the scan fails
    /// rather than fall back to the invocation's `--cfg` scan.
    #[test]
    fn an_artifact_with_no_matching_unit_is_an_error() {
        let task = consumer_task();
        let selected = [SelectedCapturedArtifact {
            package: indexed("unresolved", "4.2.0"),
            artifact_kind: ArtifactKind::Rlib,
            captured: captured(
                "unresolved",
                "1797fe20bc19a8bf",
                "/tmp/workspace/target/deps",
            ),
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        }];
        let phase_units = phase_units(
            "/tmp/workspace/target",
            &[("serde_json", "1.0.149", false, &["default", "std"])],
        );
        let output_owners = output_owner_index(&selected, &[]).expect("owners");
        let mut resolved = BTreeMap::new();
        let mut visiting = BTreeSet::new();
        let mut cx = super::ResolveCx {
            task: &task,
            selected: &selected,
            consumed: &[],
            output_owners: &output_owners,
            phase_units: &phase_units,
            resolved: &mut resolved,
            visiting: &mut visiting,
        };
        let error = resolve_artifact(&mut cx, 0).expect_err("no unit, no label");
        let message = error.to_string();
        assert!(message.contains("unresolved 4.2.0"), "{message}");
        assert!(message.contains("target-side"), "{message}");
        assert!(message.contains("check task-spelled"), "{message}");
    }

    fn captured(crate_name: &str, c_metadata: &str, out_dir: &str) -> CapturedRustcArtifact {
        captured_with_target(
            crate_name,
            c_metadata,
            out_dir,
            Some("aarch64-apple-darwin"),
        )
    }

    /// The dev `Profile` every capture in this module is recorded under.
    fn debug_profile() -> Profile {
        Profile {
            opt_level: "0".to_owned(),
            debuginfo: 1,
            debug_assertions: true,
            overflow_checks: true,
            panic: PanicStrategy::Unwind,
            strip: stow_types::platform::StripLevel::None,
        }
    }

    fn captured_with_target(
        crate_name: &str,
        c_metadata: &str,
        out_dir: &str,
        target: Option<&str>,
    ) -> CapturedRustcArtifact {
        CapturedRustcArtifact {
            crate_name: crate_name.to_owned(),
            crate_version: None,
            crate_types: vec!["rlib".to_owned()],
            emit: vec!["dep-info".to_owned(), "link".to_owned()],
            features: BTreeSet::new(),
            target: target.map(ToOwned::to_owned),
            compile_key: String::new(),
            c_metadata: c_metadata.to_owned(),
            extra_filename: format!("-{c_metadata}"),
            dependencies: Vec::new(),
            profile: debug_profile(),
            out_dir: PathBuf::from(out_dir),
            target_dir: PathBuf::from("/tmp/workspace/target"),
            build_script_out_dir: None,
            outputs: vec![CapturedRustcOutput {
                kind: CapturedRustcOutputKind::Rmeta,
                path: PathBuf::from(out_dir).join(format!("lib{crate_name}-{c_metadata}.rmeta")),
                snapshot_path: None,
                sha256: "00".repeat(32),
            }],
            consumer: Some(stow_types::upload_plan::ConsumerInputs::stock()),
            restorable: true,
            consumed: false,
            invocation: Some(stow_types::public_cache::UnitInvocation::Target),
            compile_millis: 0,
            package: None,
            nonrelocatable_program: false,
            native: None,
            native_archives: std::collections::BTreeMap::new(),
            env_deps: Vec::new(),
            cargo_bin_name: None,
        }
    }

    fn selected_with_output(
        path: PathBuf,
        snapshot_path: Option<PathBuf>,
        sha256: String,
    ) -> SelectedCapturedArtifact {
        SelectedCapturedArtifact {
            package: IndexedPackage {
                name: "itoa".to_owned(),
                version: semver::Version::parse("1.0.18").expect("version"),
                lib_target_name: "itoa".to_owned(),
                crate_types: vec![RustCrateType::Lib],
                registry: true,
            },
            artifact_kind: ArtifactKind::Rlib,
            captured: CapturedRustcArtifact {
                crate_name: "itoa".to_owned(),
                crate_version: Some("1.0.18".to_owned()),
                crate_types: vec!["lib".to_owned()],
                emit: vec!["dep-info".to_owned(), "link".to_owned()],
                features: BTreeSet::new(),
                target: Some("aarch64-apple-darwin".to_owned()),
                compile_key: "deadbeef".to_owned(),
                c_metadata: "47d1962f861b84d6".to_owned(),
                extra_filename: "-47d1962f861b84d6".to_owned(),
                dependencies: Vec::new(),
                profile: debug_profile(),
                out_dir: path
                    .parent()
                    .map_or_else(|| path.clone(), Path::to_path_buf),
                target_dir: PathBuf::from("/tmp/workspace/target"),
                build_script_out_dir: None,
                outputs: vec![CapturedRustcOutput {
                    kind: CapturedRustcOutputKind::Rlib,
                    path,
                    snapshot_path,
                    sha256,
                }],
                consumer: Some(stow_types::upload_plan::ConsumerInputs::stock()),
                restorable: true,
                consumed: false,
                invocation: Some(stow_types::public_cache::UnitInvocation::Target),
                compile_millis: 0,
                package: None,
                nonrelocatable_program: false,
                native: None,
                native_archives: std::collections::BTreeMap::new(),
                env_deps: Vec::new(),
                cargo_bin_name: None,
            },
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        }
    }

    #[tokio::test]
    async fn scan_verification_refuses_untracked_output_directory_bytes() {
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("build/script/out");
        std::fs::create_dir_all(&out).unwrap();
        let output = root.path().join("libdemo.rlib");
        let text = out.to_str().unwrap();
        for bytes in [
            text.as_bytes().to_vec(),
            text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        ] {
            std::fs::write(&output, &bytes).unwrap();
            let mut selected = selected_with_output(
                output.clone(),
                None,
                hex::encode(sha2::Sha256::digest(&bytes)),
            );
            selected.captured.build_script_out_dir = Some(out.clone());
            assert_eq!(
                selected.captured.env_deps,
                [] as [stow_types::rustc::EnvDep; 0]
            );
            let err = super::verify_output_digests(std::iter::once(&selected.captured))
                .await
                .unwrap_err();
            assert!(err.to_string().contains("OUT_DIR"));
        }
    }

    #[test]
    fn scan_verification_fails_on_a_digest_mismatch() {
        smol::block_on(async {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let output_path = tempdir.path().join("libitoa-47d1962f861b84d6.rlib");
            std::fs::write(&output_path, b"original bytes").expect("write output");
            let recorded = hex::encode(sha2::Sha256::digest(b"original bytes"));

            // Bytes rewritten after rustc exited — the recorded digest no
            // longer matches what is on disk.
            std::fs::write(&output_path, b"rewritten bytes").expect("rewrite output");

            let selected = [selected_with_output(
                output_path.clone(),
                None,
                recorded.clone(),
            )];
            let error = super::verify_output_digests(selected.iter().map(|s| &s.captured))
                .await
                .expect_err("modified output must fail verification");
            let message = error.to_string();
            assert!(
                message.contains(&recorded),
                "error names the recorded digest: {message}"
            );
            assert!(
                message.contains(&output_path.display().to_string()),
                "error names the file: {message}"
            );
        });
    }

    /// stow#1063: a symlink at the output's name verifies nothing, even when
    /// its target carries the recorded bytes.
    #[cfg(unix)]
    #[test]
    fn scan_verification_refuses_a_symlinked_output() {
        smol::block_on(async {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let target = tempdir.path().join("target.rlib");
            std::fs::write(&target, b"rustc-exit bytes").expect("write target");
            let output_path = tempdir.path().join("libitoa-47d1962f861b84d6.rlib");
            std::os::unix::fs::symlink(&target, &output_path).expect("plant symlink");
            let recorded = hex::encode(sha2::Sha256::digest(b"rustc-exit bytes"));

            let selected = [selected_with_output(output_path, None, recorded)];
            let error = super::verify_output_digests(selected.iter().map(|s| &s.captured))
                .await
                .expect_err("a symlinked output must be refused");
            assert!(
                error.to_string().contains("without following symlinks"),
                "{error}"
            );
        });
    }

    #[test]
    fn scan_verification_prefers_the_frozen_snapshot_bytes() {
        smol::block_on(async {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let output_path = tempdir.path().join("libitoa-47d1962f861b84d6.rlib");
            let snapshot_path = tempdir.path().join("snapshot.rlib");
            std::fs::write(&snapshot_path, b"rustc-exit bytes").expect("write snapshot");
            // The live output was clobbered after rustc exited; the snapshot
            // still holds the recorded bytes, so verification reads it.
            std::fs::write(&output_path, b"clobbered bytes").expect("write output");
            let recorded = hex::encode(sha2::Sha256::digest(b"rustc-exit bytes"));

            let selected = [selected_with_output(
                output_path,
                Some(snapshot_path),
                recorded,
            )];
            super::verify_output_digests(selected.iter().map(|s| &s.captured))
                .await
                .expect("snapshot bytes match the recorded digest");
        });
    }

    /// An [`OutputPair`] over real files: each side's recorded sha256 is
    /// the digest of its bytes, as the wrapper recorded it.
    fn rlib_pair(
        crate_name: &str,
        left: &Path,
        left_bytes: &[u8],
        right: &Path,
        right_bytes: &[u8],
    ) -> OutputPair {
        OutputPair {
            check: super::PairCheck::Archive,
            crate_name: crate_name.to_owned(),
            left_path: left.to_path_buf(),
            left_sha256: hex::encode(sha2::Sha256::digest(left_bytes)),
            right_path: right.to_path_buf(),
            right_sha256: hex::encode(sha2::Sha256::digest(right_bytes)),
        }
    }

    #[test]
    fn rlib_pairs_differing_only_in_native_members_fail() {
        smol::block_on(async {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let left = tempdir.path().join("libpsm-check.rlib");
            let right = tempdir.path().join("libpsm-build.rlib");
            let left_bytes = crate::object_arch::gnu_archive(&[
                ("lib.rmeta", b"metadata"),
                ("psm-cc065d16221ef4be.psm.0.rcgu.o", b"codegen object"),
                ("/tmp/one/out/psm.o", b"native object one"),
            ]);
            let right_bytes = crate::object_arch::gnu_archive(&[
                ("lib.rmeta", b"metadata"),
                ("psm-cc065d16221ef4be.psm.0.rcgu.o", b"codegen object"),
                ("/tmp/one/out/psm.o", b"native object two"),
            ]);
            std::fs::write(&left, &left_bytes).expect("write left rlib");
            std::fs::write(&right, &right_bytes).expect("write right rlib");

            super::verify_output_pairs_agree(&[rlib_pair(
                "psm",
                &left,
                &left_bytes,
                &right,
                &right_bytes,
            )])
            .await
            .expect_err("a changed native member is a different output");
        });
    }

    /// A pair whose `.rcgu.o` member differs is not one unit: the error
    /// names the crate and the rustc member that disagreed.
    #[test]
    fn rlib_pairs_with_different_rustc_members_fail() {
        smol::block_on(async {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let left = tempdir.path().join("libpsm-check.rlib");
            let right = tempdir.path().join("libpsm-build.rlib");
            let left_bytes = crate::object_arch::gnu_archive(&[
                ("lib.rmeta", b"metadata"),
                ("psm-cc065d16221ef4be.psm.0.rcgu.o", b"codegen left"),
            ]);
            let right_bytes = crate::object_arch::gnu_archive(&[
                ("lib.rmeta", b"metadata"),
                ("psm-cc065d16221ef4be.psm.0.rcgu.o", b"codegen right"),
            ]);
            std::fs::write(&left, &left_bytes).expect("write left rlib");
            std::fs::write(&right, &right_bytes).expect("write right rlib");

            let error = super::verify_output_pairs_agree(&[rlib_pair(
                "psm",
                &left,
                &left_bytes,
                &right,
                &right_bytes,
            )])
            .await
            .expect_err("a differing codegen member is a different unit");
            let message = error.to_string();
            assert!(message.contains("psm"), "names the crate: {message}");
            assert!(
                message.contains("psm-cc065d16221ef4be.psm.0.rcgu.o"),
                "names the member: {message}"
            );
        });
    }

    /// A pair member whose bytes no longer match its recorded digest
    /// fails the way `verify_output_digests` does — something rewrote
    /// the file after rustc exited.
    #[test]
    fn an_rlib_pair_member_changed_after_capture_fails() {
        smol::block_on(async {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let left = tempdir.path().join("libpsm-check.rlib");
            let right = tempdir.path().join("libpsm-build.rlib");
            let left_bytes = crate::object_arch::gnu_archive(&[("lib.rmeta", b"metadata")]);
            let right_bytes = crate::object_arch::gnu_archive(&[("lib.rmeta", b"metadata")]);
            std::fs::write(&left, &left_bytes).expect("write left rlib");
            std::fs::write(&right, b"rewritten after capture").expect("write right rlib");

            let error = super::verify_output_pairs_agree(&[rlib_pair(
                "psm",
                &left,
                &left_bytes,
                &right,
                &right_bytes,
            )])
            .await
            .expect_err("a file past its recorded digest must fail");
            assert!(
                error.to_string().contains("changed after rustc exited"),
                "{error}"
            );
        });
    }

    /// stow#736: a `KeysAsNative` contract is wrong when the task's own
    /// unit's `--extern` set holds a proc-macro — the flag the
    /// resolution handed down and the compiled graph disagree, and
    /// publishing the native-only shapes would leave `--target`
    /// consumers missing. The scan fails naming the dep before a byte
    /// is planned.
    #[test]
    fn an_unflagged_task_with_a_proc_macro_extern_is_rejected() {
        use stow_types::identity::{
            CrateName, CrateVersion, FeaturesJson, TargetTriple, WireRustcVersion,
        };
        let task = BuildTaskPayload {
            task_id: "task".to_owned(),
            attempt: 1,
            crate_name: CrateName::parse("demo").expect("name"),
            version: CrateVersion::new(semver::Version::new(1, 0, 0)),
            features_json: FeaturesJson::default(),
            target: TargetTriple::parse("x86_64-unknown-linux-gnu").expect("target"),
            rustc_version: WireRustcVersion::parse("1.91.1").expect("rustc"),
            preserve_lockfile: false,
            host_side: false,
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
            dependency_subgraph: stow_types::api::TaskSubgraph {
                root_deps: Vec::new(),
                nodes: Vec::new(),
            },
            profile: stow_types::node_profile::NodeProfile::Dev,
        };
        // The proc-macro dep was served, not compiled: a consumed record
        // whose dylib output is the path the own unit's `--extern` names.
        let extern_path =
            PathBuf::from("/tmp/store/x86_64-unknown-linux-gnu/key/libderive-aa.dylib");
        let mut served = captured("derive", "aabbccddeeff0011", "/tmp/served/deps");
        served.crate_types = vec!["proc-macro".to_owned()];
        served.outputs = vec![CapturedRustcOutput {
            kind: CapturedRustcOutputKind::DynamicLibrary,
            path: extern_path.clone(),
            snapshot_path: None,
            sha256: "ab".repeat(32),
        }];
        let consumed = vec![ConsumedCapture {
            artifact: super::ConsumedArtifact {
                bundle_digest: stow_types::registry::sha256_digest(b"test"),
                kind: ArtifactKind::ProcMacro,
                crate_name: "derive".to_owned(),
                crate_version: "1.0.0".to_owned(),
                compile_key: "f".repeat(64),
                c_metadata: "aabbccddeeff0011".to_owned(),
                target: "x86_64-unknown-linux-gnu".to_owned(),
                rustc_version: "1.91.1".to_owned(),
                emit: vec!["link".to_owned()],
                invocations: [stow_types::public_cache::UnitInvocation::Native].into(),
            },
            records: vec![served],
        }];
        let mut own = captured(
            "demo",
            "1122334455667788",
            "/tmp/workspace/target/debug/deps",
        );
        own.dependencies = vec![CapturedDependencyIdentity {
            crate_name: "derive".to_owned(),
            path: extern_path,
            compile_key: "f".repeat(64),
            stable_c_metadata: "aabbccddeeff0011".to_owned(),
        }];
        let selected = vec![SelectedCapturedArtifact {
            package: indexed("demo", "1.0.0"),
            artifact_kind: ArtifactKind::Rlib,
            captured: own,
            dependency_aliases: Vec::new(),
            shared_invocations: false,
        }];
        let owners = output_owner_index(&selected, &consumed).expect("owners");

        let error = reject_unflagged_proc_macro_extern(&task, &selected, &consumed, &owners)
            .expect_err("a proc-macro extern under KeysAsNative must fail");
        let message = error.to_string();
        assert!(
            message.contains("derive"),
            "names the proc-macro: {message}"
        );
        assert!(message.contains("736"), "names the issue: {message}");

        // The same capture under the flag the resolver should have
        // minted — or off the host triple — is legitimate.
        let mut flagged = task.clone();
        flagged.explicit_spelling = stow_types::public_cache::ExplicitSpelling::KeysApart;
        reject_unflagged_proc_macro_extern(&flagged, &selected, &consumed, &owners)
            .expect("a flagged task publishes both spellings");
        let mut cross = task;
        cross.target = TargetTriple::parse("aarch64-linux-android").expect("target");
        reject_unflagged_proc_macro_extern(&cross, &selected, &consumed, &owners)
            .expect("a cross target's one spelling is already explicit");
    }
}
