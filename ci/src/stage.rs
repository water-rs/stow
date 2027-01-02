//! The hand-off between the untrusted build job and the trusted publish job.
//!
//! `stow-build build` runs third-party code and must never see a publish
//! credential, so it leaves everything the publisher needs in one directory
//! that the workflow carries across the job boundary as an artifact:
//!
//! ```text
//! <dir>/task.json          the BuildTaskPayload the builder was given
//! <dir>/scan.json          scanned artifacts, for diagnostics only
//! <dir>/consumed.json      verified published artifacts the build claims it injected
//! <dir>/upload-plan.json   Vec<PlannedArtifact>, output paths relative to <dir>
//! <dir>/blobs/<sha256>     every planned output and native archive, content-addressed
//! ```
//!
//! Everything in it is attacker-influenced. The publisher re-derives each
//! blob's digest and compares the task against its own copy before it
//! believes any of it.

use std::path::{Component, Path, PathBuf};

use async_fs::{create_dir_all, read, read_to_string, write};
use sha2::{Digest, Sha256};
use stow_types::api::BuildTaskPayload;
use stow_types::error::Context;
use stow_types::upload_plan::{PlannedArtifact, PlannedArtifactOutput};

use crate::dep_scan::{ConsumedArtifact, OutputRepeat, RepeatedInput, ScanReport};
use crate::object_arch::{self, ExpectedArch};

const TASK_FILE: &str = "task.json";
const SCAN_FILE: &str = "scan.json";
const CONSUMED_FILE: &str = "consumed.json";
const PLAN_FILE: &str = "upload-plan.json";
const RUSTC_VERSION_FILE: &str = "rustc-version.txt";
const BLOBS_DIR: &str = "blobs";
const REPEAT_DIR: &str = "repeated-output";

// Unlike a compilation, a projection produces exactly one document. The
// publisher generates the expected document itself from its pristine graph.
const LOCAL_OUTPUTS: &str = "linked-outputs.json";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkedOutputs {
    pub task: BuildTaskPayload,
    pub compiler: String,
    pub crate_types: Vec<stow_types::artifact::RustCrateType>,
}

impl LinkedOutputs {
    pub fn new(
        task: &BuildTaskPayload,
        compiler: String,
        crate_types: Vec<stow_types::artifact::RustCrateType>,
    ) -> Self {
        Self {
            task: task.clone(),
            compiler,
            crate_types,
        }
    }

    pub async fn write(&self, dir: &Path) -> stow_types::error::Result<()> {
        write(dir.join(LOCAL_OUTPUTS), serde_json::to_vec(self)?).await?;
        Ok(())
    }

    pub async fn verify(
        self,
        dir: &Path,
    ) -> stow_types::error::Result<stow_types::eligibility::GeneratedConflict> {
        use stow_types::eligibility::{GeneratedConflict, Observation};
        use stow_types::public_cache::UnitInvocation;

        let root = dir.to_owned();
        let builder = smol::unblock(move || -> stow_types::error::Result<Self> {
            let mut files = std::fs::read_dir(&root)?;
            let Some(file) = files.next().transpose()? else {
                return Err(stow_types::stow_error!("missing linked output projection"));
            };
            if file.file_name() != LOCAL_OUTPUTS || files.next().transpose()?.is_some() {
                return Err(stow_types::stow_error!(
                    "mixed build and linked output evidence"
                ));
            }
            let handle = stow_types::native_capture::open_regular_nofollow(&file.path())?;
            Ok(serde_json::from_reader(std::io::BufReader::new(handle))?)
        })
        .await?;
        if builder != self {
            return Err(stow_types::stow_error!(
                "linked output evidence disagrees with publisher for {}",
                self.task.task_id
            ));
        }
        let native = UnitInvocation::for_task(
            self.task.target.as_str(),
            crate::task::runner_host_triple(&self.task)?,
        );
        let invocation = self.task.profile.effective().map_or(
            native,
            stow_types::node_profile::EffectiveProfile::invocation,
        );
        GeneratedConflict::from_observation(
            &self.task,
            &self.compiler,
            invocation,
            std::collections::BTreeSet::new(),
            None,
            Observation::LinkedOutputs {
                crate_types: self.crate_types,
            },
        )
    }
}

/// A build job's output, read back with every path made absolute and every
/// blob digest re-derived.
#[derive(Debug)]
pub struct BuildOutput {
    // Constructed only from bytes read by the publisher.
    output_conflict: Option<Box<OutputConflict>>,
    pub repeat: Option<RepeatedInput>,
    pub programs: crate::dep_scan::ProgramClaims,
    pub task: BuildTaskPayload,
    pub plan: Vec<PlannedArtifact>,
    /// The cache-consumption claims the build made — every one still has to
    /// match the signed index before it counts as covered.
    pub consumed: Vec<ConsumedArtifact>,
    /// Exact `rustc --version` line the untrusted build stage compiled with
    /// (stow#282); the publish stage checks it against its own toolchain.
    pub rustc_full_version: String,
}

#[derive(Debug)]
struct OutputConflict {
    peer: Option<String>,
    compile_key: String,
    output_sha256: String,
    path_sha256: String,
}

impl BuildOutput {
    /// Called after validating the plan and authenticating every consumed input.
    pub fn output_evidence(
        &self,
        task: &BuildTaskPayload,
        compiler: &str,
        inputs: &[stow_types::bundle::ArtifactBlobConfig],
    ) -> stow_types::error::Result<Option<stow_types::eligibility::GeneratedConflict>> {
        use stow_types::eligibility::{GeneratedConflict, Observation};
        let Some(found) = &self.output_conflict else {
            return Ok(None);
        };
        let owner = self
            .plan
            .iter()
            .find(|p| {
                p.compile_key == found.compile_key
                    && !crate::validate::mismatched_library(p, task)
                    && p.outputs
                        .iter()
                        .any(|o| o.bundle_file.sha256 == found.output_sha256)
            })
            .ok_or_else(|| {
                stow_types::stow_error!("output evidence does not belong to the dispatched library")
            })?;
        GeneratedConflict::from_observation(
            task,
            compiler,
            owner.unit_shape.invocation,
            crate::validate::bindings(inputs),
            Some(found.path_sha256.clone()),
            found.peer.as_ref().map_or_else(
                || Observation::Embedded {
                    output_sha256: found.output_sha256.clone(),
                    compile_key: found.compile_key.clone(),
                },
                |other| {
                    let mut file_sha256 = [found.output_sha256.clone(), other.clone()];
                    file_sha256.sort();
                    if owner.kind == stow_types::artifact::ArtifactKind::ProcMacro {
                        Observation::Divergent {
                            file_sha256,
                            compile_keys: std::array::from_fn(|_| found.compile_key.clone()),
                        }
                    } else {
                        Observation::Metadata {
                            file_sha256,
                            compile_key: found.compile_key.clone(),
                        }
                    }
                },
            ),
        )
        .map(Some)
    }
}

/// Verify the unique output selected by the planned unit itself. The
/// second observation supplies neither a path nor a choice of verifier.
async fn verified_output(
    dir: &Path,
    plan: &[PlannedArtifact],
    compiler: &str,
    peer: OutputRepeat,
) -> stow_types::error::Result<OutputConflict> {
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::bundle::{STOW_PROC_MACRO_MEDIA_TYPE, STOW_RMETA_MEDIA_TYPE};
    use stow_types::public_cache::{UnitKind, UnitSide, stable_c_metadata_for_compile_key};
    let mismatch = || stow_types::stow_error!("unproven repeated compiler output");
    let mut matches = plan
        .iter()
        .filter(|row| row.compile_key == peer.compile_key);
    let owner = matches.next().ok_or_else(mismatch)?;
    let program = owner.kind == ArtifactKind::ProcMacro;
    let media = if program {
        if owner.crate_types != [RustCrateType::ProcMacro]
            || owner.unit_shape.side != UnitSide::Host
            || owner.unit_shape.kind != UnitKind::Linked
            || !owner.emit.iter().any(|e| e == "link")
            || stable_c_metadata_for_compile_key(&owner.compile_key)? != owner.c_metadata.as_str()
            || owner.extra_filename.strip_prefix('-') != Some(owner.c_metadata.as_str())
        {
            return Err(mismatch());
        }
        STOW_PROC_MACRO_MEDIA_TYPE
    } else {
        if owner.kind == ArtifactKind::BuildScript
            || owner.crate_types.contains(&RustCrateType::ProcMacro)
            || !owner.emit.iter().any(|e| e == "metadata")
        {
            return Err(mismatch());
        }
        STOW_RMETA_MEDIA_TYPE
    };
    let mut outputs = owner
        .outputs
        .iter()
        .filter(|file| file.bundle_file.media_type == media);
    let file = &outputs.next().ok_or_else(mismatch)?.bundle_file;
    if matches.next().is_some()
        || outputs.next().is_some()
        || (program
            && !Path::new(&file.file_name)
                .file_stem()
                .is_some_and(|stem| stem.to_string_lossy().ends_with(&owner.extra_filename)))
        || owner.unit_shape.invocation != peer.invocation
        || peer.original != file.sha256
        || peer.original == peer.repeated
        || !stow_types::registry::is_sha256_digest(&format!("sha256:{}", peer.repeated))
    {
        return Err(mismatch());
    }
    let root = dir.to_owned();
    let version = compiler.as_bytes().to_vec();
    let name = file.file_name.clone();
    let target = owner.target.clone();
    smol::unblock(move || {
        use std::io::Read as _;
        let mut original: Option<object_arch::MacroImage> = None;
        for (folder, digest) in [(BLOBS_DIR, &peer.original), (REPEAT_DIR, &peer.repeated)] {
            let mut bytes = Vec::new();
            let blob = stow_types::artifact::OutDirFile {
                relative_path: digest.clone(),
                sha256: digest.clone(),
            };
            stow_types::native_capture::open_generated(&root.join(folder), &blob)?
                .read_to_end(&mut bytes)?;
            if program {
                let image = object_arch::macro_image(&bytes, &name, target.as_str(), &version)?;
                if let Some(first) = &original {
                    if first.registrar != image.registrar || first.contents == image.contents {
                        return Err(mismatch());
                    }
                } else {
                    original = Some(image);
                }
            } else if !object_arch::metadata_for(&bytes, &version) {
                return Err(mismatch());
            }
        }
        Ok(OutputConflict {
            compile_key: peer.compile_key,
            output_sha256: peer.original,
            path_sha256: hex::encode(Sha256::digest(name.as_bytes())),
            peer: Some(peer.repeated),
        })
    })
    .await
}

/// A path captured by the compiler wrapper, before the build job transfers
/// the bytes. Only the digest and input identity may cross the trust boundary.
pub enum WitnessSource {
    Generated(PathBuf, stow_types::artifact::OutDirFile),
    Archive(PathBuf, String),
}

impl WitnessSource {
    pub(crate) fn locate(
        file: crate::validate::Witness<'_>,
        out: Option<&Path>,
        archives: &std::collections::BTreeMap<String, PathBuf>,
    ) -> Option<Self> {
        use crate::validate::Witness;
        Some(match file {
            Witness::Generated(file) => Self::Generated(out?.to_owned(), file.clone()),
            Witness::Archive(lib) => {
                Self::Archive(archives.get(&lib.name)?.clone(), lib.bytes_sha256.clone())
            }
        })
    }

    pub(crate) async fn copy_to(self, dest: PathBuf) -> stow_types::error::Result<()> {
        smol::unblock(move || {
            let mut handle = match self {
                Self::Generated(root, file) => {
                    stow_types::native_capture::open_generated(&root, &file)?
                }
                Self::Archive(path, sha256) => {
                    stow_types::native_capture::open_verified_nofollow(&path, &sha256)?
                }
            };
            crate::handle_copy::copy_from_handle(&mut handle, &dest)?;
            Ok(())
        })
        .await
    }
}

/// Only transfer a contradictory pair. The publisher selects the same pair
/// from the plan itself and never accepts a path supplied as a verdict.
async fn stage_conflict(
    dir: &Path,
    scanned: &ScanReport,
    plan: &[PlannedArtifact],
) -> stow_types::error::Result<()> {
    let Some(conflict) = crate::validate::observed_conflict(plan, scanned.repeat.as_ref())? else {
        return Ok(());
    };
    let Some(files) = conflict.witness() else {
        return Ok(());
    };
    let destination = dir.join("evidence");
    create_dir_all(&destination).await?;
    let sources = conflict
        .captures
        .into_iter()
        .zip(files)
        .enumerate()
        .map(|(index, (capture, file))| {
            let (generated_dir, archives) = if let (1, Some(repeat)) = (index, &scanned.repeat) {
                (&repeat.generated_dir, &repeat.native_archives)
            } else {
                let row = scanned
                    .artifacts
                    .iter()
                    .find(|row| {
                        (&row.captured_compile_key, &row.native)
                            == (&capture.compile_key, &capture.native)
                    })
                    .ok_or_else(|| {
                        stow_types::stow_error!("missing capture for {}", capture.compile_key)
                    })?;
                (&row.generated_dir, &row.native_archives)
            };
            let source = WitnessSource::locate(file, generated_dir.as_deref(), archives)
                .ok_or_else(|| {
                    stow_types::stow_error!("missing input for {}", capture.compile_key)
                })?;
            Ok(source.copy_to(destination.join(file.digest())))
        })
        .collect::<stow_types::error::Result<Vec<_>>>()?;
    // One pair of files, both selected before either copy starts.
    futures_util::future::try_join_all(sources).await?;
    Ok(())
}

async fn verify_conflict(
    dir: &Path,
    plan: &[PlannedArtifact],
    repeat: Option<&RepeatedInput>,
) -> stow_types::error::Result<()> {
    let Some(files) = crate::validate::observed_conflict(plan, repeat)?.and_then(|c| c.witness())
    else {
        return Ok(());
    };
    let digests = files.map(|file| file.digest().to_owned());
    let evidence = dir.join("evidence");
    smol::unblock(move || {
        for sha256 in digests {
            let blob = stow_types::artifact::OutDirFile {
                relative_path: sha256.clone(),
                sha256,
            };
            stow_types::native_capture::open_generated(&evidence, &blob)?;
        }
        Ok(())
    })
    .await
}

/// Write the build job's output directory. Planned output paths are rewritten
/// to `blobs/<sha256>` relative to `dir`, so the plan is self-contained.
pub async fn write_build_output(
    dir: &Path,
    task: &BuildTaskPayload,
    scanned: &ScanReport,
    plan: &[PlannedArtifact],
    rustc_full_version: &str,
) -> stow_types::error::Result<()> {
    let blobs_dir = dir.join(BLOBS_DIR);
    create_dir_all(&blobs_dir)
        .await
        .wrap_err_with(|| format!("create build output blobs dir {}", blobs_dir.display()))?;

    stage_conflict(dir, scanned, plan).await?;
    if let Some(peer) = &scanned.output_repeat {
        let destination = dir.join(REPEAT_DIR);
        create_dir_all(&destination).await?;
        let source = peer.source.clone();
        let sha = peer.repeated.clone();
        smol::unblock(move || {
            let mut file = stow_types::native_capture::open_verified_nofollow(&source, &sha)?;
            crate::handle_copy::copy_from_handle(&mut file, &destination.join(&sha))
                .map_err(stow_types::error::Error::from)
        })
        .await?;
    }
    write(
        dir.join("repeated-input.json"),
        serde_json::to_vec(&(&scanned.repeat, &scanned.output_repeat))?,
    )
    .await?;
    let mut relocated = Vec::with_capacity(plan.len());
    for artifact in plan {
        let mut artifact = artifact.clone();
        for output in &mut artifact.outputs {
            let blob_name = blob_name(output)?;
            let destination = blobs_dir.join(&blob_name);
            // Blobs are named by digest, so one already written holds these
            // exact bytes.
            if !destination.exists() {
                let source = output.path.clone();
                let blob = destination.clone();
                let expected_sha256 = output.bundle_file.sha256.clone();
                smol::unblock(move || {
                    let mut file = stow_types::native_capture::open_verified_nofollow(
                        &source,
                        &expected_sha256,
                    )?;
                    crate::handle_copy::copy_from_handle(&mut file, &blob)
                        .map_err(stow_types::error::Error::from)
                })
                .await
                .wrap_err_with(|| {
                    format!(
                        "copy planned output {} to {}",
                        output.path.display(),
                        destination.display()
                    )
                })?;
            }
            // Written with a forward slash so the plan reads the same on every
            // platform; `Path` equality on the read side compares components,
            // not separators.
            output.path = PathBuf::from(format!("{BLOBS_DIR}/{blob_name}"));
        }
        relocated.push(artifact);
    }

    write(
        dir.join("programs.json"),
        serde_json::to_vec(&scanned.programs)?,
    )
    .await?;
    write(dir.join(TASK_FILE), serde_json::to_vec_pretty(task)?).await?;
    write(dir.join(SCAN_FILE), serde_json::to_vec_pretty(scanned)?).await?;
    write(
        dir.join(CONSUMED_FILE),
        serde_json::to_vec_pretty(&scanned.consumed)?,
    )
    .await?;
    write(dir.join(PLAN_FILE), serde_json::to_vec_pretty(&relocated)?).await?;
    write(dir.join(RUSTC_VERSION_FILE), rustc_full_version.as_bytes()).await?;
    tracing::info!(
        output_dir = %dir.display(),
        artifacts = relocated.len(),
        "wrote build output"
    );
    Ok(())
}

/// Resolve a plan path only after checking its content address.
async fn read_verified_blob(
    dir: &Path,
    reference: &str,
    output: &mut PlannedArtifactOutput,
) -> stow_types::error::Result<Vec<u8>> {
    let relative = output.path.as_path();
    let expected_name = blob_name(output)?;
    if relative != PathBuf::from(BLOBS_DIR).join(&expected_name) {
        return Err(stow_types::stow_error!(
            "planned output {} for {} is not the content-addressed blob path {}/{}",
            relative.display(),
            reference,
            BLOBS_DIR,
            expected_name
        ));
    }
    let absolute = dir.join(relative);
    let bytes = read(&absolute)
        .await
        .wrap_err_with(|| format!("read build output blob {}", absolute.display()))?;
    let actual = hex::encode(Sha256::digest(&bytes));
    if actual != output.bundle_file.sha256 {
        return Err(stow_types::stow_error!(
            "build output blob {} hashes to {actual}, but the plan records {} for {}",
            absolute.display(),
            output.bundle_file.sha256,
            output.bundle_file.file_name
        ));
    }
    output.path = absolute;
    Ok(bytes)
}

fn macro_files(
    artifact: &PlannedArtifact,
) -> stow_types::error::Result<Option<stow_types::rustc::macro_files::MacroFiles>> {
    stow_types::rustc::macro_files::MacroFiles::for_unit(
        &artifact.node_profile,
        artifact.unit_shape,
        artifact.shared_invocations,
        artifact.target.as_str(),
        &artifact.crate_types,
        artifact.outputs.iter().map(|o| &o.bundle_file),
    )
}

/// Authenticate the staged compiler before accepting any claims from this build.
pub async fn read_for_compiler(
    dir: &Path,
    compiler: &str,
) -> stow_types::error::Result<BuildOutput> {
    let output = read_build_output(dir).await?;
    if output.rustc_full_version != compiler {
        return Err(stow_types::stow_error!(
            "build output was compiled with `{}` but publish toolchain reports `{}`",
            output.rustc_full_version,
            compiler
        ));
    }
    Ok(output)
}

/// Read a build output directory back. Every planned output path must be a
/// single `blobs/<sha256>` component pair, the blob's bytes must hash to
/// both that name and the digest the plan records for it, and every object
/// member must match the artifact's target machine and Apple platform.
async fn read_build_output(dir: &Path) -> stow_types::error::Result<BuildOutput> {
    let task_json = read_to_string(dir.join(TASK_FILE))
        .await
        .wrap_err_with(|| format!("read {} from {}", TASK_FILE, dir.display()))?;
    let task: BuildTaskPayload =
        serde_json::from_str(&task_json).wrap_err_with(|| format!("parse {TASK_FILE}"))?;
    let plan_json = read_to_string(dir.join(PLAN_FILE))
        .await
        .wrap_err_with(|| format!("read {} from {}", PLAN_FILE, dir.display()))?;
    let mut plan: Vec<PlannedArtifact> =
        serde_json::from_str(&plan_json).wrap_err_with(|| format!("parse {PLAN_FILE}"))?;

    let mut output_conflict = None;
    for artifact in &mut plan {
        let expected_arch = if artifact.outputs.is_empty() {
            None
        } else {
            Some(ExpectedArch::of_triple(artifact.target.as_str())?)
        };
        let files = macro_files(artifact)?;
        let mut image = Vec::new();
        let mut companion = Vec::new();
        for output in &mut artifact.outputs {
            let bytes = read_verified_blob(dir, &artifact.oci_reference, output).await?;
            // Enforce the machine check on the trusted publish side as well as
            // the untrusted plan stage — the bytes are already in memory here.
            if let Some(expected) = expected_arch {
                object_arch::check(&bytes, &output.bundle_file.file_name, expected)
                    .wrap_err_with(|| format!("artifact {}", artifact.oci_reference))?;
            }
            // The client restores loose debug objects from the rlib.
            // Prove the archive has them while its verified bytes are here.
            if output.bundle_file.media_type == stow_types::bundle::STOW_RLIB_MEDIA_TYPE
                && artifact
                    .node_profile
                    .library_settings(
                        artifact.unit_shape.side == stow_types::public_cache::UnitSide::Host,
                        artifact.unit_shape.invocation,
                    )
                    .archived_debug_files(artifact.target.as_str(), &artifact.crate_types)
            {
                stow_types::rustc::debug_files::unpacked(
                    &output.bundle_file.file_name,
                    &bytes,
                    artifact.target.as_str(),
                )?;
            }
            if output_conflict.is_none()
                && artifact.kind != stow_types::artifact::ArtifactKind::BuildScript
                && let Some(path_sha256) =
                    crate::embedded::directory_digest(artifact.crate_name.as_str(), &bytes)
            {
                output_conflict = Some(Box::new(OutputConflict {
                    peer: None,
                    compile_key: artifact.compile_key.clone(),
                    output_sha256: output.bundle_file.sha256.clone(),
                    path_sha256,
                }));
            }
            if let Some(pair) = &files {
                if output.bundle_file == pair.image {
                    image = bytes;
                } else if output.bundle_file == pair.debug {
                    companion = bytes;
                }
            }
        }
        if let Some(pair) = files {
            pair.verify(artifact.target.as_str(), &image, &companion)?;
        }
    }

    let (repeat, output): (Option<RepeatedInput>, Option<OutputRepeat>) =
        serde_json::from_slice(&read(dir.join("repeated-input.json")).await?)?;
    verify_conflict(dir, &plan, repeat.as_ref()).await?;
    let consumed_json = read_to_string(dir.join(CONSUMED_FILE))
        .await
        .wrap_err_with(|| format!("read {CONSUMED_FILE} from {}", dir.display()))?;
    let consumed: Vec<ConsumedArtifact> =
        serde_json::from_str(&consumed_json).wrap_err_with(|| format!("parse {CONSUMED_FILE}"))?;
    let rustc_full_version = read_to_string(dir.join(RUSTC_VERSION_FILE))
        .await
        .wrap_err_with(|| format!("read {RUSTC_VERSION_FILE} from {}", dir.display()))?
        .trim()
        .to_owned();
    if rustc_full_version.is_empty() {
        return Err(stow_types::stow_error!(
            "{RUSTC_VERSION_FILE} in {} is empty",
            dir.display()
        ));
    }

    if let Some(peer) = output {
        output_conflict = Some(Box::new(
            verified_output(dir, &plan, &rustc_full_version, peer).await?,
        ));
    }
    Ok(BuildOutput {
        output_conflict,
        repeat,
        programs: serde_json::from_slice(&read(dir.join("programs.json")).await?)?,
        task,
        plan,
        consumed,
        rustc_full_version,
    })
}

fn blob_name(output: &PlannedArtifactOutput) -> stow_types::error::Result<String> {
    let digest = &output.bundle_file.sha256;
    let well_formed = digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !well_formed {
        return Err(stow_types::stow_error!(
            "planned output {} carries a malformed sha256 {digest:?}",
            output.bundle_file.file_name
        ));
    }
    let single_component = Path::new(digest)
        .components()
        .all(|component| matches!(component, Component::Normal(_)));
    if !single_component {
        return Err(stow_types::stow_error!(
            "planned output {} carries a sha256 that is not a plain path component",
            output.bundle_file.file_name
        ));
    }
    Ok(digest.clone())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use sha2::{Digest, Sha256};
    use stow_types::api::BuildTaskPayload;
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::bundle::{ArtifactBundleFile, STOW_RLIB_MEDIA_TYPE};
    use stow_types::identity::{
        CMetadata, CrateName, CrateVersion, DependencyCMetadataJson, FeaturesJson, TargetTriple,
        WireRustcVersion,
    };
    use stow_types::platform::{PanicStrategy, Profile};
    use stow_types::upload_plan::{PlannedArtifact, PlannedArtifactOutput};

    use super::{read_build_output, write_build_output};
    use crate::dep_scan::ScanReport;

    const EMPTY_SCAN: ScanReport = ScanReport {
        repeat: None,
        output_repeat: None,
        programs: crate::dep_scan::ProgramClaims {
            completed: Vec::new(),
            compiled: Vec::new(),
            local_scripts: Vec::new(),
        },
        restorable_captures: 0,
        artifacts: Vec::new(),
        consumed: Vec::new(),
    };

    fn task() -> BuildTaskPayload {
        BuildTaskPayload {
            task_id: "task".to_owned(),
            attempt: 1,
            crate_name: CrateName::parse("demo").unwrap(),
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

    fn planned(path: PathBuf, bytes: &[u8]) -> PlannedArtifact {
        PlannedArtifact {
            shared_invocations: false,
            dependency_task_ids: Vec::new(),
            compile_key: "0".repeat(64),
            crate_name: CrateName::parse("demo").unwrap(),
            crate_version: CrateVersion::new(semver::Version::new(1, 0, 0)),
            c_metadata: CMetadata::parse("0123456789abcdef").unwrap(),
            extra_filename: "-0123456789abcdef".to_owned(),
            features_json: FeaturesJson::default(),
            dependency_c_metadata_json: DependencyCMetadataJson::default(),
            dependency_compile_keys_json: "[]".to_owned(),
            unit_shape: stow_types::public_cache::UnitShape {
                side: stow_types::public_cache::UnitSide::Target,
                invocation: stow_types::public_cache::UnitInvocation::Native,
                kind: stow_types::public_cache::UnitKind::Linked,
            },
            target: TargetTriple::parse("x86_64-unknown-linux-gnu").unwrap(),
            rustc_version: WireRustcVersion::parse("1.91.1").unwrap(),
            profile: Profile {
                opt_level: "0".to_owned(),
                debuginfo: 0,
                debug_assertions: true,
                overflow_checks: true,
                panic: PanicStrategy::Unwind,
                strip: stow_types::platform::StripLevel::None,
            },
            emit: vec!["link".to_owned()],
            oci_reference: "ghcr.io/water-rs/stow-cache-v2-1.91.1:demo.test".to_owned(),
            kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Lib],
            artifact_size: bytes.len() as u64,
            compile_millis: 0,
            outputs: vec![PlannedArtifactOutput {
                path,
                bundle_file: ArtifactBundleFile {
                    file_name: "libdemo.rlib".to_owned(),
                    media_type: STOW_RLIB_MEDIA_TYPE.to_owned(),
                    sha256: hex::encode(Sha256::digest(bytes)),
                },
            }],
            native: None,
            env_deps: Vec::new(),
            node_profile: stow_types::node_profile::NodeProfile::Dev,
        }
    }

    const TEST_RUSTC_FULL: &str = "rustc 1.91.1 (04b871bb4 2026-01-01)";

    #[test]
    fn macro_companion_follows_the_dispatched_profile_and_spelling() {
        use stow_types::node_profile::NodeProfile;
        use stow_types::public_cache::{UnitInvocation, UnitKind, UnitSide};
        for (target, image) in [
            ("aarch64-apple-darwin", "libdemo-0123456789abcdef.dylib"),
            ("x86_64-pc-windows-msvc", "demo-0123456789abcdef.dll"),
        ] {
            let mut row = planned(image.into(), b"image");
            row.kind = ArtifactKind::ProcMacro;
            row.crate_types = vec![RustCrateType::ProcMacro];
            row.outputs[0].bundle_file.file_name = image.into();
            row.outputs[0].bundle_file.media_type =
                stow_types::bundle::STOW_PROC_MACRO_MEDIA_TYPE.into();
            row.unit_shape.side = UnitSide::Host;
            row.target = TargetTriple::parse(target).unwrap();
            assert!(super::macro_files(&row).unwrap().is_none());
            row.shared_invocations = true;
            assert!(super::macro_files(&row).is_err());
            row.shared_invocations = false;
            row.unit_shape.invocation = UnitInvocation::Target;
            assert!(super::macro_files(&row).is_err());
            let format = stow_types::rustc::ProcMacroDebug::for_host(target).unwrap();
            let mut companion = row.outputs[0].clone();
            companion.bundle_file.file_name =
                stow_types::rustc::macro_files::companion_name(format, image).unwrap();
            companion.bundle_file.media_type = format.media_type().into();
            row.outputs.push(companion);
            assert!(super::macro_files(&row).unwrap().is_some());
            row.unit_shape.invocation = UnitInvocation::Native;
            assert!(super::macro_files(&row).is_err());
            let mut settings = NodeProfile::Dev
                .library_settings(true, UnitInvocation::Native)
                .into_owned();
            settings.profile.debuginfo = 1;
            let mut unsupported = settings.clone();
            unsupported.split_debuginfo = Some(match format {
                stow_types::rustc::ProcMacroDebug::AppleObjects => {
                    stow_types::node_profile::SplitDebuginfo::Packed
                }
                stow_types::rustc::ProcMacroDebug::MsvcPdb => {
                    stow_types::node_profile::SplitDebuginfo::Unpacked
                }
            });
            row.node_profile =
                NodeProfile::from_units(false, true, UnitInvocation::Native, unsupported, None)
                    .unwrap();
            assert!(
                super::macro_files(&row)
                    .unwrap_err()
                    .to_string()
                    .contains("unsupported proc-macro debug outputs")
            );
            row.node_profile =
                NodeProfile::from_units(false, true, UnitInvocation::Native, settings, None)
                    .unwrap();
            assert!(super::macro_files(&row).unwrap().is_some());
            row.unit_shape.kind = UnitKind::Unlinked;
            assert!(super::macro_files(&row).is_err());
            row.outputs.clear();
            assert!(super::macro_files(&row).unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn default_apple_debug_libraries_must_supply_their_codegen_objects() {
        use stow_types::public_cache::{UnitInvocation, UnitSide};
        let target = TargetTriple::parse("aarch64-apple-darwin").unwrap();
        let mut task = task();
        task.target = target.clone();
        for (side, invocation, debug) in [
            (UnitSide::Target, UnitInvocation::Native, true),
            (UnitSide::Target, UnitInvocation::Target, true),
            (UnitSide::Host, UnitInvocation::Target, true),
            (UnitSide::Host, UnitInvocation::Native, false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("libdemo-0123456789abcdef.rlib");
            let bytes = crate::object_arch::gnu_archive(&[("lib.rmeta", b"metadata")]);
            std::fs::write(&file, &bytes).unwrap();
            let mut row = planned(file, &bytes);
            row.outputs[0].bundle_file.file_name = "libdemo-0123456789abcdef.rlib".into();
            row.target = target.clone();
            row.unit_shape.side = side;
            row.unit_shape.invocation = invocation;
            row.profile.debuginfo = if debug { 2 } else { 1 };
            let out = dir.path().join("out");
            write_build_output(&out, &task, &EMPTY_SCAN, &[row], TEST_RUSTC_FULL)
                .await
                .unwrap();
            let result = read_build_output(&out).await;
            if debug {
                let err = result.expect_err("unpacked library requires object members");
                assert!(err.to_string().contains("no codegen units"), "{err}");
            } else {
                result.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn generated_evidence_requires_both_files_and_the_dispatched_graph() {
        use stow_types::artifact::{NativeArtifacts, OutDirFile};
        use stow_types::identity::DependencyIdentity;
        use stow_types::records::BuildRecords;
        let mut task = task();
        task.task_id = task
            .task_node_identity()
            .task_id(&DependencyIdentity::leaf().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let evidence = dir.path().join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        let mut plan = crate::validate::tests::own_libraries(&task);
        for (row, bytes) in plan.iter_mut().zip([b"first".as_slice(), b"second"]) {
            let hash = hex::encode(Sha256::digest(bytes));
            std::fs::write(evidence.join(&hash), bytes).unwrap();
            row.compile_key = hex::encode(blake3::hash(bytes).as_bytes());
            row.native = Some(NativeArtifacts {
                static_libs: Vec::new(),
                cargo_directives: Vec::new(),
                dep_env_vars: std::collections::BTreeMap::new(),
                out_dir_files: vec![OutDirFile {
                    relative_path: "gen/mod.rs".into(),
                    sha256: hash,
                }],
                original_out_dir: std::path::PathBuf::new(),
            });
        }
        super::verify_conflict(dir.path(), &plan, None)
            .await
            .unwrap();
        let proof = |rows: &[PlannedArtifact]| {
            crate::validate::native_conflict(rows)
                .unwrap()
                .unwrap()
                .evidence(&task, TEST_RUSTC_FULL, &[])
        };
        let local = proof(&plan).unwrap();
        plan.reverse();
        assert_eq!(local, proof(&plan).unwrap());
        let mut records = BuildRecords {
            local_build: Some(local.clone()),
            rustc_full_version: Some(TEST_RUSTC_FULL.into()),
            ..Default::default()
        };
        records.validate_outcome(&task.task_id).unwrap();
        assert!(records.validate_outcome("another").is_err());
        records.rustc_full_version = None;
        assert!(records.validate_outcome(&task.task_id).is_err());
        records.rustc_full_version = Some(TEST_RUSTC_FULL.into());
        records.artifacts = crate::validate::tests::records_for(&plan).artifacts;
        assert!(records.validate_outcome(&task.task_id).is_err());
        records.local_build = None;
        let mut index = (*crate::consume::test_support::index_slice(Vec::new()).index).clone();
        index.header.target = task.target.clone();
        index.header.rustc_version = task.rustc_version.clone();
        index.header.rustc_full_version = Some(TEST_RUSTC_FULL.into());
        let channel = index.header.channel();
        assert!(
            crate::marker_supplies_missing_keys(
                &task,
                &records,
                &index.header,
                &index.outputs,
                channel
            )
            .unwrap()
        );
        index
            .outputs
            .local_builds
            .insert(task.task_id.clone(), local.clone());
        assert!(
            !crate::marker_supplies_missing_keys(
                &task,
                &records,
                &index.header,
                &index.outputs,
                channel
            )
            .unwrap()
        );
        let file = evidence.join(&local.file_sha256()[0]);
        std::fs::write(&file, b"forged").unwrap();
        assert!(
            super::verify_conflict(dir.path(), &plan, None)
                .await
                .is_err()
        );
        std::fs::remove_file(file).unwrap();
        assert!(
            super::verify_conflict(dir.path(), &plan, None)
                .await
                .is_err()
        );
        plan[0].native.as_mut().unwrap().out_dir_files.clear();
        assert!(proof(&plan).is_err());
    }

    #[tokio::test]
    async fn signature_names_the_archive_verified_before_sorting_the_plan() {
        use stow_types::artifact::{NativeArtifacts, NativeLib};
        use stow_types::identity::DependencyIdentity;
        let mut task = task();
        task.task_id = task
            .task_node_identity()
            .task_id(&DependencyIdentity::leaf().unwrap());
        let mut plan = crate::validate::tests::own_libraries(&task);
        let dir = tempfile::tempdir().unwrap();
        let evidence = dir.path().join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        for (phase, row) in plan.iter_mut().enumerate() {
            row.compile_key = hex::encode(blake3::hash(&phase.to_le_bytes()).as_bytes());
            let mut libs = ["liba.a", "libb.a"].map(|name| {
                let bytes = format!("!<arch>\n{name}-{phase}");
                let digest = hex::encode(Sha256::digest(bytes.as_bytes()));
                std::fs::write(evidence.join(&digest), bytes).unwrap();
                NativeLib {
                    name: name.into(),
                    bytes_sha256: digest,
                }
            });
            if phase == 1 {
                libs.reverse();
            }
            row.native = Some(NativeArtifacts {
                static_libs: libs.into(),
                cargo_directives: Vec::new(),
                dep_env_vars: std::collections::BTreeMap::new(),
                original_out_dir: std::path::PathBuf::new(),
                out_dir_files: Vec::new(),
            });
        }
        for _ in 0..2 {
            plan.reverse();
            let conflict = crate::validate::native_conflict(&plan).unwrap().unwrap();
            let checked = conflict
                .witness()
                .unwrap()
                .map(|file| file.digest().to_owned());
            super::verify_conflict(dir.path(), &plan, None)
                .await
                .unwrap();
            let signed = conflict.evidence(&task, TEST_RUSTC_FULL, &[]).unwrap();
            assert_eq!(checked, signed.file_sha256());
        }
    }

    #[tokio::test]
    async fn repeated_host_input_cannot_contribute_a_second_upload() {
        use stow_types::identity::DependencyIdentity;
        let mut task = task();
        task.host_side = true;
        task.task_id = task
            .task_node_identity()
            .task_id(&DependencyIdentity::leaf().unwrap());
        let mut plan = crate::validate::tests::own_libraries(&task);
        let source = tempfile::tempdir().unwrap();
        let stage = tempfile::tempdir().unwrap();
        let mut scan = EMPTY_SCAN;
        let capture = |phase: &str| {
            let dir = source.path().join(phase);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("libinput.a"), format!("!<arch>\n{phase}")).unwrap();
            stow_types::native_capture::capture_inputs("demo", None, &[dir], None).unwrap()
        };
        let first = capture("check");
        let second = capture("build");
        let row = &mut plan[0];
        row.compile_key = "a".repeat(64);
        row.native = first.inputs;
        let mut artifact = crate::plan::tests::scanned_lib_artifact(
            "demo",
            "1.0.0",
            &row.compile_key,
            row.c_metadata.as_str(),
            first.archives["libinput.a"].metadata().unwrap().len(),
            first.archives["libinput.a"].clone(),
        );
        artifact.native.clone_from(&row.native);
        artifact.native_archives = first.archives;
        scan.artifacts.push(artifact);
        scan.repeat = Some(super::RepeatedInput {
            compile_key: row.compile_key.clone(),
            invocation: row.unit_shape.invocation,
            native: second.inputs.unwrap(),
            generated_dir: None,
            native_archives: second.archives,
        });
        super::stage_conflict(stage.path(), &scan, &plan)
            .await
            .unwrap();
        let mut repeated: super::RepeatedInput =
            serde_json::from_slice(&serde_json::to_vec(scan.repeat.as_ref().unwrap()).unwrap())
                .unwrap();
        assert!(repeated.native_archives.is_empty());
        super::verify_conflict(stage.path(), &plan, Some(&repeated))
            .await
            .unwrap();
        let proof = |repeat: &super::RepeatedInput| {
            crate::validate::observed_conflict(&plan, Some(repeat))?
                .unwrap()
                .evidence(&task, TEST_RUSTC_FULL, &[])
        };
        let local = proof(&repeated).unwrap();
        assert_eq!(local.compile_keys(), ["a".repeat(64), "a".repeat(64)]);
        assert!(local.file_sha256()[0] < local.file_sha256()[1]);
        let mut duplicate = plan.clone();
        duplicate.push(plan[0].clone());
        assert!(crate::validate::observed_conflict(&duplicate, Some(&repeated)).is_err());
        std::fs::remove_file(stage.path().join("evidence").join(&local.file_sha256()[1])).unwrap();
        assert!(
            super::verify_conflict(stage.path(), &plan, Some(&repeated))
                .await
                .is_err()
        );
        repeated.compile_key = "f".repeat(64);
        assert!(proof(&repeated).is_err());
        repeated.compile_key.clone_from(&plan[0].compile_key);
        repeated.native.clone_from(plan[0].native.as_ref().unwrap());
        assert!(proof(&repeated).is_err());
    }

    #[tokio::test]
    async fn native_evidence_uses_the_selected_archive_and_rechecks_both_copies() {
        use stow_types::identity::DependencyIdentity;
        let mut task = task();
        task.task_id = task
            .task_node_identity()
            .task_id(&DependencyIdentity::leaf().unwrap());
        let mut plan = crate::validate::tests::own_libraries(&task);
        let source = tempfile::tempdir().unwrap();
        let stage = tempfile::tempdir().unwrap();
        let mut scan = crate::dep_scan::ScanReport {
            repeat: None,
            output_repeat: None,
            programs: crate::dep_scan::ProgramClaims::default(),
            restorable_captures: plan.len(),
            artifacts: Vec::new(),
            consumed: Vec::new(),
        };
        let name = "libinput.a";
        std::fs::write(source.path().join(name), b"!<arch>\nshadowed").unwrap();
        for (i, row) in plan.iter_mut().enumerate() {
            let dir = source.path().join(i.to_string());
            std::fs::create_dir(&dir).unwrap();
            let path = dir.join(name);
            let bytes = if i == 0 {
                b"!<arch>\ncheck"
            } else {
                b"!<arch>\nbuild"
            };
            std::fs::write(&path, bytes).unwrap();
            let inputs = stow_types::native_capture::capture_inputs(
                "demo",
                None,
                &[dir, source.path().to_owned()],
                None,
            )
            .unwrap();
            assert_eq!(inputs.archives[name], path);
            row.compile_key = hex::encode(blake3::hash(bytes).as_bytes());
            row.native = inputs.inputs;
            let mut artifact = crate::plan::tests::scanned_lib_artifact(
                "demo",
                "1.0.0",
                &row.compile_key,
                row.c_metadata.as_str(),
                u64::try_from(bytes.len()).unwrap(),
                path,
            );
            artifact.native.clone_from(&row.native);
            artifact.native_archives = inputs.archives;
            scan.artifacts.push(artifact);
        }
        super::stage_conflict(stage.path(), &scan, &plan)
            .await
            .unwrap();
        super::verify_conflict(stage.path(), &plan, None)
            .await
            .unwrap();
        let proof = |rows: &[PlannedArtifact]| {
            crate::validate::native_conflict(rows)
                .unwrap()
                .unwrap()
                .evidence(&task, TEST_RUSTC_FULL, &[])
        };
        let local = proof(&plan).unwrap();
        plan.reverse();
        assert_eq!(local, proof(&plan).unwrap());
        std::fs::write(&scan.artifacts[0].native_archives[name], b"replaced").unwrap();
        let changed = tempfile::tempdir().unwrap();
        assert!(
            super::stage_conflict(changed.path(), &scan, &plan)
                .await
                .is_err()
        );
        let file = stage.path().join("evidence").join(&local.file_sha256()[0]);
        std::fs::write(&file, b"forged").unwrap();
        assert!(
            super::verify_conflict(stage.path(), &plan, None)
                .await
                .is_err()
        );
        std::fs::remove_file(file).unwrap();
        assert!(
            super::verify_conflict(stage.path(), &plan, None)
                .await
                .is_err()
        );
        plan[0].native.as_mut().unwrap().static_libs[0].name = "different.a".into();
        assert!(proof(&plan).is_err());
    }

    async fn compile_program(
        root: &std::path::Path,
        dir: &str,
        metadata: &str,
        generator: Option<&std::path::Path>,
    ) -> PathBuf {
        use std::env::consts::{DLL_PREFIX, DLL_SUFFIX};
        let out = root.join(dir);
        std::fs::create_dir(&out).unwrap();
        let mut cmd = async_process::Command::new("rustc");
        let (name, source) = generator.map_or(("generate", "lib.rs"), |path| {
            cmd.arg("--extern")
                .arg(format!("generate={}", path.display()));
            ("demo", "program.rs")
        });
        let image = out.join(format!("{DLL_PREFIX}{name}-{metadata}{DLL_SUFFIX}"));
        let result = cmd
            .args(["--crate-type=proc-macro", "--crate-name", name])
            .arg(format!("-Cmetadata={metadata}"))
            .arg("-o")
            .arg(&image)
            .arg(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/metadata-replay")
                    .join(source),
            )
            .output()
            .await
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        image
    }

    fn planned_program(
        first: &std::path::Path,
        version: &str,
        host: &str,
        key: &str,
    ) -> (BuildTaskPayload, PlannedArtifact) {
        use stow_types::public_cache::UnitSide;
        let mut task = task();
        task.host_side = true;
        task.target = TargetTriple::parse(host).unwrap();
        task.rustc_version = stow_types::identity::parse_rustc_full_version(version)
            .unwrap()
            .0;
        task.task_id = task
            .task_node_identity()
            .task_id(&stow_types::identity::DependencyIdentity::leaf().unwrap());
        let mut row = planned(first.to_owned(), &std::fs::read(first).unwrap());
        row.compile_key = key.repeat(4);
        row.kind = ArtifactKind::ProcMacro;
        row.crate_types = vec![RustCrateType::ProcMacro];
        row.unit_shape.side = UnitSide::Host;
        row.rustc_version = task.rustc_version.clone();
        row.target = task.target.clone();
        let file = &mut row.outputs[0].bundle_file;
        file.media_type = stow_types::bundle::STOW_PROC_MACRO_MEDIA_TYPE.into();
        file.file_name = first.file_name().unwrap().to_str().unwrap().to_owned();
        (task, row)
    }

    #[tokio::test]
    async fn publisher_checks_both_macro_images_and_their_registrar() {
        use crate::dep_scan::OutputRepeat;
        use stow_types::public_cache::UnitSide;
        let source = tempfile::tempdir().unwrap();
        let root = source.path();
        let key = "0123456789abcdef";
        let (generator, tool) = futures_util::join!(
            compile_program(root, "generator", key, None),
            async_process::Command::new("rustc").arg("-vV").output(),
        );
        let tool = String::from_utf8(tool.unwrap().stdout).unwrap();
        let version = tool.lines().next().unwrap();
        let host = tool
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .unwrap();
        let compile = |dir, id| compile_program(root, dir, id, Some(&generator));
        let (first, second, foreign) = futures_util::join!(
            compile("check", key),
            compile("build", key),
            compile("foreign", "fedcba9876543210"),
        );
        let (task, row) = planned_program(&first, version, host, key);
        let plan = [row];
        let stage = |path: &std::path::Path| ScanReport {
            output_repeat: Some(OutputRepeat {
                compile_key: plan[0].compile_key.clone(),
                invocation: plan[0].unit_shape.invocation,
                original: plan[0].outputs[0].bundle_file.sha256.clone(),
                repeated: hex::encode(Sha256::digest(std::fs::read(path).unwrap())),
                source: path.to_owned(),
            }),
            ..EMPTY_SCAN
        };
        let dir = tempfile::tempdir().unwrap();
        let scan = stage(&second);
        write_build_output(dir.path(), &task, &scan, &plan, version)
            .await
            .unwrap();
        let output = read_build_output(dir.path()).await.unwrap();
        let proof = output
            .output_evidence(&task, version, &[])
            .unwrap()
            .unwrap();
        assert!(proof.applies(&task.task_id, |_, _| true).unwrap());
        assert_eq!(
            proof.compile_keys(),
            [plan[0].compile_key.clone(), plan[0].compile_key.clone()]
        );
        assert!(proof.file_sha256()[0] < proof.file_sha256()[1]);
        let mut other = task.clone();
        other.host_side = false;
        assert!(output.output_evidence(&other, version, &[]).is_err());
        let mut wrong = plan.clone();
        wrong[0].unit_shape.side = UnitSide::Target;
        let peer = || stage(&second).output_repeat.unwrap();
        assert!(
            super::verified_output(dir.path(), &wrong, version, peer())
                .await
                .is_err()
        );
        assert!(
            super::verified_output(dir.path(), &plan, "rustc 0.0.0", peer())
                .await
                .is_err()
        );
        let mut duplicate = plan.to_vec();
        duplicate.push(plan[0].clone());
        assert!(
            super::verified_output(dir.path(), &duplicate, version, peer())
                .await
                .is_err()
        );
        let fake = root.join("fake");
        let trailer = root.join("trailer");
        std::fs::write(&fake, version).unwrap();
        let mut altered = std::fs::read(&first).unwrap();
        altered.push(0);
        std::fs::write(&trailer, altered).unwrap();
        for path in [&first, &foreign, &fake, &trailer] {
            let bad = tempfile::tempdir().unwrap();
            write_build_output(bad.path(), &task, &stage(path), &plan, version)
                .await
                .unwrap();
            assert!(
                read_build_output(bad.path()).await.is_err(),
                "{}",
                path.display()
            );
        }
        let repeated = dir.path().join(super::REPEAT_DIR).join(&peer().repeated);
        std::fs::copy(foreign, repeated).unwrap();
        assert!(read_build_output(dir.path()).await.is_err());
    }

    async fn compile_metadata(input: &std::path::Path, value: &str) -> (PathBuf, Vec<u8>) {
        let path = input.parent().unwrap().join(value).join("libdemo.rmeta");
        std::fs::create_dir(path.parent().unwrap()).unwrap();
        let output = async_process::Command::new("rustc")
            .args(["--crate-type=lib", "--emit=metadata", "-o"])
            .arg(&path)
            .arg(input)
            .env("VALUE", value)
            .output()
            .await
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let bytes = std::fs::read(&path).unwrap();
        (path, bytes)
    }

    #[tokio::test]
    async fn publisher_requires_a_distinct_metadata_pair_bound_to_its_compiler_and_plan() {
        use crate::dep_scan::OutputRepeat;
        use stow_types::bundle::STOW_RMETA_MEDIA_TYPE;
        let source = tempfile::tempdir().unwrap();
        let input = source.path().join("demo.rs");
        std::fs::write(&input, r#"pub const VALUE: &str = env!("VALUE");"#).unwrap();
        let ((first, a), (second, b), version) = futures_util::join!(
            compile_metadata(&input, "one"),
            compile_metadata(&input, "two"),
            async_process::Command::new("rustc").arg("-V").output()
        );
        let version = String::from_utf8(version.unwrap().stdout).unwrap();
        let version = version.trim();
        let mut task = task();
        task.rustc_version =
            WireRustcVersion::parse(version.split_whitespace().nth(1).unwrap()).unwrap();
        task.task_id = task
            .task_node_identity()
            .task_id(&stow_types::identity::DependencyIdentity::leaf().unwrap());
        let mut row = planned(first, &a);
        row.rustc_version = task.rustc_version.clone();
        row.emit.push("metadata".into());
        let file = &mut row.outputs[0].bundle_file;
        file.file_name = "libdemo.rmeta".into();
        file.media_type = STOW_RMETA_MEDIA_TYPE.into();
        let repeat = OutputRepeat {
            compile_key: row.compile_key.clone(),
            invocation: row.unit_shape.invocation,
            original: file.sha256.clone(),
            repeated: hex::encode(Sha256::digest(&b)),
            source: second,
        };
        let plan = [row];
        let mut scan = ScanReport {
            output_repeat: Some(repeat),
            ..EMPTY_SCAN
        };
        let dir = tempfile::tempdir().unwrap();
        write_build_output(dir.path(), &task, &scan, &plan, version)
            .await
            .unwrap();
        let output = read_build_output(dir.path()).await.unwrap();
        let proof = output
            .output_evidence(&task, version, &[])
            .unwrap()
            .unwrap();
        assert!(proof.applies(&task.task_id, |_, _| true).unwrap());
        assert_eq!(
            proof.compile_keys(),
            std::slice::from_ref(&plan[0].compile_key)
        );
        let mut reversed = proof.clone();
        let stow_types::eligibility::Observation::Metadata { file_sha256, .. } =
            &mut reversed.observation
        else {
            panic!("expected metadata evidence")
        };
        file_sha256.reverse();
        assert!(reversed.validate(&task.task_id).is_err());
        let mut peer = scan.output_repeat.take().unwrap();
        let evidence = dir.path().join(super::REPEAT_DIR).join(&peer.repeated);
        let copy = |p: &OutputRepeat| {
            serde_json::from_slice::<OutputRepeat>(&serde_json::to_vec(p).unwrap()).unwrap()
        };
        assert!(
            super::verified_output(dir.path(), &plan, "wrong compiler", copy(&peer))
                .await
                .is_err()
        );
        let mut wrong = copy(&peer);
        wrong.repeated.clone_from(&wrong.original);
        assert!(
            super::verified_output(dir.path(), &plan, version, wrong)
                .await
                .is_err()
        );
        peer.compile_key = "f".repeat(64);
        assert!(
            super::verified_output(dir.path(), &plan, version, peer)
                .await
                .is_err()
        );
        std::fs::write(evidence, a).unwrap();
        assert!(read_build_output(dir.path()).await.is_err());
    }

    #[tokio::test]
    async fn publisher_checks_embedded_directory_against_bytes_and_owner() {
        let mut task = task();
        task.task_id = task
            .task_node_identity()
            .task_id(&stow_types::identity::DependencyIdentity::leaf().unwrap());
        let source = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = source.path().join("libdemo.rlib");
        let bytes = b"/tmp/debug/build/demo-0123456789abcdef/out/source.rs";
        std::fs::write(&path, bytes).unwrap();
        let plan = vec![planned(path, bytes)];
        write_build_output(dir.path(), &task, &EMPTY_SCAN, &plan, TEST_RUSTC_FULL)
            .await
            .unwrap();
        let output = read_build_output(dir.path()).await.unwrap();
        let proof = output
            .output_evidence(&task, TEST_RUSTC_FULL, &[])
            .unwrap()
            .unwrap();
        assert_eq!(proof.compile_keys(), &[plan[0].compile_key.clone()]);
        assert_eq!(proof.file_sha256(), &[hex::encode(Sha256::digest(bytes))]);
        assert!(!serde_json::to_string(&proof).unwrap().contains("/tmp/"));
        assert!(proof.applies(&task.task_id, |_, _| true).unwrap());
        task.host_side = true;
        assert!(output.output_evidence(&task, TEST_RUSTC_FULL, &[]).is_err());
        std::fs::write(&output.plan[0].outputs[0].path, b"changed").unwrap();
        assert!(read_build_output(dir.path()).await.is_err());
    }

    #[tokio::test]
    async fn round_trips_blobs_content_addressed() {
        let source = tempfile::tempdir().unwrap();
        let output_dir = tempfile::tempdir().unwrap();
        let rlib = source.path().join("libdemo.rlib");
        std::fs::write(&rlib, b"rlib bytes").unwrap();
        let plan = vec![planned(rlib, b"rlib bytes")];

        write_build_output(
            output_dir.path(),
            &task(),
            &EMPTY_SCAN,
            &plan,
            TEST_RUSTC_FULL,
        )
        .await
        .unwrap();
        let output = read_build_output(output_dir.path()).await.unwrap();

        assert_eq!(output.task, task());
        assert_eq!(output.rustc_full_version, TEST_RUSTC_FULL);
        let path = &output.plan[0].outputs[0].path;
        assert!(path.is_absolute());
        assert!(path.starts_with(output_dir.path().join("blobs")));
        assert_eq!(std::fs::read(path).unwrap(), b"rlib bytes");
    }

    #[tokio::test]
    async fn scan_json_records_received_and_planned_capture_counts() {
        // The completeness evidence a reviewer reads back: how many
        // restorable records the collector delivered versus how many
        // artifacts the scan planned.
        let output_dir = tempfile::tempdir().unwrap();
        let report = ScanReport {
            repeat: None,
            output_repeat: None,
            programs: crate::dep_scan::ProgramClaims {
                completed: Vec::new(),
                compiled: Vec::new(),
                local_scripts: Vec::new(),
            },
            restorable_captures: 7,
            artifacts: Vec::new(),
            consumed: Vec::new(),
        };

        write_build_output(output_dir.path(), &task(), &report, &[], TEST_RUSTC_FULL)
            .await
            .unwrap();

        let scan: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(output_dir.path().join("scan.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(scan["restorable_captures"], 7);
        assert_eq!(scan["artifacts"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn rejects_blob_whose_bytes_do_not_match_the_plan() {
        let source = tempfile::tempdir().unwrap();
        let output_dir = tempfile::tempdir().unwrap();
        let rlib = source.path().join("libdemo.rlib");
        std::fs::write(&rlib, b"rlib bytes").unwrap();
        let plan = vec![planned(rlib, b"rlib bytes")];
        write_build_output(
            output_dir.path(),
            &task(),
            &EMPTY_SCAN,
            &plan,
            TEST_RUSTC_FULL,
        )
        .await
        .unwrap();
        let blob = output_dir
            .path()
            .join("blobs")
            .join(hex::encode(Sha256::digest(b"rlib bytes")));
        std::fs::write(&blob, b"tampered").unwrap();

        let error = read_build_output(output_dir.path()).await.unwrap_err();
        assert!(error.to_string().contains("hashes to"), "{error}");
    }

    #[tokio::test]
    async fn rejects_plan_path_outside_blobs() {
        let source = tempfile::tempdir().unwrap();
        let output_dir = tempfile::tempdir().unwrap();
        let rlib = source.path().join("libdemo.rlib");
        std::fs::write(&rlib, b"rlib bytes").unwrap();
        let plan = vec![planned(rlib, b"rlib bytes")];
        write_build_output(
            output_dir.path(),
            &task(),
            &EMPTY_SCAN,
            &plan,
            TEST_RUSTC_FULL,
        )
        .await
        .unwrap();
        let plan_path = output_dir.path().join("upload-plan.json");
        let rewritten = std::fs::read_to_string(&plan_path)
            .unwrap()
            .replace("blobs/", "../");
        assert!(
            rewritten.contains("../"),
            "plan path must be written with a forward slash"
        );
        std::fs::write(&plan_path, rewritten).unwrap();

        let error = read_build_output(output_dir.path()).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not the content-addressed blob path"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn read_build_output_refuses_wrong_architecture_and_platform_rlib_members() {
        use crate::object_arch::{gnu_archive, macho_object_with_platform, relocatable_object};
        use object::{Architecture, BinaryFormat, macho};

        let cases = [
            (
                "aarch64-pc-windows-msvc",
                relocatable_object(BinaryFormat::Coff, Architecture::X86_64),
                "lz4.o",
                "X86_64",
            ),
            (
                "aarch64-unknown-linux-gnu",
                relocatable_object(BinaryFormat::Elf, Architecture::X86_64),
                "native.o",
                "X86_64",
            ),
            (
                "aarch64-apple-darwin",
                relocatable_object(BinaryFormat::MachO, Architecture::X86_64),
                "darwin.o",
                "X86_64",
            ),
            (
                "aarch64-apple-ios",
                macho_object_with_platform(Architecture::Aarch64, macho::PLATFORM_MACOS),
                "ios_fallback.o",
                "macOS",
            ),
        ];

        for (target, object_bytes, member_name, expected_needle) in cases {
            let source = tempfile::tempdir().unwrap();
            let output_dir = tempfile::tempdir().unwrap();
            let rlib_bytes = gnu_archive(&[("lib.rmeta", b"rmeta"), (member_name, &object_bytes)]);
            let rlib = source.path().join("libdemo.rlib");
            std::fs::write(&rlib, &rlib_bytes).unwrap();
            let mut artifact = planned(rlib, &rlib_bytes);
            artifact.target = TargetTriple::parse(target).unwrap();
            let mut target_task = task();
            target_task.target = TargetTriple::parse(target).unwrap();

            write_build_output(
                output_dir.path(),
                &target_task,
                &EMPTY_SCAN,
                &[artifact],
                TEST_RUSTC_FULL,
            )
            .await
            .unwrap();

            let error = read_build_output(output_dir.path())
                .await
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(&format!("libdemo.rlib({member_name})")),
                "names the archive member ({target}): {error}"
            );
            assert!(
                error.contains(expected_needle),
                "names the offending machine or platform ({target}): {error}"
            );
        }
    }

    #[tokio::test]
    async fn configured_profile_requires_its_own_unpacked_debug_files() {
        use crate::object_arch::{gnu_archive, relocatable_object};
        use object::{Architecture, BinaryFormat};
        use stow_types::node_profile::{
            DeploymentTargets, NodeProfile, SplitDebuginfo, UnitSettings,
        };
        use stow_types::public_cache::UnitInvocation;

        let object = relocatable_object(BinaryFormat::Elf, Architecture::X86_64);
        let unit = "demo-0123456789abcdef.demo.8870dfb74b0e45b-cgu.0.rcgu.o";
        let dwarf = "demo-0123456789abcdef.demo.8870dfb74b0e45b-cgu.0.rcgu.dwo";
        let foreign = "other-0123456789abcdef.other.0123456789abcdef-cgu.0.rcgu.o";
        for (members, expected) in [
            (vec!["native.o"], Some("no codegen units")),
            (vec![foreign], Some("no codegen units")),
            (vec![unit, dwarf, foreign], None),
            (
                vec![unit, dwarf, "demo-4321123456789abc.demo.a-cgu.0.rcgu.o"],
                Some("unexpected codegen unit"),
            ),
            (
                vec![unit, dwarf, "demo-0123456789abcdef.demo.f-cgu.1.rcgu.o"],
                Some("unexpected codegen unit"),
            ),
            (vec![unit], Some("missing or unexpected DWARF")),
            (vec![unit, dwarf, dwarf], Some("empty or duplicate")),
            (vec![unit, dwarf], None),
        ] {
            let bytes = gnu_archive(
                &members
                    .iter()
                    .map(|&name| (name, object.as_slice()))
                    .collect::<Vec<_>>(),
            );
            let source = tempfile::tempdir().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let file = "libdemo-0123456789abcdef.rlib";
            let path = source.path().join(file);
            std::fs::write(&path, &bytes).unwrap();
            let mut artifact = planned(path, &bytes);
            artifact.outputs[0].bundle_file.file_name = file.to_owned();
            artifact.profile.debuginfo = 1;
            let settings = UnitSettings {
                profile: artifact.profile.clone(),
                codegen_units: None,
                split_debuginfo: Some(SplitDebuginfo::Unpacked),
                rustflags: vec![],
                deployment: DeploymentTargets::EMPTY,
            };
            let mut target = task();
            target.profile =
                NodeProfile::from_units(false, false, UnitInvocation::Native, settings, None)
                    .unwrap();
            artifact.node_profile = target.profile.clone();
            write_build_output(
                dir.path(),
                &target,
                &EMPTY_SCAN,
                &[artifact],
                TEST_RUSTC_FULL,
            )
            .await
            .unwrap();
            let output = read_build_output(dir.path()).await;
            if let Some(message) = expected {
                let error = output.expect_err("incomplete archive accepted").to_string();
                assert!(error.contains(message), "{members:?}: {error}");
            } else {
                assert_eq!(output.unwrap().plan.len(), 1);
            }
        }
    }

    #[tokio::test]
    async fn read_build_output_accepts_matching_native_and_pure_rust_rlibs() {
        use crate::object_arch::{gnu_archive, macho_object_with_platform, relocatable_object};
        use object::{Architecture, BinaryFormat, macho};

        let cases = [
            (
                "aarch64-pc-windows-msvc",
                gnu_archive(&[
                    ("lib.rmeta", b"rmeta"),
                    (
                        "lz4.o",
                        &relocatable_object(BinaryFormat::Coff, Architecture::Aarch64),
                    ),
                ]),
            ),
            (
                "aarch64-unknown-linux-gnu",
                gnu_archive(&[
                    ("lib.rmeta", b"rmeta"),
                    (
                        "native.o",
                        &relocatable_object(BinaryFormat::Elf, Architecture::Aarch64),
                    ),
                ]),
            ),
            (
                "aarch64-apple-ios",
                gnu_archive(&[
                    ("lib.rmeta", b"rmeta"),
                    (
                        "demo-0123456789abcdef.demo.a-cgu.0.rcgu.o",
                        &macho_object_with_platform(Architecture::Aarch64, macho::PLATFORM_IOS),
                    ),
                    (
                        "device.o",
                        &macho_object_with_platform(Architecture::Aarch64, macho::PLATFORM_IOS),
                    ),
                ]),
            ),
            (
                "aarch64-pc-windows-msvc",
                gnu_archive(&[("lib.rmeta", b"pure rust metadata")]),
            ),
        ];

        for (target, rlib_bytes) in cases {
            let source = tempfile::tempdir().unwrap();
            let output_dir = tempfile::tempdir().unwrap();
            let file = "libdemo-0123456789abcdef.rlib";
            let rlib = source.path().join(file);
            std::fs::write(&rlib, &rlib_bytes).unwrap();
            let mut artifact = planned(rlib, &rlib_bytes);
            artifact.target = TargetTriple::parse(target).unwrap();
            artifact.outputs[0].bundle_file.file_name = file.into();
            let mut target_task = task();
            target_task.target = TargetTriple::parse(target).unwrap();

            write_build_output(
                output_dir.path(),
                &target_task,
                &EMPTY_SCAN,
                &[artifact],
                TEST_RUSTC_FULL,
            )
            .await
            .unwrap();

            let output = read_build_output(output_dir.path())
                .await
                .unwrap_or_else(|error| panic!("matching rlib for {target} refused: {error}"));
            assert_eq!(output.plan.len(), 1);
        }
    }
}
