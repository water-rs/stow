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

use crate::dep_scan::{ConsumedArtifact, RepeatedInput, ScanReport};
use crate::object_arch::{self, ExpectedArch};

const TASK_FILE: &str = "task.json";
const SCAN_FILE: &str = "scan.json";
const CONSUMED_FILE: &str = "consumed.json";
const PLAN_FILE: &str = "upload-plan.json";
const RUSTC_VERSION_FILE: &str = "rustc-version.txt";
const BLOBS_DIR: &str = "blobs";

/// A build job's output, read back with every path made absolute and every
/// blob digest re-derived.
#[derive(Debug)]
pub struct BuildOutput {
    // Constructed only from bytes read by the publisher.
    embedded: Option<Box<EmbeddedDirectory>>,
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
struct EmbeddedDirectory {
    compile_key: String,
    output_sha256: String,
    path_sha256: String,
}

impl BuildOutput {
    /// Called after validating the plan and authenticating every consumed input.
    pub fn embedded_evidence(
        &self,
        task: &BuildTaskPayload,
        compiler: &str,
        inputs: &[stow_types::bundle::ArtifactBlobConfig],
    ) -> stow_types::error::Result<Option<stow_types::eligibility::GeneratedConflict>> {
        use stow_types::eligibility::{GeneratedConflict, Observation};
        let Some(found) = &self.embedded else {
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
                stow_types::stow_error!(
                    "embedded OUT_DIR does not belong to the dispatched library"
                )
            })?;
        GeneratedConflict::from_observation(
            task,
            compiler,
            owner.unit_shape.invocation,
            crate::validate::bindings(inputs),
            found.path_sha256.clone(),
            Observation::Embedded {
                output_sha256: found.output_sha256.clone(),
                compile_key: found.compile_key.clone(),
            },
        )
        .map(Some)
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
            use crate::validate::Witness;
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
            let missing = || stow_types::stow_error!("missing input for {}", capture.compile_key);
            let path = match file {
                Witness::Generated(_) => generated_dir.as_ref(),
                Witness::Archive(lib) => archives.get(&lib.name),
            }
            .ok_or_else(missing)?;
            let generated = match file {
                Witness::Generated(file) => Some(file.relative_path.clone()),
                Witness::Archive(_) => None,
            };
            Ok((path.clone(), generated, file.digest().to_owned()))
        })
        .collect::<stow_types::error::Result<Vec<_>>>()?;
    smol::unblock(move || {
        for (path, generated, sha256) in sources {
            let mut handle = if let Some(relative_path) = generated {
                stow_types::native_capture::open_generated(
                    &path,
                    &stow_types::artifact::OutDirFile {
                        relative_path,
                        sha256: sha256.clone(),
                    },
                )?
            } else {
                stow_types::native_capture::open_verified_nofollow(&path, &sha256)?
            };
            crate::handle_copy::copy_from_handle(&mut handle, &destination.join(&sha256))?;
        }
        Ok(())
    })
    .await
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
    write(
        dir.join("repeated-input.json"),
        serde_json::to_vec(&scanned.repeat)?,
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

/// Read a build output directory back. Every planned output path must be a
/// single `blobs/<sha256>` component pair, the blob's bytes must hash to
/// both that name and the digest the plan records for it, and every object
/// member must match the artifact's target machine and Apple platform.
pub async fn read_build_output(dir: &Path) -> stow_types::error::Result<BuildOutput> {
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

    let mut embedded = None;
    for artifact in &mut plan {
        let expected_arch = if artifact.outputs.is_empty() {
            None
        } else {
            Some(ExpectedArch::of_triple(artifact.target.as_str())?)
        };
        for output in &mut artifact.outputs {
            let relative = output.path.clone();
            let expected_name = blob_name(output)?;
            if relative != PathBuf::from(BLOBS_DIR).join(&expected_name) {
                return Err(stow_types::stow_error!(
                    "planned output {} for {} is not the content-addressed blob path {}/{}",
                    relative.display(),
                    artifact.oci_reference,
                    BLOBS_DIR,
                    expected_name
                ));
            }
            let absolute = dir.join(&relative);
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
            // Enforce the machine check on the trusted publish side as well as
            // the untrusted plan stage — the bytes are already in memory here.
            if let Some(expected) = expected_arch {
                object_arch::check(&bytes, &output.bundle_file.file_name, expected)
                    .wrap_err_with(|| format!("artifact {}", artifact.oci_reference))?;
            }
            if embedded.is_none()
                && artifact.kind != stow_types::artifact::ArtifactKind::BuildScript
                && let Some(path_sha256) =
                    crate::embedded::directory_digest(artifact.crate_name.as_str(), &bytes)
            {
                embedded = Some(Box::new(EmbeddedDirectory {
                    compile_key: artifact.compile_key.clone(),
                    output_sha256: actual,
                    path_sha256,
                }));
            }
            output.path = absolute;
        }
    }

    let repeat: Option<RepeatedInput> =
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

    Ok(BuildOutput {
        embedded,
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
        assert!(crate::marker_supplies_missing_keys(&task, &records, &index, channel).unwrap());
        index
            .outputs
            .local_builds
            .insert(task.task_id.clone(), local.clone());
        assert!(!crate::marker_supplies_missing_keys(&task, &records, &index, channel).unwrap());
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
            .embedded_evidence(&task, TEST_RUSTC_FULL, &[])
            .unwrap()
            .unwrap();
        assert_eq!(proof.compile_keys(), &[plan[0].compile_key.clone()]);
        assert_eq!(proof.file_sha256(), &[hex::encode(Sha256::digest(bytes))]);
        assert!(!serde_json::to_string(&proof).unwrap().contains("/tmp/"));
        assert!(proof.applies(&task.task_id, |_| true).unwrap());
        task.host_side = true;
        assert!(
            output
                .embedded_evidence(&task, TEST_RUSTC_FULL, &[])
                .is_err()
        );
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

            let output = read_build_output(output_dir.path())
                .await
                .unwrap_or_else(|error| panic!("matching rlib for {target} refused: {error}"));
            assert_eq!(output.plan.len(), 1);
        }
    }
}
