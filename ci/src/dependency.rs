//! A consumer cannot use a signed library whose script inputs differ.
//! Collect the conflicting file twice, in fresh build directories. Only
//! the publisher can bind these files to a signed, pinned dependency.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

use serde::{Deserialize, Serialize};
use stow_cli::build_consume::BuildScriptMismatch;
use stow_types::api::BuildTaskPayload;
use stow_types::artifact::{ArtifactKind, OutDirFile};
use stow_types::build_failure::CompilationInputs;
use stow_types::eligibility::{GeneratedConflict, Observation};
use stow_types::error::Result;
use stow_types::native_capture::{open_generated, open_regular_nofollow, open_verified_nofollow};
use stow_types::public_cache::{StableUnitIdentity, UnitInvocation};
use stow_types::rustc::ParsedRustcArgs;
use stow_types::stow_error;

use crate::closure::DependencyClosure;
use crate::consume::{self, StagedBundles};
use crate::handle_copy::copy_from_handle;
use crate::validate;

const REPORT: &str = "dependency-conflict.json";
const ORIGINAL: &str = "generated";
const REPLAY: &str = "replayed";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Difference {
    identity: String,
    signed: String,
    observed: String,
}

impl Difference {
    fn select(
        input: &BuildScriptMismatch<'_>,
        out: Option<&Path>,
        name: &str,
    ) -> Result<(Self, crate::stage::WitnessSource)> {
        let [signed, observed] = input
            .signed
            .zip(input.observed.inputs.as_ref())
            .and_then(|(left, right)| validate::witness(left, right))
            .ok_or_else(|| {
                stow_error!(
                    "unshareable dependency {name}: build-script input {}[{}] differs",
                    input.field,
                    input.index
                )
            })?;
        let source = crate::stage::WitnessSource::locate(observed, out, &input.observed.archives)
            .ok_or_else(|| stow_error!("missing source for dependency conflict"))?;
        Ok((
            Self {
                identity: signed.identity(),
                signed: signed.digest().to_owned(),
                observed: observed.digest().to_owned(),
            },
            source,
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    target: String,
    kind: ArtifactKind,
    compile_key: String,
    crate_name: String,
    version: String,
    c_metadata: String,
    emit: Vec<String>,
    difference: Difference,
}

impl Capture {
    pub async fn freeze(
        parsed: &ParsedRustcArgs,
        rewritten: &ParsedRustcArgs,
        unit: &StableUnitIdentity,
        target: &str,
        input: BuildScriptMismatch<'_>,
        capture: &Path,
    ) -> Result<Self> {
        let (difference, source) = Difference::select(
            &input,
            parsed.build_script_out_dir.as_deref(),
            &parsed.crate_name,
        )?;
        source.copy_to(capture.join(&unit.compile_key)).await?;
        Ok(Self {
            target: target.to_owned(),
            kind: stow_types::public_cache::parsed_artifact_kind(parsed)?,
            compile_key: unit.compile_key.clone(),
            crate_name: unit.crate_name.clone(),
            version: unit.version.clone(),
            c_metadata: unit.c_metadata.clone(),
            emit: rewritten.emit.iter().cloned().collect(),
            difference,
        })
    }
}

// Parallel rustc failures can reach Cargo in a different order on replay.
// Keep one handle per staged key and accept only a common observation.
#[derive(Debug)]
pub struct Witness {
    inputs: CompilationInputs,
    compiler: String,
    invocation: UnitInvocation,
    files: BTreeMap<String, (Capture, String, File)>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Report {
    inputs: CompilationInputs,
    compiler: String,
    capture: Capture,
    invocation: UnitInvocation,
    bundle_digest: String,
}

impl Witness {
    pub async fn bind(
        captures: Vec<Capture>,
        inputs: CompilationInputs,
        compiler: &str,
        invocation: UnitInvocation,
        staged: &StagedBundles,
        dir: &Path,
    ) -> Result<Self> {
        let matched = captures
            .into_iter()
            .map(|capture| {
                let key = (capture.target.clone(), capture.compile_key.clone());
                let digest = staged.get(&key).ok_or_else(|| {
                    stow_error!("dependency conflict missing from verified store")
                })?;
                Ok((capture, digest.clone()))
            })
            .collect::<Result<Vec<_>>>()?;
        let dir = dir.to_owned();
        let files = smol::unblock(move || -> Result<_> {
            let mut files = BTreeMap::new();
            for (capture, digest) in matched {
                let key = capture.compile_key.clone();
                let file = open_generated(
                    &dir,
                    &OutDirFile {
                        relative_path: key.clone(),
                        sha256: capture.difference.observed.clone(),
                    },
                )?;
                if files.insert(key, (capture, digest, file)).is_some() {
                    return Err(stow_error!("duplicate dependency conflict"));
                }
            }
            Ok(files)
        })
        .await?;
        Ok(Self {
            inputs,
            compiler: compiler.to_owned(),
            invocation,
            files,
        })
    }

    fn repeated(self, mut peer: Self) -> Result<(Report, File, File)> {
        if self.inputs != peer.inputs
            || self.compiler != peer.compiler
            || self.invocation != peer.invocation
        {
            return Err(stow_error!("changed dependency conflict context"));
        }
        for (key, (capture, bundle_digest, file)) in self.files {
            if let Some((other, digest, replay)) = peer.files.remove(&key)
                && other == capture
                && digest == bundle_digest
            {
                let report = Report {
                    inputs: self.inputs,
                    compiler: self.compiler,
                    invocation: self.invocation,
                    capture,
                    bundle_digest,
                };
                return Ok((report, file, replay));
            }
        }
        Err(stow_error!("dependency conflict changed across captures"))
    }

    pub async fn stage(self, peer: Self, dir: &Path) -> Result<()> {
        let (report, mut file, mut replay) = self.repeated(peer)?;
        let dir = dir.to_owned();
        smol::unblock(move || -> Result<()> {
            copy_from_handle(&mut file, &dir.join(ORIGINAL))?;
            copy_from_handle(&mut replay, &dir.join(REPLAY))?;
            serde_json::to_writer(File::create_new(dir.join(REPORT))?, &report)?;
            Ok(())
        })
        .await
    }
}

fn read(dir: &Path) -> Result<Option<Report>> {
    let path = dir.join(REPORT);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        meta => {
            meta?;
        }
    }
    let mut entries = std::fs::read_dir(dir)?
        .map(|file| file.map(|f| f.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort();
    if entries != [REPORT, ORIGINAL, REPLAY] {
        return Err(stow_error!("mixed dependency evidence and build output"));
    }
    let report: Report =
        serde_json::from_reader(std::io::BufReader::new(open_regular_nofollow(&path)?))?;
    let digest = &report.capture.difference.observed;
    for path in [ORIGINAL, REPLAY] {
        open_verified_nofollow(&dir.join(path), digest)?;
    }
    Ok(Some(report))
}

impl Report {
    pub(crate) const fn phase(&self) -> (&CompilationInputs, UnitInvocation) {
        (&self.inputs, self.invocation)
    }

    fn row<'a>(
        &self,
        task: &BuildTaskPayload,
        closure: &DependencyClosure,
        evidence: &'a validate::ClaimIndex<'_>,
    ) -> Result<consume::Candidate<'a>> {
        let c = &self.capture;
        if c.kind == ArtifactKind::BuildScript {
            return Err(stow_error!(
                "script cannot supply a generated library input"
            ));
        }
        let claim = crate::dep_scan::ConsumedArtifact {
            kind: c.kind.clone(),
            bundle_digest: self.bundle_digest.clone(),
            crate_name: c.crate_name.clone(),
            crate_version: c.version.clone(),
            compile_key: c.compile_key.clone(),
            c_metadata: c.c_metadata.clone(),
            target: c.target.clone(),
            rustc_version: task.rustc_version.to_string(),
            emit: c.emit.clone(),
            invocations: [self.invocation].into(),
        };
        validate::validate_consumed_claims(task, closure, &[claim], evidence)?
            .pop()
            .ok_or_else(|| stow_error!("missing pinned dependency for generated input"))
    }

    fn proof(
        self,
        task: &BuildTaskPayload,
        compiler: &str,
        input: &stow_types::bundle::ArtifactBlobConfig,
    ) -> Result<GeneratedConflict> {
        let difference = self.capture.difference;
        let signed = validate::signed_input(input.native.as_ref(), &difference.identity)?;
        if self.inputs.task != *task
            || self.compiler != compiler
            || input.compile_key != self.capture.compile_key
            || input.target.as_str() != self.capture.target
            || signed.digest() != difference.signed
            || signed.digest() == difference.observed
        {
            return Err(stow_error!(
                "unverified build-script input for signed dependency"
            ));
        }
        GeneratedConflict::from_observation(
            task,
            compiler,
            self.invocation,
            validate::bindings(std::slice::from_ref(input)),
            Some(signed.identity()),
            Observation::Dependency {
                bundle_digest: self.bundle_digest,
                file_sha256: [difference.signed, difference.observed],
            },
        )
    }
}

pub async fn load(dir: &Path) -> Result<Option<Report>> {
    let dir = dir.to_owned();
    smol::unblock(move || read(&dir)).await
}

pub async fn verify(
    inputs: &consume::StageInputs,
    task: &BuildTaskPayload,
    closure: &DependencyClosure,
    report: Report,
    compiler: &str,
    provisional: bool,
) -> Result<GeneratedConflict> {
    let config = inputs.config().await?;
    let slices = consume::slices_for_task(
        config,
        task,
        consume::ScriptSlices::default(),
        provisional,
        compiler,
    )
    .await?;
    let evidence = validate::ClaimIndex::new(&slices, &inputs.withdrawals);
    let candidate = report.row(task, closure, &evidence)?;
    let verified = consume::verified_rows(config, task, vec![candidate]).await?;
    let [input] = verified.as_slice() else {
        return Err(stow_error!("expected one verified dependency"));
    };
    report.proof(task, compiler, input)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::consume::test_support::{index_slice, itoa_row, twinned_host_task};
    use sha2::{Digest, Sha256};
    use std::fs;
    use stow_types::artifact::NativeArtifacts;
    use stow_types::records::Withdrawals;
    use stow_types::registry::sha256_digest;

    const COMPILER: &str = "rustc 1.99.0 (04b871bb4 2026-01-01)";

    fn inputs() -> CompilationInputs {
        CompilationInputs {
            task: twinned_host_task(),
            cargo_args: vec!["check".into()],
            manifest_sha256: "1".repeat(64),
            lock_sha256: "2".repeat(64),
            rustflags: String::new(),
        }
    }

    fn file(content: &[u8]) -> OutDirFile {
        OutDirFile {
            relative_path: "configuration.rs".into(),
            sha256: hex::encode(Sha256::digest(content)),
        }
    }

    pub fn capture() -> Capture {
        let row = itoa_row();
        Capture {
            target: inputs().task.target.to_string(),
            compile_key: "a".repeat(64),
            version: row.version.to_string(),
            crate_name: row.crate_name.to_string(),
            c_metadata: row.c_metadata.to_string(),
            kind: row.artifact_kind,
            emit: row.emit,
            difference: Difference {
                identity: validate::Witness::Generated(&file(b"original")).identity(),
                signed: file(b"original").sha256,
                observed: file(b"current").sha256,
            },
        }
    }

    fn witness(content: &[u8]) -> Witness {
        let directory = tempfile::tempdir().unwrap();
        let mut candidate = capture();
        candidate.difference.observed = file(content).sha256;
        fs::write(directory.path().join(&candidate.compile_key), content).unwrap();
        bind(candidate, directory.path())
    }

    fn bind(candidate: Capture, directory: &Path) -> Witness {
        let staged = StagedBundles::from([(
            (candidate.target.clone(), candidate.compile_key.clone()),
            itoa_row().bundle_digest,
        )]);
        smol::block_on(Witness::bind(
            vec![candidate],
            inputs(),
            COMPILER,
            UnitInvocation::Native,
            &staged,
            directory,
        ))
        .unwrap()
    }

    fn sample_report() -> Report {
        witness(b"current").repeated(witness(b"current")).unwrap().0
    }

    fn archive(path: &Path, bytes: &[u8]) -> stow_types::native_capture::CompilerInputs {
        fs::write(path.join("libinput.a"), bytes).unwrap();
        stow_types::native_capture::capture_inputs("itoa", None, &[path.to_owned()], None).unwrap()
    }

    fn refusal(
        signed: &NativeArtifacts,
        observed: stow_types::native_capture::CompilerInputs,
    ) -> BuildScriptMismatch<'_> {
        BuildScriptMismatch {
            signed: Some(signed),
            observed: Box::new(observed),
            field: "archives",
            index: 0,
        }
    }

    #[test]
    fn generated_conflict_requires_the_same_path_and_a_readable_source() {
        let root = tempfile::tempdir().unwrap();
        let script = root.path().join("debug/build/itoa-0123456789abcdef");
        let out = script.join("out");
        fs::create_dir_all(&out).unwrap();
        fs::write(script.join("output"), b"").unwrap();
        let path = out.join("configuration.rs");
        let scan =
            || stow_types::native_capture::capture_inputs("itoa", Some(&out), &[], None).unwrap();
        fs::write(&path, b"original").unwrap();
        let signed = scan().inputs.unwrap();
        let observed = || BuildScriptMismatch {
            signed: Some(&signed),
            observed: Box::new(scan()),
            field: "generated",
            index: 0,
        };
        let select = || Difference::select(&observed(), Some(&out), "itoa");
        assert!(select().is_err());
        fs::write(&path, b"current").unwrap();
        assert!(Difference::select(&observed(), None, "itoa").is_err());
        let (difference, source) = select().unwrap();
        assert_eq!(difference, capture().difference);
        let dest = root.path().join("captured");
        smol::block_on(source.copy_to(dest.clone())).unwrap();
        assert_eq!(fs::read(dest).unwrap(), b"current");
        let moved = out.join("renamed.rs");
        fs::rename(&path, &moved).unwrap();
        assert!(select().is_err());
        fs::remove_file(moved).unwrap();
        assert!(select().is_err());
    }

    #[test]
    fn dependency_archive_must_be_the_file_selected_during_capture() {
        let dir = tempfile::tempdir().unwrap();
        let signed = archive(dir.path(), b"!<arch>\nsigned").inputs.unwrap();
        let mut input = refusal(&signed, archive(dir.path(), b"!<arch>\nobserved"));
        let select = |m: &BuildScriptMismatch<'_>| Difference::select(m, None, "itoa");
        let (_, source) = select(&input).unwrap();
        let dest = dir.path().join("captured");
        fs::write(dir.path().join("libinput.a"), b"!<arch>\nswapped").unwrap();
        assert!(smol::block_on(source.copy_to(dest.clone())).is_err());
        assert!(!dest.exists());
        let location = input.observed.archives.remove("libinput.a").unwrap();
        assert!(select(&input).is_err());
        input
            .observed
            .archives
            .insert("different.a".into(), location);
        input.observed.inputs.as_mut().unwrap().static_libs[0].name = "different.a".into();
        assert!(select(&input).is_err());
        input.observed.inputs = None;
        assert!(select(&input).is_err());
    }

    #[test]
    fn replayed_archive_binds_only_to_the_signed_archive_of_the_same_name() {
        let task = inputs().task;
        let mut artifact = validate::tests::config(&validate::tests::own_libraries(&task)[0]);
        artifact.compile_key = capture().compile_key;
        artifact.target.clone_from(&task.target);
        let original = tempfile::tempdir().unwrap();
        let signed = archive(original.path(), b"!<arch>\nsigned").inputs.unwrap();
        let build = |bytes: &[u8]| {
            let dir = tempfile::tempdir().unwrap();
            let input = refusal(&signed, archive(dir.path(), bytes));
            let (difference, source) = Difference::select(&input, None, "itoa").unwrap();
            let candidate = Capture {
                difference,
                ..capture()
            };
            smol::block_on(source.copy_to(dir.path().join(&candidate.compile_key))).unwrap();
            bind(candidate, dir.path())
        };
        let current = b"!<arch>\nobserved";
        assert!(build(current).repeated(build(b"!<arch>\nchanged")).is_err());
        let dir = tempfile::tempdir().unwrap();
        smol::block_on(build(current).stage(build(current), dir.path())).unwrap();
        let check = |config: &stow_types::bundle::ArtifactBlobConfig| {
            read(dir.path())
                .unwrap()
                .unwrap()
                .proof(&task, COMPILER, config)
        };
        let lib = &signed.static_libs[0];
        artifact.native = Some(signed.clone());
        let proof = check(&artifact).unwrap();
        assert_eq!(proof.task_id().unwrap(), task.task_id);
        assert_eq!(
            proof.file_sha256(),
            &[lib.bytes_sha256.clone(), file(current).sha256]
        );
        let mut wrong = signed.clone();
        wrong.static_libs[0].bytes_sha256 = file(b"other").sha256;
        artifact.native = Some(wrong);
        assert!(check(&artifact).is_err());
        let mut wrong = signed.clone();
        wrong.static_libs[0].name = "different.a".into();
        artifact.native = Some(wrong);
        assert!(check(&artifact).is_err());
        let mut wrong = signed.clone();
        wrong.static_libs.push(lib.clone());
        artifact.native = Some(wrong);
        assert!(check(&artifact).is_err());
        let mut wrong = signed.clone();
        wrong.static_libs.clear();
        wrong.out_dir_files.push(OutDirFile {
            relative_path: lib.name.clone(),
            sha256: lib.bytes_sha256.clone(),
        });
        artifact.native = Some(wrong);
        assert!(check(&artifact).is_err());
        fs::write(dir.path().join(REPLAY), b"tampered").unwrap();
        assert!(read(dir.path()).is_err());
    }

    #[test]
    fn concurrent_refusals_require_a_common_key_and_identical_files() {
        let mut first = witness(b"current");
        let mut early = witness(b"different").files.pop_first().unwrap().1;
        early.0.compile_key = "0".repeat(64);
        first.files.insert(early.0.compile_key.clone(), early);
        let (observed, _, _) = first.repeated(witness(b"current")).unwrap();
        assert_eq!(observed, sample_report());
        let mut second = witness(b"current");
        second.files.first_entry().unwrap().get_mut().1 = sha256_digest(b"different");
        assert!(witness(b"current").repeated(second).is_err());
        let mut absent = witness(b"current");
        absent.files.clear();
        assert!(witness(b"current").repeated(absent).is_err());
    }

    #[test]
    fn evidence_requires_repeatable_files_and_the_same_phase() {
        let dir = tempfile::tempdir().unwrap();
        let stage = |peer| smol::block_on(witness(b"current").stage(peer, dir.path()));
        assert!(stage(witness(b"changed")).is_err());
        let mut changed = witness(b"current");
        changed.inputs.lock_sha256 = "b".repeat(64);
        assert!(stage(changed).is_err());
        let mut changed = witness(b"current");
        changed.compiler.push_str("-other");
        assert!(stage(changed).is_err());
        let mut changed = witness(b"current");
        changed.invocation = UnitInvocation::Target;
        assert!(stage(changed).is_err());
        assert!(read(dir.path()).unwrap().is_none());
        stage(witness(b"current")).unwrap();
        let proof = read(dir.path()).unwrap().unwrap();
        assert_eq!(proof.capture, capture());
        for path in [ORIGINAL, REPLAY] {
            fs::write(dir.path().join(path), b"rewritten").unwrap();
            assert!(read(dir.path()).is_err());
            fs::write(dir.path().join(path), b"current").unwrap();
        }
        fs::write(dir.path().join("task.json"), b"{}").unwrap();
        assert!(read(dir.path()).is_err());
    }

    #[test]
    fn signed_input_must_belong_to_this_consumers_pinned_graph() {
        let task = inputs().task;
        let report = sample_report();
        let mut row = itoa_row();
        row.compile_key.clone_from(&report.capture.compile_key);
        let slices = [index_slice(vec![row.clone()])];
        let policy = Withdrawals::default();
        let claims = validate::ClaimIndex::new(&slices, &policy);
        let packages = [(row.crate_name.to_string(), row.version.as_semver().clone())].into();
        let closure = DependencyClosure::from_packages(
            packages,
            std::collections::BTreeSet::new(),
            std::collections::BTreeSet::new(),
        );
        report.row(&task, &closure, &claims).unwrap();
        let mut changed = sample_report();
        changed.bundle_digest = sha256_digest(b"replacement");
        assert!(changed.row(&task, &closure, &claims).is_err());
        let mut changed = sample_report();
        changed.capture.target = "aarch64-unknown-linux-gnu".into();
        assert!(changed.row(&task, &closure, &claims).is_err());
        let mut unrelated = task;
        unrelated.dependency_subgraph = stow_types::api::TaskSubgraph::default();
        assert!(report.row(&unrelated, &closure, &claims).is_err());
    }

    #[test]
    fn proof_is_scoped_to_one_consumer_and_one_signed_configuration() {
        let task = inputs().task;
        let mut artifact = validate::tests::config(&validate::tests::own_libraries(&task)[0]);
        let report = sample_report();
        artifact.compile_key.clone_from(&report.capture.compile_key);
        artifact.target.clone_from(&task.target);
        let compiler = COMPILER;
        let check = |input: &stow_types::bundle::ArtifactBlobConfig| {
            sample_report().proof(&task, compiler, input)
        };
        assert!(check(&artifact).is_err());
        artifact.native = Some(NativeArtifacts {
            out_dir_files: vec![file(b"original")],
            static_libs: vec![],
            cargo_directives: vec![],
            dep_env_vars: BTreeMap::new(),
            original_out_dir: std::path::PathBuf::new(),
        });
        let mut other = task.clone();
        other.attempt += 1;
        assert!(sample_report().proof(&other, compiler, &artifact).is_err());
        assert!(
            sample_report()
                .proof(&task, "foreign compiler", &artifact)
                .is_err()
        );
        let proof = check(&artifact).unwrap();
        assert_eq!(proof.task_id().unwrap(), task.task_id);
        assert_eq!(proof.input_bundle(), Some(report.bundle_digest.as_str()));
        let mut outputs = stow_types::index::TaskOutputs::default();
        outputs.local_builds.insert(task.task_id.clone(), proof);
        let mut json = serde_json::to_value(&outputs).unwrap();
        assert!(json.get("local_builds").is_none());
        let verified: stow_types::index::TaskOutputs =
            serde_json::from_value(json.clone()).unwrap();
        assert_eq!(outputs.local_builds, verified.local_builds);
        json["local_builds"] = json["dependency_inputs"].clone();
        assert!(serde_json::from_value::<stow_types::index::TaskOutputs>(json).is_err());
        artifact.native.as_mut().unwrap().out_dir_files[0] = file(b"changed");
        assert!(check(&artifact).is_err());
    }
}
