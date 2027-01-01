//! A consumer cannot use a signed library whose generated inputs differ.
//! Collect the conflicting file twice, in fresh build directories. Only
//! the publisher can bind these files to a signed, pinned dependency.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

use serde::{Deserialize, Serialize};
use stow_cli::build_consume::{ConsumeConfig, GeneratedDifference};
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
pub struct Capture {
    target: String,
    kind: ArtifactKind,
    compile_key: String,
    crate_name: String,
    version: String,
    c_metadata: String,
    emit: Vec<String>,
    difference: GeneratedDifference,
}

impl Capture {
    pub async fn freeze(
        parsed: &ParsedRustcArgs,
        rewritten: &ParsedRustcArgs,
        unit: &StableUnitIdentity,
        target: &str,
        difference: GeneratedDifference,
        capture: &Path,
    ) -> Result<Self> {
        let out_dir = parsed
            .build_script_out_dir
            .clone()
            .ok_or_else(|| stow_error!("generated conflict without OUT_DIR"))?;
        let source = difference.generated.clone();
        let dest = capture.join(&unit.compile_key);
        smol::unblock(move || -> Result<()> {
            copy_from_handle(&mut open_generated(&out_dir, &source)?, &dest)?;
            Ok(())
        })
        .await?;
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
                        sha256: capture.difference.generated.sha256.clone(),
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
    let generated = &report.capture.difference.generated;
    for path in [ORIGINAL, REPLAY] {
        open_verified_nofollow(&dir.join(path), &generated.sha256)?;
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
        let GeneratedDifference { signed, generated } = self.capture.difference;
        if self.inputs.task != *task
            || self.compiler != compiler
            || input.compile_key != self.capture.compile_key
            || input.target.as_str() != self.capture.target
            || signed.relative_path != generated.relative_path
            || signed.sha256 == generated.sha256
            || !input
                .native
                .as_ref()
                .is_some_and(|n| n.out_dir_files.contains(&signed))
        {
            return Err(stow_error!(
                "unverified generated input for signed dependency"
            ));
        }
        GeneratedConflict::from_observation(
            task,
            compiler,
            self.invocation,
            validate::bindings(std::slice::from_ref(input)),
            Some(validate::Witness::Generated(&signed).identity()),
            Observation::Dependency {
                bundle_digest: self.bundle_digest,
                file_sha256: [signed.sha256, generated.sha256],
            },
        )
    }
}

pub async fn load(dir: &Path) -> Result<Option<Report>> {
    let dir = dir.to_owned();
    smol::unblock(move || read(&dir)).await
}

pub async fn verify(
    task: &BuildTaskPayload,
    closure: &DependencyClosure,
    report: Report,
    compiler: &str,
    provisional: bool,
) -> Result<GeneratedConflict> {
    let config = ConsumeConfig::load()?;
    let slices = consume::slices_for_task(
        &config,
        task,
        consume::ScriptSlices::default(),
        provisional,
        compiler,
    )
    .await?;
    let evidence = validate::ClaimIndex::new(&slices, stow_types::records::Withdrawals::load()?);
    let candidate = report.row(task, closure, &evidence)?;
    let verified = consume::verified_rows(&config, task, vec![candidate]).await?;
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
            difference: GeneratedDifference {
                signed: file(b"original"),
                generated: file(b"current"),
            },
        }
    }

    fn witness(content: &[u8]) -> Witness {
        let directory = tempfile::tempdir().unwrap();
        let mut candidate = capture();
        candidate.difference.generated = file(content);
        fs::write(directory.path().join(&candidate.compile_key), content).unwrap();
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
            directory.path(),
        ))
        .unwrap()
    }

    fn sample_report() -> Report {
        witness(b"current").repeated(witness(b"current")).unwrap().0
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
        let claims = validate::ClaimIndex::new(&slices, Withdrawals::default());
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
