//! Checks the trusted publisher runs on a build job's plan before it touches
//! a credential.
//!
//! The plan was produced next to third-party code. Every identity field in
//! it is therefore a claim, and the publisher only pushes, signs and
//! registers claims it can tie back to something it established itself: the
//! task it was dispatched with and the dependency closure it resolved.

use std::collections::{BTreeMap, BTreeSet};

use stow_cli::build_consume::IndexSlice;
use stow_types::api::BuildTaskPayload;
use stow_types::public_cache::canonical_crate_name;
use stow_types::registry::oci_reference;
use stow_types::upload_plan::PlannedArtifact;

use crate::closure::DependencyClosure;
use crate::dep_scan::ConsumedArtifact;
use crate::plan::planned_artifact_key;

pub struct InputConflict<'a> {
    pub captures: [&'a PlannedArtifact; 2],
    repeat: Option<&'a crate::dep_scan::RepeatedInput>,
}

#[derive(Clone, Copy)]
pub enum Witness<'a> {
    Generated(&'a stow_types::artifact::OutDirFile),
    Archive(&'a stow_types::artifact::NativeLib),
}

impl<'a> Witness<'a> {
    pub fn digest(self) -> &'a str {
        match self {
            Self::Generated(file) => &file.sha256,
            Self::Archive(lib) => &lib.bytes_sha256,
        }
    }

    pub fn identity(self) -> String {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        match self {
            Self::Generated(file) => hash.update(file.relative_path.as_bytes()),
            Self::Archive(lib) => {
                // A generated relative path cannot contain a NUL.
                hash.update(b"archive\0");
                hash.update(lib.name.as_bytes());
            }
        }
        hex::encode(hash.finalize())
    }
}

pub fn witness<'a>(
    left: &'a stow_types::artifact::NativeArtifacts,
    right: &'a stow_types::artifact::NativeArtifacts,
) -> Option<[Witness<'a>; 2]> {
    left.out_dir_files
        .iter()
        .find_map(|file| {
            let files = &right.out_dir_files;
            let i = files
                .binary_search_by(|r| r.relative_path.cmp(&file.relative_path))
                .ok()?;
            (files[i].sha256 != file.sha256)
                .then_some([Witness::Generated(file), Witness::Generated(&files[i])])
        })
        .or_else(|| {
            left.static_libs.iter().find_map(|lib| {
                let other = right.static_libs.iter().find(|r| r.name == lib.name)?;
                (lib.bytes_sha256 != other.bytes_sha256)
                    .then_some([Witness::Archive(lib), Witness::Archive(other)])
            })
        })
}
impl<'a> InputConflict<'a> {
    /// A missing path, search order change or unverifiable name is not
    /// a pair of independently checkable contradictory bytes.
    pub fn witness(&self) -> Option<[Witness<'a>; 2]> {
        let [left, right] = self.captures;
        let right = match self.repeat {
            Some(repeat) => &repeat.native,
            None => right.native.as_ref()?,
        };
        let left = left.native.as_ref()?;
        witness(left, right)
    }

    fn comparison(
        &self,
        task: &BuildTaskPayload,
    ) -> stow_types::error::Result<stow_types::public_cache::UnitInvocation> {
        let reject = || {
            stow_types::stow_error!(
                "unshareable node {}: generated inputs differ between captures without a matching witness",
                task.task_id
            )
        };
        let [a, b] = self.captures;
        if self.witness().is_none()
            || (self.repeat.is_none()
                && (task.host_side
                    || a.unit_shape.kind == b.unit_shape.kind
                    || a.compile_key == b.compile_key))
            || self.captures.iter().any(|p| mismatched_library(p, task))
        {
            return Err(reject());
        }
        a.unit_shape
            .invocation_shapes(a.shared_invocations)
            .find(|shape| {
                if let Some(repeat) = self.repeat {
                    return shape.invocation == repeat.invocation;
                }
                b.unit_shape
                    .invocation_shapes(b.shared_invocations)
                    .any(|other| other.invocation == shape.invocation)
            })
            .map(|s| s.invocation)
            .ok_or_else(reject)
    }

    /// Only called after the stage verified both files, the publisher resolved
    /// the graph and every consumed bundle was authenticated and bound.
    pub fn evidence(
        self,
        task: &BuildTaskPayload,
        rustc_full_version: &str,
        inputs: &[stow_types::bundle::ArtifactBlobConfig],
    ) -> stow_types::error::Result<stow_types::eligibility::GeneratedConflict> {
        use stow_types::eligibility::GeneratedConflict;
        let invocation = self.comparison(task)?;
        let mut files = self
            .witness()
            .ok_or_else(|| stow_types::stow_error!("missing generated files"))?;
        if self.repeat.is_some() {
            files.sort_by_key(|file| file.digest());
        }
        GeneratedConflict::observed(
            task,
            rustc_full_version,
            invocation,
            bindings(inputs),
            files[0].identity(),
            files.map(|f| f.digest().to_owned()),
            self.captures.map(|row| row.compile_key.clone()),
        )
    }
}

pub fn bindings(
    inputs: &[stow_types::bundle::ArtifactBlobConfig],
) -> std::collections::BTreeSet<stow_types::eligibility::InputInstance> {
    use stow_types::eligibility::InputInstance;
    inputs
        .iter()
        .map(|input| InputInstance {
            target: input.target.clone(),
            compile_key: input.compile_key.clone(),
            output_instance: input.output_instance(),
        })
        .collect()
}

pub fn mismatched_library(p: &PlannedArtifact, task: &BuildTaskPayload) -> bool {
    use stow_types::public_cache::{UnitKind, UnitSide};
    p.kind == stow_types::artifact::ArtifactKind::BuildScript
        || (&p.crate_name, &p.crate_version) != (&task.crate_name, &task.version)
        || (p.unit_shape.side == UnitSide::Host) != task.host_side
        || p.target != task.target
        || p.features_json != task.features_json
        || p.node_profile != task.profile
        || p.rustc_version != task.rustc_version
        || (p.unit_shape.kind == UnitKind::Linked) != p.emit.iter().any(|s| s == "link")
}

fn validate_native_inputs(
    task: &BuildTaskPayload,
    plan: &[PlannedArtifact],
) -> stow_types::error::Result<()> {
    if let Some(conflict) = native_conflict(plan)? {
        conflict.comparison(task)?;
    }
    Ok(())
}

fn validated_inputs(
    native: Option<&stow_types::artifact::NativeArtifacts>,
) -> stow_types::error::Result<(
    &[stow_types::artifact::OutDirFile],
    &[stow_types::artifact::NativeLib],
)> {
    let files = native.map_or(&[][..], |n| n.out_dir_files.as_slice());
    validate_generated_files(files)?;
    let archives = native.map_or(&[][..], |n| n.static_libs.as_slice());
    let mut names = BTreeSet::new();
    for lib in archives {
        if lib.name.is_empty()
            || lib.name.contains(['/', '\\', ':', '\0'])
            || !names.insert(&lib.name)
            || !valid_sha256(&lib.bytes_sha256)
        {
            return Err(stow_types::stow_error!(
                "invalid or duplicate native archive {:?}",
                lib.name
            ));
        }
    }
    Ok((files, archives))
}

/// Look up a claim in the signed dependency's inputs. The identity separates
/// archive names from generated paths, even if the spelling is identical.
pub fn signed_input<'a>(
    native: Option<&'a stow_types::artifact::NativeArtifacts>,
    identity: &str,
) -> stow_types::error::Result<Witness<'a>> {
    let (files, archives) = validated_inputs(native)?;
    files
        .iter()
        .map(Witness::Generated)
        .chain(archives.iter().map(Witness::Archive))
        .find(|file| file.identity() == identity)
        .ok_or_else(|| stow_types::stow_error!("missing input in signed dependency"))
}

/// A second observation never contributes coverage or an upload reference.
pub fn observed_conflict<'a>(
    plan: &'a [PlannedArtifact],
    repeat: Option<&'a crate::dep_scan::RepeatedInput>,
) -> stow_types::error::Result<Option<InputConflict<'a>>> {
    let Some(repeat) = repeat else {
        return native_conflict(plan);
    };
    let mut matching = plan.iter().filter(|row| {
        row.compile_key == repeat.compile_key
            && row.kind != stow_types::artifact::ArtifactKind::BuildScript
    });
    let row = matching
        .next()
        .ok_or_else(|| stow_types::stow_error!("missing repeated library"))?;
    validated_inputs(row.native.as_ref())?;
    validated_inputs(Some(&repeat.native))?;
    let conflict = InputConflict {
        captures: [row, row],
        repeat: Some(repeat),
    };
    if matching.next().is_some() || conflict.witness().is_none() {
        return Err(stow_types::stow_error!(
            "ambiguous or unproven repeated input"
        ));
    }
    Ok(Some(conflict))
}

pub fn native_conflict(
    plan: &[PlannedArtifact],
) -> stow_types::error::Result<Option<InputConflict<'_>>> {
    let mut conflict = None;
    let mut generated = BTreeMap::new();
    let mut by_key = BTreeMap::new();
    for artifact in plan {
        if artifact.kind != stow_types::artifact::ArtifactKind::BuildScript {
            let (files, archives) = validated_inputs(artifact.native.as_ref())?;
            // Native and explicit target builds can run the script under
            // different profiles. Check and build must agree within each
            // invocation, and a shared artifact participates in both.
            let current = ((files, archives), artifact);
            let same_key = by_key.insert(&artifact.compile_key, current);
            let shapes = artifact
                .unit_shape
                .invocation_shapes(artifact.shared_invocations);
            let repeats = shapes.filter_map(|shape| {
                let unit = (
                    &artifact.crate_name,
                    &artifact.crate_version,
                    &artifact.target,
                    shape.side,
                    shape.invocation,
                );
                generated.insert(unit, current)
            });
            for (inputs, prior) in same_key.into_iter().chain(repeats) {
                if inputs != current.0 && conflict.is_none() {
                    // Select the same archive before staging, verifying and
                    // signing, even if each phase listed its libraries differently.
                    let mut captures = [prior, artifact];
                    captures.sort_by_key(|p| p.unit_shape.kind);
                    conflict = Some(InputConflict {
                        captures,
                        repeat: None,
                    });
                }
            }
        }
    }
    Ok(conflict)
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn validate_generated_files(
    files: &[stow_types::artifact::OutDirFile],
) -> stow_types::error::Result<()> {
    let mut previous = None;
    for file in files {
        let path = file.relative_path.as_str();
        if previous.is_some_and(|name| name >= path)
            || path.contains(['\\', ':', '\0'])
            || path
                .split('/')
                .any(|component| matches!(component, "" | "." | ".."))
            || !valid_sha256(&file.sha256)
        {
            return Err(stow_types::stow_error!(
                "invalid or duplicate generated input {path:?}"
            ));
        }
        previous = Some(path);
    }
    Ok(())
}

/// Only the verified owner slice supplies these keys and old digests.
/// The final bundle digest is available after the upload plan is packed.
#[derive(Debug)]
pub struct ScriptRepairs(BTreeMap<String, String>);

impl ScriptRepairs {
    pub fn verify(
        &self,
        records: &[stow_types::api::ArtifactRecord],
        policy: &stow_types::records::Withdrawals,
    ) -> stow_types::error::Result<()> {
        if self.0.is_empty() {
            return Ok(());
        }
        for (key, old) in &self.0 {
            if !records.iter().any(|record| {
                record.artifact_kind == stow_types::artifact::ArtifactKind::BuildScript
                    && record.compile_key == *key
                    && record.bundle_digest != *old
                    && !policy.excludes_record(record)
            }) {
                return Err(stow_types::stow_error!(
                    "missing replacement for withdrawn script {key}"
                ));
            }
        }
        Ok(())
    }
}

/// A planned artifact belongs to the task's own node, so it carries the
/// profile the task was dispatched with.
fn validate_profile(
    task: &BuildTaskPayload,
    artifact: &PlannedArtifact,
) -> stow_types::error::Result<()> {
    use stow_types::artifact::ArtifactKind;
    use stow_types::public_cache::{UnitInvocation, UnitKind, UnitSide};
    use stow_types::upload_plan::{
        BuildScriptInputs, CandidateIdentity, ConsumerInputs, candidate_compile_key,
    };
    if artifact.node_profile != task.profile {
        return Err(stow_types::stow_error!(
            "planned artifact {} was built under profile {} but the task requires {}",
            artifact.oci_reference,
            artifact.node_profile,
            task.profile
        ));
    }
    let Some(profile) = task.profile.effective() else {
        return Ok(());
    };
    let script = artifact.kind == ArtifactKind::BuildScript;
    let unit = profile.unit(script).ok_or_else(|| {
        stow_types::stow_error!("task {} has no configured build script", task.task_id)
    })?;
    let link = artifact.emit.iter().any(|mode| mode == "link");
    let host = task.host_side || script;
    if artifact.shared_invocations
        || artifact.unit_shape.invocation != profile.invocation()
        || (artifact.unit_shape.side == UnitSide::Host) != host
        || (artifact.unit_shape.kind == UnitKind::Linked) != link
        || (script && !link)
    {
        return Err(stow_types::stow_error!(
            "configured artifact has the wrong unit shape for {}",
            task.task_id
        ));
    }
    if link
        && let Some(reason) = unit.missing_sidecar(artifact.target.as_str(), &artifact.crate_types)
    {
        return Err(stow_types::stow_error!(
            "configured artifact omits a required output for {}: {reason:?}",
            task.task_id
        ));
    }
    // The uploader receives no trusted compiler argv. Reconstruct the key
    // from the dispatched profile, the proven closure and the directives
    // that will travel in the bundle. A profile label alone proves nothing.
    let identity = CandidateIdentity {
        crate_name: artifact.crate_name.as_str(),
        crate_version: &artifact.crate_version.to_string(),
        target: artifact.target.as_str(),
        rustc_version: artifact.rustc_version.as_str(),
        features_json: &artifact.features_json.raw(),
        dependency_c_metadata_json: &artifact.dependency_c_metadata_json.raw(),
        kind: &artifact.kind,
        profile: &artifact.profile,
        crate_types: &artifact.crate_types,
        emit: &artifact.emit,
    };
    let expected = stow_types::public_cache::artifact_profile(
        unit.profile.clone(),
        unit.profile.debuginfo != 0,
        artifact.unit_shape.kind,
        identity.links_image(),
        script,
    );
    if artifact.profile != expected {
        return Err(stow_types::stow_error!(
            "configured compiler profile does not match task {}",
            task.task_id
        ));
    }
    let pinned = artifact.target.as_str().ends_with("-linux-gnu")
        && (!host || profile.invocation() == UnitInvocation::Native);
    let consumer = ConsumerInputs {
        // Cargo's non-LTO profile requests object code without bitcode.
        embed_bitcode: false,
        cfgs: unit.cfgs().map(str::to_owned).collect(),
        extra_codegen: unit.extra_codegen(link, script),
        deployment: unit.deployment.clone(),
        link_options: pinned
            .then(|| stow_types::rustc::MOLD_LINK_ARG.to_owned())
            .into_iter()
            .collect(),
        ..ConsumerInputs::stock()
    };
    let key = candidate_compile_key(
        &identity,
        &consumer,
        &BuildScriptInputs::of(artifact.native.as_ref()),
    )?;
    if key != artifact.compile_key
        || artifact.extra_filename.strip_prefix('-') != Some(artifact.c_metadata.as_str())
        || stow_types::public_cache::stable_c_metadata_for_compile_key(&key)?
            != artifact.c_metadata.as_str()
    {
        return Err(stow_types::stow_error!(
            "configured compiler identity does not match task {}",
            task.task_id
        ));
    }
    Ok(())
}

fn validate_artifact_outputs(
    artifact: &PlannedArtifact,
    closure: &DependencyClosure,
) -> stow_types::error::Result<()> {
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    if artifact.kind != ArtifactKind::BuildScript {
        let program = closure.is_proc_macro(
            artifact.crate_name.as_str(),
            artifact.crate_version.as_semver(),
        );
        if program != (artifact.kind == ArtifactKind::ProcMacro)
            || program != artifact.crate_types.contains(&RustCrateType::ProcMacro)
        {
            return Err(stow_types::stow_error!(
                "proc-macro identity disagrees with the verified closure for {}",
                artifact.crate_name
            ));
        }
    }
    stow_types::bundle_schema::validate_library_outputs(
        &artifact.crate_types,
        &artifact.emit,
        artifact.outputs.iter().map(|o| &o.bundle_file),
    )
    .map_err(|e| stow_types::stow_error!("{e}"))
}

/// Reject the plan unless every entry — and every cache-consumption claim —
/// belongs to `task`. The build stage only produces output when every phase
/// finished and no foreign unit compiled, so a plan that reaches the
/// publisher is always claimed to cover the whole closure.
///
/// `consumed` names the verified published artifacts the build job says it
/// injected instead of compiling: no rustc ran for them, so they appear in
/// no capture and the plan legitimately drops them. They are still claims
/// the untrusted job made, so each one must (a) name a crate inside the
/// resolved closure — containment does not weaken — and (b) match a row of
/// the signed index the publisher pulled itself, at the exact
/// `(crate, version, compile_key, c_metadata, target)` the claim carries.
/// A claim the index does not vouch for is a dropped compile pretending to
/// be a cache hit, and fails the same way a missing build artifact does.
pub fn validate_plan<'a>(
    task: &BuildTaskPayload,
    built_task: &BuildTaskPayload,
    plan: &[PlannedArtifact],
    closure: &DependencyClosure,
    consumed: &[ConsumedArtifact],
    evidence: &'a ClaimIndex<'_>,
    programs: &crate::dep_scan::ProgramClaims,
) -> stow_types::error::Result<(ScriptRepairs, Vec<crate::consume::Candidate<'a>>)> {
    if built_task != task {
        return Err(stow_types::stow_error!(
            "build output was produced for task {} but the publisher was dispatched for task {}",
            built_task.task_id,
            task.task_id
        ));
    }

    let rows = validate_consumed_claims(task, closure, consumed, evidence)?;
    validate_program_claims(task, closure, programs, evidence.slices)?;

    // A task legitimately produces its crate's units on both sides: the
    // target units `cargo` spelled `--target` for, and the host units it
    // spelled none for — build scripts, proc-macro subtrees — which the
    // scan registers under the runner's host triple, the only value their
    // compile keys embed. Anything outside that pair is a target the
    // build could never have compiled for.
    let host_triple = stow_types::api::runner_family(task.target.as_str())
        .map(stow_types::api::RunnerFamily::host_triple);
    let mut references = BTreeMap::<&str, &PlannedArtifact>::new();
    validate_native_inputs(task, plan)?;
    for artifact in plan {
        if artifact.target != task.target && Some(artifact.target.as_str()) != host_triple {
            return Err(stow_types::stow_error!(
                "planned artifact {} targets {} but the task targets {} on a runner hosting {}",
                artifact.oci_reference,
                artifact.target,
                task.target,
                host_triple.unwrap_or("an unknown triple")
            ));
        }
        if artifact.rustc_version != task.rustc_version {
            return Err(stow_types::stow_error!(
                "planned artifact {} was built with rustc {} but the task requires {}",
                artifact.oci_reference,
                artifact.rustc_version,
                task.rustc_version
            ));
        }
        validate_profile(task, artifact)?;
        validate_artifact_outputs(artifact, closure)?;
        // stow#588: the digest claim is the claim that matters most —
        // an artifact built under a different dependency context is a
        // different artifact the cache must never serve under this
        // task's id.
        let artifact_identity = artifact.dependency_identity()?;
        if artifact_identity != *closure.dependency_identity() {
            return Err(stow_types::stow_error!(
                "planned artifact {} claims dependency_identity {} but the publisher verified {} for task {}",
                artifact.oci_reference,
                artifact_identity,
                closure.dependency_identity(),
                task.task_id,
            ));
        }
        // stow#611: the task's own node's rows carry the dispatched
        // feature set verbatim — the same set its unit in the build's
        // cargo unit graph resolved and the label consumers look it up
        // by. A row that disagrees is a mislabel the publish must
        // refuse, not a row the index should advertise.
        validate_own_node_features(task, artifact)?;
        if !closure.contains(
            artifact.crate_name.as_str(),
            artifact.crate_version.as_semver(),
        ) {
            return Err(stow_types::stow_error!(
                "planned artifact {} claims crate {} {}, which is not in the resolved closure of {} {} ({} packages)",
                artifact.oci_reference,
                artifact.crate_name,
                artifact.crate_version,
                task.crate_name,
                task.version,
                closure.package_count()
            ));
        }
        let expected_reference = oci_reference(
            &planned_artifact_key(artifact)?,
            artifact.c_metadata.as_str(),
        );
        if artifact.oci_reference != expected_reference {
            return Err(stow_types::stow_error!(
                "planned artifact reference {} does not match the reference its identity produces, {}",
                artifact.oci_reference,
                expected_reference
            ));
        }
        if let Some(previous) = references.insert(artifact.oci_reference.as_str(), artifact) {
            return Err(stow_types::stow_error!(
                "plan contains two artifacts for {} (compile keys {} and {})",
                artifact.oci_reference,
                previous.compile_key,
                artifact.compile_key
            ));
        }
    }

    let repairs = crate::consume::missing_script_keys(task, evidence.slices);
    for key in repairs.keys() {
        if !plan.iter().any(|artifact| {
            artifact.kind == stow_types::artifact::ArtifactKind::BuildScript
                && artifact.crate_name == task.crate_name
                && artifact.crate_version == task.version
                && artifact.compile_key == *key
        }) {
            return Err(stow_types::stow_error!(
                "task {} must republish missing build-script key {key}",
                task.task_id
            ));
        }
    }
    validate_coverage(task, plan, closure, consumed, programs)?;
    validate_own_shapes(task, plan, closure, consumed, programs)?;
    Ok((ScriptRepairs(repairs), rows))
}

/// The task's own node must be published whole: every shape the
/// scheduler's rule and the publisher's own phase graphs name for it.
/// [`validate_coverage`] only asks for one linked library artifact per
/// package, which a node short of a library shape or of its build script's
/// other spelling still satisfies — and a node counted complete short of
/// either fails every consumer that asks for the missing key.
///
/// What covers a shape: the own artifacts of the plan (each at its
/// invocation spellings), the task's completed local programs, and — for
/// the build script, which a consumption prefetch may serve instead of
/// compiling — the shapes the signed index records for the vouched own
/// script claims.
fn validate_own_shapes(
    task: &BuildTaskPayload,
    plan: &[PlannedArtifact],
    closure: &DependencyClosure,
    consumed: &[ConsumedArtifact],
    programs: &crate::dep_scan::ProgramClaims,
) -> stow_types::error::Result<()> {
    use crate::shapes::Evidence;
    let mut evidence = Vec::new();
    let dispatched_version = task.version.as_semver();
    for artifact in plan.iter().filter(|artifact| {
        artifact.crate_name == task.crate_name
            && artifact.crate_version.as_semver() == dispatched_version
    }) {
        let script = artifact.kind == stow_types::artifact::ArtifactKind::BuildScript;
        evidence.extend(
            artifact
                .unit_shape
                .invocation_shapes(artifact.shared_invocations)
                .map(|shape| Evidence {
                    script,
                    shape,
                    c_metadata: artifact.c_metadata.to_string(),
                }),
        );
    }
    evidence.extend(programs.completed.iter().map(|program| Evidence {
        script: false,
        shape: program.unit_shape,
        c_metadata: program.c_metadata.to_string(),
    }));
    // A script that reads its manifest directory is compiled and never
    // planned: the build's statement that it compiled one is what covers
    // the spelling.
    evidence.extend(programs.local_scripts.iter().map(|script| Evidence {
        script: true,
        shape: stow_types::public_cache::UnitShape {
            side: stow_types::public_cache::UnitSide::Host,
            invocation: script.invocation,
            kind: stow_types::public_cache::UnitKind::Linked,
        },
        c_metadata: script.c_metadata.clone(),
    }));
    for claim in consumed.iter().filter(|claim| {
        claim.kind == stow_types::artifact::ArtifactKind::BuildScript
            && canonical_crate_name(claim.crate_name.as_str())
                == canonical_crate_name(task.crate_name.as_str())
            && claim.crate_version == task.version.to_string()
    }) {
        // The claim covers the spellings whose phases were served it. The
        // vouching row's own label says nothing here: a script is looked up
        // by its key alone, so a row published under either spelling serves
        // both when their keys agree.
        evidence.extend(claim.invocations.iter().map(|&invocation| Evidence {
            script: true,
            shape: stow_types::public_cache::UnitShape {
                side: stow_types::public_cache::UnitSide::Host,
                invocation,
                kind: stow_types::public_cache::UnitKind::Linked,
            },
            c_metadata: claim.c_metadata.clone(),
        }));
    }
    closure.own_shapes().gap(&evidence).map_or(Ok(()), |gap| {
        Err(stow_types::stow_error!("{}", gap.refusal(task, "the plan")))
    })
}

fn validate_coverage(
    task: &BuildTaskPayload,
    plan: &[PlannedArtifact],
    closure: &DependencyClosure,
    consumed: &[ConsumedArtifact],
    programs: &crate::dep_scan::ProgramClaims,
) -> stow_types::error::Result<()> {
    // Containment alone lets a strict subset through: a plan that dropped a
    // compiled crate would still satisfy every check above. Every lib
    // package the trusted pipeline compiled must appear with a build-phase
    // (`link` emit) artifact — a check-phase `dep-info,metadata` entry does
    // not carry the rlib the plan exists to ship — or carry an index-vouched
    // `link` consumed claim, which is the same crate already published.
    for (name, version) in closure.lib_packages() {
        let has_build_artifact = plan.iter().any(|artifact| {
            artifact.crate_name.as_str() == name.as_str()
                && artifact.crate_version.as_semver() == version
                && artifact.kind != stow_types::artifact::ArtifactKind::BuildScript
                && artifact.emit.iter().any(|emit| emit == "link")
        }) || consumed.iter().any(|claim| {
            claim.crate_name.as_str() == name.as_str()
                && claim.crate_version == version.to_string()
                && claim.kind != stow_types::artifact::ArtifactKind::BuildScript
                && claim.emit.iter().any(|emit| emit == "link")
        }) || programs.completed.iter().chain(&programs.compiled).any(
            |program| {
                program.node.crate_name.as_str() == name.as_str()
                    && program.node.version.as_semver() == version
                    && program.unit_shape.kind == stow_types::public_cache::UnitKind::Linked
            },
        );
        if !has_build_artifact {
            return Err(stow_types::stow_error!(
                "plan has no build-phase artifact for {} {}, a library package in the resolved closure of {} {}",
                name,
                version,
                task.crate_name,
                task.version
            ));
        }
    }
    Ok(())
}

fn validate_program_claims(
    task: &BuildTaskPayload,
    closure: &DependencyClosure,
    programs: &crate::dep_scan::ProgramClaims,
    slices: &[IndexSlice],
) -> stow_types::error::Result<()> {
    for program in programs.completed.iter().chain(&programs.compiled) {
        if !closure.is_proc_macro(
            program.node.crate_name.as_str(),
            program.node.version.as_semver(),
        ) || !closure.contains(
            program.node.crate_name.as_str(),
            program.node.version.as_semver(),
        ) {
            return Err(stow_types::stow_error!(
                "local program {} is not a proc macro in the verified closure",
                program.node.crate_name
            ));
        }
        program.verified_task_id()?;
    }
    for program in &programs.completed {
        if program.node != task.task_node_identity()
            || program.task_id()? != task.task_id
            || program.dependency_identity()? != *closure.dependency_identity()
        {
            return Err(stow_types::stow_error!(
                "completed local program does not belong to task {}",
                task.task_id
            ));
        }
    }
    if programs.compiled.is_empty() {
        return Ok(());
    }
    let graph = task.verified_dependency_graph()?;
    for program in &programs.compiled {
        let id = program.task_id()?;
        if !(1..graph.nodes().len()).any(|index| graph.task_id(index) == Some(id.as_str()))
            || !slices.iter().any(|slice| {
                slice.index.header.target == program.node.target
                    && slice.index.header.rustc_version == program.node.rustc_version
                    && slice.index.local_programs.contains(program)
            })
        {
            return Err(stow_types::stow_error!(
                "locally compiled program {id} matches no signed dependency declaration"
            ));
        }
    }
    Ok(())
}

/// A row for the dispatched task's own node must carry `task`'s feature
/// set exactly — the feature set the task's unit resolved at, which is
/// the label the row will be looked up by. Anything else (for example
/// the invocation's `--cfg feature="…"` scan, which build-script
/// `cargo:rustc-cfg=feature` output can enter, stow#611) is a mislabel
/// the publish refuses, named by both sets.
fn validate_own_node_features(
    task: &BuildTaskPayload,
    artifact: &PlannedArtifact,
) -> stow_types::error::Result<()> {
    let dispatched_version = task.version.as_semver();
    let own_node = artifact.crate_name == task.crate_name
        && artifact.crate_version.as_semver() == dispatched_version;
    if own_node && artifact.features_json != task.features_json {
        return Err(stow_types::stow_error!(
            "planned artifact {} for the task's own crate {} {} carries features {} but the task dispatched {}",
            artifact.oci_reference,
            artifact.crate_name,
            artifact.crate_version,
            artifact.features_json.raw(),
            task.features_json.raw(),
        ));
    }
    Ok(())
}

/// Compare only after binding the plan's edges. An owner is checked
/// separately, since host and target twins have different task graphs.
pub fn same_compiler_inputs(
    plan: &PlannedArtifact,
    old: &stow_types::bundle::ArtifactBlobConfig,
) -> bool {
    old.compile_key == plan.compile_key
        && old.crate_name == plan.crate_name
        && old.crate_version == plan.crate_version
        && old.c_metadata == plan.c_metadata
        && old.extra_filename == plan.extra_filename
        && old.target == plan.target
        && old.rustc_version == plan.rustc_version
        && old.features_json == plan.features_json
        && old.dependency_c_metadata_json == plan.dependency_c_metadata_json
        && old.dependency_compile_keys_json == plan.dependency_compile_keys_json
        && old.profile == plan.profile
        && old.emit == plan.emit
        && old.kind == plan.kind
        && old.crate_types == plan.crate_types
        && old.native == plan.native
        && old.env_deps == plan.env_deps
        && old.native_archive.is_none()
        && old
            .outputs
            .iter()
            .map(|f| (&f.file_name, &f.media_type))
            .eq(plan
                .outputs
                .iter()
                .map(|o| (&o.bundle_file.file_name, &o.bundle_file.media_type)))
}

fn pinned_target_twin(
    plan: &PlannedArtifact,
    input: &stow_types::bundle::ArtifactBlobConfig,
) -> bool {
    use stow_types::public_cache::{UnitInvocation, UnitKind, UnitShape, UnitSide};
    let explicit_host = UnitShape {
        side: UnitSide::Host,
        invocation: UnitInvocation::Target,
        kind: UnitKind::Linked,
    };
    let target = stow_types::task_graph::TaskNodeIdentity::of_published_row(
        &input.crate_name,
        &input.crate_version,
        &input.features_json,
        &input.target,
        &input.rustc_version,
        UnitSide::Target,
        plan.node_profile.clone(),
    );
    plan.kind == stow_types::artifact::ArtifactKind::Rlib
        && plan.unit_shape == explicit_host
        && !plan.shared_invocations
        && plan
            .dependency_task_ids
            .contains(&target.task_id(&input.dependency_identity))
        && same_compiler_inputs(plan, input)
}

type VerifiedOutput = (
    stow_types::identity::CMetadata,
    stow_types::identity::TargetTriple,
    Option<String>,
);

pub fn bound_instance<'a>(
    key: &str,
    instance: Option<&'a str>,
) -> stow_types::error::Result<&'a str> {
    instance.ok_or_else(|| {
        stow_types::stow_error!(
            "dependency {key} has no published output instance for its local proc macro"
        )
    })
}

fn verified_dependency<'a>(
    parent: &stow_types::identity::CrateName,
    key: &stow_types::identity::DependencyCompileKeyIdentity,
    known: &'a BTreeMap<String, VerifiedOutput>,
) -> stow_types::error::Result<&'a VerifiedOutput> {
    let output = known.get(&key.compile_key).ok_or_else(|| {
        stow_types::stow_error!("unverified edge from {parent} to {}", key.compile_key)
    })?;
    let (metadata, _, instance) = output;
    if stow_types::public_cache::stable_c_metadata_for_compile_key(&key.compile_key)?
        != metadata.as_str()
    {
        return Err(stow_types::stow_error!(
            "invalid dependency metadata for {}",
            key.crate_name
        ));
    }
    bound_instance(&key.compile_key, instance.as_deref())?;
    Ok(output)
}

fn bind_plan(
    plan: &mut PlannedArtifact,
    known: &BTreeMap<String, VerifiedOutput>,
) -> stow_types::error::Result<()> {
    use stow_types::bundle::PublishedDependency;
    use stow_types::identity::DependencyCompileKeyIdentity;
    let keys: Vec<DependencyCompileKeyIdentity> =
        serde_json::from_str(&plan.dependency_compile_keys_json)?;
    let mut bindings = Vec::with_capacity(keys.len());
    for key in keys {
        let (_, target, instance) = verified_dependency(&plan.crate_name, &key, known)?;
        bindings.push(PublishedDependency {
            key,
            target: target.clone(),
            instance: instance.clone(),
        });
    }
    PublishedDependency::validate(
        &bindings,
        &plan.compile_key,
        &plan.dependency_c_metadata_json,
    )?;
    plan.dependency_compile_keys_json = serde_json::to_string(&bindings)?;

    Ok(())
}

/// Replace the untrusted list of keys with the actual verified instances.
/// Same-task outputs have already been hashed by the stage reader.
pub fn bind_outputs(
    plans: &mut [PlannedArtifact],
    consumed: &[stow_types::bundle::ArtifactBlobConfig],
    programs: &crate::dep_scan::ProgramClaims,
) -> stow_types::error::Result<()> {
    use stow_types::bundle::outputs_instance_digest;
    let mut known = BTreeMap::new();
    let mut register = |key: &str,
                        metadata: &stow_types::identity::CMetadata,
                        target: &stow_types::identity::TargetTriple,
                        instance: Option<String>| {
        let value = (metadata.clone(), target.clone(), instance);
        if let Some(old) = known.insert(key.to_owned(), value.clone())
            && old != value
        {
            return Err(stow_types::stow_error!(
                "conflicting dependency outputs for {key}"
            ));
        }
        Ok(())
    };
    for plan in plans.iter() {
        register(
            &plan.compile_key,
            &plan.c_metadata,
            &plan.target,
            Some(outputs_instance_digest(
                plan.outputs.iter().map(|o| o.bundle_file.sha256.as_str()),
            )),
        )?;
    }
    // A host wrapper may compile a linked library and also consume its
    // target twin. Withhold a disputed key from every edge lookup until
    // we can check the two owners against the fully bound plan.
    let mut twins = BTreeMap::new();
    for input in consumed {
        if let Err(conflict) = register(
            &input.compile_key,
            &input.c_metadata,
            &input.target,
            Some(input.output_instance()),
        ) {
            let Some(at) = plans
                .iter()
                .position(|p| p.compile_key == input.compile_key)
            else {
                return Err(conflict);
            };
            if twins
                .insert(input.compile_key.as_str(), (at, input, conflict))
                .is_some()
            {
                return Err(stow_types::stow_error!(
                    "duplicate target twin {}",
                    input.compile_key
                ));
            }
        }
    }
    for program in programs.compiled.iter().chain(&programs.completed) {
        register(
            &program.compile_key,
            &program.c_metadata,
            &program.node.target,
            None,
        )?;
    }
    for key in twins.keys() {
        known.remove(*key);
    }
    for input in consumed {
        for dep in input.published_dependencies()? {
            bound_instance(&dep.key.compile_key, dep.instance.as_deref())?;
            if twins.contains_key(dep.key.compile_key.as_str()) {
                return Err(stow_types::stow_error!(
                    "ambiguous dependency outputs for {}",
                    dep.key.compile_key
                ));
            }
            // A consumed unit must account for its own inputs, even when
            // another shape of the same package covered the link claim.
            let (_, target, instance) = verified_dependency(&input.crate_name, &dep.key, &known)?;
            if target != &dep.target || instance != &dep.instance {
                return Err(stow_types::stow_error!(
                    "consumed {} is bound to a different instance of {}",
                    input.crate_name,
                    dep.key.crate_name
                ));
            }
        }
    }
    for plan in plans.iter_mut() {
        bind_plan(plan, &known)?;
    }
    for (at, input, conflict) in twins.into_values() {
        if !pinned_target_twin(&plans[at], input) {
            return Err(conflict);
        }
    }
    Ok(())
}

/// A host lookup changed while the untrusted job ran. The old bytes must
/// still belong to a live task and produce the selected executable.
#[derive(Clone, Copy)]
struct DisplacedScript<'a, 'c> {
    host: &'a IndexSlice,
    selected: &'a stow_types::index::ArtifactIndexRow,
    output: &'c str,
}

impl DisplacedScript<'_, '_> {
    fn owner<'s>(
        &self,
        slice: &'s IndexSlice,
    ) -> Option<(&'s String, &'s stow_types::index::TaskOutput)> {
        let index = &slice.index;
        let header = &self.host.index.header;
        if index.header.rustc_version != header.rustc_version
            || index.header.channel() != header.channel()
            || stow_types::api::runner_family(index.header.target.as_str())?.host_triple()
                != header.target.as_str()
        {
            return None;
        }
        let key = &self.selected.compile_key;
        index.outputs.scripts.iter().find_map(|(id, keys)| {
            let output = keys.get(key)?;
            (output.bundle_digest == self.output
                && !index
                    .outputs
                    .missing
                    .get(id)
                    .is_some_and(|m| m.contains_key(key)))
            .then_some((id, output))
        })
    }
}

/// Current signed slices plus the producer records for scripts displaced
/// between prefetch and publication. These records never enter host lookup.
pub struct ClaimIndex<'a> {
    slices: &'a [IndexSlice],
    policy: &'a stow_types::records::Withdrawals,
    scripts: Vec<(&'a IndexSlice, stow_types::index::ArtifactIndexRow)>,
}

impl<'a> ClaimIndex<'a> {
    pub const fn new(
        slices: &'a [IndexSlice],
        policy: &'a stow_types::records::Withdrawals,
    ) -> Self {
        Self {
            slices,
            policy,
            scripts: Vec::new(),
        }
    }

    fn displaced<'b>(
        &self,
        claim: &'b ConsumedArtifact,
        provisional: bool,
    ) -> Option<DisplacedScript<'a, 'b>> {
        if claim.kind != stow_types::artifact::ArtifactKind::BuildScript
            || self.policy.contains(&claim.bundle_digest)
        {
            return None;
        }
        let host = self.slices.iter().find(|s| {
            let header = &s.index.header;
            header.target.as_str() == claim.target
                && header.rustc_version.as_str() == claim.rustc_version
                && header.provisional == provisional
        })?;
        let selected = host
            .index
            .build_scripts
            .iter()
            .find(|r| r.compile_key == claim.compile_key)?;
        (selected.bundle_digest != claim.bundle_digest && !self.policy.excludes_row(selected))
            .then_some(DisplacedScript {
                host,
                selected,
                output: &claim.bundle_digest,
            })
    }

    pub async fn resolve_scripts<F, S>(
        &mut self,
        claims: &[ConsumedArtifact],
        full_version: &str,
        provisional: bool,
        marker: impl Fn(String) -> F,
        fetch: impl Fn(&'static str) -> S,
    ) -> stow_types::error::Result<()>
    where
        S: std::future::Future<Output = stow_types::error::Result<IndexSlice>>,
        F: std::future::Future<
                Output = stow_types::error::Result<Option<stow_types::records::BuildRecords>>,
            >,
    {
        use futures_util::{StreamExt as _, TryStreamExt as _};
        use stow_types::artifact::ArtifactKind;
        use stow_types::records::record_to_index_row;
        let displaced: Vec<_> = claims
            .iter()
            .filter_map(|c| self.displaced(c, provisional))
            .collect();
        if displaced.is_empty() {
            return Ok(());
        }
        // An iOS task, for example, can own the script a macOS task used.
        // Ask only the other targets of the same runner family, and use
        // their slices for ownership alone. Library pinning stays local.
        let mut targets = BTreeSet::new();
        for entry in &displaced {
            if self.slices.iter().any(|s| entry.owner(s).is_some()) {
                continue;
            }
            if let Some(family) =
                stow_types::api::runner_family(entry.host.index.header.target.as_str())
            {
                for &target in family.targets() {
                    if !self
                        .slices
                        .iter()
                        .any(|s| s.index.header.target.as_str() == target)
                    {
                        targets.insert(target);
                    }
                }
            }
        }
        let siblings = futures_util::future::try_join_all(targets.into_iter().map(fetch)).await?;
        let mut owners = BTreeMap::<_, Vec<_>>::new();
        for entry in displaced {
            if let Some((id, output)) = self
                .slices
                .iter()
                .chain(&siblings)
                .find_map(|s| entry.owner(s))
            {
                owners
                    .entry(id)
                    .or_default()
                    .push((entry.host, entry.selected, output));
            }
        }
        let mut jobs = Vec::with_capacity(owners.len());
        for (id, wanted) in owners {
            let read = marker(id.clone());
            jobs.push(async move { read.await.map(|result| (wanted, result)) });
        }
        let mut reads =
            futures_util::stream::iter(jobs).buffer_unordered(crate::consume::PREFETCH_CONCURRENCY);
        while let Some((wanted, records)) = reads.try_next().await? {
            let Some(records) = records else { continue };
            if records.rustc_full_version.as_deref() != Some(full_version)
                || records.provisional != provisional
            {
                continue;
            }
            for (host, selected, output) in wanted {
                let header = &host.index.header;
                for r in &records.artifacts {
                    if r.artifact_kind == ArtifactKind::BuildScript
                        && r.target == header.target
                        && r.rustc_version == header.rustc_version
                        && r.compile_key == selected.compile_key
                        && r.output_instance == selected.output_instance
                        && r.bundle_digest == output.bundle_digest
                        && r.unit_shape.invocation == output.invocation
                        && !self.policy.excludes_record(r)
                    {
                        let row = record_to_index_row(r);
                        if r.oci_reference != stow_types::registry::row_oci_reference(header, &row)
                        {
                            return Err(stow_types::stow_error!(
                                "inconsistent script reference for {}",
                                r.compile_key
                            ));
                        }
                        self.scripts.push((host, row));
                    }
                }
            }
        }
        Ok(())
    }

    /// The signed index rows that vouch for `claim`: the same crate, version,
    /// compile key and `c_metadata` on the claim's target, at the claim's emit
    /// set and kind.
    fn vouching_rows<'b>(
        &'b self,
        claim: &ConsumedArtifact,
        claim_version: &semver::Version,
    ) -> Vec<(&'b IndexSlice, &'b stow_types::index::ArtifactIndexRow)> {
        self.slices
            .iter()
            .filter(|slice| slice.index.header.target.as_str() == claim.target)
            .flat_map(|slice| {
                slice
                    .index
                    .rows
                    .iter()
                    .chain(&slice.index.build_scripts)
                    .map(move |row| (slice, row))
            })
            .chain(
                self.scripts
                    .iter()
                    .map(|(slice, row)| (*slice, row))
                    .filter(|(slice, _)| slice.index.header.target.as_str() == claim.target),
            )
            .filter(|(_, row)| {
                canonical_crate_name(row.crate_name.as_str())
                == canonical_crate_name(claim.crate_name.as_str())
                && row.version.as_semver() == claim_version
                && row.bundle_digest == claim.bundle_digest
                && row.compile_key == claim.compile_key
                && row.c_metadata.as_str() == claim.c_metadata
                // The claim's emit set is untrusted text and it is
                // what the completeness rule below reads, so it has to
                // be the published artifact's own. Without this a
                // claim could name a metadata-only row's compile key
                // and present it as `link` coverage for a crate whose
                // rlib the index does not have.
                && row.emit == claim.emit
                && row.artifact_kind == claim.kind
            })
            .collect()
    }
}

/// The publisher-side proof behind every `consumed` claim: each claim
/// names a crate inside the task's resolved closure — containment does not
/// weaken — and matches a row of the signed index the publisher pulled
/// itself, at the exact `(crate, version, compile_key, c_metadata,
/// target)` the claim carries. A claim the index does not vouch for is a
/// dropped compile pretending to be a cache hit, and fails the same way a
/// missing build artifact does.
pub fn validate_consumed_claims<'a>(
    task: &BuildTaskPayload,
    closure: &DependencyClosure,
    consumed: &[ConsumedArtifact],
    evidence: &'a ClaimIndex<'_>,
) -> stow_types::error::Result<Vec<crate::consume::Candidate<'a>>> {
    let mut inputs = Vec::with_capacity(consumed.len());
    let withdrawals = evidence.policy;
    let mut seen_compile_keys = BTreeSet::<&str>::new();
    let pinned = if consumed
        .iter()
        .any(|claim| claim.kind != stow_types::artifact::ArtifactKind::BuildScript)
    {
        crate::consume::pinned_dependency_ids(task)?
    } else {
        BTreeSet::new()
    };
    for claim in consumed {
        if withdrawals.contains(&claim.bundle_digest) {
            return Err(stow_types::stow_error!(
                "consumed withdrawn bundle {} for {}",
                claim.bundle_digest,
                claim.crate_name
            ));
        }
        if !seen_compile_keys.insert(claim.compile_key.as_str()) {
            return Err(stow_types::stow_error!(
                "consumed claims name compile key {} twice",
                claim.compile_key
            ));
        }
        if claim.rustc_version != task.rustc_version.as_str() {
            return Err(stow_types::stow_error!(
                "consumed artifact {} was served under rustc {} but the task requires {}",
                claim.crate_name,
                claim.rustc_version,
                task.rustc_version
            ));
        }
        let claim_version = semver::Version::parse(&claim.crate_version).map_err(|_| {
            stow_types::stow_error!(
                "consumed artifact {} carries an unparseable version {}",
                claim.crate_name,
                claim.crate_version
            )
        })?;
        if !closure.contains(claim.crate_name.as_str(), &claim_version) {
            return Err(stow_types::stow_error!(
                "consumed artifact claims crate {} {}, which is not in the resolved closure of {} {} ({} packages)",
                claim.crate_name,
                claim.crate_version,
                task.crate_name,
                task.version,
                closure.package_count()
            ));
        }
        let mut vouching = evidence.vouching_rows(claim, &claim_version);
        vouching.retain(|(_, row)| !withdrawals.excludes_row(row));
        if vouching.is_empty() {
            return Err(stow_types::stow_error!(
                "consumed artifact {} {} (compile_key {}, c_metadata {}, target {}) matches no row of the signed index — a cache hit the index does not vouch for is a dropped compile",
                claim.crate_name,
                claim.crate_version,
                claim.compile_key,
                claim.c_metadata,
                claim.target
            ));
        }
        // A library is served only from a node of the task's pinned
        // subtree (#1415). A compile key records no side, so another
        // node of the same crate can publish the claimed key; the
        // outcome-3 twin is a subtree node like any other (stow#723),
        // and the task's own node never is one — a claim on its own
        // unit means its artifact never compiled, so the plan has
        // nothing to publish. A build script's row names no node side
        // to derive an identity from, so it is vouched by the match
        // alone.
        let mut selected = None;
        for (slice, row) in vouching {
            if claim.kind == stow_types::artifact::ArtifactKind::BuildScript
                || crate::consume::published_by_pinned_node(&pinned, slice, row)?
            {
                selected.get_or_insert((slice, row));
            }
        }
        let Some(row) = selected else {
            return Err(stow_types::stow_error!(
                "consumed artifact {} {} (compile_key {}, target {}) is vouched only by rows of nodes outside the pinned dependency subtree of task {} — a unit is served only from a node the task pins, and never from its own",
                claim.crate_name,
                claim.crate_version,
                claim.compile_key,
                claim.target,
                task.task_id
            ));
        };
        inputs.push(row);
    }
    Ok(inputs)
}

#[cfg(test)]
pub mod tests {
    use std::collections::BTreeSet;

    use stow_types::api::BuildTaskPayload;
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::bundle::{ArtifactBundleFile, STOW_RLIB_MEDIA_TYPE, STOW_RMETA_MEDIA_TYPE};
    use stow_types::identity::{
        CMetadata, CrateName, CrateVersion, DependencyCMetadataJson, FeaturesJson, TargetTriple,
        WireRustcVersion,
    };
    use stow_types::platform::{PanicStrategy, Profile};
    use stow_types::registry::oci_reference;
    use stow_types::upload_plan::{PlannedArtifact, PlannedArtifactOutput};

    use super::ClaimIndex;
    use crate::closure::DependencyClosure;
    use crate::plan::planned_artifact_key;

    fn validate_plan(
        task: &BuildTaskPayload,
        built: &BuildTaskPayload,
        plan: &[PlannedArtifact],
        closure: &DependencyClosure,
        claims: &[crate::dep_scan::ConsumedArtifact],
        slices: &[stow_cli::build_consume::IndexSlice],
        programs: &crate::dep_scan::ProgramClaims,
    ) -> stow_types::error::Result<super::ScriptRepairs> {
        super::validate_plan(
            task,
            built,
            plan,
            closure,
            claims,
            &ClaimIndex::new(slices, &stow_types::records::Withdrawals::default()),
            programs,
        )
        .map(|(repairs, _)| repairs)
    }

    #[test]
    fn a_build_script_keeps_its_nodes_features() {
        let task = task();
        let mut script = planned("demo", "1.0.0");
        script.kind = ArtifactKind::BuildScript;
        script.features_json =
            FeaturesJson::canonicalize(vec!["other".to_owned()]).expect("features");
        assert!(super::validate_own_node_features(&task, &script).is_err());
    }

    #[test]
    fn a_build_script_does_not_cover_its_library() {
        let task = task();
        let mut script = planned("demo", "1.0.0");
        script.kind = ArtifactKind::BuildScript;
        script.crate_types = vec![RustCrateType::Bin];
        script.oci_reference = oci_reference(
            &planned_artifact_key(&script).expect("key"),
            script.c_metadata.as_str(),
        );
        let error = validate_plan(
            &task,
            &task,
            &[script],
            &closure(&[("demo", "1.0.0")]),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .expect_err("a script cannot stand in for the library");
        assert!(
            error.to_string().contains("no build-phase artifact"),
            "{error}"
        );
    }

    #[test]
    fn a_planned_macro_must_agree_with_the_publishers_cargo_graph() {
        let task = task();
        let mut row = planned("demo", "1.0.0");
        let libs = closure(&[("demo", "1.0.0")]);
        let packages = BTreeSet::from([("demo".to_owned(), semver::Version::new(1, 0, 0))]);
        let macros = DependencyClosure::from_packages(packages.clone(), packages.clone(), packages);
        let reject = |row: &PlannedArtifact, graph| {
            let error = validate_plan(
                &task,
                &task,
                std::slice::from_ref(row),
                graph,
                &[],
                &[],
                &crate::dep_scan::ProgramClaims::default(),
            )
            .unwrap_err();
            assert!(error.to_string().contains("proc-macro identity"), "{error}");
        };
        reject(&row, &macros);
        row.kind = ArtifactKind::ProcMacro;
        reject(&row, &macros);
        row.crate_types = vec![RustCrateType::ProcMacro];
        reject(&row, &libs);
    }

    #[test]
    fn a_library_cannot_claim_to_be_a_local_proc_macro() {
        let task = task();
        let programs = crate::dep_scan::ProgramClaims {
            completed: vec![stow_types::records::LocalProcMacro {
                node: task.task_node_identity(),
                dependency_task_ids: Vec::new(),
                dependency_c_metadata_json: DependencyCMetadataJson::default(),
                compile_key: "0".repeat(64),
                c_metadata: CMetadata::parse("0000000000000000").unwrap(),
                unit_shape: planned("demo", "1.0.0").unit_shape,
            }],
            compiled: Vec::new(),
            local_scripts: Vec::new(),
        };
        let error = validate_plan(
            &task,
            &task,
            &[],
            &closure(&[("demo", "1.0.0")]),
            &[],
            &[],
            &programs,
        )
        .expect_err("ordinary library cannot omit its artifact");
        assert!(error.to_string().contains("not a proc macro"), "{error}");
    }

    #[test]
    fn a_local_proc_macro_completes_only_as_a_linked_host_program() {
        use stow_types::public_cache::{UnitKind, UnitSide};
        let mut task = task();
        task.host_side = true;
        task.task_id = task
            .task_node_identity()
            .task_id(&stow_types::identity::DependencyIdentity::leaf().unwrap());
        let packages = BTreeSet::from([("demo".to_owned(), semver::Version::new(1, 0, 0))]);
        let closure =
            DependencyClosure::from_packages(packages.clone(), packages.clone(), packages);
        let compile_key = "0".repeat(64);
        let mut shape = planned("demo", "1.0.0").unit_shape;
        shape.side = UnitSide::Host;
        let mut programs = crate::dep_scan::ProgramClaims {
            completed: vec![stow_types::records::LocalProcMacro {
                node: task.task_node_identity(),
                dependency_task_ids: Vec::new(),
                dependency_c_metadata_json: DependencyCMetadataJson::default(),
                c_metadata: CMetadata::parse(
                    stow_types::public_cache::stable_c_metadata_for_compile_key(&compile_key)
                        .unwrap(),
                )
                .unwrap(),
                compile_key,
                unit_shape: shape,
            }],
            compiled: Vec::new(),
            local_scripts: Vec::new(),
        };
        validate_plan(&task, &task, &[], &closure, &[], &[], &programs)
            .expect("completed host macro needs no downloadable bundle");
        let remote = stow_types::records::BuildRecords {
            rustc_full_version: Some(format!(
                "rustc {} (aaaaaaaaa 2026-08-17)",
                task.rustc_version
            )),
            ..Default::default()
        };
        let local = stow_types::records::BuildRecords {
            local_programs: programs.completed.clone(),
            ..remote.clone()
        };
        assert!(crate::repack::can_repack(&task.rustc_version, [&remote]));
        assert!(!crate::repack::can_repack(
            &task.rustc_version,
            [&local, &remote]
        ));
        assert!(!crate::repack::can_repack(
            &task.rustc_version,
            [&remote, &local]
        ));
        programs.completed[0].unit_shape.side = UnitSide::Target;
        assert!(
            validate_plan(&task, &task, &[], &closure, &[], &[], &programs)
                .unwrap_err()
                .to_string()
                .contains("linked host proc macro")
        );
        programs.completed[0].unit_shape.side = UnitSide::Host;
        programs.completed[0].unit_shape.kind = UnitKind::Unlinked;
        assert!(
            validate_plan(&task, &task, &[], &closure, &[], &[], &programs)
                .unwrap_err()
                .to_string()
                .contains("linked host proc macro")
        );
    }

    #[test]
    fn a_signed_own_script_is_consumable_but_never_covers_the_library() {
        let task = task();
        let library = planned("demo", "1.0.0");
        let row = stow_types::index::ArtifactIndexRow {
            output_instance: Some("a".repeat(64)),
            crate_name: library.crate_name.clone(),
            version: library.crate_version.clone(),
            features_json: library.features_json.clone(),
            dependency_c_metadata_json: library.dependency_c_metadata_json.clone(),
            dependency_task_ids: library.dependency_task_ids.clone(),
            c_metadata: library.c_metadata.clone(),
            compile_key: library.compile_key.clone(),
            bundle_digest: format!("sha256:{}", "0".repeat(64)),
            bundle_size: 4,
            compile_millis: 0,
            artifact_kind: ArtifactKind::BuildScript,
            crate_types: vec![RustCrateType::Bin],
            profile: library.profile.clone(),
            node_profile: library.node_profile.clone(),
            emit: library.emit.clone(),
            unit_shape: stow_types::public_cache::UnitShape {
                side: stow_types::public_cache::UnitSide::Host,
                invocation: stow_types::public_cache::UnitInvocation::Native,
                kind: stow_types::public_cache::UnitKind::Linked,
            },
            min_glibc: None,
        };
        let claim = crate::dep_scan::ConsumedArtifact {
            bundle_digest: row.bundle_digest.clone(),
            kind: ArtifactKind::BuildScript,
            crate_name: task.crate_name.to_string(),
            crate_version: task.version.to_string(),
            compile_key: row.compile_key.clone(),
            c_metadata: row.c_metadata.to_string(),
            target: task.target.to_string(),
            rustc_version: task.rustc_version.to_string(),
            emit: row.emit.clone(),
            invocations: [stow_types::public_cache::UnitInvocation::Native].into(),
        };
        let mut slices = [stow_cli::build_consume::IndexSlice {
            manifest_digest: Some(format!("sha256:{}", "1".repeat(64))),
            index: std::sync::Arc::new(stow_types::index::ArtifactIndex {
                outputs: stow_types::index::TaskOutputs::default(),
                header: stow_types::index::ArtifactIndexHeader {
                    format_version: stow_types::index::ARTIFACT_INDEX_FORMAT_VERSION,
                    target: task.target.clone(),
                    rustc_version: task.rustc_version.clone(),
                    rustc_full_version: None,
                    provisional: false,
                    generated_at: String::new(),
                    generation: 1,
                    row_count: 0,
                },
                rows: Vec::new(),
                build_scripts: vec![row],
                local_programs: Vec::new(),
            }),
        }];
        // The claim covers the spelling whose phase was served the script:
        // the node owes it under the native spelling alone here.
        let closure =
            closure(&[("demo", "1.0.0")]).with_own_shapes(crate::shapes::OwnNodeShapes::new(
                vec![library.unit_shape],
                &[(
                    stow_types::public_cache::UnitInvocation::Native,
                    "check native",
                )],
            ));
        let programs = crate::dep_scan::ProgramClaims::default();
        let claims = [claim];
        validate_plan(
            &task,
            &task,
            std::slice::from_ref(&library),
            &closure,
            &claims,
            &slices,
            &programs,
        )
        .expect("own script can be served while the library compiles");
        let error = validate_plan(&task, &task, &[], &closure, &claims, &slices, &programs)
            .expect_err("a script alone does not complete the library");
        assert!(
            error.to_string().contains("no build-phase artifact"),
            "{error}"
        );

        let key = claims[0].compile_key.clone();
        crate::consume::test_support::mark_script_missing(&mut slices[0], &task.task_id, &key);
        let err = validate_plan(
            &task,
            &task,
            &[library],
            &closure,
            &claims,
            &slices,
            &programs,
        )
        .expect_err("even a verified host hit cannot repair this owner's key");
        assert!(
            err.to_string()
                .contains("must republish missing build-script key"),
            "{err}"
        );
    }

    #[test]
    fn a_cross_target_repair_requires_the_exact_script_even_without_claims() {
        use stow_types::public_cache::UnitInvocation;
        let task = nix_cross_task();
        let closure =
            closure(&[("nix", "0.31.3")]).with_own_shapes(owed(&task, &[UnitInvocation::Target]));
        let mut slice = crate::consume::test_support::index_slice(Vec::new());
        let index = std::sync::Arc::make_mut(&mut slice.index);
        index.header.target = task.target.clone();
        index.header.rustc_version = task.rustc_version.clone();
        let rebuilt = script(&task, UnitInvocation::Target, NATIVE_SCRIPT);
        crate::consume::test_support::mark_script_missing(
            &mut slice,
            &task.task_id,
            &rebuilt.compile_key,
        );
        let check = |plan: &[PlannedArtifact]| {
            validate_plan(
                &task,
                &task,
                plan,
                &closure,
                &[],
                std::slice::from_ref(&slice),
                &crate::dep_scan::ProgramClaims::default(),
            )
        };
        let mut plan = own_libraries(&task);
        assert!(
            check(&plan)
                .unwrap_err()
                .to_string()
                .contains("must republish")
        );
        plan.push(rebuilt);
        let repairs = check(&plan).expect("the owner supplies the exact script");
        let mut records = records_for(&plan).artifacts;
        let script = records.last_mut().unwrap();
        script.output_instance = Some("a".repeat(64));
        repairs
            .verify(&records, &stow_types::records::Withdrawals::default())
            .expect("fresh script");
        records.last_mut().unwrap().bundle_digest = format!("sha256:{}", "e".repeat(64));
        assert!(
            repairs
                .verify(&records, &stow_types::records::Withdrawals::default())
                .is_err()
        );
        records.pop();
        assert!(
            repairs
                .verify(&records, &stow_types::records::Withdrawals::default())
                .is_err()
        );
        plan.last_mut().unwrap().compile_key = "f".repeat(64);
        assert!(check(&plan).is_err());
    }

    /// The claim a build makes for having been served `row`.
    fn claim_for(row: &stow_types::index::ArtifactIndexRow) -> crate::dep_scan::ConsumedArtifact {
        crate::dep_scan::ConsumedArtifact {
            bundle_digest: row.bundle_digest.clone(),
            kind: row.artifact_kind.clone(),
            crate_name: row.crate_name.to_string(),
            crate_version: row.version.to_string(),
            compile_key: row.compile_key.clone(),
            c_metadata: row.c_metadata.to_string(),
            target: crate::consume::test_support::SLICE_TARGET.to_owned(),
            rustc_version: "1.99.0".to_owned(),
            emit: row.emit.clone(),
            invocations: [row.unit_shape.invocation].into(),
        }
    }

    fn shared_script() -> (
        BuildTaskPayload,
        stow_types::records::BuildRecords,
        crate::dep_scan::ConsumedArtifact,
        [stow_cli::build_consume::IndexSlice; 2],
    ) {
        use crate::consume::test_support::index_slice;
        use stow_types::public_cache::UnitInvocation;
        use stow_types::records::record_to_index_row;
        let task = nix_cross_task();
        let script = script(&task, UnitInvocation::Target, EXPLICIT_SCRIPT);
        let mut records = records_for(&[script]);
        let compiler = "rustc 1.99.0 (test)";
        records.rustc_full_version = Some(compiler.into());
        let record = &records.artifacts[0];
        let row = record_to_index_row(record);
        let mut claim = claim_for(&row);
        claim.target = record.target.to_string();
        claim.rustc_version = task.rustc_version.to_string();
        let mut slices = [index_slice(vec![]), index_slice(vec![])];
        for slice in &mut slices {
            std::sync::Arc::make_mut(&mut slice.index)
                .header
                .rustc_version = task.rustc_version.clone();
        }
        let host = std::sync::Arc::make_mut(&mut slices[0].index);
        host.header.target = record.target.clone();
        let mut selected = row.clone();
        selected.bundle_digest = stow_types::registry::sha256_digest(b"other owner");
        host.build_scripts.push(selected);
        let owner = std::sync::Arc::make_mut(&mut slices[1].index);
        owner.header.target = task.target.clone();
        let output = stow_types::index::TaskOutput {
            bundle_digest: row.bundle_digest.clone(),
            invocation: UnitInvocation::Target,
        };
        owner
            .outputs
            .scripts
            .entry(task.task_id.clone())
            .or_default()
            .insert(row.compile_key, output);
        (task, records, claim, slices)
    }

    #[test]
    fn a_sibling_can_prove_a_live_script_but_never_a_withdrawal() {
        use crate::consume::test_support::index_slice;
        let (task, records, claim, slices) = shared_script();
        let compiler = records.rustc_full_version.as_deref().unwrap();
        let closure = closure(&[("nix", "0.31.3")]);
        // A native consumer initially pulled only the host. The iOS owner
        // can prove the script without making any of its libraries eligible.
        let policy = stow_types::records::Withdrawals::default();
        let mut native = ClaimIndex::new(&slices[..1], &policy);
        let claims = std::slice::from_ref(&claim);
        smol::block_on(native.resolve_scripts(
            claims,
            compiler,
            false,
            |id| crate::local_server::tests::read_marker(&task, Some(&records), id),
            |target| {
                let mut sibling = slices[1].clone();
                if target != task.target.as_str() {
                    sibling = index_slice(vec![]);
                    std::sync::Arc::make_mut(&mut sibling.index).header.target =
                        TargetTriple::parse(target).unwrap();
                }
                std::future::ready(Ok(sibling))
            },
        ))
        .unwrap();
        let rows = super::validate_consumed_claims(&task, &closure, claims, &native).unwrap();
        assert_eq!(rows[0].1.bundle_digest, claim.bundle_digest);
        assert_eq!(native.slices.len(), 1);
        let policy = stow_types::records::Withdrawals::parse(&claim.bundle_digest).unwrap();
        let mut withdrawn = ClaimIndex::new(&slices, &policy);
        smol::block_on(withdrawn.resolve_scripts(
            claims,
            compiler,
            false,
            |_| std::future::ready(Err(stow_types::stow_error!("unexpected marker lookup"))),
            |_| std::future::ready(Err(stow_types::stow_error!("unexpected sibling lookup"))),
        ))
        .unwrap();
        assert!(super::validate_consumed_claims(&task, &closure, claims, &withdrawn).is_err());
    }

    #[test]
    fn a_displaced_script_requires_both_a_live_owner_and_its_signed_bytes() {
        use crate::consume::test_support::index_slice;
        use stow_types::public_cache::UnitInvocation;
        let (task, records, claim, mut slices) = shared_script();
        let compiler = records.rustc_full_version.as_deref().unwrap();
        let selected = slices[0].index.build_scripts[0].clone();
        let closure = closure(&[("nix", "0.31.3")]);
        let accepts = |slices: &[stow_cli::build_consume::IndexSlice],
                       claim: &crate::dep_scan::ConsumedArtifact,
                       records: Option<&stow_types::records::BuildRecords>| {
            let claims = std::slice::from_ref(claim);
            let policy = stow_types::records::Withdrawals::default();
            let mut index = ClaimIndex::new(slices, &policy);
            smol::block_on(index.resolve_scripts(
                claims,
                compiler,
                false,
                |id| crate::local_server::tests::read_marker(&task, records, id),
                |target| {
                    let mut other = index_slice(vec![]);
                    std::sync::Arc::make_mut(&mut other.index).header.target =
                        TargetTriple::parse(target).unwrap();
                    std::future::ready(Ok(other))
                },
            ))
            .unwrap();
            super::validate_consumed_claims(&task, &closure, claims, &index).is_ok()
        };
        assert!(accepts(&slices, &claim, Some(&records)));
        assert_eq!(slices[0].index.build_scripts, [selected]);
        assert!(!accepts(&slices, &claim, None));
        assert!(!accepts(&slices[..1], &claim, Some(&records)));
        let changes: &[fn(&mut stow_types::records::BuildRecords)] = &[
            |r| r.artifacts[0].output_instance = None,
            |r| r.artifacts[0].output_instance = Some("c".repeat(64)),
            |r| r.artifacts[0].unit_shape.invocation = UnitInvocation::Native,
            |r| r.artifacts[0].bundle_digest = stow_types::registry::sha256_digest(b"superseded"),
            |r| r.artifacts[0].emit.clear(),
            |r| r.artifacts[0].artifact_kind = ArtifactKind::Rlib,
            |r| r.provisional = true,
            |r| r.rustc_full_version = None,
        ];
        for change in changes {
            let mut invalid = records.clone();
            change(&mut invalid);
            assert!(!accepts(&slices, &claim, Some(&invalid)));
        }
        let owner = std::sync::Arc::make_mut(&mut slices[1].index);
        let output = owner.outputs.scripts[&task.task_id][&claim.compile_key].clone();
        owner
            .outputs
            .missing
            .entry(task.task_id.clone())
            .or_default()
            .insert(claim.compile_key.clone(), output);
        assert!(!accepts(&slices, &claim, Some(&records)));
    }

    #[test]
    fn a_replacement_digest_cannot_vouch_for_a_consumed_bundle() {
        use crate::consume::test_support::{index_slice, itoa_row, twin_row, twinned_host_task};
        let old = itoa_row();
        let mut new = itoa_row();
        new.bundle_digest = stow_types::registry::sha256_digest(b"rebuilt");
        assert_ne!(new.bundle_digest, old.bundle_digest);
        let claims = [claim_for(&twin_row()), claim_for(&old)];
        let closure = closure(&[("serde", "1.0.229"), ("itoa", "1.0.18")]);
        let task = twinned_host_task();
        let current = [index_slice(vec![twin_row(), new])];
        super::validate_consumed_claims(
            &task,
            &closure,
            &claims,
            &ClaimIndex::new(&current, &stow_types::records::Withdrawals::default()),
        )
        .expect_err("old dependency vouched for by different bundle bytes");
    }

    /// #1415 result A: the pinned twin's unit is claimed and the twin's own
    /// row vouches for it, although unrelated host and target nodes of the
    /// same crate published the same compile key.
    #[test]
    fn a_pinned_twins_claim_stands_beside_other_nodes_rows_at_its_key() {
        use crate::consume::test_support::{
            index_slice, itoa_row, serde_row, twin_row, twinned_host_task,
        };
        use stow_types::public_cache::UnitSide;
        let task = twinned_host_task();
        let slices = [index_slice(vec![
            itoa_row(),
            serde_row(UnitSide::Host, vec!["itoa-1.0.17-unpinned".to_owned()]),
            serde_row(UnitSide::Target, vec!["bytes-1.11.0-unpinned".to_owned()]),
            twin_row(),
        ])];
        let closure = closure(&[("serde", "1.0.229"), ("itoa", "1.0.18")]);
        let policy = stow_types::records::Withdrawals::default();
        let index = ClaimIndex::new(&slices, &policy);
        let inputs = super::validate_consumed_claims(
            &task,
            &closure,
            &[claim_for(&twin_row()), claim_for(&itoa_row())],
            &index,
        )
        .expect("a claim vouched by a node of the pinned subtree stands");
        assert_eq!(inputs[0].1, &twin_row());
        assert_eq!(inputs[1].1, &itoa_row());
    }

    /// #1415 result B: the task's own unit's key, published by a target
    /// node the task does not pin, vouches for nothing — and the task's
    /// own published row cannot be claimed either.
    #[test]
    fn a_claim_vouched_only_by_nodes_outside_the_subtree_is_rejected() {
        use crate::consume::test_support::{
            index_slice, itoa_row, own_row, serde_row, twinned_host_task,
        };
        use stow_types::public_cache::UnitSide;
        let task = twinned_host_task();
        let closure = closure(&[("serde", "1.0.229"), ("itoa", "1.0.18")]);

        let unpinned = serde_row(UnitSide::Target, vec!["bytes-1.11.0-unpinned".to_owned()]);
        let slices = [index_slice(vec![itoa_row(), unpinned.clone()])];
        let error = super::validate_consumed_claims(
            &task,
            &closure,
            &[claim_for(&unpinned)],
            &ClaimIndex::new(&slices, &stow_types::records::Withdrawals::default()),
        )
        .expect_err("a row of a node the task does not pin cannot vouch");
        assert!(
            error
                .to_string()
                .contains("outside the pinned dependency subtree"),
            "{error}"
        );

        let own = own_row();
        let slices = [index_slice(vec![itoa_row(), own.clone()])];
        let error = super::validate_consumed_claims(
            &task,
            &closure,
            &[claim_for(&own)],
            &ClaimIndex::new(&slices, &stow_types::records::Withdrawals::default()),
        )
        .expect_err("the task's own unit is never served to it");
        assert!(
            error
                .to_string()
                .contains("outside the pinned dependency subtree"),
            "{error}"
        );
    }

    /// `nix 0.31.3 ["fs"]` on the darwin runner's own triple: a native
    /// target-side node whose crate owns a build script.
    pub fn nix_task(
        explicit_spelling: stow_types::public_cache::ExplicitSpelling,
    ) -> BuildTaskPayload {
        BuildTaskPayload {
            task_id: "nix-0.31.3-fs".to_owned(),
            crate_name: CrateName::parse("nix").unwrap(),
            version: CrateVersion::new(semver::Version::new(0, 31, 3)),
            features_json: FeaturesJson::canonicalize(vec!["fs".to_owned()]).unwrap(),
            target: TargetTriple::parse("aarch64-apple-darwin").unwrap(),
            explicit_spelling,
            ..task()
        }
    }

    /// The same node built for iOS from the darwin runner: a cross triple.
    pub fn nix_cross_task() -> BuildTaskPayload {
        BuildTaskPayload {
            target: TargetTriple::parse("aarch64-apple-ios").unwrap(),
            ..nix_task(stow_types::public_cache::ExplicitSpelling::KeysAsNative)
        }
    }

    /// Everything `task`'s node owes: the scheduler's library rule and a
    /// build script under each of `script_spellings`.
    fn owed(
        task: &BuildTaskPayload,
        script_spellings: &[stow_types::public_cache::UnitInvocation],
    ) -> crate::shapes::OwnNodeShapes {
        let library = stow_types::public_cache::required_unit_shapes(
            task.host_side,
            stow_types::public_cache::UnitInvocation::for_task(
                task.target.as_str(),
                stow_types::api::runner_family(task.target.as_str())
                    .expect("a CI target")
                    .host_triple(),
            ),
            task.explicit_spelling,
        );
        let cross = stow_types::api::runner_family(task.target.as_str())
            .expect("a CI target")
            .host_triple()
            != task.target.as_str();
        let scripts = script_spellings
            .iter()
            .map(|&invocation| {
                use stow_types::public_cache::UnitInvocation::{Native, Target};
                let phase = match (invocation, cross) {
                    (Native, _) => "check native",
                    (Target, false) => "check explicit --target compile-time dependencies",
                    (Target, true) => "check task-spelled",
                };
                (invocation, phase)
            })
            .collect::<Vec<_>>();
        crate::shapes::OwnNodeShapes::new(library, &scripts)
    }

    fn metadata_only(artifact: &mut PlannedArtifact) {
        artifact.emit = vec!["dep-info".to_owned(), "metadata".to_owned()];
        let file = &mut artifact.outputs[0].bundle_file;
        file.file_name = format!("lib{}.rmeta", artifact.crate_name);
        file.media_type = STOW_RMETA_MEDIA_TYPE.to_owned();
    }

    /// An own artifact of `task` at `shape`; a script when `script`.
    /// `c_metadata` tells two scripts apart.
    fn own_artifact(
        task: &BuildTaskPayload,
        shape: stow_types::public_cache::UnitShape,
        script: bool,
        c_metadata: &str,
    ) -> PlannedArtifact {
        let mut artifact = planned(task.crate_name.as_str(), &task.version.to_string());
        artifact.features_json = task.features_json.clone();
        artifact.rustc_version = task.rustc_version.clone();
        artifact.target = if script {
            TargetTriple::parse("aarch64-apple-darwin").unwrap()
        } else {
            task.target.clone()
        };
        artifact.c_metadata = CMetadata::parse(c_metadata).unwrap();
        artifact.unit_shape = shape;
        if shape.kind != stow_types::public_cache::UnitKind::Linked {
            metadata_only(&mut artifact);
        }
        if script {
            artifact.kind = ArtifactKind::BuildScript;
            artifact.crate_types = vec![RustCrateType::Bin];
        }
        artifact.oci_reference = oci_reference(
            &planned_artifact_key(&artifact).unwrap(),
            artifact.c_metadata.as_str(),
        );
        artifact
    }

    /// The own library artifacts the scheduler's rule asks of `task`.
    pub fn own_libraries(task: &BuildTaskPayload) -> Vec<PlannedArtifact> {
        owed(task, &[])
            .library()
            .iter()
            .enumerate()
            .map(|(index, &shape)| own_artifact(task, shape, false, &format!("1{index:015x}")))
            .collect()
    }

    pub fn script(
        task: &BuildTaskPayload,
        invocation: stow_types::public_cache::UnitInvocation,
        c_metadata: &str,
    ) -> PlannedArtifact {
        own_artifact(
            task,
            stow_types::public_cache::UnitShape {
                side: stow_types::public_cache::UnitSide::Host,
                invocation,
                kind: stow_types::public_cache::UnitKind::Linked,
            },
            true,
            c_metadata,
        )
    }

    fn validate_with(
        task: &BuildTaskPayload,
        plan: &[PlannedArtifact],
        owed: crate::shapes::OwnNodeShapes,
    ) -> stow_types::error::Result<()> {
        let closure = closure(&[("nix", "0.31.3")]).with_own_shapes(owed);
        validate_plan(
            task,
            task,
            plan,
            &closure,
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .map(|_| ())
    }

    #[test]
    fn generated_inputs_follow_the_covered_invocations_and_compiler_identity() {
        let mut task = nix_task(stow_types::public_cache::ExplicitSpelling::KeysAsNative);
        task.host_side = true;
        let mut plan = own_libraries(&task);
        assert_eq!(plan.len(), 2);
        for (row, digit) in plan.iter_mut().zip(["1", "2"]) {
            row.compile_key = digit.repeat(64);
            row.native = Some(stow_types::artifact::NativeArtifacts {
                out_dir_files: vec![stow_types::artifact::OutDirFile {
                    relative_path: "parser.o".to_owned(),
                    sha256: digit.repeat(64),
                }],
                static_libs: Vec::new(),
                cargo_directives: Vec::new(),
                dep_env_vars: std::collections::BTreeMap::new(),
                original_out_dir: std::path::PathBuf::new(),
            });
        }
        super::validate_native_inputs(&task, &plan).expect("independent host builds");
        for i in 0..2 {
            plan[i].shared_invocations = true;
            assert!(super::validate_native_inputs(&task, &plan).is_err());
            plan[i].shared_invocations = false;
        }
        plan[1].compile_key = plan[0].compile_key.clone();
        assert!(super::validate_native_inputs(&task, &plan).is_err());
        plan[1].native = plan[0].native.clone();
        super::validate_native_inputs(&task, &plan).expect("identical inputs under one key");
    }

    #[test]
    fn refuse_divergent_generated_inputs_before_publication() {
        let task = nix_task(stow_types::public_cache::ExplicitSpelling::KeysAsNative);
        let mut plan = own_libraries(&task);
        let file = stow_types::artifact::OutDirFile {
            relative_path: "embedded_locales.rs".to_owned(),
            sha256: "a".repeat(64),
        };
        for row in &mut plan {
            row.native = Some(stow_types::artifact::NativeArtifacts {
                static_libs: Vec::new(),
                cargo_directives: Vec::new(),
                dep_env_vars: std::collections::BTreeMap::new(),
                out_dir_files: vec![file.clone()],
                original_out_dir: std::path::PathBuf::new(),
            });
        }
        validate_with(&task, &plan, owed(&task, &[])).expect("identical generated inputs");
        plan[0].native.as_mut().unwrap().out_dir_files[0].sha256 = "b".repeat(64);
        let err =
            validate_with(&task, &plan, owed(&task, &[])).expect_err("check and build disagree");
        assert!(err.to_string().contains("unshareable node"), "{err}");
        assert!(super::validate_generated_files(&[file.clone(), file.clone()]).is_err());
        let mut invalid = file;
        invalid.relative_path = "../input".to_owned();
        assert!(super::validate_generated_files(&[invalid.clone()]).is_err());
        invalid.relative_path = "input".to_owned();
        invalid.sha256 = "g".repeat(64);
        assert!(super::validate_generated_files(&[invalid]).is_err());
    }

    pub const NATIVE_SCRIPT: &str = "22aac6cb837ae789";
    pub const EXPLICIT_SCRIPT: &str = "1db9eff5aaaaaaaa";

    /// The defect: a native node published its native script alone, and
    /// the explicit `--target` spelling's script — keyed apart through the
    /// build dependency `cfg_aliases` — was never published.
    #[test]
    fn a_native_node_with_only_its_native_script_is_refused() {
        use stow_types::public_cache::{ExplicitSpelling, UnitInvocation};
        let task = nix_task(ExplicitSpelling::KeysAsNative);
        let mut plan = own_libraries(&task);
        plan.push(script(&task, UnitInvocation::Native, NATIVE_SCRIPT));
        let owed = || owed(&task, &[UnitInvocation::Native, UnitInvocation::Target]);
        let error = validate_with(&task, &plan, owed()).expect_err("the explicit script is owed");
        assert_eq!(
            error.to_string(),
            "task nix-0.31.3-fs (nix 0.31.3 [\"fs\"], target side of aarch64-apple-darwin) \
             lacks build-script shape host/target/linked: the publisher's \"check explicit \
             --target compile-time dependencies\" unit graph compiles its build script, but \
             the plan's build scripts cover only host/native/linked (c_metadata 22aac6cb837ae789)"
        );
        // Publishing the explicit script completes the node.
        plan.push(script(&task, UnitInvocation::Target, EXPLICIT_SCRIPT));
        validate_with(&task, &plan, owed()).expect("both scripts published");
    }

    /// Both spellings keyed one script alike: one artifact marked shared
    /// covers both.
    #[test]
    fn one_shared_script_artifact_covers_both_spellings() {
        use stow_types::public_cache::{ExplicitSpelling, UnitInvocation};
        let task = nix_task(ExplicitSpelling::KeysAsNative);
        let mut plan = own_libraries(&task);
        let mut shared = script(&task, UnitInvocation::Native, NATIVE_SCRIPT);
        shared.shared_invocations = true;
        plan.push(shared);
        validate_with(
            &task,
            &plan,
            owed(&task, &[UnitInvocation::Native, UnitInvocation::Target]),
        )
        .expect("one key under both spellings");
    }

    /// A cross triple runs the explicit spelling alone: its script is
    /// labelled target, and a native label is the old builder's.
    #[test]
    fn a_cross_node_owes_its_script_under_the_target_spelling_only() {
        use stow_types::public_cache::UnitInvocation;
        let task = nix_cross_task();
        let owed = || owed(&task, &[UnitInvocation::Target]);
        let mut plan = own_libraries(&task);
        plan.push(script(&task, UnitInvocation::Target, NATIVE_SCRIPT));
        validate_with(&task, &plan, owed()).expect("a target-labelled script");
        plan.pop();
        plan.push(script(&task, UnitInvocation::Native, NATIVE_SCRIPT));
        let error = validate_with(&task, &plan, owed()).expect_err("a native label is short");
        assert!(
            error
                .to_string()
                .contains("lacks build-script shape host/target/linked"),
            "{error}"
        );
    }

    /// A crate without a build script is not asked for one.
    #[test]
    fn a_crate_without_a_script_is_not_asked_for_one() {
        use stow_types::public_cache::ExplicitSpelling;
        let task = nix_task(ExplicitSpelling::KeysAsNative);
        validate_with(&task, &own_libraries(&task), owed(&task, &[]))
            .expect("a script-less node needs libraries alone");
    }

    /// An own script the publisher's graphs never compile is a claim the
    /// publisher cannot tie to anything.
    #[test]
    fn an_own_script_the_graphs_lack_is_refused() {
        use stow_types::public_cache::{ExplicitSpelling, UnitInvocation};
        let task = nix_task(ExplicitSpelling::KeysAsNative);
        let mut plan = own_libraries(&task);
        plan.push(script(&task, UnitInvocation::Native, NATIVE_SCRIPT));
        let error =
            validate_with(&task, &plan, owed(&task, &[])).expect_err("no phase compiles a script");
        assert!(
            error
                .to_string()
                .contains("no phase of the task compiles (c_metadata 22aac6cb837ae789)"),
            "{error}"
        );
    }

    /// A script that reads its manifest directory is compiled and never
    /// planned: the build's claim covers each spelling it names, and a
    /// spelling it does not name is still owed.
    #[test]
    fn a_manifest_relative_script_covers_the_spellings_it_was_compiled_under() {
        use stow_types::public_cache::{ExplicitSpelling, UnitInvocation};
        let task = nix_task(ExplicitSpelling::KeysAsNative);
        let plan = own_libraries(&task);
        let validate = |spellings: &[(UnitInvocation, &str)]| {
            let closure = closure(&[("nix", "0.31.3")]).with_own_shapes(owed(
                &task,
                &[UnitInvocation::Native, UnitInvocation::Target],
            ));
            validate_plan(
                &task,
                &task,
                &plan,
                &closure,
                &[],
                &[],
                &crate::dep_scan::ProgramClaims {
                    local_scripts: spellings
                        .iter()
                        .map(|&(invocation, c_metadata)| crate::dep_scan::LocalScript {
                            invocation,
                            c_metadata: c_metadata.to_owned(),
                        })
                        .collect(),
                    ..Default::default()
                },
            )
        };
        validate(&[
            (UnitInvocation::Native, NATIVE_SCRIPT),
            (UnitInvocation::Target, EXPLICIT_SCRIPT),
        ])
        .expect("both spellings compiled a local script");
        let error = validate(&[(UnitInvocation::Native, NATIVE_SCRIPT)])
            .expect_err("the explicit spelling compiled none");
        assert!(
            error
                .to_string()
                .contains("lacks build-script shape host/target/linked"),
            "{error}"
        );
    }

    /// A keys-apart node owes the library shapes of both spellings; one
    /// missing is a node the scheduler would never have counted complete.
    #[test]
    fn a_keys_apart_node_missing_a_library_shape_is_refused() {
        use stow_types::public_cache::ExplicitSpelling;
        let task = nix_task(ExplicitSpelling::KeysApart);
        let mut plan = own_libraries(&task);
        assert_eq!(plan.len(), 4);
        validate_with(&task, &plan, owed(&task, &[])).expect("all four library shapes");
        let dropped = plan.remove(3);
        let error = validate_with(&task, &plan, owed(&task, &[]))
            .expect_err("the explicit linked shape is owed");
        assert!(
            error.to_string().contains(&format!(
                "lacks library shape {}/{}/{}",
                "target", "target", "linked"
            )),
            "{error}"
        );
        assert_eq!(
            dropped.unit_shape.invocation,
            stow_types::public_cache::UnitInvocation::Target
        );
    }

    /// The records artifact a publish of `plan` writes.
    pub fn records_for(plan: &[PlannedArtifact]) -> stow_types::records::BuildRecords {
        let published = stow_types::upload_plan::PublishedArtifact {
            oci_digest: format!("sha256:{}", "a".repeat(64)),
            bundle_digest: format!("sha256:{}", "b".repeat(64)),
            bundle_size: 123,
        };
        let coordinates = plan
            .iter()
            .map(|artifact| (artifact.oci_reference.clone(), published.clone()))
            .collect();
        let floors = plan
            .iter()
            .map(|artifact| (artifact.oci_reference.clone(), None))
            .collect();
        stow_types::records::BuildRecords {
            local_build: None,
            artifacts: stow_types::upload_plan::build_artifact_records(plan, &coordinates, &floors)
                .expect("records"),
            local_programs: Vec::new(),
            rustc_full_version: None,
            provisional: false,
        }
    }

    /// A `built-` marker over a record set short of a shape the node owes
    /// is no proof it is published — the run builds instead of re-tagging
    /// — and over a complete set it is. Records written before the build
    /// script's spelling was recorded label it native alone.
    #[test]
    fn a_marker_over_a_short_record_set_is_treated_as_absent() {
        use stow_types::public_cache::{ExplicitSpelling, UnitInvocation};
        let task = nix_task(ExplicitSpelling::KeysAsNative);
        let mut plan = own_libraries(&task);
        plan.push(script(&task, UnitInvocation::Native, NATIVE_SCRIPT));
        let gap = crate::shapes::published_records_gap(&task, &records_for(&plan))
            .expect("a CI target")
            .expect("the explicit script is owed");
        assert_eq!(
            gap.refusal(&task, "the published records"),
            "task nix-0.31.3-fs (nix 0.31.3 [\"fs\"], target side of aarch64-apple-darwin) \
             lacks build-script shape host/target/linked: the task's phases compile its build \
             script, but the published records' build scripts cover only host/native/linked \
             (c_metadata 22aac6cb837ae789)"
        );
        // One shared script covers both spellings, and two scripts at two keys do.
        let mut shared = plan.clone();
        shared.last_mut().expect("script").shared_invocations = true;
        assert!(
            crate::shapes::published_records_gap(&task, &records_for(&shared))
                .expect("a CI target")
                .is_none()
        );
        plan.push(script(&task, UnitInvocation::Target, EXPLICIT_SCRIPT));
        assert!(
            crate::shapes::published_records_gap(&task, &records_for(&plan))
                .expect("a CI target")
                .is_none()
        );
        // A crate without a script is complete on its libraries alone, and
        // a library shape missing is as short as a script spelling.
        let libraries = own_libraries(&task);
        assert!(
            crate::shapes::published_records_gap(&task, &records_for(&libraries))
                .expect("a CI target")
                .is_none()
        );
        assert!(matches!(
            crate::shapes::published_records_gap(&task, &records_for(&libraries[1..]))
                .expect("a CI target"),
            Some(crate::shapes::ShapeGap::Library { .. })
        ));
        // A cross node's script is the target spelling's alone.
        let cross = nix_cross_task();
        let mut plan = own_libraries(&cross);
        plan.push(script(&cross, UnitInvocation::Native, NATIVE_SCRIPT));
        assert!(
            crate::shapes::published_records_gap(&cross, &records_for(&plan))
                .expect("a CI target")
                .is_some()
        );
        plan.pop();
        plan.push(script(&cross, UnitInvocation::Target, NATIVE_SCRIPT));
        assert!(
            crate::shapes::published_records_gap(&cross, &records_for(&plan))
                .expect("a CI target")
                .is_none()
        );
    }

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

    fn closure(packages: &[(&str, &str)]) -> DependencyClosure {
        closure_with_libs(packages, packages)
    }

    fn closure_with_libs(
        packages: &[(&str, &str)],
        lib_packages: &[(&str, &str)],
    ) -> DependencyClosure {
        let to_set = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(name, version)| {
                    ((*name).to_owned(), semver::Version::parse(version).unwrap())
                })
                .collect::<BTreeSet<_>>()
        };
        DependencyClosure::from_packages(to_set(packages), to_set(lib_packages), BTreeSet::new())
    }

    #[test]
    fn shared_host_plan_publishes_both_shapes_from_one_bundle() {
        use stow_types::public_cache::{UnitInvocation, UnitKind, UnitShape, UnitSide};
        let mut plan = planned("demo", "1.0.0");
        plan.unit_shape = UnitShape {
            side: UnitSide::Host,
            invocation: UnitInvocation::Native,
            kind: UnitKind::Linked,
        };
        plan.shared_invocations = true;
        plan.node_profile = stow_types::node_profile::NodeProfile::Release;
        let published = stow_types::upload_plan::PublishedArtifact {
            oci_digest: format!("sha256:{}", "a".repeat(64)),
            bundle_digest: format!("sha256:{}", "b".repeat(64)),
            bundle_size: 123,
        };
        let coordinates =
            std::collections::BTreeMap::from([(plan.oci_reference.clone(), published.clone())]);
        let floors = std::collections::BTreeMap::from([(plan.oci_reference.clone(), None)]);
        let records =
            stow_types::upload_plan::build_artifact_records(&[plan], &coordinates, &floors)
                .expect("shared records");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].unit_shape.invocation, UnitInvocation::Native);
        assert_eq!(records[1].unit_shape.invocation, UnitInvocation::Target);
        for record in &records {
            assert_eq!(record.compile_key, records[0].compile_key);
            assert_eq!(record.bundle_digest, published.bundle_digest);
            assert_eq!(
                record.node_profile,
                stow_types::node_profile::NodeProfile::Release
            );
        }
    }

    fn configured_invocation(flags: &[String]) -> stow_types::rustc::ParsedRustcArgs {
        use stow_types::node_profile::DeploymentTargets;
        use stow_types::rustc::ParsedRustcArgs;

        let mut args = [
            "--crate-name",
            "demo",
            "--crate-type",
            "lib",
            "--emit=link",
            "--out-dir",
            "deps",
            "-C",
            "embed-bitcode=no",
            "-C",
            "codegen-units=16",
            "-C",
            "debuginfo=1",
            "-C",
            "split-debuginfo=unpacked",
            "lib.rs",
        ]
        .map(std::ffi::OsString::from)
        .to_vec();
        args.extend(flags.iter().map(std::ffi::OsString::from));
        args.extend(
            [
                "--cfg",
                "feature=\"default\"",
                "--cfg",
                "feature=\"compiler_compat\"",
            ]
            .map(std::ffi::OsString::from),
        );
        let mut parsed = ParsedRustcArgs::parse(&args).unwrap();
        parsed.deployment = DeploymentTargets::read(|key| {
            (key == "MACOSX_DEPLOYMENT_TARGET").then(|| Some("12.0".into()))
        })
        .unwrap();
        parsed
    }

    #[test]
    fn configured_profile_must_prove_the_actual_compiler_inputs() {
        use stow_types::node_profile::{
            CompilerFlag, DeploymentTargets, NodeProfile, SplitDebuginfo, UnitSettings,
        };
        use stow_types::public_cache::{
            UnitInvocation, UnitSide, stable_unit_identity_for_package,
        };

        let mut task = task();
        let mut row = planned("demo", "1.0.0");
        let flags = [
            "-C",
            "symbol-mangling-version=v0",
            "--cfg",
            "workspace_client",
        ]
        .map(str::to_owned);
        let parsed = configured_invocation(&flags);
        task.features_json = FeaturesJson::canonicalize(vec!["default".into()]).unwrap();
        row.features_json = task.features_json.clone();
        row.native = Some(stow_types::artifact::NativeArtifacts {
            cargo_directives: vec![
                "cargo:rustc-cfg=feature=\"default\"".into(),
                "cargo::rustc-cfg=feature=\"compiler_compat\"".into(),
            ],
            static_libs: Vec::new(),
            out_dir_files: Vec::new(),
            dep_env_vars: std::collections::BTreeMap::new(),
            original_out_dir: std::path::PathBuf::new(),
        });
        let fingerprint = stable_unit_identity_for_package(
            &parsed,
            "demo",
            "1.0.0",
            task.target.as_str(),
            task.rustc_version.as_str(),
            &stow_types::unit_graph::serialize_feature_set(&parsed.features).unwrap(),
            &row.dependency_c_metadata_json.raw(),
        )
        .unwrap();
        row.compile_key = fingerprint.compile_key;
        row.c_metadata = CMetadata::parse(&fingerprint.c_metadata).unwrap();
        row.extra_filename = fingerprint.extra_filename;
        row.profile.debuginfo = 1;
        let settings = UnitSettings {
            profile: row.profile.clone(),
            codegen_units: std::num::NonZeroU32::new(16),
            split_debuginfo: Some(SplitDebuginfo::Unpacked),
            rustflags: CompilerFlag::parse(&flags).unwrap(),
            deployment: parsed.deployment,
        };
        let profile = |unit| {
            NodeProfile::from_units(false, false, UnitInvocation::Native, unit, None).unwrap()
        };
        task.profile = profile(settings.clone());
        row.node_profile = task.profile.clone();
        super::validate_profile(&task, &row).unwrap();

        let mut mismatched = row.clone();
        mismatched.native = None;
        assert!(super::validate_profile(&task, &mismatched).is_err());
        mismatched = row.clone();
        mismatched.unit_shape.side = UnitSide::Host;
        assert!(super::validate_profile(&task, &mismatched).is_err());
        mismatched = row.clone();
        mismatched.extra_filename.push('0');
        assert!(super::validate_profile(&task, &mismatched).is_err());
        mismatched = row.clone();
        mismatched.shared_invocations = true;
        assert!(super::validate_profile(&task, &mismatched).is_err());
        for wrong in [
            UnitSettings {
                codegen_units: std::num::NonZeroU32::new(8),
                ..settings.clone()
            },
            UnitSettings {
                deployment: DeploymentTargets::EMPTY,
                ..settings.clone()
            },
            UnitSettings {
                split_debuginfo: None,
                ..settings.clone()
            },
            UnitSettings {
                rustflags: Vec::new(),
                ..settings
            },
        ] {
            // Relabel both the dispatched task and its untrusted row. The
            // compiler key must still bind every one of these settings.
            task.profile = profile(wrong);
            row.node_profile = task.profile.clone();
            assert!(super::validate_profile(&task, &row).is_err());
        }
    }

    fn planned(crate_name: &str, version: &str) -> PlannedArtifact {
        let mut artifact = PlannedArtifact {
            shared_invocations: false,
            dependency_task_ids: Vec::new(),
            compile_key: "0".repeat(64),
            crate_name: CrateName::parse(crate_name).unwrap(),
            crate_version: CrateVersion::new(semver::Version::parse(version).unwrap()),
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
            oci_reference: String::new(),
            kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Lib],
            artifact_size: 4,
            compile_millis: 0,
            outputs: vec![PlannedArtifactOutput {
                path: "blobs/x".into(),
                bundle_file: ArtifactBundleFile {
                    file_name: format!("lib{crate_name}.rlib"),
                    media_type: STOW_RLIB_MEDIA_TYPE.to_owned(),
                    sha256: "0".repeat(64),
                },
            }],
            native: None,
            env_deps: Vec::new(),
            node_profile: stow_types::node_profile::NodeProfile::Dev,
        };
        artifact.oci_reference = oci_reference(
            &planned_artifact_key(&artifact).unwrap(),
            artifact.c_metadata.as_str(),
        );
        artifact
    }

    use stow_types::bundle::ArtifactBlobConfig;

    pub fn config(p: &PlannedArtifact) -> ArtifactBlobConfig {
        ArtifactBlobConfig {
            compile_key: p.compile_key.clone(),
            crate_name: p.crate_name.clone(),
            crate_version: p.crate_version.clone(),
            c_metadata: p.c_metadata.clone(),
            extra_filename: p.extra_filename.clone(),
            target: p.target.clone(),
            rustc_version: p.rustc_version.clone(),
            features_json: p.features_json.clone(),
            dependency_c_metadata_json: p.dependency_c_metadata_json.clone(),
            dependency_identity: p.dependency_identity().unwrap(),
            dependency_compile_keys_json: p.dependency_compile_keys_json.clone(),
            profile: p.profile.clone(),
            emit: p.emit.clone(),
            artifact_size: p.artifact_size,
            compile_millis: p.compile_millis,
            kind: p.kind.clone(),
            crate_types: p.crate_types.clone(),
            outputs: p.outputs.iter().map(|o| o.bundle_file.clone()).collect(),
            native: p.native.clone(),
            env_deps: p.env_deps.clone(),
            native_archive: None,
        }
    }

    #[test]
    fn a_host_twin_can_only_diverge_without_any_incoming_binding() {
        use stow_types::identity::{DependencyCMetadataIdentity, DependencyCompileKeyIdentity};
        use stow_types::public_cache::{UnitInvocation, UnitSide};
        let mut host = planned("libc", "0.2.191");
        host.compile_key = "1".repeat(64);
        host.c_metadata = CMetadata::parse("1".repeat(16)).unwrap();
        host.unit_shape.side = UnitSide::Host;
        host.unit_shape.invocation = UnitInvocation::Target;
        let target = config(&host);
        let id = stow_types::task_graph::TaskNodeIdentity::of_published_row(
            &host.crate_name,
            &host.crate_version,
            &host.features_json,
            &host.target,
            &host.rustc_version,
            UnitSide::Target,
            host.node_profile.clone(),
        )
        .task_id(&target.dependency_identity);
        host.dependency_task_ids = vec![id];
        host.outputs[0].bundle_file.sha256 = "2".repeat(64);
        let bind = |plans: &mut [PlannedArtifact], inputs: &[ArtifactBlobConfig]| {
            super::bind_outputs(plans, inputs, &crate::dep_scan::ProgramClaims::default())
        };
        let check = |plan: &PlannedArtifact, input: &ArtifactBlobConfig| {
            bind(&mut [plan.clone()], std::slice::from_ref(input))
        };
        check(&host, &target).unwrap();
        let mut unrelated = host.clone();
        unrelated.dependency_task_ids.clear();
        assert!(check(&unrelated, &target).is_err());
        let mut alternative = host.clone();
        alternative.unit_shape.invocation = UnitInvocation::Native;
        assert!(check(&alternative, &target).is_err());
        alternative = host.clone();
        alternative.unit_shape.side = UnitSide::Target;
        assert!(check(&alternative, &target).is_err());
        let mut wrong = target.clone();
        wrong.extra_filename.push('x');
        assert!(check(&host, &wrong).is_err());
        let mut parent = planned("dep", "1.0.0");
        parent.compile_key = "3".repeat(64);
        parent.c_metadata = CMetadata::parse("3".repeat(16)).unwrap();
        parent.dependency_c_metadata_json =
            DependencyCMetadataJson::canonicalize(vec![DependencyCMetadataIdentity {
                crate_name: host.crate_name.clone(),
                c_metadata: host.c_metadata.clone(),
            }])
            .unwrap();
        let key = DependencyCompileKeyIdentity {
            crate_name: host.crate_name.clone(),
            compile_key: host.compile_key.clone(),
        };
        parent.dependency_compile_keys_json = serde_json::to_string(&[&key]).unwrap();
        assert!(
            bind(
                &mut [host.clone(), parent.clone()],
                std::slice::from_ref(&target)
            )
            .unwrap_err()
            .to_string()
            .contains("unverified edge")
        );
        let mut prior = config(&parent);
        prior.dependency_compile_keys_json =
            serde_json::to_string(&[stow_types::bundle::PublishedDependency {
                key,
                target: target.target.clone(),
                instance: Some(target.output_instance()),
            }])
            .unwrap();
        assert!(
            bind(&mut [host], &[target, prior])
                .unwrap_err()
                .to_string()
                .contains("ambiguous dependency")
        );
    }

    fn parent_and_child() -> (PlannedArtifact, PlannedArtifact) {
        use stow_types::identity::{DependencyCMetadataIdentity, DependencyCompileKeyIdentity};
        let mut parent = planned("demo", "1.0.0");
        let mut dep = planned("dep", "1.0.0");
        dep.compile_key = "1".repeat(64);
        dep.c_metadata = CMetadata::parse("1".repeat(16)).unwrap();
        parent.dependency_compile_keys_json =
            serde_json::to_string(&[DependencyCompileKeyIdentity {
                crate_name: dep.crate_name.clone(),
                compile_key: dep.compile_key.clone(),
            }])
            .unwrap();
        parent.dependency_c_metadata_json =
            DependencyCMetadataJson::canonicalize(vec![DependencyCMetadataIdentity {
                crate_name: dep.crate_name.clone(),
                c_metadata: dep.c_metadata.clone(),
            }])
            .unwrap();
        (parent, dep)
    }

    #[test]
    fn binds_only_verified_edges_to_the_actual_outputs() {
        let (parent, mut dep) = parent_and_child();
        let programs = crate::dep_scan::ProgramClaims::default();
        let mut missing = parent.clone();
        missing.dependency_c_metadata_json = DependencyCMetadataJson::default();
        assert!(super::bind_outputs(&mut [missing, dep.clone()], &[], &programs).is_err());
        assert!(super::bind_outputs(&mut [parent.clone()], &[], &programs).is_err());
        let local = std::collections::BTreeMap::from([(
            dep.compile_key.clone(),
            (dep.c_metadata.clone(), dep.target.clone(), None),
        )]);
        assert!(
            super::bind_plan(&mut parent.clone(), &local)
                .unwrap_err()
                .to_string()
                .contains("local proc macro")
        );
        let bind = |dep| {
            let mut plans = [parent.clone(), dep];
            super::bind_outputs(&mut plans, &[], &programs).unwrap();
            serde_json::from_str::<Vec<stow_types::bundle::PublishedDependency>>(
                &plans[0].dependency_compile_keys_json,
            )
            .unwrap()
        };
        let before = bind(dep.clone());
        dep.outputs[0].bundle_file.sha256 = "2".repeat(64);
        let after = bind(dep);
        assert_eq!(before[0].key, after[0].key);
        assert_ne!(before[0].instance, after[0].instance);
    }

    #[test]
    fn consumed_inputs_require_the_exact_transitive_output() {
        let (mut parent, child) = parent_and_child();
        let programs = crate::dep_scan::ProgramClaims::default();
        let child = config(&child);
        super::bind_outputs(
            std::slice::from_mut(&mut parent),
            std::slice::from_ref(&child),
            &programs,
        )
        .unwrap();
        let parent = config(&parent);
        let verify =
            |inputs: &[ArtifactBlobConfig]| super::bind_outputs(&mut [], inputs, &programs);
        verify(&[parent.clone(), child.clone()]).unwrap();
        let error = verify(std::slice::from_ref(&parent)).unwrap_err();
        assert!(error.to_string().contains("unverified edge from demo"));
        let mut other = child.clone();
        other.compile_key = "2".repeat(64);
        other.c_metadata = CMetadata::parse("2".repeat(16)).unwrap();
        assert!(verify(&[parent.clone(), other]).is_err());
        let mut replaced = child.clone();
        replaced.outputs[0].sha256 = "3".repeat(64);
        assert!(verify(&[parent.clone(), replaced]).is_err());
        let mut foreign = child;
        foreign.target = TargetTriple::parse("aarch64-unknown-linux-gnu").unwrap();
        assert!(verify(&[parent, foreign]).is_err());
    }

    #[test]
    fn accepts_plan_inside_closure() {
        let plan = vec![planned("demo", "1.0.0"), planned("serde", "1.0.210")];
        validate_plan(
            &task(),
            &task(),
            &plan,
            &closure(&[("demo", "1.0.0"), ("serde", "1.0.210")]),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap();
    }

    /// stow#588: a plan claiming a dependency identity other than the
    /// one the publisher verified is a different artifact — reject it.
    #[test]
    fn rejects_a_plan_whose_dependency_identity_differs() {
        let mut artifact = planned("demo", "1.0.0");
        artifact.dependency_task_ids = vec!["foreign-dep-1.0.0-x".to_owned()];
        let error = validate_plan(
            &task(),
            &task(),
            &[artifact],
            &closure(&[("demo", "1.0.0")]),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap_err();
        assert!(
            format!("{error}").contains("dependency_identity"),
            "the rejection names the differing claim: {error}"
        );
    }

    /// stow#611: a row for the task's own crate must carry the dispatched
    /// feature set exactly — the set its unit resolved and consumers
    /// compute. A row labelled with the invocation's `--cfg feature` scan
    /// (a build script's `cargo:rustc-cfg=feature` output included) is a
    /// mislabel the publish refuses, naming both sets.
    #[test]
    fn rejects_an_own_node_row_whose_features_differ_from_the_task() {
        let mut artifact = planned("demo", "1.0.0");
        artifact.features_json =
            FeaturesJson::canonicalize(vec!["default".to_owned(), "rust_1_40".to_owned()]).unwrap();
        artifact.oci_reference = oci_reference(
            &planned_artifact_key(&artifact).unwrap(),
            artifact.c_metadata.as_str(),
        );
        let error = validate_plan(
            &task(),
            &task(),
            &[artifact],
            &closure(&[("demo", "1.0.0")]),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("[\"default\",\"rust_1_40\"]"), "{message}");
        assert!(message.contains("task dispatched []"), "{message}");
    }

    #[test]
    fn rejects_crate_outside_closure() {
        let plan = vec![planned("demo", "1.0.0"), planned("serde", "1.0.210")];
        let error = validate_plan(
            &task(),
            &task(),
            &plan,
            &closure(&[("demo", "1.0.0")]),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("not in the resolved closure"),
            "{error}"
        );
    }

    /// A task's own host units — build scripts, proc-macro subtrees —
    /// carry no `--target` and register under the runner's host triple,
    /// the only value their compile keys embed; the task target and the
    /// runner host are the two targets a plan may name.
    #[test]
    fn accepts_a_host_unit_registered_under_the_runner_host() {
        let mut task = task();
        task.target = TargetTriple::parse("aarch64-linux-android").unwrap();
        let mut host_unit = planned("demo", "1.0.0");
        host_unit.target = TargetTriple::parse("x86_64-unknown-linux-gnu").unwrap();
        host_unit.oci_reference = oci_reference(
            &planned_artifact_key(&host_unit).unwrap(),
            host_unit.c_metadata.as_str(),
        );
        validate_plan(
            &task,
            &task,
            &[host_unit],
            &closure(&[("demo", "1.0.0")]),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap();
    }

    /// A host unit keyed under a host other than the runner's — what a
    /// build on the wrong machine produces, and what the mock compiler's
    /// runner emulation exists to avoid — is refused, never published
    /// under the task's runner.
    #[test]
    fn rejects_a_host_unit_from_another_runner_host() {
        let mut task = task();
        task.target = TargetTriple::parse("x86_64-unknown-linux-gnu").unwrap();
        let mut host_unit = planned("demo", "1.0.0");
        host_unit.target = TargetTriple::parse("aarch64-apple-darwin").unwrap();
        host_unit.oci_reference = oci_reference(
            &planned_artifact_key(&host_unit).unwrap(),
            host_unit.c_metadata.as_str(),
        );
        let error = validate_plan(
            &task,
            &task,
            &[host_unit],
            &closure(&[("demo", "1.0.0")]),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains(
                "targets aarch64-apple-darwin but the task targets x86_64-unknown-linux-gnu \
                 on a runner hosting x86_64-unknown-linux-gnu"
            ),
            "{error}"
        );
    }

    #[test]
    fn rejects_foreign_target_and_rustc() {
        let mut other_target = planned("demo", "1.0.0");
        other_target.target = TargetTriple::parse("aarch64-apple-darwin").unwrap();
        let error = validate_plan(
            &task(),
            &task(),
            &[other_target],
            &closure(&[("demo", "1.0.0")]),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("targets aarch64-apple-darwin"),
            "{error}"
        );

        let mut other_rustc = planned("demo", "1.0.0");
        other_rustc.rustc_version = WireRustcVersion::parse("1.90.0").unwrap();
        let error = validate_plan(
            &task(),
            &task(),
            &[other_rustc],
            &closure(&[("demo", "1.0.0")]),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("rustc 1.90.0"), "{error}");
    }

    #[test]
    fn rejects_reference_that_identity_does_not_produce() {
        let mut artifact = planned("demo", "1.0.0");
        artifact.oci_reference =
            "ghcr.io/water-rs/stow-cache-v2-1.91.1:serde.1.0.210-x-y-z-w".to_owned();
        let error = validate_plan(
            &task(),
            &task(),
            &[artifact],
            &closure(&[("demo", "1.0.0")]),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("does not match the reference"),
            "{error}"
        );
    }

    #[test]
    fn rejects_two_artifacts_for_one_reference() {
        let mut second = planned("demo", "1.0.0");
        second.compile_key = "1".repeat(64);
        let plan = vec![planned("demo", "1.0.0"), second];
        let error = validate_plan(
            &task(),
            &task(),
            &plan,
            &closure(&[("demo", "1.0.0")]),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("plan contains two artifacts for"),
            "{error}"
        );
    }

    #[test]
    fn rejects_plan_missing_a_closure_library_package() {
        // Containment passes — `demo` is in the closure — but `helper` is a
        // lib package the pipeline compiled and its artifact is missing.
        let plan = vec![planned("demo", "1.0.0")];
        let error = validate_plan(
            &task(),
            &task(),
            &plan,
            &closure_with_libs(
                &[("demo", "1.0.0"), ("helper", "2.0.0")],
                &[("demo", "1.0.0"), ("helper", "2.0.0")],
            ),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no build-phase artifact for helper 2.0.0"),
            "{error}"
        );
    }

    #[test]
    fn rejects_a_check_phase_only_artifact_for_a_library_package() {
        // A `dep-info,metadata` entry is the check-phase unit — it carries no
        // rlib, so it cannot stand in for the build-phase artifact.
        let mut check_only = planned("demo", "1.0.0");
        metadata_only(&mut check_only);
        check_only.oci_reference = oci_reference(
            &planned_artifact_key(&check_only).unwrap(),
            check_only.c_metadata.as_str(),
        );
        let error = validate_plan(
            &task(),
            &task(),
            &[check_only],
            &closure_with_libs(&[("demo", "1.0.0")], &[("demo", "1.0.0")]),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no build-phase artifact for demo 1.0.0"),
            "{error}"
        );
    }

    #[test]
    fn accepts_a_plan_when_only_non_library_packages_are_uncovered() {
        // `binpkg` is in the closure but has no lib target, so the pipeline
        // never produces an artifact for it — its absence must not fail.
        let plan = vec![planned("demo", "1.0.0")];
        validate_plan(
            &task(),
            &task(),
            &plan,
            &closure_with_libs(
                &[("demo", "1.0.0"), ("binpkg", "3.0.0")],
                &[("demo", "1.0.0")],
            ),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap();
    }

    #[test]
    fn rejects_task_mismatch() {
        let mut built_for = task();
        built_for.version = CrateVersion::new(semver::Version::new(2, 0, 0));
        let error = validate_plan(
            &task(),
            &built_for,
            &[],
            &closure(&[("demo", "1.0.0")]),
            &[],
            &[],
            &crate::dep_scan::ProgramClaims::default(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("was produced for task"),
            "{error}"
        );
    }
}
