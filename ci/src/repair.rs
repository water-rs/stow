//! A partial repair must not move a live bundle tag merely because another
//! compilation of the same inputs produced different object bytes.

use std::collections::BTreeSet;

use stow_cli::build_consume::IndexSlice;
use stow_types::api::{ArtifactRecord, BuildTaskPayload};
use stow_types::artifact::ArtifactKind;
use stow_types::bundle::{ArtifactBlobConfig, PublishedDependency};
use stow_types::error::Result;
use stow_types::index::ArtifactIndexRow;
use stow_types::records::{BuildRecords, Withdrawals, record_to_index_row};
use stow_types::upload_plan::PlannedArtifact;

pub struct Candidate<'a> {
    pub row: (&'a IndexSlice, &'a ArtifactIndexRow),
    records: Vec<&'a ArtifactRecord>,
    at: usize,
}

/// Require the marker and the current owner slice to agree on every
/// spelling. A shared tag cannot be kept for just one of its shapes.
pub fn candidates<'a>(
    task: &BuildTaskPayload,
    plans: &[PlannedArtifact],
    previous: Option<&'a BuildRecords>,
    slices: &'a [IndexSlice],
) -> Result<Vec<Candidate<'a>>> {
    let Some(previous) = previous else {
        return Ok(Vec::new());
    };
    let Some(slice) = slices.iter().find(|s| {
        s.index.header.target == task.target && s.index.header.rustc_version == task.rustc_version
    }) else {
        return Ok(Vec::new());
    };
    let index = &slice.index;
    let Some(missing) = index.outputs.missing.get(&task.task_id) else {
        return Ok(Vec::new());
    };
    select(task, plans, previous, slice, missing, &Withdrawals::load()?)
}

fn select<'a>(
    task: &BuildTaskPayload,
    plans: &[PlannedArtifact],
    previous: &'a BuildRecords,
    slice: &'a IndexSlice,
    missing: &std::collections::BTreeMap<String, stow_types::index::TaskOutput>,
    policy: &Withdrawals,
) -> Result<Vec<Candidate<'a>>> {
    let index = &slice.index;
    let mut candidates = Vec::new();
    for (at, plan) in plans.iter().enumerate() {
        if plan.kind == ArtifactKind::BuildScript || missing.contains_key(&plan.compile_key) {
            continue;
        }
        let records: Vec<_> = previous
            .artifacts
            .iter()
            .filter(|r| r.oci_reference == plan.oci_reference)
            .collect();
        let Some(first) = records.first() else {
            continue;
        };
        let shapes: Vec<_> = plan
            .unit_shape
            .invocation_shapes(plan.shared_invocations)
            .collect();
        if records.len() != shapes.len()
            || !shapes
                .iter()
                .all(|shape| records.iter().any(|r| r.unit_shape == *shape))
            || records.iter().any(|r| {
                r.bundle_digest != first.bundle_digest
                    || r.compile_key != plan.compile_key
                    || r.target != task.target
                    || r.rustc_version != task.rustc_version
                    || policy.excludes_record(r)
            })
        {
            continue;
        }
        let mut live = Vec::new();
        for record in &records {
            let expected = record_to_index_row(record);
            if let Some(row) = index.rows.iter().find(|row| **row == expected)
                && index.header.library_exclusion(row).is_none()
                && index.row_task_id(row)? == task.task_id
            {
                live.push(row);
            }
        }
        if live.len() == records.len() {
            candidates.push(Candidate {
                row: (slice, live[0]),
                records,
                at,
            });
        }
    }
    Ok(candidates)
}

/// Compare the signed input bindings after `bind_outputs` has replaced
/// untrusted claims. Only output hashes, size and elapsed time may change.
fn same_inputs(plan: &PlannedArtifact, old: &ArtifactBlobConfig) -> Result<bool> {
    Ok(old.compile_key == plan.compile_key
        && old.crate_name == plan.crate_name
        && old.crate_version == plan.crate_version
        && old.c_metadata == plan.c_metadata
        && old.extra_filename == plan.extra_filename
        && old.target == plan.target
        && old.rustc_version == plan.rustc_version
        && old.features_json == plan.features_json
        && old.dependency_c_metadata_json == plan.dependency_c_metadata_json
        && old.dependency_identity == plan.dependency_identity()?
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
                .map(|o| (&o.bundle_file.file_name, &o.bundle_file.media_type))))
}

pub fn retain(
    plans: &mut Vec<PlannedArtifact>,
    inputs: &[ArtifactBlobConfig],
    candidates: Vec<Candidate<'_>>,
    verified: Vec<ArtifactBlobConfig>,
) -> Result<Vec<ArtifactRecord>> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    // Never replace bytes another output of this build consumed.
    let mut bound = BTreeSet::new();
    for json in plans
        .iter()
        .map(|p| &p.dependency_compile_keys_json)
        .chain(inputs.iter().map(|i| &i.dependency_compile_keys_json))
    {
        for dependency in serde_json::from_str::<Vec<PublishedDependency>>(json)? {
            bound.insert(dependency.key.compile_key);
        }
    }
    let mut records = Vec::new();
    for (candidate, old) in candidates.into_iter().zip(verified).rev() {
        let plan = &plans[candidate.at];
        if !bound.contains(&plan.compile_key) && same_inputs(plan, &old)? {
            records.extend(candidate.records.into_iter().cloned());
            plans.remove(candidate.at);
        }
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consume::test_support::{index_slice, mark_script_missing};
    use crate::validate::tests::{nix_task, own_libraries, records_for};
    use std::sync::Arc;
    use stow_types::public_cache::ExplicitSpelling;

    fn fixture() -> (
        BuildTaskPayload,
        Vec<PlannedArtifact>,
        BuildRecords,
        IndexSlice,
    ) {
        let mut task = nix_task(ExplicitSpelling::KeysApart);
        let mut plans = own_libraries(&task);
        plans.truncate(2);
        for p in &mut plans {
            p.compile_key = p.c_metadata.as_str().repeat(4);
        }
        plans[0].shared_invocations = true;
        let prior = records_for(&plans);
        let mut slice = index_slice(prior.artifacts.iter().map(record_to_index_row).collect());
        let index = Arc::make_mut(&mut slice.index);
        index.header.target = task.target.clone();
        index.header.rustc_version = task.rustc_version.clone();
        task.task_id = index.row_task_id(&index.rows[0]).unwrap();
        index.rows.retain(|r| r.compile_key != plans[1].compile_key);
        mark_script_missing(&mut slice, &task.task_id, &plans[1].compile_key);
        Arc::make_mut(&mut slice.index).outputs.scripts.clear();
        (task, plans, prior, slice)
    }

    fn config(p: &PlannedArtifact) -> ArtifactBlobConfig {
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
    fn repair_keeps_both_live_spellings_and_uploads_the_missing_key() {
        let (task, mut plans, prior, slice) = fixture();
        let old = config(&plans[0]);
        plans[0].outputs[0].bundle_file.sha256 = "c".repeat(64);
        plans[0].artifact_size += 5;
        plans[0].compile_millis += 1;
        let repair = plans[1].compile_key.clone();
        let slices = [slice];
        let rows = candidates(&task, &plans, Some(&prior), &slices).unwrap();
        let retained = retain(&mut plans, &[], rows, vec![old]).unwrap();
        assert_eq!(retained, prior.artifacts[..2]);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].compile_key, repair);
    }

    #[test]
    fn stale_marker_missing_shape_or_wrong_owner_does_not_move_a_tag_back() {
        let (mut task, plans, mut prior, mut slice) = fixture();
        let check = |task: &BuildTaskPayload, prior: &BuildRecords, slice: &IndexSlice| {
            candidates(task, &plans, Some(prior), std::slice::from_ref(slice))
                .unwrap()
                .len()
        };
        assert_eq!(check(&task, &prior, &slice), 1);
        task.task_id.push('x');
        assert_eq!(check(&task, &prior, &slice), 0);
        task.task_id.pop();
        prior.artifacts[0].bundle_digest.push('a');
        assert_eq!(check(&task, &prior, &slice), 0);
        prior.artifacts[0].bundle_digest.pop();
        Arc::make_mut(&mut slice.index).rows.pop();
        assert_eq!(check(&task, &prior, &slice), 0);
    }

    #[test]
    fn a_new_withdrawal_takes_effect_before_the_next_index_export() {
        let (task, plans, prior, slice) = fixture();
        let policy = Withdrawals::parse(&prior.artifacts[0].bundle_digest).unwrap();
        let missing = &slice.index.outputs.missing[&task.task_id];
        let rows = select(&task, &plans, &prior, &slice, missing, &policy).unwrap();
        assert_eq!(rows.len(), 0);
    }

    fn edge(plan: &PlannedArtifact, instance: &str) -> String {
        serde_json::to_string(&[PublishedDependency {
            key: stow_types::identity::DependencyCompileKeyIdentity {
                crate_name: plan.crate_name.clone(),
                compile_key: plan.compile_key.clone(),
            },
            target: plan.target.clone(),
            instance: Some(instance.repeat(64)),
        }])
        .unwrap()
    }

    #[test]
    fn old_output_cannot_replace_the_instance_used_by_this_build() {
        let (task, mut plans, prior, slice) = fixture();
        plans[1].dependency_compile_keys_json = edge(&plans[0], "a");
        let old = config(&plans[0]);
        let slices = [slice];
        let rows = candidates(&task, &plans, Some(&prior), &slices).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            retain(&mut plans, &[], rows, vec![old]).unwrap(),
            [] as [stow_types::api::ArtifactRecord; 0]
        );
        assert_eq!(plans.len(), 2);
    }

    #[test]
    fn a_different_binding_or_output_layout_requires_a_fresh_bundle() {
        let (_, mut plans, _, _) = fixture();
        let mut old = config(&plans[0]);
        old.dependency_compile_keys_json = edge(&plans[1], "a");
        plans[0].dependency_compile_keys_json = edge(&plans[1], "b");
        assert!(!same_inputs(&plans[0], &old).unwrap());
        plans[0]
            .dependency_compile_keys_json
            .clone_from(&old.dependency_compile_keys_json);
        assert!(same_inputs(&plans[0], &old).unwrap());
        old.outputs.pop();
        assert!(!same_inputs(&plans[0], &old).unwrap());
    }
}
