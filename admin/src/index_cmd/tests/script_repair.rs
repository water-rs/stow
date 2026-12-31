use super::*;
use stow_types::node_profile::{NodeProfile, SplitDebuginfo};
use stow_types::records::Withdrawals;

#[test]
fn last_publication_decides_whether_a_withdrawn_program_was_shared() {
    let [library, target] = pair("x86_64-pc-windows-msvc");
    let mut native = target.clone();
    native.unit_shape.invocation = UnitInvocation::Native;
    let policy = Withdrawals::parse(&target.bundle_digest).unwrap();
    let single = vec![library.clone(), target.clone()];
    let shared = vec![library.clone(), native, target];
    let (_, mut old) = baseline(&single);
    let owner = old.row_task_id(&old.rows[0]).unwrap();
    apply_withdrawals(&mut old, &policy).unwrap();
    for last_shared in [false, true] {
        let mut history = [single.clone(), shared.clone()];
        if !last_shared {
            history.reverse();
        }
        let records: BTreeMap<_, _> = [build(9), build(10)]
            .into_iter()
            .zip(history)
            .map(|(run, rows)| (records_tag(RUSTC, &owner, run), rows))
            .collect();
        let fresh = block_on(export_pass_with(
            &records.keys().cloned().collect::<Vec<_>>(),
            pull_no_prev(),
            pull_records_by_tag(records.clone()),
            ExportOptions {
                withdrawals: Some(&policy),
                full: true,
                ..ExportOptions::default()
            },
            &library.rustc_version,
        ))
        .unwrap();
        let pass = reopen(old.clone(), records, &policy).unwrap();
        assert_eq!(pass.pulled, 2);
        let index = slice(&pass, library.target.as_str());
        assert_eq!(
            index.outputs,
            slice(&fresh, library.target.as_str()).outputs
        );
        assert_eq!(index.outputs.missing.contains_key(&owner), last_shared);
    }
}

#[test]
fn a_live_replacement_does_not_replay_or_retire_its_predecessor() {
    let [library, mut script] = pair("aarch64-apple-darwin");
    let policy = Withdrawals::parse(&script.bundle_digest).unwrap();
    let (old_tag, mut old) = baseline(&[library.clone(), script.clone()]);
    let owner = old.row_task_id(&old.rows[0]).unwrap();
    apply_withdrawals(&mut old, &policy).unwrap();
    script.unit_shape.invocation = UnitInvocation::Native;
    script.bundle_digest = record("bbbb3333").bundle_digest;
    let latest = records_tag(RUSTC, &owner, build(BUILD.run_id + 1));
    let tags = [folded_tag(library.target.as_str(), RUSTC), latest.clone()];
    let pass = block_on(export_pass_with(
        &tags,
        pull_only_prev(old, [old_tag].into()),
        pull_records_by_tag([(latest, vec![library.clone(), script.clone()])].into()),
        ExportOptions {
            withdrawals: Some(&policy),
            ..ExportOptions::default()
        },
        &library.rustc_version,
    ))
    .unwrap();
    assert_eq!(pass.pulled, 1);
    let result = slice(&pass, library.target.as_str());
    assert!(result.outputs.missing.is_empty());
    assert_eq!(
        result.outputs.scripts[&owner][&script.compile_key].bundle_digest,
        script.bundle_digest
    );
    assert_eq!(result.build_scripts, [record_to_index_row(&script)]);
}

fn pair(target: &str) -> [ArtifactRecord; 2] {
    let host = runner_family(target).unwrap().host_triple();
    let mut library = record_for_target(target, "aaaa1111", ArtifactKind::Rlib, "serde");
    let mut script = record_for_target(host, "b5c00001", ArtifactKind::BuildScript, "serde");
    for row in [&mut library, &mut script] {
        row.unit_shape.invocation = UnitInvocation::Target;
    }
    [library, script]
}

fn slice(pass: &ExportPass, target: &str) -> ArtifactIndex {
    pass.slices
        .iter()
        .find(|slice| slice.target.as_str() == target)
        .unwrap()
        .index
        .clone()
}

fn baseline(records: &[ArtifactRecord]) -> (String, ArtifactIndex) {
    let tag = owner_tag(&records[0]);
    let pass = block_on(export_pass(
        std::slice::from_ref(&tag),
        pull_no_prev(),
        pull_records_by_tag(BTreeMap::from([(tag.clone(), records.to_vec())])),
        false,
        &records[0].rustc_version,
    ))
    .unwrap();
    (tag, slice(&pass, records[0].target.as_str()))
}

fn reopen(
    index: ArtifactIndex,
    by_tag: BTreeMap<String, Vec<ArtifactRecord>>,
    policy: &Withdrawals,
) -> stow_types::error::Result<ExportPass> {
    let rustc = index.header.rustc_version.clone();
    let tag = folded_tag(index.header.target.as_str(), rustc.as_str());
    let folded = by_tag.keys().cloned().collect();
    block_on(export_pass_with(
        &[tag],
        pull_only_prev(index, folded),
        pull_records_by_tag(by_tag),
        ExportOptions {
            withdrawals: Some(policy),
            ..ExportOptions::default()
        },
        &rustc,
    ))
}

#[test]
fn withdrawn_local_scripts_leave_the_same_gaps_on_full_and_idle_folds() {
    for target in [
        "aarch64-apple-darwin",
        "aarch64-apple-ios",
        "x86_64-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
    ] {
        let [library, script] = pair(target);
        let rows = vec![library.clone(), script.clone()];
        let (tag, mut old) = baseline(&rows);
        let by_tag = BTreeMap::from([(tag.clone(), rows)]);
        let policy = Withdrawals::parse(&script.bundle_digest).unwrap();
        apply_withdrawals(&mut old, &policy).unwrap();
        assert_eq!(old.outputs.missing, old.outputs.scripts);
        assert_eq!(
            semantic_rows(&old).unwrap(),
            [] as [stow_types::api::PublishedSliceRow; 0]
        );
        let incremental = reopen(old.clone(), by_tag.clone(), &policy).unwrap();
        assert_eq!(incremental.pulled, 1);
        let projected = slice(&incremental, target);
        assert!(projected.outputs.scripts.is_empty());
        assert!(projected.outputs.missing.is_empty());
        assert_eq!(projected.rows, old.rows);
        assert_eq!(semantic_rows(&projected).unwrap().len(), 1);
        assert_eq!(
            incremental.new_records.artifacts,
            [] as [stow_types::api::ArtifactRecord; 0]
        );
        assert_eq!(projected.header.generation, old.header.generation + 1);
        let repeated = reopen(projected.clone(), by_tag.clone(), &policy).unwrap();
        assert_eq!(repeated.pulled, 0);
        assert!(repeated.slices.iter().all(|s| s.target.as_str() != target));
        let full = block_on(export_pass_with(
            &[tag],
            pull_no_prev(),
            pull_records_by_tag(by_tag),
            ExportOptions {
                withdrawals: Some(&policy),
                full: true,
                ..ExportOptions::default()
            },
            &library.rustc_version,
        ))
        .unwrap();
        assert_eq!(slice(&full, target).outputs, projected.outputs);
        assert_eq!(slice(&full, target).rows, projected.rows);
        assert_eq!(
            slice(&full, script.target.as_str()).build_scripts,
            [] as [stow_types::index::ArtifactIndexRow; 0]
        );
    }
}

#[test]
fn keep_a_shared_native_key_and_distinct_library_repairs() {
    let [library, explicit] = pair("aarch64-apple-darwin");
    let mut native = explicit.clone();
    native.unit_shape.invocation = UnitInvocation::Native;
    let policy = Withdrawals::parse(
        &[
            library.bundle_digest.as_str(),
            explicit.bundle_digest.as_str(),
        ]
        .join(" "),
    )
    .unwrap();
    for scripts in [
        vec![native.clone(), explicit.clone()],
        vec![explicit.clone(), native.clone()],
        vec![explicit],
    ] {
        let shared = scripts.len() == 2;
        let mut rows = vec![library.clone()];
        rows.extend(scripts);
        let (tag, mut old) = baseline(&rows);
        let id = old.row_task_id(&old.rows[0]).unwrap();
        apply_withdrawals(&mut old, &policy).unwrap();
        let by_tag = BTreeMap::from([(tag.clone(), rows)]);
        let next = reopen(old.clone(), by_tag.clone(), &policy).unwrap();
        let full = block_on(export_pass_with(
            &[tag],
            pull_no_prev(),
            pull_records_by_tag(by_tag),
            ExportOptions {
                withdrawals: Some(&policy),
                full: true,
                ..ExportOptions::default()
            },
            &library.rustc_version,
        ))
        .unwrap();
        let expected = slice(&full, library.target.as_str()).outputs;
        assert_eq!(expected.missing[&id].len(), 1 + usize::from(shared));
        assert_eq!(
            expected.missing[&id][&library.compile_key].bundle_digest,
            library.bundle_digest
        );
        assert_eq!(expected.repairs, old.outputs.repairs);
        if shared {
            assert_eq!(
                expected.missing[&id][&native.compile_key].invocation,
                UnitInvocation::Native
            );
        }
        if next.pulled == 0 {
            assert_eq!(old.outputs, expected);
        } else {
            assert_eq!(slice(&next, library.target.as_str()).outputs, expected);
        }
    }
}

#[test]
fn a_shared_digest_does_not_authorize_a_foreign_script_alias() {
    let [library, explicit] = pair("aarch64-apple-darwin");
    let mut alias = explicit.clone();
    alias.unit_shape.invocation = UnitInvocation::Native;
    alias.crate_name = CrateName::parse("itoa").unwrap();
    let policy = Withdrawals::parse(&explicit.bundle_digest).unwrap();
    let (tag, old) = baseline(&[library.clone(), explicit.clone()]);
    let rows = vec![library, explicit, alias];
    let error = reopen(old, [(tag, rows)].into(), &policy).err().unwrap();
    assert!(
        error
            .to_string()
            .contains("inconsistent withdrawn build script")
    );
}

#[test]
fn configured_script_settings_decide_the_repair_independently_of_the_library() {
    let target = "aarch64-apple-darwin";
    for (invocation, split, missing) in [
        (UnitInvocation::Target, Some(SplitDebuginfo::Off), true),
        (
            UnitInvocation::Native,
            Some(SplitDebuginfo::Unpacked),
            false,
        ),
    ] {
        let [mut library, mut script] = pair(target);
        let base = NodeProfile::Dev;
        let mut settings = base
            .library_settings(true, UnitInvocation::Target)
            .into_owned();
        settings.split_debuginfo = split;
        let mut lib = base.library_settings(false, invocation).into_owned();
        lib.profile.debuginfo = 0;
        let configured =
            NodeProfile::from_units(false, false, invocation, lib, Some(settings)).unwrap();
        for row in [&mut library, &mut script] {
            row.node_profile = configured.clone();
            row.unit_shape.invocation = invocation;
        }
        let policy = Withdrawals::parse(&script.bundle_digest).unwrap();
        let (tag, old) = baseline(&[library.clone(), script.clone()]);
        let next = reopen(old, BTreeMap::from([(tag, vec![library, script])]), &policy).unwrap();
        assert_eq!(next.pulled, usize::from(!missing));
        assert_eq!(
            slice(&next, target).outputs.missing.len(),
            usize::from(missing)
        );
    }
}

#[test]
fn require_the_bound_owner_digest_and_compiler_even_when_no_library_survives() {
    let [library, script] = pair("aarch64-apple-ios-sim");
    let policy = Withdrawals::parse(&script.bundle_digest).unwrap();
    let (tag, mut old) = baseline(&[library.clone(), script.clone()]);
    old.rows.clear();
    old.header.row_count = 0;
    apply_withdrawals(&mut old, &policy).unwrap();
    let run = |library: ArtifactRecord, script: ArtifactRecord| {
        reopen(
            old.clone(),
            BTreeMap::from([(tag.clone(), vec![library, script])]),
            &policy,
        )
    };
    let pass = run(library.clone(), script.clone()).unwrap();
    assert!(
        slice(&pass, library.target.as_str())
            .outputs
            .missing
            .is_empty()
    );
    let mut other = library.clone();
    other
        .dependency_task_ids
        .push("foreign dependency".to_owned());
    assert!(run(other, script.clone()).is_err());
    let mut wrong = script.clone();
    wrong.output_instance = None;
    assert!(run(library.clone(), wrong).is_err());
    let mut wrong = script.clone();
    wrong.bundle_digest = library.bundle_digest.clone();
    assert!(run(library.clone(), wrong).is_err());
    let mut wrong = script.clone();
    wrong.unit_shape.invocation = UnitInvocation::Native;
    assert!(run(library.clone(), wrong).is_err());
    let mut wrong = script.clone();
    wrong.target = library.target.clone();
    assert!(run(library.clone(), wrong).is_err());
    let mut wrong = script.clone();
    wrong.rustc_version = WireRustcVersion::parse(OTHER_RUSTC).unwrap();
    assert!(run(library.clone(), wrong).is_err());
    let mut wrong = script;
    wrong.node_profile = NodeProfile::Release;
    assert!(run(library, wrong).is_err());
}
