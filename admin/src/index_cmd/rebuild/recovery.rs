//! A missing dependency's signed graph is input to a new build. Never
//! return artifact coordinates or make an old output eligible for reuse.

use std::collections::{BTreeMap, BTreeSet};

use futures_util::{StreamExt as _, TryStreamExt as _};
use stow_types::api::{CI_TARGET_TRIPLES, task_id_segment};
use stow_types::artifact::ArtifactKind;
use stow_types::error::Result;
use stow_types::identity::{TargetTriple, WireRustcVersion, parse_rustc_full_version};
use stow_types::records::{
    BuildRecords, parse_records_tag, published_tag, record_to_index_row, task_id_hash,
};
use stow_types::stow_error;
use stow_types::trusted_builder::TrustedWorkflow;

use super::{Input, Inputs, PullContext};
use crate::index_cmd::{PREV_PULL_CONCURRENCY, RECORDS_PULL_CONCURRENCY};

pub(super) fn belongs_to(id: &str, target: &str, rustc: &WireRustcVersion) -> bool {
    id.rsplit_once("-d").is_some_and(|(prefix, _)| {
        prefix.ends_with(&format!(
            "-{}-{}",
            task_id_segment(target),
            task_id_segment(rustc.as_str())
        ))
    })
}

fn project(id: &str, rustc: &WireRustcVersion, records: BuildRecords) -> Result<Input> {
    if records.provisional || records.local_build.is_some() {
        return Err(stow_error!("no released rebuild graph for {id}"));
    }
    if let Some(version) = &records.rustc_full_version
        && parse_rustc_full_version(version)?.0 != *rustc
    {
        return Err(stow_error!("wrong build compiler for {id}"));
    }
    let mut inputs = Inputs::default();
    let mut artifacts = records
        .artifacts
        .iter()
        .filter(|r| r.artifact_kind != ArtifactKind::BuildScript)
        .peekable();
    if let Some(&first) = artifacts.peek() {
        let rows = artifacts
            .map(|record| {
                if record.target != first.target || record.rustc_version != *rustc {
                    return Err(stow_error!("conflicting signed rebuild inputs for {id}"));
                }
                Ok(record_to_index_row(record))
            })
            .collect::<Result<_>>()?;
        inputs.rows(&first.target, rustc, rows, |_| false)?;
    }
    for program in records.local_programs {
        let (task, node) = Input::program(program)?;
        inputs.insert(task, node);
    }
    let node = inputs
        .0
        .remove(id)
        .ok_or_else(|| stow_error!("signed records lack {id}"))?;
    if !inputs.0.is_empty() || node.identity.rustc_version != *rustc {
        return Err(stow_error!("conflicting signed rebuild inputs for {id}"));
    }
    Ok(node)
}

async fn marker(
    context: &PullContext,
    rustc: &WireRustcVersion,
    id: &str,
) -> Result<Option<Input>> {
    let tag = published_tag(rustc.as_str(), id);
    let Some(pulled) = stow_oci::pull_optional_records_by_tag(&context.session, &tag).await? else {
        return Ok(None);
    };
    let policy = stow_oci::verify::ReleaseIdentity::new(TrustedWorkflow::BUILD);
    if pulled.task_id != id
        || !pulled.verify_marker(
            &context.trust,
            &context.repository.reference_base(),
            rustc.as_str(),
            &policy,
        )
    {
        return Err(stow_error!("unverified build marker for {id}"));
    }
    project(id, rustc, pulled.records).map(Some)
}

// Each target's signed set is read at most once, including when the recovered
// graph introduces a second missing dependency from that same target.
#[derive(Default)]
pub(super) struct Folded(BTreeMap<TargetTriple, Vec<String>>);

impl Folded {
    async fn tags<'a>(
        &'a mut self,
        context: &PullContext,
        rustc: &WireRustcVersion,
        ids: &[&'a str],
    ) -> Result<Vec<(&'a str, &'a str)>> {
        let mut wanted = BTreeMap::<_, BTreeMap<_, _>>::new();
        for &id in ids {
            let target = CI_TARGET_TRIPLES
                .iter()
                .find(|t| belongs_to(id, t, rustc))
                .ok_or_else(|| stow_error!("unknown rebuild target for {id}"))?;
            wanted
                .entry(TargetTriple::parse(*target)?)
                .or_default()
                .insert(task_id_hash(id), id);
        }
        let new = wanted
            .keys()
            .filter(|t| !self.0.contains_key(*t))
            .collect::<Vec<_>>();
        let mut lists = futures_util::stream::iter(new)
            .map(|target| async move {
                let folded = context.verified_folded(target, rustc).await?;
                Ok::<_, stow_types::error::Error>((target, folded.map_or_default(|f| f.tags)))
            })
            .buffer_unordered(PREV_PULL_CONCURRENCY);
        while let Some((target, tags)) = lists.try_next().await? {
            self.0.insert(target.clone(), tags);
        }
        self.matching(rustc, &wanted)
    }

    fn matching<'a>(
        &'a self,
        rustc: &WireRustcVersion,
        wanted: &BTreeMap<TargetTriple, BTreeMap<String, &'a str>>,
    ) -> Result<Vec<(&'a str, &'a str)>> {
        let mut found = Vec::new();
        for (target, owners) in wanted {
            for tag in &self.0[target] {
                let parsed = parse_records_tag(tag)
                    .ok_or_else(|| stow_error!("invalid folded records tag {tag}"))?;
                if parsed.rustc_version == rustc.as_str()
                    && let Some(&id) = owners.get(parsed.task_hash)
                {
                    found.push((id, tag.as_str()));
                }
            }
        }
        Ok(found)
    }

    pub(super) async fn recover(
        &mut self,
        context: &PullContext,
        rustc: &WireRustcVersion,
        ids: &[String],
        inputs: &mut Inputs,
        roots: &BTreeSet<String>,
    ) -> Result<()> {
        let mut missing = Vec::new();
        let mut markers = futures_util::stream::iter(ids)
            .map(|id| async move {
                Ok::<_, stow_types::error::Error>((id, marker(context, rustc, id).await?))
            })
            .buffer_unordered(RECORDS_PULL_CONCURRENCY);
        while let Some((id, node)) = markers.try_next().await? {
            if let Some(mut node) = node {
                node.rebuild = roots.contains(id);
                inputs.insert(id.clone(), node);
            } else {
                missing.push(id.as_str());
            }
        }
        let tags = self.tags(context, rustc, &missing).await?;
        let mut reads = futures_util::stream::iter(tags)
            .map(|(id, tag)| async move {
                let pulled = context.signed_records(tag).await?;
                if pulled.task_id != id {
                    return Err(stow_error!("wrong signed task in {tag} for {id}"));
                }
                Ok((id, project(id, rustc, pulled.records)?))
            })
            .buffer_unordered(RECORDS_PULL_CONCURRENCY);
        while let Some((id, mut node)) = reads.try_next().await? {
            node.rebuild = roots.contains(id);
            inputs.insert(id.to_owned(), node);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index_cmd::tests::{prev_index, record};
    use stow_types::identity::CMetadata;
    use stow_types::node_profile::NodeProfile;
    use stow_types::public_cache::{ExplicitSpelling, UnitInvocation, UnitSide};
    use stow_types::records::{BuildRun, LocalProcMacro, records_tag};

    #[test]
    fn match_only_the_task_suffix_and_its_own_signed_tags() {
        let mut row = record("aaaa1111");
        row.node_profile = NodeProfile::Release;
        row.unit_shape.side = UnitSide::Host;
        let index = prev_index(Vec::new(), 1);
        let id = index.row_task_id(&record_to_index_row(&row)).unwrap();
        let target = &row.target;
        let rustc = &row.rustc_version;
        assert!(belongs_to(&id, target.as_str(), rustc));
        assert!(!belongs_to(&id, "aarch64-apple-darwin", rustc));
        assert!(!belongs_to(
            &format!("{id}-d{}", "a".repeat(64)),
            target.as_str(),
            rustc
        ));
        let other = WireRustcVersion::parse("1.99.0").unwrap();
        assert!(!belongs_to(&id, target.as_str(), &other));

        let run = BuildRun {
            run_id: 1,
            run_attempt: 1,
        };
        let first = records_tag(rustc.as_str(), &id, run);
        let second = records_tag(
            rustc.as_str(),
            &id,
            BuildRun {
                run_attempt: 2,
                ..run
            },
        );
        let mut folded = Folded::default();
        folded.0.insert(
            target.clone(),
            vec![
                records_tag(other.as_str(), &id, run),
                first.clone(),
                records_tag(rustc.as_str(), "another task", run),
                second.clone(),
            ],
        );
        let wanted = BTreeMap::from([(
            target.clone(),
            BTreeMap::from([(task_id_hash(&id), id.as_str())]),
        )]);
        assert_eq!(
            folded.matching(rustc, &wanted).unwrap(),
            [
                (id.as_str(), first.as_str()),
                (id.as_str(), second.as_str())
            ]
        );
        folded.0.get_mut(target).unwrap().push("invalid".to_owned());
        assert!(folded.matching(rustc, &wanted).is_err());
    }

    #[test]
    fn only_pair_verified_invocations_of_one_publication() {
        let mut artifacts = super::super::tests::shared_records();
        let index = prev_index(Vec::new(), 1);
        let id = index
            .row_task_id(&record_to_index_row(&artifacts[0]))
            .unwrap();
        let rustc = &index.header.rustc_version;
        for _ in 0..2 {
            artifacts.reverse();
            let records = BuildRecords {
                artifacts: artifacts.clone(),
                ..BuildRecords::default()
            };
            assert_eq!(
                project(&id, rustc, records.clone()).unwrap().explicit,
                ExplicitSpelling::KeysAsNative
            );
            let mut mixed = records.clone();
            mixed.artifacts[0].target = TargetTriple::parse("aarch64-apple-darwin").unwrap();
            assert!(project(&id, rustc, mixed).is_err());
            let mut mixed = records;
            mixed.artifacts[0].rustc_version = WireRustcVersion::parse("1.99.0").unwrap();
            assert!(project(&id, rustc, mixed).is_err());
        }
    }

    #[test]
    fn reissued_rows_preserve_all_required_invocations_in_either_order() {
        let row = record("aaaa1111");
        let index = prev_index(Vec::new(), 1);
        let id = index.row_task_id(&record_to_index_row(&row)).unwrap();
        let mut explicit = row.clone();
        explicit.unit_shape.invocation = UnitInvocation::Target;
        for runs in [[&row, &explicit], [&explicit, &row]] {
            let mut inputs = Inputs::default();
            for artifact in runs {
                let records = BuildRecords {
                    artifacts: vec![artifact.clone()],
                    ..BuildRecords::default()
                };
                let mut node = project(&id, &row.rustc_version, records).unwrap();
                node.rebuild = artifact.unit_shape.invocation == UnitInvocation::Native;
                inputs.insert(id.clone(), node);
            }
            assert_eq!(inputs.0.len(), 1);
            assert!(inputs.0[&id].rebuild);
            assert_eq!(inputs.0[&id].explicit, ExplicitSpelling::KeysApart);
        }
    }

    #[test]
    fn reject_unreleased_incomplete_or_conflicting_graphs() {
        let row = record("aaaa1111");
        let id = prev_index(Vec::new(), 1)
            .row_task_id(&record_to_index_row(&row))
            .unwrap();
        let rustc = &row.rustc_version;
        let records = BuildRecords {
            artifacts: vec![row.clone()],
            ..BuildRecords::default()
        };
        assert!(project(&id, rustc, BuildRecords::default()).is_err());
        assert!(project("wrong task", rustc, records.clone()).is_err());
        assert!(
            project(
                &id,
                rustc,
                BuildRecords {
                    provisional: true,
                    ..records.clone()
                }
            )
            .is_err()
        );
        assert!(
            project(
                &id,
                rustc,
                BuildRecords {
                    rustc_full_version: Some("rustc 1.99.0 (a1b2c3d4e 2026-08-17)".to_owned()),
                    ..records.clone()
                }
            )
            .is_err()
        );
        let mut wrong = row.clone();
        wrong.dependency_task_ids.push("unrelated".to_owned());
        let mut mixed = records.clone();
        mixed.artifacts.push(wrong);
        assert!(project(&id, rustc, mixed).is_err());
        let mut script = row.clone();
        script.artifact_kind = ArtifactKind::BuildScript;
        assert!(
            project(
                &id,
                rustc,
                BuildRecords {
                    artifacts: vec![script.clone()],
                    ..BuildRecords::default()
                }
            )
            .is_err()
        );
        let mut complete = records;
        complete.artifacts.push(script);
        assert!(project(&id, rustc, complete).is_ok());
    }

    #[test]
    fn local_program_requires_the_exact_host_key_and_graph() {
        let mut row = record("aaaaaaaaaaaaaaaa");
        row.unit_shape.side = UnitSide::Host;
        let index = prev_index(Vec::new(), 1);
        let program = LocalProcMacro {
            node: index.row_node(&record_to_index_row(&row)),
            dependency_task_ids: row.dependency_task_ids,
            dependency_c_metadata_json: row.dependency_c_metadata_json,
            compile_key: "a".repeat(64),
            c_metadata: row.c_metadata,
            unit_shape: row.unit_shape,
        };
        let id = program.task_id().unwrap();
        let mut records = BuildRecords {
            local_programs: vec![program],
            ..BuildRecords::default()
        };
        let rustc = &row.rustc_version;
        let node = project(&id, rustc, records.clone()).unwrap();
        assert!(node.identity.host_side);
        assert!(!node.rebuild);
        assert!(project("wrong task", rustc, records.clone()).is_err());
        records.local_programs[0].c_metadata = CMetadata::parse("b".repeat(16)).unwrap();
        assert!(project(&id, rustc, records).is_err());
    }
}
