//! A withdrawn script can predate the requirement to restore every debug
//! output. A script that now has to compile locally cannot be republished.
//! Resolve the exact signed bundle, including any other spelling of the key.

use super::{
    ArtifactRecord, BuildRecords, RowsByIdentity, UnitInvocation, runner_family, script_owner,
};
use std::collections::{BTreeMap, BTreeSet};
use stow_types::artifact::{ArtifactKind, RustCrateType};
use stow_types::error::Result;
use stow_types::identity::{TargetTriple, WireRustcVersion};
use stow_types::index::{ArtifactIndex, TaskBundles, TaskOutput, TaskOutputs};
use stow_types::node_profile::NodeProfile;
use stow_types::records::{Withdrawals, task_id_hash};
use stow_types::stow_error;
use stow_types::task_graph::TaskNodeIdentity;

fn local(profile: &NodeProfile, invocation: UnitInvocation, host: &str) -> Result<bool> {
    let settings = if let Some(configured) = profile.effective() {
        if configured.invocation() != invocation {
            return Err(stow_error!(
                "build script has an inconsistent configured invocation"
            ));
        }
        std::borrow::Cow::Borrowed(
            configured
                .build_script()
                .ok_or_else(|| stow_error!("configured owner has no build script"))?,
        )
    } else {
        profile.library_settings(true, invocation)
    };
    Ok(settings
        .missing_sidecar(host, &[RustCrateType::Bin])
        .is_some())
}

// A single signed program may have been published for both invocations.
// Remember a supported spelling even if the other one was folded last.
fn repairable(
    node: &TaskNodeIdentity,
    task: &str,
    records: &BuildRecords,
    script: &ArtifactRecord,
) -> Result<Option<UnitInvocation>> {
    let mut selected = None;
    for row in records.artifacts.iter().filter(|row| {
        row.artifact_kind == ArtifactKind::BuildScript
            && !Withdrawals::default().excludes_record(row)
            && row.compile_key == script.compile_key
            && row.bundle_digest == script.bundle_digest
    }) {
        if row.node_profile != node.profile {
            return Err(stow_error!(
                "withdrawn script {} has a different owner profile for {task}",
                row.compile_key
            ));
        }
        if runner_family(node.target.as_str())
            .is_none_or(|r| r.host_triple() != row.target.as_str())
            || node.rustc_version != row.rustc_version
            || node.crate_name != row.crate_name
            || node.version != row.version
            || node.features_json != row.features_json
            || row.crate_types != [RustCrateType::Bin]
            || row.unit_shape.side != stow_types::public_cache::UnitSide::Host
            || row.unit_shape.kind != stow_types::public_cache::UnitKind::Linked
        {
            return Err(stow_error!(
                "inconsistent withdrawn build script {} for {task}",
                row.compile_key
            ));
        }
        let invocation = row.unit_shape.invocation;
        if !local(&node.profile, invocation, row.target.as_str())?
            && (selected.is_none() || invocation == script.unit_shape.invocation)
        {
            selected = Some(invocation);
        }
    }
    Ok(selected)
}

impl RowsByIdentity {
    pub(super) fn script(
        &mut self,
        node: &TaskNodeIdentity,
        task: &str,
        script: &ArtifactRecord,
        records: &BuildRecords,
        policy: Option<&Withdrawals>,
    ) -> Result<()> {
        let key = &script.compile_key;
        let supported = if policy.is_some_and(|p| p.contains(&script.bundle_digest)) {
            repairable(node, task, records, script)?
        } else {
            Some(script.unit_shape.invocation)
        };
        if supported.is_none() {
            self.local_scripts.insert((task.to_owned(), key.clone()));
        } else if !self.local_scripts.is_empty() {
            self.local_scripts.remove(&(task.to_owned(), key.clone()));
        }
        self.scripts.entry(task.to_owned()).or_default().insert(
            key.clone(),
            TaskOutput {
                bundle_digest: script.bundle_digest.clone(),
                invocation: supported.unwrap_or(script.unit_shape.invocation),
            },
        );
        Ok(())
    }
}

// Supersede the old digest before dropping a local-only requirement. The
// policy still excludes its bytes and the host lookup has its own winner.
pub(super) fn merge(
    outputs: &mut TaskOutputs,
    incoming: TaskBundles,
    local: BTreeSet<(String, String)>,
) {
    for (task, keys) in incoming {
        outputs.scripts.entry(task).or_default().extend(keys);
    }
    for (task, key) in local {
        outputs.restore(&task, &key);
        let scripts = outputs
            .scripts
            .get_mut(&task)
            .expect("every local script has a signed owner");
        scripts.remove(&key);
        if scripts.is_empty() {
            outputs.scripts.remove(&task);
        }
    }
}

struct Requirement<'a> {
    target: &'a TargetTriple,
    output: &'a TaskOutput,
    matched: bool,
}

// Only previous obligations need a history lookup. A fresh record already
// states every spelling. Never let a replay replace a newer digest.
#[derive(Default)]
pub(super) struct Review<'a> {
    owners: BTreeMap<String, BTreeMap<&'a str, Requirement<'a>>>,
}

impl<'a> Review<'a> {
    pub(super) fn include(
        &mut self,
        index: &'a ArtifactIndex,
        incoming: Option<&RowsByIdentity>,
        policy: &Withdrawals,
    ) -> Result<()> {
        let mut candidates = BTreeMap::new();
        for (task, scripts) in &index.outputs.scripts {
            let latest = incoming.and_then(|rows| rows.scripts.get(task));
            for (key, output) in scripts {
                if policy.contains(&output.bundle_digest)
                    && !latest.is_some_and(|m| m.contains_key(key))
                {
                    candidates
                        .entry(task.as_str())
                        .or_insert_with(BTreeMap::new)
                        .insert(
                            key.as_str(),
                            Requirement {
                                target: &index.header.target,
                                output,
                                matched: false,
                            },
                        );
                }
            }
        }
        if candidates.is_empty() {
            return Ok(());
        }
        let host = runner_family(index.header.target.as_str())
            .ok_or_else(|| stow_error!("no runner for script owner slice {}", index.header.target))?
            .host_triple();
        let mut check = |task: &str, profile: &NodeProfile| -> Result<bool> {
            if let Some(keys) = candidates.remove(task) {
                for (key, requirement) in keys {
                    if local(profile, requirement.output.invocation, host)? {
                        self.owners
                            .entry(task_id_hash(task))
                            .or_default()
                            .insert(key, requirement);
                    }
                }
            }
            Ok(candidates.is_empty())
        };
        for (task, repair) in &index.outputs.repairs {
            if check(task, &repair.node.profile)? {
                return Ok(());
            }
        }
        for program in &index.local_programs {
            if check(&program.task_id()?, &program.node.profile)? {
                return Ok(());
            }
        }
        for row in &index.rows {
            if check(&index.row_task_id(row)?, &row.node_profile)? {
                return Ok(());
            }
        }
        // A local dependency can have pruned the last owner row.
        for (task, keys) in candidates {
            self.owners.insert(task_id_hash(task), keys);
        }
        Ok(())
    }

    pub(super) fn owners(&self) -> impl Iterator<Item = &str> {
        self.owners.keys().map(String::as_str)
    }

    pub(super) fn recover(
        &mut self,
        hash: &str,
        tag: &str,
        records: &BuildRecords,
        policy: &Withdrawals,
        incoming: &mut BTreeMap<(TargetTriple, WireRustcVersion), RowsByIdentity>,
    ) -> Result<()> {
        let Some(keys) = self.owners.get_mut(hash) else {
            return Ok(());
        };
        for record in &records.artifacts {
            if record.artifact_kind != ArtifactKind::BuildScript
                || Withdrawals::default().excludes_record(record)
            {
                continue;
            }
            let Some(requirement) = keys.get_mut(record.compile_key.as_str()) else {
                continue;
            };
            let output = requirement.output;
            if output.bundle_digest != record.bundle_digest
                || output.invocation != record.unit_shape.invocation
            {
                continue;
            }
            let (node, task) = script_owner(tag, records)?;
            if &node.target != requirement.target {
                return Err(stow_error!(
                    "withdrawn script belongs to a different target in {tag}"
                ));
            }
            incoming
                .entry((node.target.clone(), node.rustc_version.clone()))
                .or_default()
                .script(&node, &task, record, records, Some(policy))?;
            // The same digest can recur. Use the last signed run, like a full fold.
            requirement.matched = true;
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Result<()> {
        for (owner, keys) in self.owners {
            if let Some((key, _)) = keys.iter().find(|(_, requirement)| !requirement.matched) {
                return Err(stow_error!(
                    "no signed withdrawal record for script {key} from task {owner}"
                ));
            }
        }
        Ok(())
    }
}
