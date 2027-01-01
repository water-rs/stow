//! Resolve evidence against final rows, after script selection and withdrawals.
//! A local-only library cannot vouch for its consumers. Its build script,
//! like its dependencies, may still be usable on its own.

use super::SliceExport;
use std::collections::{BTreeMap, BTreeSet};
use stow_types::eligibility::InputInstance;
use stow_types::error::Result;

#[derive(Default)]
struct Bindings(BTreeMap<InputInstance, BTreeSet<String>>);

impl Bindings {
    fn contains(&self, input: &InputInstance, bundle: Option<&str>) -> bool {
        self.0
            .get(input)
            .is_some_and(|digests| bundle.is_none_or(|d| digests.contains(d)))
    }
}

fn current_bindings(slices: &[SliceExport<()>]) -> BTreeMap<String, Bindings> {
    let mut wanted = BTreeMap::new();
    for slice in slices {
        for proof in slice.index.outputs.local_builds.values() {
            for input in &proof.inputs {
                wanted.insert(
                    (
                        proof.rustc_full_version.as_str(),
                        &input.target,
                        input.compile_key.as_str(),
                        input.output_instance.as_str(),
                    ),
                    input,
                );
            }
        }
    }
    let mut by_compiler = BTreeMap::<_, Bindings>::new();
    for slice in slices {
        if wanted.is_empty() {
            break;
        }
        let Some(full) = slice.index.header.rustc_full_version.as_deref() else {
            continue;
        };
        for row in slice.index.rows.iter().chain(&slice.index.build_scripts) {
            if let Some(instance) = row.output_instance.as_deref()
                && let Some(input) =
                    wanted.get(&(full, &slice.target, row.compile_key.as_str(), instance))
            {
                by_compiler
                    .entry(full.to_owned())
                    .or_default()
                    .0
                    .entry((*input).clone())
                    .or_default()
                    .insert(row.bundle_digest.clone());
            }
        }
    }
    by_compiler
}

pub(super) fn project(slices: &mut [SliceExport<()>]) -> Result<()> {
    let by_compiler = current_bindings(slices);
    let mut local = BTreeSet::new();
    for slice in &mut *slices {
        let index = &mut slice.index;
        for (task, proof) in std::mem::take(&mut index.outputs.local_builds) {
            if proof.node.target != slice.target || proof.node.rustc_version != slice.rustc_version
            {
                return Err(stow_types::stow_error!("cross-slice evidence for {task}"));
            }
            let bindings = by_compiler.get(&proof.rustc_full_version);
            if proof.applies(&task, |i, digest| {
                bindings.is_some_and(|set| set.contains(i, digest))
            })? && index.header.rustc_full_version.as_ref() == Some(&proof.rustc_full_version)
            {
                local.insert(task.clone());
                index.outputs.local_builds.insert(task, proof);
            }
        }
    }
    // The declaration itself must survive. A library depending on the
    // program has no authenticated instance to bind, even when it was
    // published before output binding was enforced.
    let mut programs = BTreeSet::new();
    for slice in &*slices {
        for program in &slice.index.local_programs {
            programs.insert(program.verified_task_id()?);
        }
    }
    if local.is_empty() && programs.is_empty() {
        return Ok(());
    }
    let mut consumers = BTreeMap::<&str, Vec<String>>::new();
    for slice in &*slices {
        let index = &slice.index;
        for row in &index.rows {
            if !row.dependency_task_ids.is_empty() {
                let owner = index.row_task_id(row)?;
                for dep in &row.dependency_task_ids {
                    consumers.entry(dep).or_default().push(owner.clone());
                }
            }
        }
        for program in &index.local_programs {
            for dep in &program.dependency_task_ids {
                consumers.entry(dep).or_default().push(program.task_id()?);
            }
        }
    }
    let mut stack: Vec<_> = local.iter().chain(&programs).cloned().collect();
    while let Some(task) = stack.pop() {
        if let Some(parents) = consumers.remove(task.as_str()) {
            for parent in parents {
                if local.insert(parent.clone()) {
                    stack.push(parent);
                }
            }
        }
    }
    let mut pruned = false;
    for slice in &mut *slices {
        let index = &mut slice.index;
        for row in std::mem::take(&mut index.rows) {
            let task = index.row_task_id(&row)?;
            if local.contains(&task) || programs.contains(&task) {
                pruned = true;
            } else {
                index.rows.push(row);
            }
        }
        for program in std::mem::take(&mut index.local_programs) {
            if !local.contains(&program.task_id()?) {
                index.local_programs.push(program);
            }
        }
        index.header.row_count = u64::try_from(index.rows.len())?;
    }
    // A proof can reference a library removed above, including one on a
    // different target. Keep its consumer local through the graph, but
    // never carry the obsolete observation into the next generation.
    if pruned && !by_compiler.is_empty() {
        let remaining = current_bindings(slices);
        for slice in slices {
            slice.index.outputs.local_builds.retain(|_, proof| {
                let bindings = remaining.get(&proof.rustc_full_version);
                proof.inputs.iter().all(|input| {
                    bindings.is_some_and(|set| set.contains(input, proof.input_bundle()))
                })
            });
        }
    }
    Ok(())
}
