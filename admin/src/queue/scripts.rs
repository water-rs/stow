//! Temporary shared-script migration pages. All Cargo resolution stays here.
use super::{Edge, Output, ScriptReceipt, Table, render};
use crate::resolve::ResolvePool;
use std::collections::{BTreeMap, BTreeSet};
use stow_types::{
    api::{
        BuildTaskPayload, EnqueueRequest,
        script_scan::{Page, Rewrite, Scan, Waiting},
    },
    error::Result,
    identity::WireRustcVersion,
    stow_error,
};

const PATH: &str = "/api/v1/admin/queue/script-scan";

#[derive(serde::Serialize)]
struct Residents {
    next: Option<u32>,
    roots: Vec<ScriptReceipt>,
}

pub(super) async fn resident(
    edge: &Edge,
    version: &WireRustcVersion,
    start: u32,
    pages: usize,
    yes: bool,
    output: Output,
) -> Result<()> {
    let mut next = Some(start);
    let mut ids = BTreeSet::new();
    for _ in 0..pages {
        let Some(slot) = next else { break };
        let Page::Resident {
            ids: rows,
            next: cursor,
        } = edge
            .post_json(
                PATH,
                &Scan::Resident {
                    start: slot,
                    version: version.clone(),
                },
            )
            .await?
        else {
            return Err(stow_error!("expected resident page"));
        };
        if cursor.is_some_and(|i| i <= slot) {
            return Err(stow_error!("resident cursor did not advance"));
        }
        ids.extend(rows);
        next = cursor;
    }
    let roots =
        super::migrate_scripts(edge, ids.into_iter().collect(), version, false, false, yes).await?;
    render::emit(output, &Residents { next, roots }, |r| {
        format!("{}\nnext {:?}", super::script_table(&r.roots), r.next)
    })
}

#[derive(serde::Serialize)]
struct Receipt {
    first: i64,
    last: i64,
    before: String,
    after: Option<String>,
    replacements: BTreeMap<String, String>,
    skipped: Vec<String>,
    applied: bool,
}

#[derive(serde::Serialize)]
struct Report {
    next: Option<i64>,
    entries: Vec<Receipt>,
}

pub(super) async fn waiting(
    edge: &Edge,
    version: &WireRustcVersion,
    after: i64,
    pages: usize,
    yes: bool,
    output: Output,
) -> Result<()> {
    let mut pool = ResolvePool::new(version)?;
    let mut next = Some(after);
    let mut entries = Vec::new();
    // Each cursor depends on the last part of the previous tree. Keep
    // just one full submission in flight, including its readback.
    for _ in 0..pages {
        let Some(cursor) = next else { break };
        let Page::Waiting(page) = edge.post_json(PATH, &Scan::Waiting(cursor)).await? else {
            return Err(stow_error!("expected waiting page"));
        };
        let Some(entry) = page else {
            next = None;
            break;
        };
        if entry.first <= cursor || entry.last < entry.first {
            return Err(stow_error!("invalid waiting sequence"));
        }
        next = Some(entry.last);
        entries.push(migrate(edge, &mut pool, version, entry, yes).await?);
    }
    render::emit(output, &Report { next, entries }, |r| {
        let mut table = Table::new(&["first", "last", "roots", "applied", "skipped"]);
        for e in &r.entries {
            table.push([
                e.first.to_string(),
                e.last.to_string(),
                e.replacements.len().to_string(),
                e.applied.to_string(),
                e.skipped.join(", "),
            ]);
        }
        format!("{}\nnext {:?}", table.render(), r.next)
    })
}

async fn migrate(
    edge: &Edge,
    pool: &mut ResolvePool,
    version: &WireRustcVersion,
    mut entry: Waiting,
    yes: bool,
) -> Result<Receipt> {
    let mut row = Receipt {
        first: entry.first,
        last: entry.last,
        before: entry.digest()?,
        after: None,
        replacements: BTreeMap::new(),
        skipped: Vec::new(),
        applied: false,
    };
    if entry.tree.nodes.iter().any(|n| n.preserve_lockfile) {
        row.skipped.push("preserved lockfile".into());
        return Ok(row);
    }
    let graph = entry.verified()?;
    let mut tasks = Vec::new();
    for &root in &entry.tree.roots {
        let i = root as usize;
        let n = &entry.tree.nodes[i];
        if n.rustc_version != *version {
            row.skipped
                .push(format!("{} requires rustc {}", n.task_id, n.rustc_version));
            continue;
        }
        let task = entry.task(&graph, i)?;
        if native_target(task.target.as_str())? && candidate(&task) {
            tasks.push((i, task));
        }
    }
    let mut results = Vec::new();
    pool.run(
        &tasks,
        |resolver, runtime, (_, task)| {
            crate::index_cmd::rebuild::resolve_runner(resolver, runtime, task)
                .map_err(|e| e.to_string())
        },
        |ix, _, result| results.push((ix, result)),
    )?;
    let mut change = Rewrite {
        first: entry.first,
        before: row.before.clone(),
        pins: BTreeMap::new(),
        roots: BTreeMap::new(),
    };
    let slots = entry
        .tree
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.task_id.as_str(), i))
        .collect::<BTreeMap<_, _>>();
    for (ix, result) in results {
        let (i, task) = &tasks[ix];
        let next = match result {
            Ok(n) => n,
            Err(e) => {
                row.skipped.push(format!("{}: {e}", task.task_id));
                continue;
            }
        };
        if next.task_id()? == task.task_id {
            continue;
        }
        if !record(&mut change, &slots, *i, task, &next)? {
            row.skipped
                .push(format!("{}: no unique script projection", task.task_id));
        }
    }
    if change.pins.is_empty() {
        return Ok(row);
    }
    let tree = match entry.rewritten(&change) {
        Ok(tree) => tree,
        Err(e) => {
            row.skipped.push(e.to_string());
            return Ok(row);
        }
    };
    for (&i, id) in &change.roots {
        row.replacements
            .insert(entry.tree.nodes[i].task_id.clone(), id.clone());
    }
    entry.tree = tree;
    row.after = Some(entry.digest()?);
    if yes {
        match edge.post_json(PATH, &Scan::Apply(change)).await? {
            Page::Waiting(Some(actual)) if actual == entry => row.applied = true,
            Page::Changed => row.skipped.push("waiting entry changed".into()),
            _ => return Err(stow_error!("waiting readback failed at {}", entry.first)),
        }
    }
    Ok(row)
}

/// A script pin connects two units on the same triple. Subgraph resolution
/// assigns the runner's triple to every host dependency and the root's
/// target to every target dependency, so a cross build cannot add a pin.
pub(super) fn native_target(target: &str) -> Result<bool> {
    let family = stow_types::api::runner_family(target)
        .ok_or_else(|| stow_error!("no runner family for script migration target {target}"))?;
    Ok(family.host_triple() == target)
}

fn candidate(task: &BuildTaskPayload) -> bool {
    let nodes = &task.dependency_subgraph.nodes;
    nodes.iter().any(|h| {
        h.host_side
            && nodes.iter().enumerate().any(|(i, t)| {
                !t.host_side
                    && h.crate_name == t.crate_name
                    && h.version == t.version
                    && h.features_json == t.features_json
                    && h.profile.host_can_share_target(t.profile)
                    && !h.deps.iter().any(|&d| d as usize == i)
            })
    })
}

fn record(
    change: &mut Rewrite,
    slots: &BTreeMap<&str, usize>,
    index: usize,
    task: &BuildTaskPayload,
    next: &EnqueueRequest,
) -> Result<bool> {
    let old = task.verified_dependency_graph()?;
    let Some(pins) = next.resolved_dependency_graph()?.script_pins_to(&old) else {
        return Ok(false);
    };
    let slot = |i| {
        old.task_id(i)
            .and_then(|id| slots.get(id))
            .copied()
            .ok_or_else(|| stow_error!("unknown waiting dependency"))
    };
    for (h, t) in pins {
        let target = slot(t)?;
        if change
            .pins
            .insert(slot(h)?, target)
            .is_some_and(|prior| prior != target)
        {
            return Err(stow_error!("inconsistent shared-script target"));
        }
    }
    change.roots.insert(index, next.task_id()?);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::native_target;
    use stow_types::api::RunnerFamily;

    #[test]
    fn only_the_host_in_each_runner_family_can_share_scripts() {
        for family in RunnerFamily::ALL {
            let eligible: Vec<_> = family
                .targets()
                .iter()
                .copied()
                .filter(|target| native_target(target).unwrap())
                .collect();
            assert_eq!(eligible, [family.host_triple()]);
        }
        assert!(native_target("unknown-target").is_err());
    }
}
