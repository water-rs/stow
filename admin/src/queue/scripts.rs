//! Temporary shared-script migration pages. All Cargo resolution stays here.
use super::{Edge, Output, ScriptReceipt, Table, render};
use crate::resolve::ResolvePool;
use std::collections::{BTreeMap, BTreeSet};
use stow_types::{
    api::{
        BuildTaskPayload,
        script_scan::{Page, Rewrite, Scan, Waiting},
    },
    error::Result,
    identity::WireRustcVersion,
    stow_error,
    task_graph::ResolvedTaskGraph,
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
        super::migrate_scripts(edge, ids.into_iter().collect(), version, false, yes).await?;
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
    let mut evidence = ScriptEvidence::default();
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
        entries.push(migrate(edge, &mut pool, &mut evidence, version, entry, yes).await?);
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
    evidence: &mut ScriptEvidence,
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
    let tasks = evidence.project_candidates(&entry, version, &mut row.skipped)?;
    if tasks.is_empty() {
        return Ok(row);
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
        let resolved = next.resolved_dependency_graph()?;
        let id = resolved
            .task_id(0)
            .ok_or_else(|| stow_error!("missing resolved root"))?;
        if id == task.task_id {
            evidence.observe(&resolved);
            continue;
        }
        if record(&mut change, &slots, task, &resolved)? {
            change.roots.insert(*i, id.to_owned());
            evidence.observe(&resolved);
        } else {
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

/// A current Cargo projection pins both non-merged twins and merged twins
/// with a script. A pair it leaves unpinned needs no repair in this exact
/// dependency context. Only a fresh resolution can prove that absence.
#[derive(Default)]
struct ScriptEvidence {
    unpinned: BTreeMap<String, BTreeSet<String>>,
}

impl ScriptEvidence {
    fn project_candidates(
        &self,
        entry: &Waiting,
        version: &WireRustcVersion,
        skipped: &mut Vec<String>,
    ) -> Result<Vec<(usize, BuildTaskPayload)>> {
        let graph = entry.verified()?;
        let mut tasks = Vec::new();
        for &root in &entry.tree.roots {
            let i = root as usize;
            let n = &entry.tree.nodes[i];
            if n.rustc_version != *version {
                skipped.push(format!("{} requires rustc {}", n.task_id, n.rustc_version));
                continue;
            }
            if native_target(n.target.as_str())? && self.candidate(&graph, i) {
                tasks.push((i, entry.task(&graph, i)?));
            }
        }
        Ok(tasks)
    }

    fn candidate(&self, graph: &ResolvedTaskGraph, root: usize) -> bool {
        unpinned_twins(graph, root)
            .into_iter()
            .any(|(host, target)| {
                !self
                    .unpinned
                    .get(host)
                    .is_some_and(|targets| targets.contains(target))
            })
    }

    fn observe(&mut self, resolved: &ResolvedTaskGraph) {
        for (host, target) in unpinned_twins(resolved, 0) {
            self.unpinned
                .entry(host.to_owned())
                .or_default()
                .insert(target.to_owned());
        }
    }
}

/// Search the root's own dependencies in the verified graph. A twin in
/// another root, even another occurrence of the same task, cannot supply
/// an edge here. Keep all matching target slots until checking the edges.
fn unpinned_twins(graph: &ResolvedTaskGraph, root: usize) -> Vec<(&str, &str)> {
    let nodes = graph.nodes();
    let mut targets = BTreeMap::new();
    let mut hosts = Vec::new();
    let mut seen = BTreeSet::new();
    let mut stack = nodes[root].dependencies.clone();
    while let Some(i) = stack.pop() {
        if !seen.insert(i) {
            continue;
        }
        let node = &nodes[i];
        let id = &node.identity;
        let key = (
            &id.crate_name,
            &id.version,
            &id.features_json,
            &id.target,
            &id.rustc_version,
        );
        if id.host_side {
            hosts.push((i, key));
        } else {
            targets.entry(key).or_insert_with(Vec::new).push(i);
        }
        stack.extend(&node.dependencies);
    }
    let mut pairs = Vec::new();
    for (h, key) in hosts {
        let host = &nodes[h];
        for &t in targets.get(&key).into_iter().flatten() {
            if host
                .identity
                .profile
                .host_can_share_target(&nodes[t].identity.profile)
                && !host.dependencies.contains(&t)
            {
                pairs.push((
                    graph.task_id(h).expect("visited host"),
                    graph.task_id(t).expect("visited target"),
                ));
            }
        }
    }
    pairs
}

fn record(
    change: &mut Rewrite,
    slots: &BTreeMap<&str, usize>,
    task: &BuildTaskPayload,
    next: &ResolvedTaskGraph,
) -> Result<bool> {
    let old = task.verified_dependency_graph()?;
    let Some(pins) = next.script_pins_to(&old) else {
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
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{ResolvedTaskGraph, ScriptEvidence, native_target, unpinned_twins};
    use stow_types::api::RunnerFamily;
    use stow_types::identity::{CrateName, FeaturesJson, TargetTriple, WireRustcVersion};
    use stow_types::node_profile::NodeProfile;
    use stow_types::public_cache::ExplicitSpelling;
    use stow_types::task_graph::{ResolvedTaskNode, TaskNodeIdentity};

    fn node(name: &str, host_side: bool, deps: &[usize]) -> ResolvedTaskNode {
        ResolvedTaskNode {
            identity: TaskNodeIdentity {
                crate_name: CrateName::parse(name).unwrap(),
                version: "1.0.0".parse().unwrap(),
                features_json: FeaturesJson::canonicalize(vec![]).unwrap(),
                target: TargetTriple::parse("x86_64-unknown-linux-gnu").unwrap(),
                rustc_version: WireRustcVersion::parse("1.100.1").unwrap(),
                profile: NodeProfile::Dev,
                host_side,
            },
            explicit_spelling: ExplicitSpelling::KeysAsNative,
            dependencies: deps.to_vec(),
        }
    }

    #[test]
    fn find_twins_only_in_each_roots_own_transitive_dependencies() {
        let graph = ResolvedTaskGraph::resolve(vec![
            node("both", false, &[1, 2]),
            node("host-parent", true, &[3]),
            node("target-parent", false, &[4]),
            node("shared", true, &[]),
            node("shared", false, &[]),
        ])
        .unwrap();
        let evidence = ScriptEvidence::default();
        assert!(evidence.candidate(&graph, 0));
        for root in 1..graph.nodes().len() {
            assert!(!evidence.candidate(&graph, root));
        }
    }

    #[test]
    fn a_pin_covers_only_its_own_target_slot() {
        let graph = ResolvedTaskGraph::resolve(vec![
            node("both", false, &[1, 2, 3]),
            node("shared", true, &[2]),
            node("shared", false, &[]),
            node("shared", false, &[]),
            node("pinned", false, &[1, 2]),
        ])
        .unwrap();
        assert_eq!(graph.task_id(2), graph.task_id(3));
        assert_eq!(unpinned_twins(&graph, 0).len(), 1);
        assert_eq!(unpinned_twins(&graph, 4), [] as [(&str, &str); 0]);
    }

    #[test]
    fn only_shareable_compilations_are_candidates() {
        let variants: [fn(&mut TaskNodeIdentity); 6] = [
            |id| id.crate_name = CrateName::parse("other").unwrap(),
            |id| id.version = "1.0.1".parse().unwrap(),
            |id| id.features_json = FeaturesJson::canonicalize(vec!["std".into()]).unwrap(),
            |id| id.target = TargetTriple::parse("aarch64-unknown-linux-gnu").unwrap(),
            |id| id.rustc_version = WireRustcVersion::parse("1.101.0").unwrap(),
            |id| id.profile = NodeProfile::Release,
        ];
        for change in variants {
            let mut target = node("shared", false, &[]);
            change(&mut target.identity);
            let graph = ResolvedTaskGraph::resolve(vec![
                node("parent", false, &[1, 2]),
                node("shared", true, &[]),
                target,
            ])
            .unwrap();
            assert_eq!(unpinned_twins(&graph, 0), [] as [(&str, &str); 0]);
        }
    }

    #[test]
    fn evidence_only_exempts_the_exact_pair_observed_together() {
        let mut nodes = vec![
            node("parent", false, &[1, 2]),
            node("shared", true, &[]),
            node("shared", false, &[]),
        ];
        let graph = ResolvedTaskGraph::resolve(nodes.clone()).unwrap();
        let mut evidence = ScriptEvidence::default();
        assert!(evidence.candidate(&graph, 0));
        evidence.observe(&graph);
        assert!(!evidence.candidate(&graph, 0));
        for changed in [1, 2] {
            let mut different = nodes.clone();
            different[changed].dependencies.push(3);
            different.push(node("child", changed == 1, &[]));
            let graph = ResolvedTaskGraph::resolve(different).unwrap();
            assert!(evidence.candidate(&graph, 0));
        }
        nodes[0].dependencies.extend([3, 4]);
        nodes.push(node("another", true, &[]));
        nodes.push(node("another", false, &[]));
        let mixed = ResolvedTaskGraph::resolve(nodes).unwrap();
        assert!(evidence.candidate(&mixed, 0));
        evidence.observe(&mixed);
        assert!(!evidence.candidate(&mixed, 0));
    }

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
