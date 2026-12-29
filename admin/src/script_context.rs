//! Detect possible build-script sharing before resolving a stored graph with Cargo.
use std::collections::{BTreeMap, BTreeSet};
use stow_types::{error::Result, stow_error, task_graph::ResolvedTaskGraph};

/// A script pin connects two units on the same triple. Subgraph resolution
/// assigns the runner's triple to every host dependency and the root's
/// target to every target dependency, so a cross build cannot add a pin.
pub fn native_target(target: &str) -> Result<bool> {
    let family = stow_types::api::runner_family(target)
        .ok_or_else(|| stow_error!("no runner family for script target {target}"))?;
    Ok(family.host_triple() == target)
}

/// Search the root's own dependencies in the verified graph. A twin in
/// another root, even another occurrence of the same task, cannot supply
/// an edge here. Keep all matching target slots until checking the edges.
pub fn unpinned_twins(graph: &ResolvedTaskGraph, root: usize) -> Vec<(&str, &str)> {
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
