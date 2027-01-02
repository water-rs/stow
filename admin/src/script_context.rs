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
    twin_slots(graph, root)
        .into_iter()
        .map(|(h, t)| {
            (
                graph.task_id(h).expect("visited host"),
                graph.task_id(t).expect("visited target"),
            )
        })
        .collect()
}

fn twin_slots(graph: &ResolvedTaskGraph, root: usize) -> Vec<(usize, usize)> {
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
                pairs.push((h, t));
            }
        }
    }
    pairs
}

/// The wrapper pins every retained dependency directly. A fresh resolve
/// can therefore attest a pair even if an unrelated branch has changed or
/// the owner no longer mints a library. Only the edge travels back. The
/// scheduler checks the entire old and new graphs again before applying it.
pub fn repin(old: &ResolvedTaskGraph, resolved: &ResolvedTaskGraph) -> Result<ResolvedTaskGraph> {
    let mut identities = BTreeSet::new();
    if old
        .nodes()
        .iter()
        .any(|node| !identities.insert(&node.identity))
    {
        return Err(stow_error!("ambiguous stored script context"));
    }
    let mut current = BTreeMap::new();
    for (i, node) in resolved.nodes().iter().enumerate() {
        if current.insert(&node.identity, i).is_some() {
            return Err(stow_error!("ambiguous script resolution"));
        }
    }
    let mut nodes = old.nodes().to_vec();
    let locate = |slot: usize| {
        current
            .get(&old.nodes()[slot].identity)
            .copied()
            .ok_or_else(|| stow_error!("script resolution lacks a retained dependency at {slot}"))
    };
    let mut verify = Vec::new();
    for (host, target) in twin_slots(old, 0) {
        let h = locate(host)?;
        let t = locate(target)?;
        if resolved.nodes()[h].dependencies.contains(&t) {
            nodes[host].dependencies.push(target);
        }
        // Waiting pages can reuse negative observations. Verify both
        // closures even when Cargo chose not to add an edge.
        verify.extend([host, target]);
    }
    let next = ResolvedTaskGraph::resolve(nodes)?;
    let mut seen = BTreeSet::new();
    while let Some(i) = verify.pop() {
        if !seen.insert(i) {
            continue;
        }
        let j = locate(i)?;
        let retained = &next.nodes()[i];
        let cargo = &resolved.nodes()[j];
        if next.task_id(i) != resolved.task_id(j) {
            return Err(stow_error!(
                "script resolution changed the dependency graph for {} at {i}",
                retained.identity.crate_name
            ));
        }
        // Cargo sees the library minimum. A signed script or another
        // consumer can require both invocations of this exact target.
        if retained.explicit_spelling != cargo.explicit_spelling
            && (retained.explicit_spelling < cargo.explicit_spelling
                || retained.identity.host_side
                || old.task_id(i) != next.task_id(i)
                || retained.identity.profile.effective().is_some()
                || !native_target(retained.identity.target.as_str())?)
        {
            return Err(stow_error!(
                "script resolution disagrees on invocation spelling for {} at {i}",
                retained.identity.crate_name
            ));
        }
        verify.extend(&retained.dependencies);
    }
    if next.task_id(0) != old.task_id(0) && !next.adds_script_pins_to(old) {
        return Err(stow_error!("no unique shared-script change"));
    }
    Ok(next)
}
