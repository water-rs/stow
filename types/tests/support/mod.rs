use stow_types::api::SubmissionTree;

/// These fixtures exercise graph coherence with known additive feature sets.
pub fn substitute_additive_sets(trees: &mut [SubmissionTree]) -> stow_types::error::Result<()> {
    let evidence = trees
        .iter()
        .flat_map(|tree| &tree.nodes)
        .map(|node| {
            (
                (node.crate_name.clone(), node.version.clone()),
                std::collections::BTreeSet::new().into(),
            )
        })
        .collect();
    SubmissionTree::substitute_contained_sets(trees, &[], &evidence)
}
