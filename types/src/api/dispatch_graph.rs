//! A workspace can apply the same effective profile to hundreds of nodes.
//! Carry each distinct configuration once in a workflow input. Named
//! defaults retain their compact representation and original wire bytes.

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use utoipa::ToSchema;

use super::{NodeProfile, SubgraphNode, TaskSubgraph};

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Wire<'a> {
    #[serde(rename = "r", default, skip_serializing_if = "<[u32]>::is_empty")]
    #[schema(value_type=Vec<u32>)]
    roots: Cow<'a, [u32]>,
    #[serde(rename = "n")]
    #[schema(value_type=Vec<SubgraphNode>)]
    nodes: Cow<'a, [SubgraphNode]>,
    #[serde(rename = "c", default, skip_serializing_if = "Vec::is_empty")]
    configured: Vec<(NodeProfile, Vec<usize>)>,
}

pub(super) fn serialize<S: Serializer>(
    graph: &TaskSubgraph,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut nodes = Cow::Borrowed(graph.nodes.as_slice());
    let mut groups = BTreeMap::<NodeProfile, Vec<usize>>::new();
    for (index, node) in graph.nodes.iter().enumerate() {
        if node.profile.effective().is_some() {
            let profile = std::mem::take(&mut nodes.to_mut()[index].profile);
            groups.entry(profile).or_default().push(index);
        }
    }
    Wire {
        roots: Cow::Borrowed(&graph.root_deps),
        nodes,
        configured: groups.into_iter().collect(),
    }
    .serialize(serializer)
}

pub(super) fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<TaskSubgraph, D::Error> {
    let wire = Wire::deserialize(deserializer)?;
    let mut nodes = wire.nodes.into_owned();
    if nodes.iter().any(|node| node.profile.effective().is_some()) {
        return Err(D::Error::custom(
            "configured dispatch nodes require the profile table",
        ));
    }
    let mut previous = None;
    for (profile, indices) in wire.configured {
        if profile.effective().is_none()
            || previous.as_ref().is_some_and(|prior| prior >= &profile)
            || indices.is_empty()
            || indices.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(D::Error::custom("non-canonical dispatch profile table"));
        }
        for index in indices {
            let node = nodes
                .get_mut(index)
                .ok_or_else(|| D::Error::custom("profile refers to an absent dependency"))?;
            if !node.profile.is_dev() {
                return Err(D::Error::custom("multiple profiles for one dependency"));
            }
            node.profile = profile.clone();
        }
        previous = Some(profile);
    }
    Ok(TaskSubgraph {
        root_deps: wire.roots.into_owned(),
        nodes,
    })
}
