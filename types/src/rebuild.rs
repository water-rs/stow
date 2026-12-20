//! Shared runner setup for the signed input rebuild. A run still publishes
//! an independent records tag for every member.
use crate::api::{BuildTaskPayload, DISPATCH_INPUT_LIMIT, task_id_segment};
use crate::error::Result;
use crate::stow_error;
use serde::{Deserialize, Serialize};

/// The scheduler's 128-bit task index key, also carried in the run title.
#[must_use]
pub fn key(id: &str) -> [u8; 16] {
    let mut key = [0; 16];
    key.copy_from_slice(&blake3::hash(id.as_bytes()).as_bytes()[..16]);
    key
}

/// The job listing must carry all member keys even if the dispatch response
/// is lost. Reserve space for the rustc and longest supported target prefix.
const TITLE_BYTES: usize = 255;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Run<T> {
    rustc_version: String,
    target: String,
    task_id: String,
    rebuild: T,
}

fn name(tasks: &[BuildTaskPayload]) -> String {
    let members = tasks
        .iter()
        .map(|task| hex::encode(key(&task.task_id)))
        .collect::<Vec<_>>()
        .join(".");
    format!(
        "rebuild-{}-{members}",
        task_id_segment(tasks[0].target.as_str())
    )
}

/// Decode the task-id portion of a rebuild title. Ordinary task ids include
/// a version and two digests and cannot match this grammar.
#[must_use]
pub fn members(id: &str) -> Option<Vec<[u8; 16]>> {
    let (target, hashes) = id.strip_prefix("rebuild-")?.split_once('-')?;
    if !crate::api::CI_TARGET_TRIPLES
        .iter()
        .any(|t| task_id_segment(t) == target)
    {
        return None;
    }
    let mut keys = Vec::new();
    for hash in hashes.split('.') {
        let mut k = [0; 16];
        hex::decode_to_slice(hash, &mut k).ok()?;
        if !valid_key(hash) || keys.contains(&k) {
            return None;
        }
        keys.push(k);
    }
    (keys.len() > 1).then_some(keys)
}

/// Match a persisted claim to the original task or an exact signed-rebuild
/// member. The caller still checks the workflow, release tag and run id.
#[must_use]
pub fn matches_claim(title: &str, status: &str, compiler: &str, task: &str) -> bool {
    // GitHub can report the workflow name before rendering run-name.
    // A queued observation only renews a previously bound lease.
    if title == crate::trusted_builder::WORKFLOW_NAME
        && matches!(status, "queued" | "pending" | "waiting" | "requested")
    {
        return true;
    }
    crate::records::parse_run_title(title).is_some_and(|(rustc, id)| {
        rustc == compiler
            && (id == task || members(id).is_some_and(|keys| keys.contains(&key(task))))
    })
}

/// A partial publication can survive a failed or cancelled shared run.
#[must_use]
pub fn requires_records(title: &str, conclusion: Option<&str>) -> bool {
    conclusion == Some("success")
        || crate::records::parse_run_title(title).is_some_and(|(_, id)| members(id).is_some())
}

/// Whether the complete input fits, including the title used for recovery.
/// The empty array already includes both brackets. Count only member bytes
/// and the commas separating them.
///
/// # Errors
/// Rejects empty groups or unencodable inputs.
pub fn fits(tasks: &[BuildTaskPayload], payload_bytes: usize) -> Result<bool> {
    let first = tasks
        .first()
        .ok_or_else(|| stow_error!("empty rebuild run"))?;
    let header = Run {
        rustc_version: first.rustc_version.to_string(),
        target: first.target.to_string(),
        task_id: name(tasks),
        rebuild: [] as [u8; 0],
    };
    Ok(
        header.task_id.len() + 1 + header.rustc_version.len() <= TITLE_BYTES
            && (crate::api::json_len(&header)? + tasks.len() - 1).saturating_add(payload_bytes)
                <= DISPATCH_INPUT_LIMIT,
    )
}

/// Encode an independent set in dispatch order. A full input or title ends
/// this run; the caller retains the next task for the following run.
///
/// # Errors
/// Rejects empty sets and incompatible tasks.
pub fn encode(tasks: &[BuildTaskPayload]) -> Result<Option<String>> {
    let Some(first) = tasks.first() else {
        return Err(stow_error!("empty rebuild run"));
    };
    if tasks.len() == 1 {
        return first.encode_dispatch_task().map(Some);
    }
    let task_id = name(tasks);
    if task_id.len() + 1 + first.rustc_version.as_str().len() > TITLE_BYTES {
        return Ok(None);
    }
    let run = Run {
        rustc_version: first.rustc_version.to_string(),
        target: first.target.to_string(),
        task_id,
        rebuild: tasks,
    };
    validate(tasks)?;
    let wire = serde_json::to_string(&run)?;
    Ok((wire.len() <= DISPATCH_INPUT_LIMIT).then_some(wire))
}

fn validate(tasks: &[BuildTaskPayload]) -> Result<()> {
    let Some(first) = tasks.first() else {
        return Err(stow_error!("empty rebuild run"));
    };
    let mut ids = std::collections::BTreeSet::new();
    for task in tasks {
        if task.target != first.target
            || task.rustc_version != first.rustc_version
            || task.preserve_lockfile
            || task.attempt != 1
            || !ids.insert(task.task_id.as_str())
        {
            return Err(stow_error!("incompatible rebuild task {}", task.task_id));
        }
    }
    for task in tasks {
        let graph = task.verified_dependency_graph()?;
        for ix in 1..graph.nodes().len() {
            if graph.task_id(ix).is_some_and(|id| ids.contains(id)) {
                return Err(stow_error!(
                    "rebuild contains a dependency of {}",
                    task.task_id
                ));
            }
        }
    }
    Ok(())
}

/// Decode the original event independently in both jobs. No untrusted output
/// selects the tasks or their paths in the publisher.
///
/// # Errors
/// Rejects a mismatched listing, duplicate members and unverified subgraphs.
pub fn decode(input: &str) -> Result<Vec<BuildTaskPayload>> {
    #[derive(Deserialize)]
    struct Header {
        task_id: String,
        #[serde(default, deserialize_with = "present")]
        rebuild: bool,
    }
    fn present<'de, D: serde::Deserializer<'de>>(de: D) -> std::result::Result<bool, D::Error> {
        serde::de::IgnoredAny::deserialize(de).map(|_| true)
    }
    let header: Header = serde_json::from_str(input)?;
    if members(&header.task_id).is_none() {
        if header.rebuild {
            return Err(stow_error!("rebuild members require a matching run title"));
        }
        let single: BuildTaskPayload = serde_json::from_str(input)?;
        return Ok(vec![single]);
    }
    let run: Run<Vec<BuildTaskPayload>> = serde_json::from_str(input)?;
    validate(&run.rebuild)?;
    let first = &run.rebuild[0];
    if run.rebuild.len() < 2
        || run.rustc_version != first.rustc_version.as_str()
        || run.target != first.target.as_str()
        || run.task_id != name(&run.rebuild)
        || input.len() > DISPATCH_INPUT_LIMIT
        || run.task_id.len() + 1 + run.rustc_version.len() > TITLE_BYTES
    {
        return Err(stow_error!("rebuild dispatch disagrees with its members"));
    }
    Ok(run.rebuild)
}

/// One page of the operator's immutable signed-rebuild membership list.
/// A bucket is a sorted sequence of full scheduler keys sharing two prefix bytes.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Membership {
    /// Each string carries one bucket of dotted hex keys.
    pub buckets: Vec<String>,
    /// Retire these exact buckets when the rebuild ends.
    pub remove: bool,
}

/// Grouping by two bytes keeps the million-key list near sixteen members per
/// bucket. The full keys still decide membership.
pub const PREFIX: usize = 4;

/// Check the canonical roster before grouping and after receipt.
#[must_use]
pub fn valid_key(digest: &str) -> bool {
    digest.len() == 32
        && digest
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
