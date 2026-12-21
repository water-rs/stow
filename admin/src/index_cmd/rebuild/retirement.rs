//! One-time cleanup of the old ARM graph after its replacement was accepted.
use super::{BTreeMap, BTreeSet, Edge, Result, SubmissionTree, TargetTriple, WireRustcVersion};
use stow_types::api::{QueueMutationResult, QueueSelector, QueueTaskStatus};
use stow_types::stow_error;

/// Project only the graph attested by the original format 7 admissions.
/// This is never a source of servable bundles or a live index.
pub(super) fn original_graph(
    target: &TargetTriple,
    rustc: &WireRustcVersion,
    bytes: &[u8],
) -> Result<super::ArtifactIndex> {
    use std::io::Read as _;
    use stow_types::index::{ArtifactIndexHeader, ArtifactIndexRow};

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Original {
        header: ArtifactIndexHeader,
        rows: Vec<ArtifactIndexRow>,
        build_scripts: Vec<ArtifactIndexRow>,
        local_programs: Vec<stow_types::records::LocalProcMacro>,
    }

    // Same maximum decompressed size as ArtifactIndex::decode.
    const MAX_JSON: u64 = 4 * 1024 * 1024 * 1024;
    let mut json = Vec::new();
    zstd::stream::Decoder::new(bytes)?
        .take(MAX_JSON + 1)
        .read_to_end(&mut json)?;
    if json.len() as u64 > MAX_JSON {
        return Err(stow_error!("oversized retirement snapshot"));
    }
    let original: Original = serde_json::from_slice(&json)?;
    let header = original.header;
    if header.format_version != 7
        || header.provisional
        || header.target != *target
        || header.rustc_version != *rustc
        || header.row_count != original.rows.len() as u64
    {
        return Err(stow_error!(
            "invalid original retirement graph for {target} {rustc}"
        ));
    }
    Ok(super::ArtifactIndex {
        header,
        rows: original.rows,
        build_scripts: original.build_scripts,
        local_programs: original.local_programs,
        outputs: stow_types::index::TaskOutputs::default(),
    })
}

#[test]
fn retirement_graph_is_bound_to_its_original_slice() {
    use crate::index_cmd::tests::{prev_index, record};
    use stow_types::records::record_to_index_row;
    let current = prev_index(vec![record_to_index_row(&record("aaaa1111"))], 7);
    let target = &current.header.target;
    let rustc = &current.header.rustc_version;
    let mut graph = serde_json::to_value(&current).unwrap();
    let encode = |value: &serde_json::Value| {
        stow_shim::compress(&serde_json::to_vec(value).unwrap()).unwrap()
    };
    assert!(original_graph(target, rustc, &encode(&graph)).is_err());
    graph.as_object_mut().unwrap().remove("outputs");
    graph["header"]["format_version"] = 7.into();
    let bytes = encode(&graph);
    assert_eq!(
        original_graph(target, rustc, &bytes).unwrap().rows,
        current.rows
    );
    assert!(super::ArtifactIndex::decode(&bytes).is_err());
    assert!(original_graph(target, rustc, &bytes[..bytes.len() / 2]).is_err());
    for (key, value) in [
        ("provisional", true.into()),
        ("row_count", 2.into()),
        ("format_version", 8.into()),
        ("rustc_version", "1.100.0".into()),
        ("target", "aarch64-apple-ios".into()),
    ] {
        let mut changed = graph.clone();
        changed["header"][key] = value;
        assert!(
            original_graph(target, rustc, &encode(&changed)).is_err(),
            "{key}"
        );
    }
}

/// Operator attestation from the successful changed-host run. Its counters
/// cover the whole batch, so a partial or dropped submission proves nothing.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    run: std::num::NonZeroU64,
    batch_sha256: String,
    roots: usize,
    nodes: usize,
    outcome: Outcome,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    batches: usize,
    submitted: usize,
    inserted: usize,
    dropped: usize,
}

#[derive(serde::Serialize)]
pub(super) struct Batch<'a> {
    pub rustc: &'a WireRustcVersion,
    pub manifests: &'a BTreeMap<TargetTriple, String>,
    pub offset: usize,
    pub limit: usize,
    pub priority: i64,
    pub total: usize,
    pub batches: usize,
    pub submitted: usize,
}

impl Receipt {
    fn verify(
        &self,
        batch: &Batch<'_>,
        former: Vec<String>,
        tree: &SubmissionTree,
    ) -> Result<BTreeMap<String, String>> {
        if self.outcome.dropped != 0
            || self.outcome.inserted > self.outcome.submitted
            || self.outcome.batches != batch.batches
            || self.outcome.submitted != batch.submitted
            || self.nodes != tree.nodes.len()
            || self.roots != tree.roots.len()
            || self.roots != former.len()
            || former.is_empty()
        {
            return Err(stow_error!(
                "receipt does not cover the complete replacement batch"
            ));
        }
        // from_enqueue_requests retains input order even for shared roots.
        let mut pairs = BTreeMap::new();
        for (old, &ix) in former.into_iter().zip(&tree.roots) {
            let new = &tree.nodes[ix as usize];
            if new.target.as_str() != "aarch64-unknown-linux-gnu"
                || old == new.task_id
                || pairs.insert(old, new.task_id.clone()).is_some()
            {
                return Err(stow_error!("expected distinct former ARM roots"));
            }
        }
        let digest =
            stow_types::registry::sha256_digest(&serde_json::to_vec(&(self.run, batch, &pairs))?);
        if digest != self.batch_sha256 {
            return Err(stow_error!(
                "signed inputs or host replacements differ from receipt {}",
                self.run
            ));
        }
        Ok(pairs)
    }
}

#[derive(serde::Deserialize)]
struct Row {
    task_id: String,
    status: QueueTaskStatus,
    dispatch_attempts: u32,
    github_run_id: Option<String>,
    preserve_lockfile: bool,
}

async fn read(edge: &Edge, ids: &[String]) -> Result<Vec<Row>> {
    let path = crate::queue::selector_path(&QueueSelector {
        task_ids: ids.to_vec(),
        ..QueueSelector::default()
    })?;
    let rows: Vec<Row> = edge.get_json(&path).await?;
    let mut requested: BTreeSet<_> = ids.iter().collect();
    for row in &rows {
        if !requested.remove(&row.task_id) {
            return Err(stow_error!("unexpected queue row {}", row.task_id));
        }
    }
    Ok(rows)
}

async fn transition(edge: &Edge, path: &str, ids: &[String]) -> Result<()> {
    let result: QueueMutationResult = edge
        .post_json(
            path,
            &QueueSelector {
                task_ids: ids.to_vec(),
                ..QueueSelector::default()
            },
        )
        .await?;
    if result.affected as usize != ids.len() {
        return Err(stow_error!(
            "{path} affected {} of {} superseded rows",
            result.affected,
            ids.len()
        ));
    }
    Ok(())
}

async fn retire_page(edge: &Edge, ids: &[String]) -> Result<Vec<String>> {
    use QueueTaskStatus::{Blocked, Failed, Pending};
    let mut cancel = Vec::new();
    let mut retire = Vec::new();
    for row in read(edge, ids).await? {
        if row.dispatch_attempts != 0 || row.github_run_id.is_some() || row.preserve_lockfile {
            continue;
        }
        // These IDs came from take_foreign_roots. The scheduler refuses
        // their incompatible host closure before a claim can start a run.
        match row.status {
            Pending | Blocked => cancel.push(row.task_id.clone()),
            Failed => (),
            _ => continue,
        }
        retire.push(row.task_id);
    }
    if retire.is_empty() {
        return Ok(retire);
    }
    if !cancel.is_empty() {
        transition(edge, "/api/v1/admin/queue/cancel", &cancel).await?;
    }
    let observed = read(edge, &retire).await?;
    if observed.len() != retire.len()
        || observed.iter().any(|r| {
            r.status != Failed
                || r.github_run_id.is_some()
                || r.dispatch_attempts != 0
                || r.preserve_lockfile
        })
    {
        return Err(stow_error!("superseded queue rows changed before purge"));
    }
    transition(edge, "/api/v1/admin/queue/purge", &retire).await?;
    if !read(edge, &retire).await?.is_empty() {
        return Err(stow_error!("superseded queue rows survived purge"));
    }
    Ok(retire)
}

pub(super) async fn run(
    edge: Option<&Edge>,
    receipt: Receipt,
    batch: &Batch<'_>,
    former: Vec<String>,
    tree: &SubmissionTree,
) -> Result<()> {
    let pairs = receipt.verify(batch, former, tree)?;
    let mut retired = Vec::new();
    if let Some(edge) = edge {
        let ids: Vec<_> = pairs.keys().cloned().collect();
        // Leave room for the path and encoded task IDs in a 16 KiB URL.
        for page in ids.chunks(32) {
            let removed = retire_page(edge, page).await?;
            tracing::info!(run=%receipt.run,?removed,"verified superseded ARM queue page");
            retired.extend(removed);
        }
    }
    crate::render::emit_line(&serde_json::to_string(&serde_json::json!({
        "receipt":receipt.run,"batch_sha256":receipt.batch_sha256,"matched":pairs.len(),
        "retired":retired,"applied":edge.is_some()
    }))?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index_cmd::rebuild::Inputs;
    use crate::index_cmd::tests::{prev_index, record};
    use crate::test_server::{Loopback, Step};

    #[test]
    fn receipt_binds_the_signed_slice_range_and_every_pair() {
        let mut row = stow_types::records::record_to_index_row(&record("abcd1234"));
        row.output_instance = None;
        let mut index = prev_index(vec![row], 1);
        index.header.target = TargetTriple::parse("aarch64-unknown-linux-gnu").unwrap();
        let mut inputs = Inputs::default();
        inputs.add(index.clone()).unwrap();
        let tree = inputs.tree(1).unwrap();
        let old = vec!["old".to_owned()];
        let pairs = BTreeMap::from([("old", tree.nodes[0].task_id.as_str())]);
        let mut batch = Batch {
            rustc: &index.header.rustc_version,
            manifests: &BTreeMap::from([(
                index.header.target.clone(),
                stow_types::registry::sha256_digest(b"snapshot"),
            )]),
            offset: 0,
            limit: 1,
            priority: 1,
            total: 1,
            batches: 1,
            submitted: 1,
        };
        let mut receipt = Receipt {
            run: 1.try_into().unwrap(),
            batch_sha256: stow_types::registry::sha256_digest(
                &serde_json::to_vec(&(1, &batch, pairs)).unwrap(),
            ),
            roots: 1,
            nodes: 1,
            outcome: Outcome {
                batches: 1,
                submitted: 1,
                inserted: 0,
                dropped: 0,
            },
        };
        assert_eq!(
            receipt.verify(&batch, old.clone(), &tree).unwrap()["old"],
            tree.nodes[0].task_id
        );
        assert!(
            receipt
                .verify(&batch, vec!["different".into()], &tree)
                .is_err()
        );
        assert!(receipt.verify(&batch, Vec::new(), &tree).is_err());
        receipt.run = 2.try_into().unwrap();
        assert!(receipt.verify(&batch, old.clone(), &tree).is_err());
        receipt.run = 1.try_into().unwrap();
        receipt.outcome.dropped = 1;
        assert!(receipt.verify(&batch, old.clone(), &tree).is_err());
        receipt.outcome.dropped = 0;
        batch.offset = 1;
        assert!(receipt.verify(&batch, old, &tree).is_err());
    }

    fn reply(body: &'static str) -> Step {
        Step::Respond {
            status: 200,
            retry_after: None,
            body,
        }
    }

    const FAILED: &str =
        r#"[{"task_id":"old","status":"failed","dispatch_attempts":0,"preserve_lockfile":false}]"#;
    const ONE: &str = r#"{"affected":1}"#;
    const BLOCKED: &str =
        r#"[{"task_id":"old","status":"blocked","dispatch_attempts":0,"preserve_lockfile":false}]"#;

    #[tokio::test]
    async fn only_idle_superseded_rows_are_cancelled_then_purged_and_read_back() {
        let rows = r#"[{"task_id":"old","status":"blocked","dispatch_attempts":0,"preserve_lockfile":false},{"task_id":"active","status":"running","dispatch_attempts":1,"preserve_lockfile":false},{"task_id":"sent","status":"dispatched","dispatch_attempts":0,"preserve_lockfile":false},{"task_id":"retry","status":"pending","dispatch_attempts":1,"preserve_lockfile":false},{"task_id":"locked","status":"failed","dispatch_attempts":0,"preserve_lockfile":true}]"#;
        let server = Loopback::start(vec![
            reply(rows),
            reply(ONE),
            reply(FAILED),
            reply(ONE),
            reply("[]"),
        ])
        .await;
        let ids = ["old", "active", "sent", "retry", "locked", "absent"].map(str::to_owned);
        let edge = Edge::for_test(server.url.clone());
        assert_eq!(retire_page(&edge, &ids).await.unwrap(), ["old"]);
        let requests = server.join().await;
        assert_eq!(requests.len(), 5);
        for (at, path) in [
            (1, "/api/v1/admin/queue/cancel"),
            (3, "/api/v1/admin/queue/purge"),
        ] {
            assert_eq!(requests[at].head.uri.path(), path);
            assert_eq!(
                serde_json::from_slice::<QueueSelector>(&requests[at].body)
                    .unwrap()
                    .task_ids,
                ["old"]
            );
        }
    }

    #[tokio::test]
    async fn a_mismatched_readback_stops_the_page() {
        for steps in [
            vec![reply(BLOCKED), reply(ONE), reply(BLOCKED)],
            vec![reply(FAILED), reply(FAILED), reply(ONE), reply(FAILED)],
            vec![reply(BLOCKED), reply(r#"{"affected":0}"#)],
        ] {
            let count = steps.len();
            let server = Loopback::start(steps).await;
            let edge = Edge::for_test(server.url.clone());
            assert!(retire_page(&edge, &["old".to_owned()]).await.is_err());
            assert_eq!(server.join().await.len(), count);
        }
    }

    #[tokio::test]
    async fn a_completed_page_replays_without_mutation() {
        let server = Loopback::start(vec![reply("[]")]).await;
        let edge = Edge::for_test(server.url.clone());
        assert_eq!(
            retire_page(&edge, &["old".to_owned()]).await.unwrap(),
            [] as [std::string::String; 0]
        );
        assert_eq!(server.join().await.len(), 1);
    }
}
