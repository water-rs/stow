//! `stow-admin queue …` — inspect and mutate scheduler queue rows.

use std::fmt::Write as _;

use clap::{Args, Subcommand};
use stow_types::api::{QueueMutationResult, QueueSelector, QueueTask, QueueTaskStatus};
use stow_types::stow_error;

mod scripts;
use crate::Edge;
use crate::render::{self, Output, Table};

#[derive(Args)]
pub struct QueueArgs {
    #[command(subcommand)]
    pub command: QueueCommand,
}

#[derive(Subcommand)]
pub enum QueueCommand {
    /// Resolve queued roots with shared build-script pins. Operations only.
    MigrateScripts {
        /// Install and require the exact compiler recorded in these graphs.
        #[arg(long)]
        rustc_version: String,
        /// Exact queue IDs to inspect in one rustc version.
        #[arg(long="task-id", required_unless_present_any=["resident_from","waiting_after"],conflicts_with_all=["resident_from","waiting_after"])]
        task_ids: Vec<String>,
        /// Inspect resident roots starting at this arena slot.
        #[arg(long,conflicts_with_all=["waiting_after","split_local"])]
        resident_from: Option<u32>,
        /// Inspect whole waiting submissions after this part sequence.
        #[arg(long, conflicts_with = "split_local")]
        waiting_after: Option<u64>,
        /// Maximum number of scan pages to process.
        #[arg(long, default_value = "1", conflicts_with = "task_ids")]
        pages: std::num::NonZeroUsize,
        /// Only split proven local-only roots, retaining queued dependencies in place.
        #[arg(long)]
        split_local: bool,
        /// Only retire a root against an already published, signed replacement graph.
        #[arg(long,conflicts_with_all=["resident_from","waiting_after","split_local"])]
        published: bool,
        /// Apply each proven replacement and read back the queue.
        #[arg(long)]
        yes: bool,
    },
    /// Retry a completed run whose signed output remains missing.
    RetryMissing {
        /// Exact owner in the signed target slice.
        #[arg(long)]
        task_id: String,
        /// Original GitHub Actions run.
        #[arg(long)]
        run_id: std::num::NonZeroU64,
        /// Attempt that published the signed records.
        #[arg(long)]
        run_attempt: std::num::NonZeroU32,
        /// Compile key still missing from that owner.
        #[arg(long)]
        compile_key: String,
        /// Apply the verified retry.
        #[arg(long)]
        yes: bool,
    },
    /// List queue rows, newest transition first.
    List(ListArgs),
    /// Move `failed` rows back to `pending`, clearing the dispatch
    /// backoff.
    Retry(MutationArgs),
    /// Mark `pending`/`dispatched` rows `failed` as `cancelled by
    /// operator`.
    Cancel(MutationArgs),
    /// Move `pending` rows from the miss lane into the human lane.
    Promote(MutationArgs),
    /// Delete `completed`/`failed` rows. Requires `--older-than` (or
    /// explicit `--task-id`s) so live work can never be swept.
    Purge(MutationArgs),
}

// Shared row selector for `queue list` and every mutation: explicit
// `--task-id`s when given, otherwise the filter flags. Not a doc
// comment: a doc comment on a flattened `Args` struct becomes the
// `about` of every command it is flattened into.
#[derive(Args)]
pub struct SelectorArgs {
    /// Act on these task ids exactly; repeatable. When empty the filter
    /// flags below select the rows.
    #[arg(long = "task-id")]
    task_ids: Vec<String>,
    /// Lifecycle status to match.
    #[arg(long, value_parser = parse_status)]
    status: Option<QueueTaskStatus>,
    /// Compilation target to match.
    #[arg(long)]
    target: Option<String>,
    /// Rustc version to match (e.g. `1.99.0`).
    #[arg(long)]
    rustc: Option<String>,
    /// Crate name to match.
    #[arg(long = "crate")]
    crate_name: Option<String>,
    /// Only rows whose last transition is at least this old (`30m`,
    /// `24h`, `7d`).
    #[arg(long, value_parser = parse_duration_secs)]
    older_than: Option<u64>,
}

#[derive(Args)]
pub struct ListArgs {
    #[command(flatten)]
    selector: SelectorArgs,
    /// Most rows to print (the server caps at 500).
    #[arg(long)]
    limit: Option<u32>,
}

#[derive(Args)]
pub struct MutationArgs {
    #[command(flatten)]
    selector: SelectorArgs,
    /// Apply the transition. Without it the command prints the plan and
    /// exits 0 without touching the queue.
    #[arg(long)]
    pub yes: bool,
}

fn parse_status(raw: &str) -> Result<QueueTaskStatus, String> {
    QueueTaskStatus::parse(raw).ok_or_else(|| {
        format!("unknown status `{raw}` (pending|blocked|dispatched|running|completed|failed)")
    })
}

fn parse_duration_secs(raw: &str) -> Result<u64, String> {
    humantime::parse_duration(raw)
        .map(|duration| duration.as_secs())
        .map_err(|error| format!("invalid duration `{raw}`: {error}"))
}

impl SelectorArgs {
    fn selector(&self, limit: Option<u32>) -> stow_types::error::Result<QueueSelector> {
        Ok(QueueSelector {
            completed_run: None,
            task_ids: self.task_ids.clone(),
            status: self.status,
            target: self
                .target
                .as_deref()
                .map(|raw| {
                    raw.parse::<stow_types::identity::TargetTriple>()
                        .map_err(|error| stow_error!("--target: {error}"))
                })
                .transpose()?,
            crate_name: self
                .crate_name
                .as_deref()
                .map(|raw| {
                    stow_types::identity::CrateName::parse(raw)
                        .map_err(|error| stow_error!("--crate: {error}"))
                })
                .transpose()?,
            rustc_version: self
                .rustc
                .as_deref()
                .map(|raw| {
                    stow_types::identity::WireRustcVersion::parse(raw.to_owned())
                        .map_err(|error| stow_error!("--rustc: {error}"))
                })
                .transpose()?,
            older_than_secs: self.older_than,
            limit,
        })
    }
}

pub async fn run(edge: &Edge, args: QueueArgs, output: Output) -> stow_types::error::Result<()> {
    match args.command {
        QueueCommand::MigrateScripts {
            rustc_version,
            task_ids,
            resident_from,
            waiting_after,
            pages,
            split_local,
            published,
            yes,
        } => {
            let version = stow_types::identity::WireRustcVersion::parse(rustc_version)
                .map_err(|error| stow_error!("--rustc-version: {error}"))?;
            if let Some(start) = resident_from {
                return scripts::resident(edge, &version, start, pages.get(), yes, output).await;
            }
            if let Some(cursor) = waiting_after {
                let after =
                    i64::try_from(cursor).map_err(|_| stow_error!("waiting cursor too large"))?;
                return scripts::waiting(edge, &version, after, pages.get(), yes, output).await;
            }
            let receipts =
                migrate_scripts(edge, task_ids, &version, split_local, published, yes).await?;
            render::emit(output, &receipts, |rows| script_table(rows))
        }
        QueueCommand::RetryMissing {
            task_id,
            run_id,
            run_attempt,
            compile_key,
            yes,
        } => {
            retry_missing(
                edge,
                task_id,
                run_id,
                run_attempt,
                &compile_key,
                yes,
                output,
            )
            .await
        }
        QueueCommand::List(args) => list(edge, args, output).await,
        QueueCommand::Retry(args) => mutate(edge, "retry", args, output).await,
        QueueCommand::Cancel(args) => mutate(edge, "cancel", args, output).await,
        QueueCommand::Promote(args) => mutate(edge, "promote", args, output).await,
        QueueCommand::Purge(args) => mutate(edge, "purge", args, output).await,
    }
}

#[derive(serde::Serialize)]
struct MissingOutputPlan<'a> {
    #[serde(flatten)]
    selector: QueueSelector,
    run_attempt: std::num::NonZeroU32,
    compile_key: &'a str,
}

async fn retry_missing(
    edge: &Edge,
    task_id: String,
    run_id: std::num::NonZeroU64,
    run_attempt: std::num::NonZeroU32,
    compile_key: &str,
    yes: bool,
    output: Output,
) -> stow_types::error::Result<()> {
    let ids = [task_id];
    let rows = read_retained(edge, &ids).await?;
    let task = &rows[0];
    if task.status != QueueTaskStatus::Completed
        || task.github_run_id.as_deref() != Some(run_id.to_string().as_str())
    {
        return Err(stow_error!(
            "{} is not the completed run {run_id}",
            task.task_id
        ));
    }
    let build = stow_types::records::BuildRun {
        run_id: run_id.get(),
        run_attempt: run_attempt.get(),
    };
    crate::index_cmd::verify_missing_output(task, build, compile_key).await?;
    let selector = QueueSelector {
        task_ids: ids.into(),
        completed_run: Some(run_id),
        ..QueueSelector::default()
    };
    render::mutation(
        output,
        MissingOutputPlan { selector, run_attempt, compile_key },
        |report: &render::Planned<MissingOutputPlan<'_>, QueueMutationResult>| {
            format!(
                "Retry {} from run {run_id} attempt {run_attempt} for missing key {compile_key}. {}",
                task.task_id,
                render::plan_footer(report.dry_run)
            )
        },
        yes.then_some(async move |plan: &MissingOutputPlan<'_>| {
            let result: QueueMutationResult =
                edge.post_json("/api/v1/admin/queue/retry", &plan.selector).await?;
            if result.affected != 1 {
                return Err(stow_error!(
                    "completion changed before retry of run {run_id}"
                ));
            }
            Ok(result)
        }),
    )
    .await
}

#[derive(serde::Serialize)]
struct ScriptReceipt {
    original: String,
    consumers: Vec<String>,
    replacement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    split: Option<stow_types::api::ScriptSplit>,
    applied: bool,
    skipped: Option<String>,
}

async fn migrate_scripts(
    edge: &Edge,
    ids: Vec<String>,
    version: &stow_types::identity::WireRustcVersion,
    split_local: bool,
    published: bool,
    yes: bool,
) -> stow_types::error::Result<Vec<ScriptReceipt>> {
    use futures_util::{StreamExt as _, TryStreamExt as _};
    use stow_types::api::{ScriptMigration, ScriptMigrationReport};
    let path = "/api/v1/admin/queue/script-migration";
    // Bound simultaneous graph reads. Ordered buffering retains request order.
    let previews: Vec<ScriptMigrationReport> =
        futures_util::stream::iter(ids.iter().map(|id| async move {
            // Only this empty projection is a read. A handoff may already
            // have committed if the connection closes before its reply.
            edge.post_json_retried(
                path,
                &ScriptMigration {
                    published: None,
                    task_id: id.clone(),
                    split: None,
                    replacement: None,
                },
                stow_types::transient::Backoff::new(),
            )
            .await
        }))
        .buffered(3)
        .try_collect()
        .await?;
    let mut receipts = Vec::new();
    let mut tasks = Vec::new();
    let mut retained = Vec::new();
    let mut fences = Vec::new();
    let mut ordered: Vec<_> = ids.into_iter().zip(previews).collect();
    ordered.sort_by_key(|(_, preview)| {
        preview
            .root
            .as_ref()
            .map(|r| (r.first_requested, r.position))
    });
    for (original, preview) in ordered {
        let mut row = ScriptReceipt {
            original,
            consumers: preview.consumers,
            replacement: None,
            split: None,
            applied: false,
            skipped: None,
        };
        if let Some(root) = preview.root {
            let task = root.task;
            if &task.rustc_version != version {
                return Err(stow_error!(
                    "{} requires rustc {}",
                    row.original,
                    task.rustc_version
                ));
            }
            if task.task_id != row.original {
                return Err(stow_error!("queue projection returned another task"));
            }
            if !split_local && !scripts::native_target(task.target.as_str())? {
                task.verified_dependency_graph()?;
                row.skipped = Some("no unique shared-script change".into());
            } else {
                fences.push((root.first_requested, root.claim_generation));
                if split_local {
                    retained.push(preview.retained);
                }
                tasks.push((receipts.len(), task));
            }
        } else {
            row.skipped = Some(
                if row.consumers.is_empty() {
                    "not an eligible queued root"
                } else {
                    "migrate consumers first"
                }
                .into(),
            );
        }
        receipts.push(row);
    }
    if split_local {
        split_scripts(edge, path, &tasks, &mut receipts, retained, yes).await?;
    } else {
        resolve_scripts(
            edge,
            path,
            &tasks,
            &mut receipts,
            published.then_some(&fences),
            yes,
        )
        .await?;
    }
    Ok(receipts)
}

fn script_table(rows: &[ScriptReceipt]) -> String {
    let mut table = Table::new(&["original", "replacement", "applied", "skipped"]);
    for r in rows {
        table.push([
            r.original.clone(),
            r.replacement.clone().unwrap_or_default(),
            r.applied.to_string(),
            r.skipped.clone().unwrap_or_default(),
        ]);
    }
    table.render()
}

async fn split_scripts(
    edge: &Edge,
    path: &str,
    tasks: &[(usize, stow_types::api::BuildTaskPayload)],
    receipts: &mut [ScriptReceipt],
    retained: Vec<Vec<String>>,
    yes: bool,
) -> stow_types::error::Result<()> {
    use stow_types::api::{ScriptMigration, ScriptMigrationReport, ScriptSplit};
    let Some((_, first)) = tasks.first() else {
        return Ok(());
    };
    let mut pool = crate::resolve::ResolvePool::new(&first.rustc_version)?;
    let mut resolved = Vec::new();
    pool.run(
        tasks,
        |resolver, runtime, (_, task)| {
            crate::index_cmd::rebuild::split_evidence(resolver, runtime, task)
                .map_err(|e| e.to_string())
        },
        |ix, _, result| resolved.push((ix, result)),
    )?;
    resolved.sort_unstable_by_key(|(ix, _)| *ix);
    for ((ix, result), retained) in resolved.into_iter().zip(retained) {
        let (at, old) = &tasks[ix];
        let row = &mut receipts[*at];
        let split = ScriptSplit {
            inputs: result.map_err(|e| stow_error!("cannot split {}: {e}", old.task_id))?,
            retained,
        };
        let before = read_retained(edge, &split.retained).await?;
        if yes {
            let applied: ScriptMigrationReport = edge
                .post_json(
                    path,
                    &ScriptMigration {
                        published: None,
                        task_id: old.task_id.clone(),
                        replacement: None,
                        split: Some(ScriptSplit {
                            inputs: split.inputs.clone(),
                            retained: split.retained.clone(),
                        }),
                    },
                )
                .await?;
            if applied.retired.as_ref() != Some(&old.task_id) || applied.retained != split.retained
            {
                return Err(stow_error!("queue changed before split of {}", old.task_id));
            }
            let selector = QueueSelector {
                task_ids: vec![old.task_id.clone()],
                ..Default::default()
            };
            let url = selector_path(&selector)?;
            let (owner, after) = tokio::try_join!(
                edge.get_json::<Vec<QueueTask>>(&url),
                read_retained(edge, &split.retained)
            )?;
            if !owner.is_empty() || after != before {
                return Err(stow_error!("split readback failed for {}", old.task_id));
            }
            row.applied = true;
        }
        row.split = Some(split);
    }
    Ok(())
}

async fn read_retained(edge: &Edge, ids: &[String]) -> stow_types::error::Result<Vec<QueueTask>> {
    use futures_util::{StreamExt as _, TryStreamExt as _};
    // Keep selector URLs below the edge request limit and at most three reads in flight.
    let pages: Vec<Vec<QueueTask>> =
        futures_util::stream::iter(ids.chunks(20).map(|chunk| async move {
            let selector = QueueSelector {
                task_ids: chunk.to_vec(),
                ..Default::default()
            };
            edge.get_json(&selector_path(&selector)?).await
        }))
        .buffered(3)
        .try_collect()
        .await?;
    let mut rows: Vec<_> = pages.into_iter().flatten().collect();
    rows.sort_by(|a, b| a.task_id.cmp(&b.task_id));
    let mut expected = ids.to_vec();
    expected.sort();
    if rows.iter().map(|row| &row.task_id).ne(expected.iter()) {
        return Err(stow_error!("retained queue dependencies changed"));
    }
    Ok(rows)
}

async fn resolve_scripts(
    edge: &Edge,
    path: &str,
    tasks: &[(usize, stow_types::api::BuildTaskPayload)],
    receipts: &mut [ScriptReceipt],
    published: Option<&[(i64, u64)]>,
    yes: bool,
) -> stow_types::error::Result<()> {
    use stow_types::api::{ScriptMigration, ScriptMigrationReport};
    if let Some((_, first)) = tasks.first() {
        let mut pool = crate::resolve::ResolvePool::new(&first.rustc_version)?;
        let mut resolved = Vec::new();
        pool.run(
            tasks,
            |resolver, runtime, (_, task)| {
                crate::index_cmd::rebuild::resolve_runner(resolver, runtime, task)
                    .map_err(|e| e.to_string())
            },
            |ix, _, result| resolved.push((ix, result)),
        )?;
        resolved.sort_unstable_by_key(|(ix, _)| *ix);
        for (ix, resolution) in resolved {
            let (at, old) = &tasks[ix];
            let row = &mut receipts[*at];
            let next = match resolution {
                Ok(next) => next,
                Err(message) => {
                    row.skipped = Some(message);
                    continue;
                }
            };
            let graph = next.resolved_dependency_graph()?;
            if !graph.adds_script_pins_to(&old.verified_dependency_graph()?) {
                row.skipped = Some("no unique shared-script change".into());
                continue;
            }
            let proof = if let Some(fences) = published {
                let (first_requested, claim_generation) = fences[ix];
                let slices = crate::index_cmd::verify_published_graph(&graph).await?;
                Some(stow_types::api::PublishedScript {
                    first_requested,
                    claim_generation,
                    slices,
                })
            } else {
                None
            };
            let id = next.task_id()?;
            row.replacement = Some(id.clone());
            if yes {
                let applied: ScriptMigrationReport = edge
                    .post_json(
                        path,
                        &ScriptMigration {
                            published: proof,
                            task_id: old.task_id.clone(),
                            split: None,
                            replacement: Some(next),
                        },
                    )
                    .await?;
                if applied.accepted.as_ref() != Some(&id)
                    || applied.retired.as_ref() != published.map(|_| &old.task_id)
                {
                    row.skipped = Some("queue changed or replacement not admitted".into());
                    continue;
                }
                let selector = QueueSelector {
                    task_ids: vec![id.clone(), old.task_id.clone()],
                    ..Default::default()
                };
                let rows: Vec<QueueTask> = edge.get_json(&selector_path(&selector)?).await?;
                let readback = match rows.as_slice() {
                    [] => published.is_some(),
                    [replacement] => published.is_none() && replacement.task_id == id,
                    _ => false,
                };
                if !readback {
                    return Err(stow_error!(
                        "script migration readback failed for {} to {id}",
                        old.task_id
                    ));
                }
                row.applied = true;
            }
        }
    }
    Ok(())
}

async fn list(edge: &Edge, args: ListArgs, output: Output) -> stow_types::error::Result<()> {
    let selector = args.selector.selector(args.limit)?;
    let tasks: Vec<QueueTask> = edge.get_json(&selector_path(&selector)?).await?;
    render::emit(output, &tasks, |tasks| {
        let mut table = Table::new(&[
            "task",
            "crate",
            "version",
            "target",
            "lane",
            "status",
            "blocked by",
            "value",
            "attempt",
            "updated",
        ]);
        for task in tasks {
            table.push([
                short_id(&task.task_id),
                task.crate_name.as_str().to_owned(),
                task.version.to_string(),
                task.target.as_str().to_owned(),
                task.lane.as_str().to_owned(),
                task.status.as_str().to_owned(),
                task.blocked_by
                    .as_deref()
                    .map_or_else(|| "—".to_owned(), short_id),
                task.value.clone(),
                task.attempt.to_string(),
                task.updated_at.clone(),
            ]);
        }
        if table.is_empty() {
            "no queue rows match".to_owned()
        } else {
            table.render()
        }
    })
}

/// One queue mutation: preview the rows the selector names, and only on
/// `--yes` POST the transition.
async fn mutate(
    edge: &Edge,
    verb: &'static str,
    args: MutationArgs,
    output: Output,
) -> stow_types::error::Result<()> {
    let selector = args.selector.selector(None)?;
    if verb == "purge" && selector.task_ids.is_empty() && selector.older_than_secs.is_none() {
        return Err(stow_error!(
            "queue purge needs --older-than (or explicit --task-id) so live work cannot be swept"
        ));
    }
    // The preview asks the same selector — `GET /admin/queue` honors
    // `task_ids` — so the rendered rows are the exact set the POST will
    // see. The verb's own domain predicates apply on top at the DO.
    let matching: Vec<QueueTask> = edge.get_json(&selector_path(&selector)?).await?;
    let affected = matching.iter().filter(|task| in_domain(verb, task)).count();
    let plan = QueueMutationPlan {
        verb,
        matching,
        affected,
    };
    render::mutation(
        output,
        plan,
        |envelope: &render::Planned<QueueMutationPlan, QueueMutationResult>| {
            let plan = &envelope.plan;
            let mut out = format!(
                "{}: {} rows match the selector, {} in the transition domain\n",
                plan.verb,
                plan.matching.len(),
                plan.affected
            );
            let mut table = Table::new(&[
                "task",
                "crate",
                "status",
                "blocked by",
                "value",
                "lane",
                "target",
                "applies",
            ]);
            for task in &plan.matching {
                table.push([
                    short_id(&task.task_id),
                    task.crate_name.as_str().to_owned(),
                    task.status.as_str().to_owned(),
                    task.blocked_by
                        .as_deref()
                        .map_or_else(|| "—".to_owned(), short_id),
                    task.value.clone(),
                    task.lane.as_str().to_owned(),
                    task.target.as_str().to_owned(),
                    if in_domain(plan.verb, task) {
                        "yes".to_owned()
                    } else {
                        "no".to_owned()
                    },
                ]);
            }
            let _ = write!(out, "{}", table.render());
            if let Some(result) = &envelope.result {
                let _ = write!(out, "\n{} row(s) affected", result.affected);
            }
            let _ = write!(out, "\n{}", render::plan_footer(envelope.dry_run));
            out
        },
        args.yes.then_some(async move |_plan: &QueueMutationPlan| {
            edge.post_json(&format!("/api/v1/admin/queue/{verb}"), &selector)
                .await
        }),
    )
    .await
}

/// Whether `verb`'s transition domain covers `task` — the same predicates
/// the Durable Object ANDs into its WHERE clause, mirrored so the plan's
/// `affected` count is honest.
fn in_domain(verb: &str, task: &QueueTask) -> bool {
    match verb {
        "retry" => matches!(task.status, QueueTaskStatus::Failed),
        // `blocked` is a derived label on a stored `pending` row, so it
        // inherits every stored-pending domain: cancel stops it, promote
        // moves a miss-lane one.
        "cancel" => matches!(
            task.status,
            QueueTaskStatus::Pending | QueueTaskStatus::Blocked | QueueTaskStatus::Dispatched
        ),
        "promote" => {
            matches!(
                task.status,
                QueueTaskStatus::Pending | QueueTaskStatus::Blocked
            ) && task.lane == stow_types::api::TaskLane::Miss
        }
        "purge" => matches!(
            task.status,
            QueueTaskStatus::Completed | QueueTaskStatus::Failed
        ),
        _ => false,
    }
}

/// The plan a `queue` mutation prints: every row the selector matched,
/// plus how many of them the verb's transition domain covers.
#[derive(Debug, serde::Serialize)]
struct QueueMutationPlan {
    /// The verb being applied (`retry`/`cancel`/`promote`/`purge`).
    verb: &'static str,
    /// Rows the selector matched.
    matching: Vec<QueueTask>,
    /// How many of `matching` the verb's transition will touch.
    affected: usize,
}

/// `GET /api/v1/admin/queue?<flattened selector>` — the selector fields
/// serialize flat (`task_ids=a&task_ids=b&status=…`).
pub fn selector_path(selector: &QueueSelector) -> stow_types::error::Result<String> {
    let query = serde_html_form::to_string(selector)
        .map_err(|error| stow_error!("serialize queue selector: {error}"))?;
    Ok(if query.is_empty() {
        "/api/v1/admin/queue".to_owned()
    } else {
        format!("/api/v1/admin/queue?{query}")
    })
}

/// The queue display name of a task id: its leading 12 hex chars.
fn short_id(task_id: &str) -> String {
    task_id.chars().take(12).collect()
}

#[tokio::test]
async fn interrupted_script_preview_retries_without_a_handoff() {
    use crate::test_server::{Loopback, Step};
    let server = Loopback::start(vec![
        Step::Stall {
            status: 200,
            body: r#"{"consumers":["#,
            content_length: 64,
        },
        Step::Respond {
            status: 200,
            retry_after: None,
            body: r#"{"consumers":["parent"],"retained":[]}"#,
        },
    ])
    .await;
    let version = stow_types::identity::WireRustcVersion::parse("1.100.1".to_owned()).unwrap();
    let rows = migrate_scripts(
        &Edge::for_test(server.url.clone()),
        vec!["dependency".to_owned()],
        &version,
        false,
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].consumers, ["parent"]);
    assert!(!rows[0].applied);
    assert_eq!(server.join().await.len(), 2);
}

#[cfg(test)]
mod tests {
    use stow_types::api::{QueueSelector, QueueTaskStatus};

    use super::selector_path;

    /// The selector must decode identically from a JSON body and from the
    /// query string `selector_path` emits — the edge's `Query` extractor
    /// and `serde_html_form` are the same contract.
    #[test]
    fn selector_round_trips_between_json_and_query() {
        let selector = QueueSelector {
            task_ids: vec!["abc".to_owned(), "def".to_owned()],
            status: Some(QueueTaskStatus::Failed),
            crate_name: Some("serde".parse().expect("crate name")),
            // The numeric predicates are the reason this struct is flat:
            // a `#[serde(flatten)]`ed half makes serde buffer every query
            // value as a string, which `u32`/`u64` cannot decode from, and
            // the whole selector then fails to parse.
            older_than_secs: Some(3_600),
            limit: Some(5),
            ..Default::default()
        };
        let path = selector_path(&selector).expect("selector path");
        let query = path.split_once('?').expect("query").1;
        let from_query: QueueSelector = serde_html_form::from_str(query).expect("decode query");
        let from_json: QueueSelector =
            serde_json::from_str(&serde_json::to_string(&selector).expect("to json"))
                .expect("decode json");
        assert_eq!(from_query, selector);
        assert_eq!(from_json, selector);
    }

    #[test]
    fn empty_selector_serializes_to_no_query() {
        let path = selector_path(&QueueSelector::default()).expect("selector path");
        assert_eq!(path, "/api/v1/admin/queue");
    }

    #[test]
    fn age_filter_uses_the_wire_name() {
        let selector = QueueSelector {
            task_ids: Vec::new(),
            older_than_secs: Some(3_600),
            ..Default::default()
        };
        let path = selector_path(&selector).expect("selector path");
        assert!(path.contains("older_than=3600"), "{path}");
    }
}
