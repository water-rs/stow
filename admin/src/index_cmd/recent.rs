//! The index tick needs a compiler even when one sibling failed after
//! another published. Only a signed fold decides which records to use.

use std::collections::BTreeSet;
use std::time::Duration;

use stow_types::error::Result;
use stow_types::stow_error;
use stow_types::transient::Backoff;
use time::OffsetDateTime;

use crate::github::{self, RunStamp};
use crate::render;

pub(super) async fn run(created_within: Duration, completed_within: Duration) -> Result<()> {
    if created_within < completed_within {
        return Err(stow_error!(
            "the creation window must cover the completion window"
        ));
    }
    // GitHub filters by creation time, but a slow build can finish just
    // before the tick. Filter the full creation window by completion time.
    let now = OffsetDateTime::now_utc();
    let cutoff = |span: Duration| {
        time::Duration::try_from(span)
            .ok()
            .and_then(|delta| now.checked_sub(delta))
            .ok_or_else(|| stow_error!("build lookback {span:?} exceeds the timestamp range"))
    };
    let created = cutoff(created_within)?;
    // Like GitHub's creation filter, updated_at has whole-second precision.
    let completed = cutoff(completed_within)?.unix_timestamp();
    let token = crate::github_token().await?;
    let api = github::api_base()?;
    let builds: Vec<RunStamp> = github::runs_in_range(
        github::BUILD_WORKFLOW,
        "status=completed",
        created,
        now,
        |path| {
            let (token, api) = (&token, &api);
            async move {
                github::get_at(
                    api,
                    token,
                    &format!("/repos/{}/{path}", github::REPO),
                    Backoff::new(),
                )
                .await
            }
        },
    )
    .await?;
    let compilers = builds
        .iter()
        .filter(|run| run.updated_at.unix_timestamp() >= completed)
        .filter(|run| {
            stow_types::rebuild::requires_records(&run.display_title, run.conclusion.as_deref())
        })
        .filter_map(|run| stow_types::records::parse_run_title(&run.display_title))
        .map(|(compiler, _)| compiler)
        .collect::<BTreeSet<_>>();
    for compiler in compilers {
        render::emit_line(compiler);
    }
    Ok(())
}
