//! The Worker's scheduled handler core (stow#1100): the Cloudflare Cron
//! Trigger fires an event carrying the cron expression that fired, the
//! deployed [`PeriodicSchedule`] names the workflows due on it, and each
//! is dispatched on the edge's own release tag through the scheduler
//! Durable Object (which holds the GitHub App token cache). The handler
//! creates, alters and
//! backfills nothing; its cost is one Durable Object request and one
//! outbound `workflow_dispatch` per due workflow, independent of stored
//! data.
//!
//! A failed dispatch is logged, mailed through the `send_email` alert
//! channel the freeze alerts use, and returned as the invocation's
//! error so it shows as failed in Workers Logs. The `incident` issue is
//! the watchdog's to keep: the edge's App token has no `issues` grant by
//! design.

use std::future::Future;

use askama::Template;
use futures_util::StreamExt as _;
use stow_types::periodic::{PeriodicSchedule, WorkflowFile};

use crate::freeze::{AlertDraft, AlertSink, notify_reached, summarize_channel};

/// How many due workflows one tick dispatches at once. A cron names a
/// handful of workflows, so the bound only has to stay far under
/// Workers' six simultaneous outbound connections.
pub const DISPATCH_CONCURRENCY: usize = 4;

/// The incident key the alert carries.
pub const PERIODIC_INCIDENT_KEY: &str = "periodic-dispatch";

/// Where a due workflow is dispatched.
pub trait Dispatcher: Sync {
    /// Dispatch `workflow` on the branch its schedule entry names.
    fn dispatch(&self, workflow: &WorkflowFile) -> impl Future<Output = Result<(), String>> + Send;
}

/// Tracks which periodic-dispatch fault kinds currently have an open
/// alert — `CfCache` (Workers Cache API) in production, an in-memory
/// set in host tests (stow#1500).
pub trait FaultTracker: Sync {
    /// Whether an alert for `kind` is already open.
    fn is_open(&self, kind: &str) -> impl Future<Output = bool> + Send;
    /// Mark `kind` as open (alert mailed).
    fn mark_open(&self, kind: &str) -> impl Future<Output = ()> + Send;
    /// Clear `kind` on resolution. Returns whether `kind` was previously open.
    fn clear(&self, kind: &str) -> impl Future<Output = bool> + Send;
}

/// One workflow that was not dispatched, or the tick itself when
/// `workflow` is `-`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The workflow file, or `-` for a tick that named none.
    pub workflow: String,
    /// Why it was not dispatched.
    pub error: String,
}

/// A tick that left at least one workflow undispatched.
#[derive(Debug, thiserror::Error)]
#[error("periodic dispatch failed on cron {cron:?}: {}", .failures.iter().map(|failure| format!("{}: {}", failure.workflow, failure.error)).collect::<Vec<_>>().join("; "))]
pub struct TickFailed {
    /// The cron expression that fired.
    pub cron: String,
    /// Every failure of the tick.
    pub failures: Vec<Failure>,
}

#[derive(Template)]
#[template(path = "periodic_alert.txt")]
struct PeriodicAlertTemplate<'a> {
    cron: &'a str,
    failures: &'a [Failure],
}

#[derive(Template)]
#[template(path = "periodic_alert.html")]
struct PeriodicAlertHtmlTemplate<'a> {
    cron: &'a str,
    failures: &'a [Failure],
}

#[derive(Template)]
#[template(path = "periodic_resolved.txt")]
struct PeriodicResolvedTemplate<'a> {
    cron: &'a str,
    workflows: &'a [String],
}

#[derive(Template)]
#[template(path = "periodic_resolved.html")]
struct PeriodicResolvedHtmlTemplate<'a> {
    cron: &'a str,
    workflows: &'a [String],
}

fn fault_kind(cron: &str, workflow: &str) -> String {
    if workflow == "-" {
        format!("cron:{cron}")
    } else {
        workflow.to_owned()
    }
}

fn render_alert(cron: &str, failures: &[Failure]) -> Result<AlertDraft, askama::Error> {
    let workflows = failures
        .iter()
        .map(|failure| failure.workflow.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    Ok(AlertDraft {
        key: PERIODIC_INCIDENT_KEY,
        subject: format!("[stow] periodic dispatch failed: {workflows}"),
        body: PeriodicAlertTemplate { cron, failures }.render()?,
        html: PeriodicAlertHtmlTemplate { cron, failures }.render()?,
    })
}

fn render_resolved(cron: &str, workflows: &[String]) -> Result<AlertDraft, askama::Error> {
    let joined = workflows.join(", ");
    Ok(AlertDraft {
        key: PERIODIC_INCIDENT_KEY,
        subject: format!("[stow] periodic dispatch recovered: {joined}"),
        body: PeriodicResolvedTemplate { cron, workflows }.render()?,
        html: PeriodicResolvedHtmlTemplate { cron, workflows }.render()?,
    })
}

/// Run one scheduled tick: dispatch exactly the workflows due on `cron`,
/// at most [`DISPATCH_CONCURRENCY`] at a time, and mail newly opened
/// failures or recovered workflows once per open fault kind (stow#1500).
///
/// # Errors
///
/// [`TickFailed`] when `cron` names no workflow or any dispatch failed.
pub async fn run_tick<D: Dispatcher, S: AlertSink + Sync, T: FaultTracker>(
    schedule: &PeriodicSchedule,
    cron: &str,
    dispatcher: &D,
    sink: &S,
    tracker: &T,
) -> Result<(), TickFailed> {
    let (failures, succeeded) = match schedule.due(cron) {
        Ok(due) => {
            let results: Vec<(String, Result<(), String>)> = futures_util::stream::iter(due)
                .map(|workflow| async move {
                    let name = workflow.as_str().to_owned();
                    let outcome = dispatcher.dispatch(workflow).await;
                    (name, outcome)
                })
                .buffer_unordered(DISPATCH_CONCURRENCY)
                .collect()
                .await;
            let mut failures = Vec::new();
            let mut succeeded = Vec::new();
            for (workflow, outcome) in results {
                match outcome {
                    Ok(()) => succeeded.push(workflow),
                    Err(error) => failures.push(Failure { workflow, error }),
                }
            }
            (failures, succeeded)
        }
        Err(error) => (
            vec![Failure {
                workflow: "-".to_owned(),
                error: error.to_string(),
            }],
            Vec::new(),
        ),
    };

    let mut recovered = Vec::new();
    for workflow in &succeeded {
        if tracker.clear(&fault_kind(cron, workflow)).await {
            tracing::info!(cron, workflow = %workflow, "periodic dispatch recovered");
            recovered.push(workflow.clone());
        }
    }
    recovered.sort();
    if !recovered.is_empty() {
        match render_resolved(cron, &recovered) {
            Ok(draft) => {
                let outcome = sink.resolved(&draft).await;
                tracing::info!(
                    notify = %summarize_channel(&outcome),
                    "periodic dispatch recovery alert"
                );
            }
            Err(error) => tracing::error!(%error, "render periodic dispatch recovery alert"),
        }
    }

    if failures.is_empty() {
        return Ok(());
    }
    for failure in &failures {
        tracing::error!(cron, workflow = %failure.workflow, error = %failure.error, "periodic dispatch failed");
    }

    let mut newly_opened = Vec::new();
    for failure in &failures {
        if !tracker.is_open(&fault_kind(cron, &failure.workflow)).await {
            newly_opened.push(failure.clone());
        }
    }
    if !newly_opened.is_empty() {
        newly_opened.sort_by(|a, b| a.workflow.cmp(&b.workflow));
        match render_alert(cron, &newly_opened) {
            Ok(draft) => {
                let outcome = sink.opened(&draft).await;
                tracing::error!(notify = %summarize_channel(&outcome), "periodic dispatch alert");
                if notify_reached(&outcome) {
                    for failure in &newly_opened {
                        tracker
                            .mark_open(&fault_kind(cron, &failure.workflow))
                            .await;
                    }
                }
            }
            Err(error) => tracing::error!(%error, "render periodic dispatch alert"),
        }
    }
    Err(TickFailed {
        cron: cron.to_owned(),
        failures,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    use stow_types::api::ChannelOutcome;

    use super::*;

    const SCHEDULE: &str =
        r#"{"*/15 * * * *":["watchdog.yml"],"17 0 * * *":["preheat-cron.yml","other.yml"]}"#;

    /// Records dispatch order and in-flight overlap; fails the named
    /// workflows.
    struct Recorder {
        failing: Mutex<Vec<String>>,
        started: Mutex<Vec<String>>,
        in_flight: Mutex<(usize, usize)>,
    }

    impl Recorder {
        fn new(failing: &[&str]) -> Self {
            Self {
                failing: Mutex::new(failing.iter().map(|s| (*s).to_owned()).collect()),
                started: Mutex::new(Vec::new()),
                in_flight: Mutex::new((0, 0)),
            }
        }

        fn set_failing(&self, failing: &[&str]) {
            *self.failing.lock().unwrap() = failing.iter().map(|s| (*s).to_owned()).collect();
        }
    }

    /// Yields once so a sequential driver and a concurrent one differ.
    struct YieldOnce(bool);

    impl Future for YieldOnce {
        type Output = ();
        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<()> {
            if self.0 {
                return std::task::Poll::Ready(());
            }
            self.0 = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    }

    impl Dispatcher for Recorder {
        fn dispatch(
            &self,
            workflow: &WorkflowFile,
        ) -> impl Future<Output = Result<(), String>> + Send {
            self.record(workflow)
        }
    }

    impl Recorder {
        async fn record(&self, workflow: &WorkflowFile) -> Result<(), String> {
            self.started
                .lock()
                .unwrap()
                .push(workflow.as_str().to_owned());
            {
                let mut gauge = self.in_flight.lock().unwrap();
                gauge.0 += 1;
                gauge.1 = gauge.1.max(gauge.0);
            }
            YieldOnce(false).await;
            self.in_flight.lock().unwrap().0 -= 1;
            let is_failing = self
                .failing
                .lock()
                .unwrap()
                .iter()
                .any(|name| name == workflow.as_str());
            if is_failing {
                Err("HTTP 422".to_owned())
            } else {
                Ok(())
            }
        }
    }

    #[derive(Default)]
    struct MemoryTracker(Mutex<BTreeSet<String>>);

    impl FaultTracker for MemoryTracker {
        fn is_open(&self, kind: &str) -> impl Future<Output = bool> + Send {
            std::future::ready(self.0.lock().unwrap().contains(kind))
        }

        fn mark_open(&self, kind: &str) -> impl Future<Output = ()> + Send {
            self.0.lock().unwrap().insert(kind.to_owned());
            std::future::ready(())
        }

        fn clear(&self, kind: &str) -> impl Future<Output = bool> + Send {
            std::future::ready(self.0.lock().unwrap().remove(kind))
        }
    }

    struct Mailbox {
        sent: Mutex<Vec<(&'static str, AlertDraft)>>,
        fail_send: Mutex<bool>,
    }

    impl Mailbox {
        fn new() -> Self {
            Self {
                sent: Mutex::new(Vec::new()),
                fail_send: Mutex::new(false),
            }
        }

        fn set_fail_send(&self, fail: bool) {
            *self.fail_send.lock().unwrap() = fail;
        }

        fn sent(&self) -> Vec<(&'static str, AlertDraft)> {
            self.sent.lock().unwrap().clone()
        }
    }

    impl AlertSink for Mailbox {
        fn opened(&self, draft: &AlertDraft) -> impl Future<Output = ChannelOutcome> + Send {
            if *self.fail_send.lock().unwrap() {
                return std::future::ready(ChannelOutcome::Failed {
                    message: "send failed".to_owned(),
                    hint: None,
                });
            }
            self.sent.lock().unwrap().push(("opened", draft.clone()));
            std::future::ready(ChannelOutcome::Sent { message_id: None })
        }
        fn updated(&self, draft: &AlertDraft) -> impl Future<Output = ChannelOutcome> + Send {
            self.opened(draft)
        }
        fn resolved(&self, draft: &AlertDraft) -> impl Future<Output = ChannelOutcome> + Send {
            self.sent.lock().unwrap().push(("resolved", draft.clone()));
            std::future::ready(ChannelOutcome::Sent { message_id: None })
        }
    }

    fn schedule() -> PeriodicSchedule {
        SCHEDULE.parse().expect("schedule")
    }

    #[tokio::test]
    async fn a_tick_dispatches_exactly_the_workflows_due_concurrently() {
        let recorder = Recorder::new(&[]);
        let mailbox = Mailbox::new();
        let tracker = MemoryTracker::default();
        run_tick(&schedule(), "17 0 * * *", &recorder, &mailbox, &tracker)
            .await
            .expect("tick");
        let mut started = recorder.started.lock().unwrap().clone();
        started.sort();
        assert_eq!(started, ["other.yml", "preheat-cron.yml"]);
        assert_eq!(
            recorder.in_flight.lock().unwrap().1,
            2,
            "dispatches overlap"
        );
        assert!(mailbox.sent().is_empty(), "a clean tick mails nothing");

        let recorder = Recorder::new(&[]);
        run_tick(&schedule(), "*/15 * * * *", &recorder, &mailbox, &tracker)
            .await
            .expect("tick");
        assert_eq!(*recorder.started.lock().unwrap(), ["watchdog.yml"]);
    }

    #[tokio::test]
    async fn a_failed_dispatch_is_mailed_and_fails_the_tick() {
        let recorder = Recorder::new(&["other.yml"]);
        let mailbox = Mailbox::new();
        let tracker = MemoryTracker::default();
        let error = run_tick(&schedule(), "17 0 * * *", &recorder, &mailbox, &tracker)
            .await
            .expect_err("one dispatch failed");
        assert_eq!(
            error.failures,
            [Failure {
                workflow: "other.yml".to_owned(),
                error: "HTTP 422".to_owned()
            }]
        );
        // The healthy workflow still went out.
        assert!(
            recorder
                .started
                .lock()
                .unwrap()
                .contains(&"preheat-cron.yml".to_owned())
        );
        let sent = mailbox.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "opened");
        assert_eq!(
            sent[0].1.subject,
            "[stow] periodic dispatch failed: other.yml"
        );
        assert!(sent[0].1.body.contains("other.yml: HTTP 422"));
        assert!(sent[0].1.html.contains("17 0 * * *"));
    }

    /// stow#1500: a persisting fault mails once per open kind, a different
    /// kind mails at once, recovery mails once and clears state, and a
    /// recurrence after recovery mails again.
    #[tokio::test]
    async fn persisting_faults_mail_once_until_resolved_then_recur_mails_again() {
        let recorder = Recorder::new(&["other.yml"]);
        let mailbox = Mailbox::new();
        let tracker = MemoryTracker::default();

        // Tick 1: `other.yml` fails → mails once.
        assert!(
            run_tick(&schedule(), "17 0 * * *", &recorder, &mailbox, &tracker)
                .await
                .is_err()
        );
        assert_eq!(mailbox.sent().len(), 1);
        assert_eq!(
            mailbox.sent()[0].1.subject,
            "[stow] periodic dispatch failed: other.yml"
        );

        // Tick 2: `other.yml` still fails → tick still errors, no second mail.
        assert!(
            run_tick(&schedule(), "17 0 * * *", &recorder, &mailbox, &tracker)
                .await
                .is_err()
        );
        assert_eq!(mailbox.sent().len(), 1, "persisting fault stays silent");

        // Tick 3: `preheat-cron.yml` also fails → mails immediately for the
        // new kind only (`preheat-cron.yml`), not repeating `other.yml`.
        recorder.set_failing(&["other.yml", "preheat-cron.yml"]);
        assert!(
            run_tick(&schedule(), "17 0 * * *", &recorder, &mailbox, &tracker)
                .await
                .is_err()
        );
        assert_eq!(mailbox.sent().len(), 2);
        assert_eq!(
            mailbox.sent()[1].1.subject,
            "[stow] periodic dispatch failed: preheat-cron.yml"
        );

        // Tick 4: `other.yml` recovers while `preheat-cron.yml` stays failing
        // → recovery mail for `other.yml`, no repeat failure mail.
        recorder.set_failing(&["preheat-cron.yml"]);
        assert!(
            run_tick(&schedule(), "17 0 * * *", &recorder, &mailbox, &tracker)
                .await
                .is_err()
        );
        assert_eq!(mailbox.sent().len(), 3);
        assert_eq!(mailbox.sent()[2].0, "resolved");
        assert_eq!(
            mailbox.sent()[2].1.subject,
            "[stow] periodic dispatch recovered: other.yml"
        );

        // Tick 5: `other.yml` recurs after recovery → mails again!
        recorder.set_failing(&["other.yml", "preheat-cron.yml"]);
        assert!(
            run_tick(&schedule(), "17 0 * * *", &recorder, &mailbox, &tracker)
                .await
                .is_err()
        );
        assert_eq!(mailbox.sent().len(), 4);
        assert_eq!(mailbox.sent()[3].0, "opened");
        assert_eq!(
            mailbox.sent()[3].1.subject,
            "[stow] periodic dispatch failed: other.yml"
        );
    }

    /// A failed email send does not suppress retrying the alert on the next
    /// tick.
    #[tokio::test]
    async fn failed_alert_send_does_not_suppress_next_tick() {
        let recorder = Recorder::new(&["watchdog.yml"]);
        let mailbox = Mailbox::new();
        let tracker = MemoryTracker::default();
        mailbox.set_fail_send(true);
        assert!(
            run_tick(&schedule(), "*/15 * * * *", &recorder, &mailbox, &tracker)
                .await
                .is_err()
        );
        assert!(mailbox.sent().is_empty());

        mailbox.set_fail_send(false);
        assert!(
            run_tick(&schedule(), "*/15 * * * *", &recorder, &mailbox, &tracker)
                .await
                .is_err()
        );
        assert_eq!(mailbox.sent().len(), 1);
    }

    #[tokio::test]
    async fn an_unnamed_cron_dispatches_nothing_and_is_mailed_once_per_cron() {
        let recorder = Recorder::new(&[]);
        let mailbox = Mailbox::new();
        let tracker = MemoryTracker::default();
        let error = run_tick(&schedule(), "0 0 * * *", &recorder, &mailbox, &tracker)
            .await
            .expect_err("unknown cron");
        assert!(recorder.started.lock().unwrap().is_empty());
        assert_eq!(error.failures[0].workflow, "-");
        assert_eq!(mailbox.sent().len(), 1);

        // Same unnamed cron firing again stays silent.
        assert!(
            run_tick(&schedule(), "0 0 * * *", &recorder, &mailbox, &tracker)
                .await
                .is_err()
        );
        assert_eq!(mailbox.sent().len(), 1);

        // A different unnamed cron is a distinct kind and mails at once.
        assert!(
            run_tick(&schedule(), "30 0 * * *", &recorder, &mailbox, &tracker)
                .await
                .is_err()
        );
        assert_eq!(mailbox.sent().len(), 2);
    }
}
