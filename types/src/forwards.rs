//! What one traffic event's handlers send: the Worker requests a
//! lifecycle is billed and the scheduler requests it forwards (stow#937,
//! stow#940, stow#1819).
//!
//! `stow-admin traffic-cost project` prices each event from these
//! constants. After stow#1819 removed GitHub `workflow_run` and
//! `workflow_job` push webhooks, build completions and resolve-run
//! status transitions settle in batch inside the scheduler Durable
//! Object's periodic alarm with zero Worker webhook invocations.

/// `POST /api/v1/requests` makes one scheduler request, the admit
/// (`api::submit_crate_request` → `scheduler_client::submit_request`).
pub const HUMAN_REQUEST_ADMIT: u32 = 1;

/// The resolve job's outcome post makes one scheduler request.
///
/// `POST /api/v1/scheduler/requests/{id}/outcome` is
/// `api::scheduler_request_outcome` →
/// `scheduler_client::send_request_outcome`. Only a successful run
/// posts it; a failed run is settled by the scheduler alarm's
/// `resolve-request.yml` reconcile with zero Worker or extra DO requests.
pub const HUMAN_REQUEST_OUTCOME: u32 = 1;

/// Scheduler requests one human request's lifecycle makes: the admit,
/// plus the outcome when the run succeeded.
#[must_use]
pub const fn human_request_forwards(success: bool) -> u32 {
    HUMAN_REQUEST_ADMIT + if success { HUMAN_REQUEST_OUTCOME } else { 0 }
}

/// Worker requests one human request's lifecycle is billed: the admit
/// (`POST /api/v1/requests`), plus the outcome post when the run succeeded.
#[must_use]
pub const fn human_request_worker_requests(success: bool) -> u32 {
    HUMAN_REQUEST_ADMIT + if success { HUMAN_REQUEST_OUTCOME } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_request_counts_reflect_zero_webhook_lifecycle() {
        assert_eq!(human_request_forwards(true), 2);
        assert_eq!(human_request_forwards(false), 1);
        assert_eq!(human_request_worker_requests(true), 2);
        assert_eq!(human_request_worker_requests(false), 1);
    }
}
