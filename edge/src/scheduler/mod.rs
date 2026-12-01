//! Durable Object build scheduler.
//!
//! `queue` holds the backend-abstracted queue state machine and compiles on
//! every target so its logic is host-testable; `dispatch` keeps the same
//! split inside itself — the `BuildRuns` contract and every pure helper
//! host-test while the `CfFetch` plumbing stays `wasm32`-only — and
//! `object` is the Durable Object glue.

mod activity;
/// The submissions the graph's memory lines had no room for, stored
/// whole until completions free room (stow#1501).
pub mod backlog;
/// The hourly demand feed's durable hour/page state machine —
/// backend-abstracted like `queue` so it host-tests on every target.
pub mod feed;
/// The in-memory dependency graph the flat store persists (stow#878):
/// nodes, edges, per-node state and the ready set, interned — merged
/// by task id, gated by published-shape masks, dispatching in rank
/// order. `object.rs`'s submit routes, delivery routes and dispatch
/// pass consume it (stow#878 stage 4–6).
pub mod graph;
/// The alert a wake raises when the graph exceeds its memory line.
pub mod graph_alert;
/// The operator's memory lines, stored outside the graph (stow#1501).
pub mod memory_line;
pub mod meter;
/// The producer check of the anonymous submit lane (stow#1605).
pub mod producer;
pub mod queue;
/// The graph-and-store cores of the routes, shared by the Durable
/// Object handlers and the cost harness.
pub mod routes;
/// The flat persistence substrate — `event_log`, chunked
/// `snapshot_chunks`, `store_meta`, `node_digest_blocks`, `published_buckets` — plus the wake/replay half and the
/// in-memory billed-row counting. `object.rs` calls `ensure_schema` at
/// construction, `append_events` per accepted event, and `wake` on
/// wake, which pages the log tail through `TailReplay` (stow#878
/// stage 4–6, stow#1380).
pub mod store;

mod memory;

/// The production-shaped fixture: host tests and the workerd budget
/// probe both seed it, so the module builds on both targets.
#[cfg(any(test, target_arch = "wasm32"))]
pub mod fixture;

/// The route list both cost gates drive — the host test and the workerd
/// probe share it so a route cannot be measured in one and skipped in
/// the other.
#[cfg(any(test, target_arch = "wasm32"))]
pub mod drives;

#[cfg(all(test, not(target_arch = "wasm32")))]
pub mod test_db;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod cost_gate;

#[cfg(target_arch = "wasm32")]
pub mod budget;
pub mod dispatch;
#[cfg(target_arch = "wasm32")]
pub mod object;
