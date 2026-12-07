//! Edge endpoint and scheduler Durable Object for stow.
//!
//! Module layout is split by target so all cache/scheduler logic stays
//! host-testable: the unconditional modules compile (and run their unit
//! tests) on the host toolchain, while everything touching Cloudflare
//! bindings is `wasm32`-only.

// Host-testable core: pure logic plus backend-abstracted data access.
//
// Host builds compile these modules solely to run their unit tests — every
// runtime caller lives behind the wasm gate below, so dead-code analysis is
// only meaningful for the wasm target.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod catalog;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod crates_io_fetch;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod crates_io_index;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod dependency_resolver;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod errors;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod faults;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod fetch_guard;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod freeze;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod github_app;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod github_auth;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod miss_logger;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod no_store;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod payload_scan;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod periodic;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod records_verify;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod registry_auth;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod rust_channel;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod scheduler;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod stats;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod turnstile;

/// The parsed [`stow_types::trusted_builder::ReleaseTag`] of this `stow-edge`
/// build (`v` and `stow-edge`'s own crate version).
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[must_use]
pub(crate) fn edge_release_tag() -> stow_types::trusted_builder::ReleaseTag {
    stow_types::trusted_builder::ReleaseTag::for_crate_version(env!("CARGO_PKG_VERSION"))
}

/// The raw `v<version>` release tag string of this `stow-edge` build for tests.
#[cfg(test)]
pub(crate) const EDGE_RELEASE_TAG: &str = concat!("v", env!("CARGO_PKG_VERSION"));

// Cloudflare-bound serving surface.
#[cfg(target_arch = "wasm32")]
mod api;
#[cfg(target_arch = "wasm32")]
mod cache;
#[cfg(target_arch = "wasm32")]
mod cf_http;
#[cfg(target_arch = "wasm32")]
mod console_log;
#[cfg(target_arch = "wasm32")]
mod crates_io;
#[cfg(target_arch = "wasm32")]
mod email;
#[cfg(target_arch = "wasm32")]
mod entry;
#[cfg(target_arch = "wasm32")]
mod env_binding;
#[cfg(target_arch = "wasm32")]
mod ghcr;
#[cfg(target_arch = "wasm32")]
mod runtime_settings;
#[cfg(target_arch = "wasm32")]
mod scheduler_client;
// The handlers' deps are wasm-only, but their signature/decode/pin
// logic is what the tests exercise — test builds need them on host too.
#[cfg(any(target_arch = "wasm32", test))]
mod release_hook;
