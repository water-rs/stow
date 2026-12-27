//! Shared API and identity types for the stow workspace.
//!
//! The crate contains the wire types CI, edge, scheduler, and CLI exchange
//! over HTTP, plus the identity newtypes (`CrateName`, `CMetadata`,
//! `TargetTriple`, `WireRustcVersion`, `FeaturesJson`,
//! `DependencyCMetadataJson`) that enforce the five-element artifact identity
//! tuple at compile time.

pub mod admission;
pub mod analytics;
pub mod api;
pub mod artifact;
pub mod build_failure;
pub mod bundle;
pub mod bundle_schema;
pub mod capture;
pub mod cargo_layout;
#[cfg(feature = "ci")]
pub mod ci;
pub mod crate_info;
pub mod do_budgets;
pub mod eligibility;
pub mod env_name;
pub mod error;
pub mod feature_sets;
pub mod fixture;
pub mod forwards;
#[cfg(not(target_arch = "wasm32"))]
pub mod fs;
pub mod glibc;
pub mod hash;
#[cfg(not(target_arch = "wasm32"))]
pub mod host_probe;
pub mod identity;
pub mod index;
pub mod launch_model;
pub mod local_ci;
#[cfg(not(target_arch = "wasm32"))]
pub mod native_capture;
pub mod node_profile;
pub mod non_additive;
pub mod periodic;
pub mod platform;
pub mod pow;
pub mod public_cache;
#[cfg(feature = "ci")]
pub mod rebuild;
pub mod records;
pub mod registry;
pub mod runs;
pub mod rustc;
pub mod task_graph;
pub mod transient;
pub mod trusted_builder;
pub mod unit_graph;
pub mod upload_plan;
pub mod versioning;
#[cfg(not(target_arch = "wasm32"))]
pub mod wrapper;
