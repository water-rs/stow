//! OCI registry machinery shared by `stow-build` (artifact publish) and
//! `stow-admin` (artifact index publish).
//!
//! One registry session, one credential type, one signing path: the CI
//! publish stage and the index publisher push to GHCR and sign keyless
//! exactly the same way, so neither carries its own copy.

mod artifacts;
mod bundle;
mod client;
mod index;
pub mod migrate_records;
mod publisher;
mod records;
mod registry;
mod repack;
pub mod retry;
mod sign;
mod throttle;
pub mod verify;

pub use artifacts::{
    EMPTY_BUNDLE_CONFIG, UploadOutcome, bundle_manifest, publish_packed, pull_signature_materials,
    push_artifacts, push_artifacts_with, retain_bundle, verify_artifact_signature,
    verify_listed_artifact_signature,
};
pub use bundle::{PulledBundle, pull_bundle};
pub use client::{
    OPERATOR_LOG_FILTER, RegistryError, RegistryHttp, RegistrySession, TransportPolicy,
};
pub use index::{
    IndexPublishOutcome, PulledFolded, PulledIndex, publish_folded, publish_folded_in,
    publish_index, publish_index_in, pull_folded, pull_folded_in, pull_index, pull_index_by_digest,
    pull_index_in, pull_listed_folded, pull_listed_folded_in, pull_listed_index,
    pull_listed_index_in, pull_published_index,
};
pub use oci_client::Reference;
pub use publisher::Publisher;
pub use records::{
    PulledRecords, RecordsPublishOutcome, list_records_tags, pull_listed_records_by_tag,
    pull_optional_records_by_tag, pull_records, pull_records_by_tag, push_records,
    push_records_with, records_manifest_with_envelope, retag_records_with,
};
pub use registry::{RegistryBase, RegistryCredentials, pull_blob_verified, pull_tagged_manifest};
pub use repack::repack_record;
pub use sign::{
    FULCIO_URL, KeylessSigner, REKOR_URL, SignedManifest, SigstoreServices, put_signed_manifest,
};
pub use throttle::WriteBudget;
