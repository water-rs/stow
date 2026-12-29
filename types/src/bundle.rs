//! OCI bundle layout and assembly.
//!
//! The media types and in-tar paths of a stow artifact bundle, the manifest
//! wire types the CLI reads after signature verification, and the assembler
//! that builds the bundle tar the trusted publish stage pushes and the edge
//! streams byte-for-byte.
//!
//! A bundle's files are one OCI layer: the pack, a deterministic tar of the
//! node's outputs compressed as a single zstd stream (`stow_shim::pack`).
//! The config records each file's SHA-256; readers unpack and verify every
//! file against it.

use std::io::Cursor;

use serde::{Deserialize, Serialize};
use tar::{Builder, Header};

use crate::artifact::{ArtifactKind, NativeArtifacts, RustCrateType};
use crate::identity::{
    CMetadata, CrateName, CrateVersion, DependencyCMetadataJson, FeaturesJson, TargetTriple,
    WireRustcVersion,
};
use crate::platform::Profile;

/// Media type of the single-artifact bundle tar layer.
pub const STOW_BUNDLE_MEDIA_TYPE: &str = "application/vnd.stow.bundle.v1+tar";
/// Media type of the one layer of a signed artifact: the pack, a tar of
/// the node's outputs compressed as a single zstd stream.
pub const STOW_PACK_MEDIA_TYPE: &str = "application/vnd.stow.pack.v1+tar+zstd";
/// Media type of an `.rlib` file inside a bundle.
pub const STOW_RLIB_MEDIA_TYPE: &str = "application/vnd.stow.rlib.v1";
/// Media type of an `.rmeta` file inside a bundle.
pub const STOW_RMETA_MEDIA_TYPE: &str = "application/vnd.stow.rmeta.v1";
/// Media type of a dylib file inside a bundle.
pub const STOW_DYLIB_MEDIA_TYPE: &str = "application/vnd.stow.dylib.v1";
/// Media type of a proc-macro dynamic library inside a bundle.
pub const STOW_PROC_MACRO_MEDIA_TYPE: &str = "application/vnd.stow.proc-macro.v1";
/// Mach-O codegen objects for a procedural macro with unpacked debug information.
pub const STOW_PROC_MACRO_OBJECTS_MEDIA_TYPE: &str =
    "application/vnd.stow.proc-macro-objects.v1+ar";
/// MSVC program database paired with a procedural macro.
pub const STOW_PROC_MACRO_PDB_MEDIA_TYPE: &str = "application/vnd.stow.proc-macro-pdb.v1";
/// Media type of a C-ABI dynamic library (`lib*.so` / `lib*.dylib` / `*.dll`) inside a local cache entry.
pub const STOW_CDYLIB_MEDIA_TYPE: &str = "application/vnd.stow.cdylib.v1";
/// Media type of a staticlib archive (`lib*.a` / `*.lib`) inside a local cache entry.
pub const STOW_STATICLIB_MEDIA_TYPE: &str = "application/vnd.stow.staticlib.v1";
/// Media type of a crate's build-script executable inside a bundle.
pub const STOW_BUILD_SCRIPT_MEDIA_TYPE: &str = "application/vnd.stow.build-script.v1";
/// A tar of the build script's `OUT_DIR` tree, carried as a file of the pack.
pub const STOW_NATIVE_ARCHIVE_MEDIA_TYPE: &str = "application/vnd.stow.native-out-dir.v1+tar";
/// Path of the per-artifact manifest inside a bundle tar.
pub const STOW_BUNDLE_MANIFEST_PATH: &str = "manifest.json";
/// Path of the OCI manifest JSON inside a bundle tar.
pub const STOW_OCI_MANIFEST_PATH: &str = "oci/manifest.json";
/// Path of the OCI config JSON inside a bundle tar — the document the cosign
/// signature covers.
pub const STOW_OCI_CONFIG_PATH: &str = "oci/config.json";
/// Directory inside a bundle tar holding Sigstore signature material.
pub const STOW_SIGSTORE_PAYLOAD_DIR: &str = "sigstore";
/// Path of the pack inside a bundle tar — the artifact's one layer, stored
/// verbatim.
pub const STOW_BUNDLE_PACK_PATH: &str = "files/pack.tar.zst";
/// Media type of the signed artifact's OCI config blob.
pub const STOW_ARTIFACT_CONFIG_MEDIA_TYPE: &str = "application/vnd.stow.artifact.config.v1+json";
/// Media type of the `<tag>.bundle` artifact's OCI config blob.
pub const STOW_BUNDLE_CONFIG_MEDIA_TYPE: &str = "application/vnd.stow.bundle.config.v1+json";
/// Media type of an OCI image manifest, which every stow artifact is pushed as.
pub const OCI_IMAGE_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
/// Media type cosign gives the simple-signing payload layer of a signature image.
pub const SIGSTORE_OCI_MEDIA_TYPE: &str = "application/vnd.dev.cosign.simplesigning.v1+json";
/// Layer annotation carrying the base64 signature over the payload.
pub const SIGSTORE_SIGNATURE_ANNOTATION: &str = "dev.cosignproject.cosign/signature";
/// Layer annotation carrying the Rekor bundle JSON, when uploaded.
pub const SIGSTORE_BUNDLE_ANNOTATION: &str = "dev.sigstore.cosign/bundle";
/// Layer annotation carrying the PEM Fulcio certificate of the signer.
pub const SIGSTORE_CERT_ANNOTATION: &str = "dev.sigstore.cosign/certificate";

/// The tag cosign stores an artifact's signature image under: the manifest
/// digest with `:` replaced by `-`, plus `.sig`.
#[must_use]
pub fn sigstore_signature_tag(oci_digest: &str) -> String {
    format!("{}.sig", oci_digest.replace(':', "-"))
}

/// In-tar path of the `index`-th sigstore payload.
#[must_use]
pub fn sigstore_payload_path(index: usize) -> String {
    format!("{STOW_SIGSTORE_PAYLOAD_DIR}/payload-{index}.json")
}

/// One cosign signature as read off the signature image: the payload blob
/// plus the annotations carried on its layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleSignatureMaterial {
    /// In-tar path of the payload, `sigstore/payload-N.json`.
    pub payload_path: String,
    /// The simple-signing payload bytes exactly as the layer stores them.
    pub payload_bytes: Vec<u8>,
    /// Base64 signature over the payload.
    pub signature: String,
    /// PEM Fulcio certificate of the signer.
    pub certificate_pem: String,
    /// Rekor bundle JSON, when the signer uploaded one.
    pub rekor_bundle_json: Option<String>,
}

/// Everything a bundle tar is assembled from.
///
/// The signed artifact's raw manifest and config bytes (stored verbatim so
/// the CLI can re-hash them against the cosign payload), the signature
/// materials, and the pack — the artifact's one layer.
#[derive(Debug, Clone)]
pub struct BundleParts<'a> {
    /// Canonical stow reference of the signed artifact.
    pub oci_reference: &'a str,
    /// Manifest digest of the signed artifact.
    pub oci_digest: &'a str,
    /// The OCI manifest bytes exactly as the registry stores them.
    pub manifest_bytes: &'a [u8],
    /// The OCI config bytes exactly as the registry stores them.
    pub config_bytes: &'a [u8],
    /// The parsed config — `config_bytes` decoded.
    pub config: &'a ArtifactBlobConfig,
    /// Signature materials in signature-image layer order.
    pub signatures: &'a [BundleSignatureMaterial],
    /// The pack as the registry stores it: the config's `outputs`, then the
    /// native archive when the config declares one, as one zstd stream.
    pub pack: &'a [u8],
}

/// Assembly failed.
#[derive(Debug, thiserror::Error)]
pub enum BundleAssemblyError {
    /// The bundle manifest could not be serialized.
    #[error("serialize bundle manifest: {0}")]
    SerializeManifest(serde_json::Error),
    /// A tar entry could not be written.
    #[error("build bundle tar: {0}")]
    BuildTar(std::io::Error),
}

/// Assemble the bundle tar for one signed artifact.
///
/// Entry order is part of the format: `manifest.json`, `oci/manifest.json`,
/// `oci/config.json`, each `sigstore/payload-N.json`, then the pack at
/// `files/pack.tar.zst`. Every entry is a regular file with mode `0644`,
/// so the same parts always produce the same bytes.
///
/// # Errors
/// Returns [`BundleAssemblyError`] when a tar write fails.
pub fn assemble_bundle(parts: &BundleParts<'_>) -> Result<Vec<u8>, BundleAssemblyError> {
    let mut tar = Builder::new(Vec::new());
    let manifest = ArtifactBundleManifest {
        oci_reference: parts.oci_reference.to_owned(),
        oci_digest: parts.oci_digest.to_owned(),
        config: parts.config.clone(),
        sigstore_signatures: parts
            .signatures
            .iter()
            .map(|material| SigstoreSignature {
                payload_path: material.payload_path.clone(),
                signature: material.signature.clone(),
                certificate_pem: material.certificate_pem.clone(),
                rekor_bundle_json: material.rekor_bundle_json.clone(),
            })
            .collect(),
    };
    let manifest_json =
        serde_json::to_vec(&manifest).map_err(BundleAssemblyError::SerializeManifest)?;
    append_entry(&mut tar, STOW_BUNDLE_MANIFEST_PATH, &manifest_json)?;
    append_entry(&mut tar, STOW_OCI_MANIFEST_PATH, parts.manifest_bytes)?;
    append_entry(&mut tar, STOW_OCI_CONFIG_PATH, parts.config_bytes)?;
    for material in parts.signatures {
        append_entry(&mut tar, &material.payload_path, &material.payload_bytes)?;
    }
    append_entry(&mut tar, STOW_BUNDLE_PACK_PATH, parts.pack)?;
    tar.into_inner().map_err(BundleAssemblyError::BuildTar)
}

fn append_entry(
    tar: &mut Builder<Vec<u8>>,
    path: &str,
    bytes: &[u8],
) -> Result<(), BundleAssemblyError> {
    let mut header = Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, path, Cursor::new(bytes))
        .map_err(BundleAssemblyError::BuildTar)
}

/// Manifest at `manifest.json` inside a bundle tar, describing the artifact
/// the bundle carries and the signatures covering it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactBundleManifest {
    /// OCI reference the bundle was fetched from.
    pub oci_reference: String,
    /// OCI manifest digest the bundle was fetched as.
    pub oci_digest: String,
    /// Identity and file listing of the artifact; must equal the
    /// signature-covered `oci/config.json`.
    pub config: ArtifactBlobConfig,
    /// Sigstore signatures over the bundle's OCI config.
    pub sigstore_signatures: Vec<SigstoreSignature>,
}

/// Embedded JSON config describing one artifact bundle's identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactBlobConfig {
    /// Stable hash of the trusted build's exact rustc invocation identity.
    pub compile_key: String,
    /// Crate name.
    pub crate_name: CrateName,
    /// Crate version.
    pub crate_version: CrateVersion,
    /// Cargo `-C metadata` value.
    pub c_metadata: CMetadata,
    /// Cargo `-C extra-filename` suffix.
    pub extra_filename: String,
    /// Compilation target triple.
    pub target: TargetTriple,
    /// Stable rustc version.
    pub rustc_version: WireRustcVersion,
    /// Canonical features list.
    pub features_json: FeaturesJson,
    /// Sorted dependency identities driving the cache key.
    pub dependency_c_metadata_json: DependencyCMetadataJson,
    /// The Merkle dependency digest of the dependency subgraph the bundle
    /// was built under (stow#588) — the node's context key.
    pub dependency_identity: crate::identity::DependencyIdentity,
    /// JSON-encoded compile keys of dependencies.
    pub dependency_compile_keys_json: String,
    /// Cargo profile.
    pub profile: Profile,
    /// Sorted, deduplicated emit modes.
    pub emit: Vec<String>,
    /// Bundle size in bytes.
    pub artifact_size: u64,
    /// Wall-clock milliseconds the captured rustc invocation took — what a
    /// served hit on this artifact is credited as CPU time saved.
    pub compile_millis: u64,
    /// Artifact kind.
    pub kind: ArtifactKind,
    /// Declared crate types.
    pub crate_types: Vec<RustCrateType>,
    /// Files in this bundle.
    pub outputs: Vec<ArtifactBundleFile>,
    /// Optional build-script directives (`cargo_directives`) recorded for
    /// semantic superset checks (`stow#1047`); `OUT_DIR` files are no longer
    /// captured or packed (`stow#678`).
    pub native: Option<NativeArtifacts>,
    /// All `# env-dep:` environment-variable dependencies recorded in rustc's
    /// `.d` dep-info (excluding ephemeral `OUT_DIR`). Omitted when empty so
    /// already-published GHCR bundles deserialize unchanged (`stow#1878`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_deps: Vec<crate::rustc::EnvDep>,
    /// Legacy packed `OUT_DIR` member from bundles published before `stow#678`.
    ///
    /// New builds never capture or publish a native archive (`None`, omitted
    /// on the wire, which released CLIs already accept via `#[serde(default)]`).
    /// Retained on deserialization alone so already-published bundles whose
    /// signed packs include a trailing native archive still pass pack digest
    /// verification on newer CLIs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_archive: Option<ArtifactBundleFile>,
}

/// One file inside an artifact bundle tar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactBundleFile {
    /// File name as it appears inside the bundle.
    pub file_name: String,
    /// Media type of the uncompressed file.
    pub media_type: String,
    /// SHA-256 of the file's bytes, hex-encoded.
    pub sha256: String,
}

impl ArtifactBlobConfig {
    /// The files of the pack in pack order: `outputs`, then the native
    /// archive when there is one.
    pub fn packed_files(&self) -> impl Iterator<Item = &ArtifactBundleFile> {
        self.outputs.iter().chain(self.native_archive.as_ref())
    }
}

/// One Sigstore (cosign) signature over a bundle's OCI config.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigstoreSignature {
    /// Path of the signed payload inside the bundle's `sigstore/` directory.
    pub payload_path: String,
    /// Signature over the payload.
    pub signature: String,
    /// PEM-encoded Fulcio certificate of the signing identity.
    pub certificate_pem: String,
    /// Rekor transparency-log bundle JSON, when the signer uploaded one.
    pub rekor_bundle_json: Option<String>,
}

/// Stable identity of the set of compiler outputs, independent of pack order.
#[must_use]
pub fn outputs_instance_digest<'a>(sha256s: impl IntoIterator<Item = &'a str>) -> String {
    let mut sha256s: Vec<&str> = sha256s.into_iter().collect();
    sha256s.sort_unstable();
    sha256s.dedup();
    let mut hasher = blake3::Hasher::new_derive_key("stow.unit-instance.v1");
    for sha256 in &sha256s {
        hasher.update(sha256.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// A direct edge as signed by the publisher. A local program has no
/// published output and must be built by its consumers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedDependency {
    /// The exact compiler dependency (including the extern binding).
    #[serde(flatten)]
    pub key: crate::identity::DependencyCompileKeyIdentity,
    /// Slice containing the dependency, including host-side units.
    pub target: TargetTriple,
    /// Verified compiler outputs, absent only for a declared local program.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub instance: Option<String>,
}

impl ArtifactBlobConfig {
    /// Check both signed descriptions of the direct dependency set.
    ///
    /// # Errors
    /// Reject incomplete, duplicate or inconsistent edge identities.
    pub fn published_dependencies(&self) -> crate::error::Result<Vec<PublishedDependency>> {
        let edges: Vec<PublishedDependency> =
            serde_json::from_str(&self.dependency_compile_keys_json)?;
        PublishedDependency::validate(&edges, &self.compile_key, &self.dependency_c_metadata_json)?;
        Ok(edges)
    }

    /// Identity of this bundle's declared output set.
    #[must_use]
    pub fn output_instance(&self) -> String {
        outputs_instance_digest(self.outputs.iter().map(|file| file.sha256.as_str()))
    }
}

impl PublishedDependency {
    /// Check the canonical edges against the parent's compiler metadata.
    ///
    /// # Errors
    /// Reject incomplete, duplicate or inconsistent edge identities.
    pub fn validate(
        edges: &[Self],
        parent: &str,
        expected: &crate::identity::DependencyCMetadataJson,
    ) -> crate::error::Result<()> {
        use crate::identity::{CMetadata, DependencyCMetadataIdentity, DependencyCMetadataJson};
        if !edges.windows(2).all(|pair| pair[0].key < pair[1].key) {
            return Err(crate::stow_error!(
                "noncanonical dependency order for {}",
                parent
            ));
        }
        let mut metadata = Vec::with_capacity(edges.len());
        for edge in edges {
            let key = &edge.key.compile_key;
            if key == parent
                || blake3::Hash::from_hex(key).is_err()
                || edge
                    .instance
                    .as_ref()
                    .is_some_and(|digest| blake3::Hash::from_hex(digest).is_err())
            {
                return Err(crate::stow_error!(
                    "invalid dependency binding for {}",
                    edge.key.crate_name
                ));
            }
            metadata.push(DependencyCMetadataIdentity {
                crate_name: edge.key.crate_name.clone(),
                c_metadata: CMetadata::parse(
                    &crate::public_cache::stable_c_metadata_for_compile_key(key)?,
                )?,
            });
        }
        let metadata = DependencyCMetadataJson::canonicalize(metadata)?;
        if metadata.entries().len() != edges.len() || &metadata != expected {
            return Err(crate::stow_error!(
                "inconsistent dependency identities for {}",
                parent
            ));
        }
        Ok(())
    }
}
