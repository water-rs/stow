use std::collections::BTreeMap;

use async_fs::read;
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use oci_client::Reference;
use oci_client::client::{Config, ImageLayer};
use oci_client::manifest::OciImageManifest;
use stow_types::bundle::{
    ArtifactBlobConfig, BundleParts, BundleSignatureMaterial, SIGSTORE_BUNDLE_ANNOTATION,
    SIGSTORE_CERT_ANNOTATION, SIGSTORE_OCI_MEDIA_TYPE, SIGSTORE_SIGNATURE_ANNOTATION,
    STOW_ARTIFACT_CONFIG_MEDIA_TYPE, STOW_BUNDLE_CONFIG_MEDIA_TYPE, STOW_BUNDLE_MEDIA_TYPE,
    STOW_PACK_MEDIA_TYPE, assemble_bundle, sigstore_payload_path, sigstore_signature_tag,
};
use stow_types::bundle_schema::validate_bundle_schema;
use stow_types::identity::WireRustcVersion;
use stow_types::registry::{bundle_oci_reference, cache_repository, sha256_digest};
use stow_types::upload_plan::{PlannedArtifact, PublishedArtifact};

use crate::client::{Presence, RegistrySession, canonical_manifest_bytes};
use crate::publisher::Publisher;

/// How many plans [`push_artifacts_with`] publishes at once: the packs (and
/// the bundle assembled from each) held in memory at the same time.
const PUBLISH_CONCURRENCY: usize = 4;

/// What [`push_artifacts`] did: the published coordinates of every plan.
#[derive(Debug, Clone)]
pub struct UploadOutcome {
    /// Registry coordinates of every plan, keyed by `oci_reference`.
    pub published_by_reference: BTreeMap<String, PublishedArtifact>,
    /// How many artifacts were pushed this run.
    pub newly_pushed: u32,
}

/// Publish every plan: sign its artifact, assemble the bundle tar, and
/// tag the outer manifest with the bundle digest.
///
/// One session mints one bearer for the whole batch. Plans publish
/// concurrently, at most [`PUBLISH_CONCURRENCY`] at a time, which bounds the
/// packs held in memory at once.
///
/// # Errors
///
/// Returns an error when an artifact push, signing or bundle publication fails;
/// the registry round-trip error names the plan's OCI reference.
pub async fn push_artifacts(
    plans: &[PlannedArtifact],
    rustc_version: &WireRustcVersion,
    publisher: &Publisher,
) -> stow_types::error::Result<UploadOutcome> {
    let session = publisher.session(&cache_repository(rustc_version))?;
    push_artifacts_with(&session, plans, |reference, digest| async move {
        publisher.signer().sign_detached(&reference, &digest).await
    })
    .await
}

/// Shared configuration blob for the outer bundle manifest.
///
/// Readers verify the signed configuration inside the tar. The registry
/// needs only one copy of this empty configuration per repository.
pub const EMPTY_BUNDLE_CONFIG: &[u8] = b"{}";

/// [`push_artifacts`] with the session and signer supplied — the mock
/// registry tests push through this with the mock key's signer.
///
/// `sign` is invoked once per plan with `(oci_reference, manifest_digest)`
/// and returns the signature the bundle carries; it publishes nothing
/// itself ([`crate::KeylessSigner::sign_detached`]).
///
/// # Errors
///
/// Same as [`push_artifacts`].
pub async fn push_artifacts_with<S, Fut>(
    session: &RegistrySession,
    plans: &[PlannedArtifact],
    sign: S,
) -> stow_types::error::Result<UploadOutcome>
where
    S: Fn(String, String) -> Fut + Send + Sync,
    Fut: Future<Output = stow_types::error::Result<BundleSignatureMaterial>> + Send,
{
    if plans.is_empty() {
        return Ok(UploadOutcome {
            published_by_reference: BTreeMap::new(),
            newly_pushed: 0,
        });
    }
    let sign = &sign;
    // Sign every plan before touching the registry: a failed signature leaves
    // zero writes, and ensuring the shared `{}` config once afterwards avoids
    // concurrent first-upload races across plans in flight.
    let signed: Vec<SignedArtifact> = stream::iter(plans)
        .map(|plan| sign_plan(plan, sign))
        .buffered(PUBLISH_CONCURRENCY)
        .try_collect()
        .await?;
    let empty_config_digest = sha256_digest(EMPTY_BUNDLE_CONFIG);
    session
        .push_blob(&empty_config_digest, EMPTY_BUNDLE_CONFIG)
        .await
        .map_err(|error| stow_types::stow_error!("push shared bundle config: {error}"))?;
    // `buffered` yields in plan order, so a repeated reference keeps the
    // later plan's coordinates exactly as the one-by-one loop did.
    let artifacts: Vec<PublishedArtifact> = stream::iter(signed)
        .map(|artifact| push_signed_artifact(session, artifact))
        .buffered(PUBLISH_CONCURRENCY)
        .try_collect()
        .await?;

    let mut published = BTreeMap::new();
    let mut newly_pushed = 0u32;
    for (plan, artifact) in plans.iter().zip(artifacts) {
        published.insert(plan.oci_reference.clone(), artifact);
        newly_pushed = newly_pushed.saturating_add(1);
    }

    Ok(UploadOutcome {
        published_by_reference: published,
        newly_pushed,
    })
}

struct SignedArtifact {
    oci_reference: String,
    oci_digest: String,
    manifest_bytes: Vec<u8>,
    config_bytes: Vec<u8>,
    config: ArtifactBlobConfig,
    signature: BundleSignatureMaterial,
    pack: Vec<u8>,
}

async fn sign_plan<S, Fut>(
    plan: &PlannedArtifact,
    sign: &S,
) -> stow_types::error::Result<SignedArtifact>
where
    S: Fn(String, String) -> Fut + Send + Sync,
    Fut: Future<Output = stow_types::error::Result<BundleSignatureMaterial>> + Send,
{
    let config = artifact_config(plan);
    let config_bytes = serde_json::to_vec(&config)?;
    let pack = build_pack(plan).await?;
    let (manifest_bytes, oci_digest, signature) =
        sign_packed(&plan.oci_reference, &config_bytes, &pack, sign).await?;
    Ok(SignedArtifact {
        oci_reference: plan.oci_reference.clone(),
        oci_digest,
        manifest_bytes,
        config_bytes,
        config,
        signature,
        pack,
    })
}

async fn push_signed_artifact(
    session: &RegistrySession,
    signed: SignedArtifact,
) -> stow_types::error::Result<PublishedArtifact> {
    let signatures = [signed.signature];
    let (bundle_digest, bundle_size) = push_bundle(
        session,
        &BundleParts {
            oci_reference: &signed.oci_reference,
            oci_digest: &signed.oci_digest,
            manifest_bytes: &signed.manifest_bytes,
            config_bytes: &signed.config_bytes,
            config: &signed.config,
            signatures: &signatures,
            pack: &signed.pack,
        },
        true,
    )
    .await?;
    Ok(PublishedArtifact {
        oci_digest: signed.oci_digest,
        bundle_digest,
        bundle_size,
    })
}

async fn sign_packed<S, Fut>(
    oci_reference: &str,
    config_bytes: &[u8],
    pack: &[u8],
    sign: &S,
) -> stow_types::error::Result<(Vec<u8>, String, BundleSignatureMaterial)>
where
    S: Fn(String, String) -> Fut + Send + Sync,
    Fut: Future<Output = stow_types::error::Result<BundleSignatureMaterial>> + Send,
{
    let layer = ImageLayer::new(pack.to_vec(), STOW_PACK_MEDIA_TYPE.to_owned(), None);
    let manifest = OciImageManifest::build(
        std::slice::from_ref(&layer),
        &Config::new(
            config_bytes.to_vec(),
            STOW_ARTIFACT_CONFIG_MEDIA_TYPE.to_owned(),
            None,
        ),
        None,
    );
    let manifest_bytes = canonical_manifest_bytes(&manifest)?;
    let oci_digest = sha256_digest(&manifest_bytes);
    let signature = sign(oci_reference.to_owned(), oci_digest.clone())
        .await
        .map_err(|error| stow_types::stow_error!("sign OCI artifact {oci_reference}: {error}"))?;
    tracing::info!(
        oci_reference = %oci_reference,
        digest = %oci_digest,
        "signed OCI artifact"
    );
    Ok((manifest_bytes, oci_digest, signature))
}

/// Sign the artifact whose one layer is `pack` and push the bundle
/// assembled from it — the only place the node is published.
///
/// The signature binds `oci_reference` at the digest of the artifact's
/// manifest, which the bundle carries byte for byte beside the config and
/// the pack; the manifest itself, its blobs and its signature are never
/// pushed on their own, since every reader reads the bundle.
///
/// The artifact build and the repack of an already-published
/// node all end here: the same manifest, signature and bundle, whichever
/// bytes the files came from. `config_bytes` are the config blob exactly
/// as signed — a repack passes the published bytes so the config digest,
/// and with it the node's identity, does not move.
///
/// # Errors
///
/// Returns an error when the signature or the bundle push fails.
pub async fn publish_packed<S, Fut>(
    session: &RegistrySession,
    oci_reference: &str,
    config: &ArtifactBlobConfig,
    config_bytes: &[u8],
    pack: &[u8],
    sign: &S,
) -> stow_types::error::Result<PublishedArtifact>
where
    S: Fn(String, String) -> Fut + Send + Sync,
    Fut: Future<Output = stow_types::error::Result<BundleSignatureMaterial>> + Send,
{
    let (manifest_bytes, oci_digest, signature) =
        sign_packed(oci_reference, config_bytes, pack, sign).await?;
    let signatures = [signature];

    let (bundle_digest, bundle_size) = push_bundle(
        session,
        &BundleParts {
            oci_reference,
            oci_digest: &oci_digest,
            manifest_bytes: &manifest_bytes,
            config_bytes,
            config,
            signatures: &signatures,
            pack,
        },
        false,
    )
    .await?;

    Ok(PublishedArtifact {
        oci_digest,
        bundle_digest,
        bundle_size,
    })
}

/// Assemble the bundle tar, validate it, and publish it under its digest.
/// Returns the bundle layer's digest and size — the coordinates
/// the edge streams it by.
async fn push_bundle(
    session: &RegistrySession,
    parts: &BundleParts<'_>,
    empty_config_present: bool,
) -> stow_types::error::Result<(String, u64)> {
    let oci_reference = parts.oci_reference;
    let bundle_bytes = assemble_bundle(parts)
        .map_err(|error| stow_types::stow_error!("assemble bundle for {oci_reference}: {error}"))?;
    validate_bundle_schema(&bundle_bytes).map_err(|error| {
        stow_types::stow_error!("bundle for {oci_reference} failed schema validation: {error}")
    })?;

    let bundle_size = u64::try_from(bundle_bytes.len())
        .map_err(|_| stow_types::stow_error!("bundle for {oci_reference} exceeds u64 bytes"))?;
    let bundle_layer = ImageLayer::new(bundle_bytes, STOW_BUNDLE_MEDIA_TYPE.to_owned(), None);
    let bundle_digest = bundle_layer.sha256_digest();
    let bundle_reference = bundle_oci_reference(oci_reference, &bundle_digest)
        .ok_or_else(|| stow_types::stow_error!("no bundle reference fits for {oci_reference}"))?;
    let parsed_bundle_reference: Reference = bundle_reference.parse().map_err(|error| {
        stow_types::stow_error!("parse bundle reference {bundle_reference}: {error}")
    })?;
    if empty_config_present {
        session
            .push_blob(&bundle_digest, &bundle_layer.data)
            .await
            .map_err(|error| {
                stow_types::stow_error!("push bundle artifact {bundle_reference}: {error}")
            })?;
    } else {
        session
            .push_blob_pair(
                (&bundle_digest, &bundle_layer.data),
                (&sha256_digest(EMPTY_BUNDLE_CONFIG), EMPTY_BUNDLE_CONFIG),
            )
            .await
            .map_err(|error| {
                stow_types::stow_error!("push bundle artifact {bundle_reference}: {error}")
            })?;
    }
    let manifest_bytes = bundle_manifest(&bundle_digest, bundle_size)?;
    session
        .put_manifest(&parsed_bundle_reference, &manifest_bytes)
        .await
        .map_err(|error| {
            stow_types::stow_error!("push bundle artifact {bundle_reference}: {error}")
        })?;
    tracing::info!(
        bundle_reference = %bundle_reference,
        bundle_digest = %bundle_digest,
        bundle_size,
        "pushed bundle artifact to GHCR"
    );
    Ok((bundle_digest, bundle_size))
}

/// Serialize the outer OCI manifest shared by publication, fixture creation and retention.
///
/// # Errors
/// Returns an error when the layer size exceeds the OCI descriptor range
/// or canonical serialization fails.
pub fn bundle_manifest(digest: &str, size: u64) -> stow_types::error::Result<Vec<u8>> {
    let mut manifest = OciImageManifest::build(
        &[],
        &Config::new(
            EMPTY_BUNDLE_CONFIG.to_vec(),
            STOW_BUNDLE_CONFIG_MEDIA_TYPE.to_owned(),
            None,
        ),
        None,
    );
    manifest.layers.push(oci_client::manifest::OciDescriptor {
        digest: digest.to_owned(),
        size: i64::try_from(size)
            .map_err(|_| stow_types::stow_error!("invalid bundle size {size}"))?,
        media_type: STOW_BUNDLE_MEDIA_TYPE.to_owned(),
        ..Default::default()
    });
    canonical_manifest_bytes(&manifest)
}

/// Attach an independent tag to a bundle in a verified live slice.
/// Returns true only if the tag was missing. Never uploads a layer.
///
/// # Errors
/// The stored manifest must match the signed layer digest and size.
/// A different manifest at the destination is never overwritten.
pub async fn retain_bundle(
    session: &RegistrySession,
    tag: &Reference,
    digest: &str,
    size: u64,
) -> stow_types::error::Result<bool> {
    use stow_types::error::Context as _;
    let bytes = bundle_manifest(digest, size)?;
    let expected = sha256_digest(&bytes);
    let (stored, hash) = session
        .pull_listed_manifest(&session.digest_reference(&expected)?)
        .await
        .wrap_err_with(|| format!("load manifest for {digest}"))?;
    if hash != expected || stored != bytes {
        return Err(stow_types::stow_error!("unexpected manifest for {digest}"));
    }
    match session.pull_manifest(tag).await {
        Ok((body, current)) if current == expected && body == stored => return Ok(false),
        Ok((_, current)) => {
            return Err(stow_types::stow_error!(
                "{tag} holds {current}, expected {expected}"
            ));
        }
        Err(e) if e.is_not_found() && !e.is_package_missing() => {}
        Err(e) => return Err(stow_types::stow_error!("inspect {tag}: {e}")),
    }
    let published = session
        .put_manifest(tag, &stored)
        .await
        .wrap_err_with(|| format!("retain {tag}"))?;
    let (actual, hash) = session
        .pull_listed_manifest(tag)
        .await
        .wrap_err_with(|| format!("read back {tag}"))?;
    if published != expected || hash != expected || actual != stored {
        return Err(stow_types::stow_error!("failed readback for {tag}"));
    }
    Ok(true)
}

/// Pull every `sha256-<hex>.sig` signature layer for `oci_digest`.
///
/// One material per simple-signing layer: payload path and bytes,
/// signature, certificate, and the Rekor bundle when the signer logged
/// one.
/// Shared by the records, marker and index readers, the CLI's index
/// verification among them; a node's signature lives in its bundle
/// ([`crate::pull_bundle`]).
///
/// This is the read for a signature published earlier or by someone else:
/// a `404` is the answer — the signature does not exist.
///
/// # Errors
///
/// Returns an error when the signature manifest or a layer cannot be pulled
/// or parsed.
pub async fn pull_signature_materials(
    session: &RegistrySession,
    reference: &Reference,
    oci_digest: &str,
) -> stow_types::error::Result<Vec<BundleSignatureMaterial>> {
    pull_signature_materials_as(session, reference, oci_digest, Presence::Unknown).await
}

pub async fn pull_listed_signature_materials(
    session: &RegistrySession,
    reference: &Reference,
    oci_digest: &str,
) -> stow_types::error::Result<Vec<BundleSignatureMaterial>> {
    pull_signature_materials_as(session, reference, oci_digest, Presence::Listed).await
}

async fn pull_signature_materials_as(
    session: &RegistrySession,
    reference: &Reference,
    oci_digest: &str,
    presence: Presence,
) -> stow_types::error::Result<Vec<BundleSignatureMaterial>> {
    let signature_reference = signature_reference(reference, oci_digest)?;
    let (manifest_bytes, _) = session
        .pull_manifest_as(&signature_reference, presence)
        .await
        .map_err(|error| {
            stow_types::stow_error!("pull signature manifest {signature_reference}: {error}")
        })?;
    // `Box::pin` keeps the shared tail's future out of the callers' — the
    // CLI's `run_cli` tree measures these reads inside one large future.
    Box::pin(signature_materials(
        session,
        &signature_reference,
        &manifest_bytes,
    ))
    .await
}

/// Verify that a signature whose certificate satisfies `policy` binds
/// `identity_reference` at `manifest_digest`, reading the signature
/// image next to `reference`.
///
/// `reference` is the transport pull reference the signature materials
/// are fetched through; the signature itself binds the canonical
/// `ghcr.io/<repository>:<tag>` the publisher signed, which is what
/// `identity_reference` names.
///
/// # Errors
///
/// Returns an error when the signature image cannot be read or no layer
/// verifies.
pub async fn verify_artifact_signature(
    session: &RegistrySession,
    trust: &crate::verify::Trust,
    reference: &Reference,
    identity_reference: &str,
    manifest_digest: &str,
    policy: &(impl sigstore::bundle::verify::policy::VerificationPolicy + Sync),
) -> stow_types::error::Result<()> {
    verify_artifact_signature_as(
        session,
        trust,
        reference,
        identity_reference,
        manifest_digest,
        policy,
        Presence::Unknown,
    )
    .await
}

/// [`verify_artifact_signature`] for an artifact the caller listed and pulled.
///
/// Its signature manifest is known to exist, so a `404` on it is a stale
/// read and is retried (see [`RegistrySession::pull_listed_manifest`]).
///
/// # Errors
///
/// Same as [`verify_artifact_signature`].
pub async fn verify_listed_artifact_signature(
    session: &RegistrySession,
    trust: &crate::verify::Trust,
    reference: &Reference,
    identity_reference: &str,
    manifest_digest: &str,
    policy: &(impl sigstore::bundle::verify::policy::VerificationPolicy + Sync),
) -> stow_types::error::Result<()> {
    verify_artifact_signature_as(
        session,
        trust,
        reference,
        identity_reference,
        manifest_digest,
        policy,
        Presence::Listed,
    )
    .await
}

async fn verify_artifact_signature_as(
    session: &RegistrySession,
    trust: &crate::verify::Trust,
    reference: &Reference,
    identity_reference: &str,
    manifest_digest: &str,
    policy: &(impl sigstore::bundle::verify::policy::VerificationPolicy + Sync),
    presence: Presence,
) -> stow_types::error::Result<()> {
    let materials =
        pull_signature_materials_as(session, reference, manifest_digest, presence).await?;
    crate::verify::verify_materials(
        trust,
        identity_reference,
        manifest_digest,
        &materials,
        policy,
    )
}

/// The `sha256-<hex>.sig` reference `oci_digest`'s signature manifest
/// sits under in `reference`'s registry and repository.
fn signature_reference(
    reference: &Reference,
    oci_digest: &str,
) -> stow_types::error::Result<Reference> {
    Ok(format!(
        "{}/{}:{}",
        reference.registry(),
        reference.repository(),
        sigstore_signature_tag(oci_digest)
    )
    .parse()?)
}

/// The materials of the signature manifest `signature_reference` pulled —
/// decoded after [`pull_signature_materials`] has fetched its bytes.
async fn signature_materials(
    session: &RegistrySession,
    signature_reference: &Reference,
    manifest_bytes: &[u8],
) -> stow_types::error::Result<Vec<BundleSignatureMaterial>> {
    let manifest: OciImageManifest = serde_json::from_slice(manifest_bytes).map_err(|error| {
        stow_types::stow_error!("parse signature manifest {signature_reference}: {error}")
    })?;
    let mut materials = Vec::new();
    for (index, descriptor) in manifest.layers.iter().enumerate() {
        if descriptor.media_type != SIGSTORE_OCI_MEDIA_TYPE {
            continue;
        }
        let annotations = descriptor.annotations.as_ref().ok_or_else(|| {
            stow_types::stow_error!(
                "signature layer {index} of {signature_reference} has no annotations"
            )
        })?;
        let annotation = |name: &str| {
            annotations.get(name).cloned().ok_or_else(|| {
                stow_types::stow_error!(
                    "signature layer {index} of {signature_reference} lacks {name}"
                )
            })
        };
        let signature = annotation(SIGSTORE_SIGNATURE_ANNOTATION)?;
        let certificate_pem = annotation(SIGSTORE_CERT_ANNOTATION)?;
        let rekor_bundle_json = annotations.get(SIGSTORE_BUNDLE_ANNOTATION).cloned();
        let payload_bytes = session
            .pull_blob(&descriptor.digest)
            .await
            .map_err(|error| {
                stow_types::stow_error!(
                    "pull signature payload {} of {signature_reference}: {error}",
                    descriptor.digest
                )
            })?;
        materials.push(BundleSignatureMaterial {
            payload_path: sigstore_payload_path(index),
            payload_bytes,
            signature,
            certificate_pem,
            rekor_bundle_json,
        });
    }
    if materials.is_empty() {
        return Err(stow_types::stow_error!(
            "signature image {signature_reference} carries no simple-signing layer"
        ));
    }
    Ok(materials)
}

fn artifact_config(plan: &PlannedArtifact) -> ArtifactBlobConfig {
    ArtifactBlobConfig {
        compile_key: plan.compile_key.clone(),
        crate_name: plan.crate_name.clone(),
        crate_version: plan.crate_version.clone(),
        c_metadata: plan.c_metadata.clone(),
        extra_filename: plan.extra_filename.clone(),
        target: plan.target.clone(),
        rustc_version: plan.rustc_version.clone(),
        features_json: plan.features_json.clone(),
        dependency_c_metadata_json: plan.dependency_c_metadata_json.clone(),
        dependency_identity: plan
            .dependency_identity()
            .expect("dependency task ids always hash"),
        dependency_compile_keys_json: plan.dependency_compile_keys_json.clone(),
        profile: plan.profile.clone(),
        emit: plan.emit.clone(),
        artifact_size: plan.artifact_size,
        compile_millis: plan.compile_millis,
        kind: plan.kind.clone(),
        crate_types: plan.crate_types.clone(),
        outputs: plan
            .outputs
            .iter()
            .map(|output| output.bundle_file.clone())
            .collect(),
        native: plan.native.clone(),
        env_deps: plan.env_deps.clone(),
        native_archive: None,
    }
}

/// The plan's outputs as the pack.
async fn build_pack(plan: &PlannedArtifact) -> stow_types::error::Result<Vec<u8>> {
    let mut named = Vec::with_capacity(plan.outputs.len());
    for output in &plan.outputs {
        named.push((
            output.bundle_file.file_name.clone(),
            read(&output.path).await?,
        ));
    }
    if named.is_empty() {
        return Err(stow_types::stow_error!(
            "artifact {} has no uploadable files",
            plan.oci_reference
        ));
    }
    let oci_reference = plan.oci_reference.clone();
    smol::unblock(move || {
        let files = named
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
            .collect::<Vec<_>>();
        stow_shim::pack(&files)
            .map_err(|error| error.wrap_err(format!("pack artifact {oci_reference}")))
    })
    .await
}
