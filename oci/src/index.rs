use std::collections::BTreeMap;

use oci_client::Reference;
use oci_client::client::{Config, ImageLayer};
use oci_client::manifest::{OciImageManifest, OciManifest};
use stow_types::bundle::sigstore_signature_tag;
use stow_types::identity::WireRustcVersion;
use stow_types::index::{
    IndexChannel, STOW_FOLDED_CONFIG_MEDIA_TYPE, STOW_FOLDED_MEDIA_TYPE,
    STOW_INDEX_CONFIG_MEDIA_TYPE, STOW_INDEX_CONTENT_SHA256_ANNOTATION, STOW_INDEX_MEDIA_TYPE,
    STOW_INDEX_PREVIOUS_ANNOTATION, index_tag,
};
use stow_types::registry::{cache_repository, sha256_digest};

use crate::client::{Presence, RegistrySession, canonical_manifest_bytes};
use crate::publisher::Publisher;
use crate::registry::pull_blob_verified;
use crate::sign;

/// What `publish_index` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexPublishOutcome {
    /// The index was pushed and signed.
    Published {
        /// Digest of the manifest the tag now resolves to.
        manifest_digest: String,
    },
    /// The published tag already carries this exact content digest —
    /// nothing was pushed or re-signed.
    Unchanged {
        /// Digest of the manifest the tag resolves to.
        manifest_digest: String,
    },
    /// The published tag already carries this exact content digest but
    /// its `sha256-<digest>.sig` tag was missing, so the existing
    /// manifest was signed again without a push.
    Resigned {
        /// Digest of the manifest the tag resolves to.
        manifest_digest: String,
    },
}

/// Whether the digest's `.sig` manifest already carries a signature
/// whose payload binds `identity_reference` — the `repo:tag` the
/// signature claims. Tag existence is not enough: several tags may share
/// one manifest digest, and the `.sig` then names whichever references
/// were actually signed — a tag absent from it is still owed its own
/// signature even though the `.sig` manifest exists.
///
/// # Errors
///
/// Returns an error when the signature manifest pull fails for any
/// reason other than absence, or a payload cannot be read.
async fn signature_present(
    session: &RegistrySession,
    reference: &Reference,
    manifest_digest: &str,
    identity_reference: &str,
) -> stow_types::error::Result<bool> {
    let signature_reference: Reference = format!(
        "{}/{}:{}",
        reference.registry(),
        reference.repository(),
        sigstore_signature_tag(manifest_digest)
    )
    .parse()
    .map_err(|error| stow_types::stow_error!("parse signature reference: {error}"))?;
    match session.fetch_manifest_digest(&signature_reference).await {
        Ok(_) => {}
        Err(error) if error.is_not_found() => return Ok(false),
        Err(error) => {
            return Err(stow_types::stow_error!(
                "fetch signature manifest {signature_reference}: {error}"
            ));
        }
    }
    let materials =
        crate::artifacts::pull_signature_materials(session, reference, manifest_digest).await?;
    Ok(materials.iter().any(|material| {
        crate::verify::verify_payload_identity(
            &material.payload_bytes,
            identity_reference,
            manifest_digest,
        )
        .is_ok()
    }))
}

/// The manifest a slice's tag currently resolves to, as a publish reads
/// it: its digest — the `previous` link the replacing push records — and
/// its `content-sha256` annotation, the change check.
struct PublishedIndexManifest {
    digest: String,
    content_sha256: String,
}

/// The manifest the tag currently carries — `None` when the tag does
/// not exist yet.
///
/// # Errors
///
/// Returns an error when the reference does not parse, the pull fails,
/// the tag resolves to an image index instead of an image manifest, or
/// the manifest carries no `content-sha256` annotation (every index
/// manifest is pushed with one).
async fn published_index_manifest(
    session: &RegistrySession,
    reference: &str,
) -> stow_types::error::Result<Option<PublishedIndexManifest>> {
    let reference: Reference = reference
        .parse()
        .map_err(|error| stow_types::stow_error!("parse index reference {reference}: {error}"))?;
    let (bytes, digest) = match session.pull_manifest(&reference).await {
        Ok(pulled) => pulled,
        Err(error) if error.is_not_found() => return Ok(None),
        Err(error) => {
            return Err(stow_types::stow_error!(
                "pull index manifest {reference}: {error}"
            ));
        }
    };
    let manifest: OciImageManifest = serde_json::from_slice(&bytes)
        .map_err(|error| stow_types::stow_error!("parse index manifest {reference}: {error}"))?;
    let content_sha256 = manifest_annotation(&manifest, STOW_INDEX_CONTENT_SHA256_ANNOTATION)
        .ok_or_else(|| {
            stow_types::stow_error!(
                "index manifest {reference} carries no {STOW_INDEX_CONTENT_SHA256_ANNOTATION} \
                 annotation"
            )
        })?;
    Ok(Some(PublishedIndexManifest {
        digest,
        content_sha256,
    }))
}

/// One annotation of an index manifest.
fn manifest_annotation(manifest: &OciImageManifest, key: &str) -> Option<String> {
    manifest
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(key).cloned())
}

/// Pull the index blob the slice's tag currently resolves to.
///
/// The previous index `stow-admin index export` bases its generation
/// stamp and `index report` bases its delta on. `None` when the tag
/// does not exist yet (first publish).
///
/// # Errors
///
/// Returns an error when the reference does not parse, the pull fails,
/// the tag resolves to an image index, or the manifest has no layer.
pub async fn pull_published_index(
    session: &RegistrySession,
    target: &str,
    rustc_version: &WireRustcVersion,
) -> stow_types::error::Result<Option<Vec<u8>>> {
    let reference =
        cache_repository(rustc_version).reference(&index_tag(target, rustc_version.as_str()));
    let parsed_reference: Reference = reference
        .parse()
        .map_err(|error| stow_types::stow_error!("parse index reference {reference}: {error}"))?;
    let (manifest_bytes, _) = match session.pull_manifest(&parsed_reference).await {
        Ok(pulled) => pulled,
        Err(error) if error.is_not_found() => return Ok(None),
        Err(error) => {
            return Err(stow_types::stow_error!(
                "pull index manifest {reference}: {error}"
            ));
        }
    };
    match serde_json::from_slice(&manifest_bytes)
        .map_err(|error| stow_types::stow_error!("parse index manifest {reference}: {error}"))?
    {
        OciManifest::Image(manifest) => {
            let layer = manifest.layers.first().ok_or_else(|| {
                stow_types::stow_error!("index manifest {reference} carries no layer")
            })?;
            session
                .pull_blob(&layer.digest)
                .await
                .map(Some)
                .map_err(|error| stow_types::stow_error!("pull index blob {reference}: {error}"))
        }
        OciManifest::ImageIndex(_) => Err(stow_types::stow_error!(
            "index reference {reference} resolves to an image index, not an image manifest"
        )),
    }
}

/// Push `index_bytes` as the single-layer index artifact under the slice's
/// live tag and sign it keyless.
///
/// See [`publish_index_in`] for channel selection (live vs provisional).
///
/// # Errors
///
/// Returns an error when the manifest pull/push, the blob uploads, or the
/// signature fails.
pub async fn publish_index(
    publisher: &Publisher,
    index_bytes: &[u8],
    target: &str,
    rustc_version: &WireRustcVersion,
    content_sha256: &str,
) -> stow_types::error::Result<IndexPublishOutcome> {
    publish_index_in(
        publisher,
        index_bytes,
        target,
        rustc_version,
        content_sha256,
        IndexChannel::Live,
    )
    .await
}

/// Push `index_bytes` as the single-layer index artifact under `channel`'s
/// tag (`index.<target>.<rustc>` for live or
/// `provisional-index.<target>.<rustc>` for provisional, stow#282) and sign
/// it keyless.
///
/// The manifest carries `dev.stow.index.content-sha256` so a later publish
/// of byte-identical content — a re-export of unchanged rows — skips the
/// push, and `dev.stow.index.previous` naming the manifest it replaces
/// on the tag, when the tag existed. The signature is skipped only when its `.sig` tag is actually
/// there: a slice whose signature never landed (or landed in a layout the
/// CLI does not read) is signed again in place.
///
/// # Errors
///
/// Returns an error when the manifest pull/push, the blob uploads, or the
/// signature fails.
pub async fn publish_index_in(
    publisher: &Publisher,
    index_bytes: &[u8],
    target: &str,
    rustc_version: &WireRustcVersion,
    content_sha256: &str,
    channel: IndexChannel,
) -> stow_types::error::Result<IndexPublishOutcome> {
    let repository = cache_repository(rustc_version);
    let session = publisher.session(&repository)?;
    let reference = repository.reference(&channel.index_tag(target, rustc_version.as_str()));
    let parsed_reference: Reference = reference
        .parse()
        .map_err(|error| stow_types::stow_error!("parse index reference {reference}: {error}"))?;

    let on_tag = published_index_manifest(&session, &reference).await?;
    if let Some(on_tag) = &on_tag
        && on_tag.content_sha256 == content_sha256
    {
        let manifest_digest = on_tag.digest.clone();
        if signature_present(&session, &parsed_reference, &manifest_digest, &reference).await? {
            tracing::info!(
                %reference,
                %manifest_digest,
                "published index already carries this content; skipping push"
            );
            return Ok(IndexPublishOutcome::Unchanged { manifest_digest });
        }
        tracing::warn!(
            %reference,
            %manifest_digest,
            "published index carries this content but no signature tag; signing in place"
        );
        publisher
            .signer()
            .sign(&session, &reference, &manifest_digest)
            .await?;
        return Ok(IndexPublishOutcome::Resigned { manifest_digest });
    }

    let layer = ImageLayer::new(index_bytes.to_vec(), STOW_INDEX_MEDIA_TYPE.to_owned(), None);
    let config = Config::new(
        b"{}".to_vec(),
        STOW_INDEX_CONFIG_MEDIA_TYPE.to_owned(),
        None,
    );
    let mut annotations = BTreeMap::from([(
        STOW_INDEX_CONTENT_SHA256_ANNOTATION.to_owned(),
        content_sha256.to_owned(),
    )]);
    // The link back to the manifest this push replaces on the tag — the
    // slice's history a lost report is replayed along.
    if let Some(on_tag) = on_tag {
        annotations.insert(STOW_INDEX_PREVIOUS_ANNOTATION.to_owned(), on_tag.digest);
    }
    let manifest =
        OciImageManifest::build(std::slice::from_ref(&layer), &config, Some(annotations));
    session
        .push_blob_pair(
            (&layer.sha256_digest(), &layer.data),
            (&sha256_digest(&config.data), &config.data),
        )
        .await
        .map_err(|error| stow_types::stow_error!("push index artifact {reference}: {error}"))?;
    let manifest_bytes = canonical_manifest_bytes(&manifest)?;
    let manifest_digest =
        sign::put_signed_manifest(&session, &parsed_reference, &manifest_bytes, |digest| {
            let (reference, session) = (&reference, &session);
            async move { publisher.signer().sign(session, reference, &digest).await }
        })
        .await
        .map_err(|error| stow_types::stow_error!("push index artifact {reference}: {error}"))?
        .digest;
    tracing::info!(
        %reference,
        digest = %manifest_digest,
        "pushed and signed artifact index on GHCR"
    );

    Ok(IndexPublishOutcome::Published { manifest_digest })
}

/// A published index slice pulled back: the raw layer bytes plus the
/// manifest digest the puller verifies a signature for. Decode is the
/// caller's — it owns the recovery an unreadable format names.
#[derive(Debug)]
pub struct PulledIndex {
    /// The slice's encoded body.
    pub bytes: Vec<u8>,
    /// Digest of the manifest the tag resolved to — the input to
    /// `pull_signature_materials`.
    pub manifest_digest: String,
    /// The manifest this one replaced on the slice's tag — its
    /// `dev.stow.index.previous` link; `None` on a slice's first push.
    pub previous: Option<String>,
}

/// Pull the published `index.<target>.<rustc>` slice: `None` when the tag
/// does not exist, the verified manifest digest otherwise.
///
/// # Errors
///
/// Returns an error when the pull fails, the manifest is malformed for an
/// index artifact, or the layer fails its digest check.
pub async fn pull_index(
    session: &RegistrySession,
    target: &str,
    rustc_version: &str,
) -> stow_types::error::Result<Option<PulledIndex>> {
    pull_index_in(session, target, rustc_version, IndexChannel::Live).await
}

/// Pull the published index slice in `channel` (`index.*` for live or
/// `provisional-index.*` for provisional, stow#282): `None` when the tag
/// does not exist.
///
/// # Errors
///
/// Same as [`pull_index`].
pub async fn pull_index_in(
    session: &RegistrySession,
    target: &str,
    rustc_version: &str,
    channel: IndexChannel,
) -> stow_types::error::Result<Option<PulledIndex>> {
    pull_index_as(session, target, rustc_version, channel, Presence::Unknown).await
}

/// [`pull_index`] for a slice a published `folded` sibling vouches for: a
/// `404` on the tag is a stale read and is retried (see
/// [`RegistrySession::pull_listed_manifest`]) before it answers `None`.
///
/// # Errors
///
/// Same as [`pull_index`].
pub async fn pull_listed_index(
    session: &RegistrySession,
    target: &str,
    rustc_version: &str,
) -> stow_types::error::Result<Option<PulledIndex>> {
    pull_listed_index_in(session, target, rustc_version, IndexChannel::Live).await
}

/// [`pull_index_in`] for a slice a published folded sibling vouches for.
///
/// # Errors
///
/// Same as [`pull_index`].
pub async fn pull_listed_index_in(
    session: &RegistrySession,
    target: &str,
    rustc_version: &str,
    channel: IndexChannel,
) -> stow_types::error::Result<Option<PulledIndex>> {
    pull_index_as(session, target, rustc_version, channel, Presence::Listed).await
}

async fn pull_index_as(
    session: &RegistrySession,
    target: &str,
    rustc_version: &str,
    channel: IndexChannel,
    presence: Presence,
) -> stow_types::error::Result<Option<PulledIndex>> {
    let tag = channel.index_tag(target, rustc_version);
    let reference = session.reference(&tag)?;
    pull_index_reference(session, &reference, presence).await
}

/// Pull the index manifest a later one links by digest.
///
/// The link is a `dev.stow.index.previous` annotation. The registry
/// keeps every manifest a republish untags, so the digest answers; the
/// pull checks the body against it.
///
/// # Errors
///
/// Returns an error when the manifest is absent, the pull fails, the
/// manifest is malformed for an index artifact, or the layer fails its
/// digest check.
pub async fn pull_index_by_digest(
    session: &RegistrySession,
    manifest_digest: &str,
) -> stow_types::error::Result<PulledIndex> {
    let reference = session.digest_reference(manifest_digest)?;
    pull_index_reference(session, &reference, Presence::Listed)
        .await?
        .ok_or_else(|| {
            stow_types::stow_error!("index manifest {reference} a later manifest links is missing")
        })
}

async fn pull_index_reference(
    session: &RegistrySession,
    reference: &Reference,
    presence: Presence,
) -> stow_types::error::Result<Option<PulledIndex>> {
    let (bytes, manifest_digest) = match session.pull_manifest_as(reference, presence).await {
        Ok(pulled) => pulled,
        Err(error) if error.is_not_found() => return Ok(None),
        Err(error) => {
            return Err(stow_types::stow_error!(
                "pull index manifest {reference}: {error}"
            ));
        }
    };
    let manifest: OciImageManifest = serde_json::from_slice(&bytes)
        .map_err(|error| stow_types::stow_error!("parse index manifest {reference}: {error}"))?;
    let descriptor = manifest
        .layers
        .first()
        .ok_or_else(|| stow_types::stow_error!("index artifact {reference} has no layers"))?;
    if descriptor.media_type != STOW_INDEX_MEDIA_TYPE {
        return Err(stow_types::stow_error!(
            "index artifact {reference} layer is {}, not {STOW_INDEX_MEDIA_TYPE}",
            descriptor.media_type
        ));
    }
    let previous = manifest_annotation(&manifest, STOW_INDEX_PREVIOUS_ANNOTATION);
    let bytes = pull_blob_verified(session, descriptor).await?;
    Ok(Some(PulledIndex {
        bytes,
        manifest_digest,
        previous,
    }))
}

/// A published folded set pulled back: the sorted records-tag list plus
/// the manifest digest the puller verifies a signature for.
#[derive(Debug)]
pub struct PulledFolded {
    /// The tags already folded into the sibling index slice, sorted.
    pub tags: Vec<String>,
    /// Digest of the manifest the tag resolved to — the input to
    /// `pull_signature_materials`.
    pub manifest_digest: String,
}

/// Pull the published `folded.<target>.<rustc>` artifact: `None` when the
/// tag does not exist.
///
/// # Errors
///
/// Returns an error when the pull fails or the artifact is malformed.
pub async fn pull_folded(
    session: &RegistrySession,
    target: &str,
    rustc_version: &str,
) -> stow_types::error::Result<Option<PulledFolded>> {
    pull_folded_in(session, target, rustc_version, IndexChannel::Live).await
}

/// Pull the published folded set in `channel` (`folded.*` or
/// `provisional-folded.*`, stow#282): `None` when the tag does not exist.
///
/// # Errors
///
/// Same as [`pull_folded`].
pub async fn pull_folded_in(
    session: &RegistrySession,
    target: &str,
    rustc_version: &str,
    channel: IndexChannel,
) -> stow_types::error::Result<Option<PulledFolded>> {
    pull_folded_as(session, target, rustc_version, channel, Presence::Unknown).await
}

/// [`pull_folded`] for a tag taken from the registry's tag listing: a
/// `404` is a stale read and is retried (see
/// [`RegistrySession::pull_listed_manifest`]) before it answers `None`.
///
/// # Errors
///
/// Same as [`pull_folded`].
pub async fn pull_listed_folded(
    session: &RegistrySession,
    target: &str,
    rustc_version: &str,
) -> stow_types::error::Result<Option<PulledFolded>> {
    pull_listed_folded_in(session, target, rustc_version, IndexChannel::Live).await
}

/// [`pull_folded_in`] for a tag taken from the registry's tag listing.
///
/// # Errors
///
/// Same as [`pull_folded`].
pub async fn pull_listed_folded_in(
    session: &RegistrySession,
    target: &str,
    rustc_version: &str,
    channel: IndexChannel,
) -> stow_types::error::Result<Option<PulledFolded>> {
    pull_folded_as(session, target, rustc_version, channel, Presence::Listed).await
}

async fn pull_folded_as(
    session: &RegistrySession,
    target: &str,
    rustc_version: &str,
    channel: IndexChannel,
    presence: Presence,
) -> stow_types::error::Result<Option<PulledFolded>> {
    let tag = channel.folded_tag(target, rustc_version);
    let reference = session.reference(&tag)?;
    let (bytes, manifest_digest) = match session.pull_manifest_as(&reference, presence).await {
        Ok(pulled) => pulled,
        Err(error) if error.is_not_found() => return Ok(None),
        Err(error) => {
            return Err(stow_types::stow_error!(
                "pull folded manifest {reference}: {error}"
            ));
        }
    };
    let manifest: OciImageManifest = serde_json::from_slice(&bytes)
        .map_err(|error| stow_types::stow_error!("parse folded manifest {reference}: {error}"))?;
    let descriptor = manifest
        .layers
        .first()
        .ok_or_else(|| stow_types::stow_error!("folded artifact {reference} has no layers"))?;
    if descriptor.media_type != STOW_FOLDED_MEDIA_TYPE {
        return Err(stow_types::stow_error!(
            "folded artifact {reference} layer is {}, not {STOW_FOLDED_MEDIA_TYPE}",
            descriptor.media_type
        ));
    }
    let bytes = pull_blob_verified(session, descriptor).await?;
    let tags: Vec<String> = serde_json::from_slice(&bytes)
        .map_err(|error| stow_types::stow_error!("decode folded layer of {reference}: {error}"))?;
    Ok(Some(PulledFolded {
        tags,
        manifest_digest,
    }))
}

/// Push and sign the `folded.<target>.<rustc>` companion artifact.
///
/// See [`publish_folded_in`] for channel selection (live vs provisional).
///
/// # Errors
///
/// Same as [`publish_index`].
pub async fn publish_folded(
    publisher: &Publisher,
    folded_bytes: &[u8],
    target: &str,
    rustc_version: &WireRustcVersion,
) -> stow_types::error::Result<IndexPublishOutcome> {
    publish_folded_in(
        publisher,
        folded_bytes,
        target,
        rustc_version,
        IndexChannel::Live,
    )
    .await
}

/// Push and sign the folded companion artifact in `channel` (`folded.*` or
/// `provisional-folded.*`, stow#282).
///
/// `index publish` performs it under the index workflow's identity. The
/// content is deterministic (the sorted tag list), so the published
/// manifest digest itself is the change check: a matching digest means
/// neither a push nor a signature is owed.
///
/// # Errors
///
/// Same as [`publish_index`].
pub async fn publish_folded_in(
    publisher: &Publisher,
    folded_bytes: &[u8],
    target: &str,
    rustc_version: &WireRustcVersion,
    channel: IndexChannel,
) -> stow_types::error::Result<IndexPublishOutcome> {
    let repository = cache_repository(rustc_version);
    let session = publisher.session(&repository)?;
    let reference = repository.reference(&channel.folded_tag(target, rustc_version.as_str()));
    let parsed_reference: Reference = reference
        .parse()
        .map_err(|error| stow_types::stow_error!("parse folded reference {reference}: {error}"))?;

    let layer = ImageLayer::new(
        folded_bytes.to_vec(),
        STOW_FOLDED_MEDIA_TYPE.to_owned(),
        None,
    );
    let config = Config::new(
        b"{}".to_vec(),
        STOW_FOLDED_CONFIG_MEDIA_TYPE.to_owned(),
        None,
    );
    let manifest = OciImageManifest::build(std::slice::from_ref(&layer), &config, None);
    let manifest_bytes = canonical_manifest_bytes(&manifest)?;
    let expected_digest = sha256_digest(&manifest_bytes);

    match session.fetch_manifest_digest(&parsed_reference).await {
        Ok(published_digest) if published_digest == expected_digest => {
            if signature_present(&session, &parsed_reference, &published_digest, &reference).await?
            {
                tracing::info!(%reference, "published folded set already carries this content");
                return Ok(IndexPublishOutcome::Unchanged {
                    manifest_digest: published_digest,
                });
            }
            publisher
                .signer()
                .sign(&session, &reference, &published_digest)
                .await?;
            return Ok(IndexPublishOutcome::Resigned {
                manifest_digest: published_digest,
            });
        }
        Ok(_) => {}
        Err(error) if error.is_not_found() => {}
        Err(error) => {
            return Err(stow_types::stow_error!(
                "fetch folded manifest {reference}: {error}"
            ));
        }
    }

    session
        .push_blob_pair(
            (&layer.sha256_digest(), &layer.data),
            (&sha256_digest(&config.data), &config.data),
        )
        .await
        .map_err(|error| stow_types::stow_error!("push folded artifact {reference}: {error}"))?;
    let manifest_digest =
        sign::put_signed_manifest(&session, &parsed_reference, &manifest_bytes, |digest| {
            let (reference, session) = (&reference, &session);
            async move { publisher.signer().sign(session, reference, &digest).await }
        })
        .await
        .map_err(|error| stow_types::stow_error!("push folded artifact {reference}: {error}"))?
        .digest;
    tracing::info!(
        %reference,
        digest = %manifest_digest,
        "pushed and signed folded set on GHCR"
    );

    Ok(IndexPublishOutcome::Published { manifest_digest })
}
