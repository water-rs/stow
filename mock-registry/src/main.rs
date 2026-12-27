//! `stow-mock-registry`: a local OCI Registry V2 + cosign-compatible mock used
//! for end-to-end testing without contacting GHCR. Two modes: `populate`
//! materializes signed artifacts on disk from an upload plan; `serve` answers
//! HTTP requests from a wrangler-dev edge worker.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_fs::{create_dir_all, read, write};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine;
use clap::{Args, Parser, Subcommand};
use sha2::Digest;
use sigstore::cosign::payload::SimpleSigning;
use sigstore::crypto::signing_key::SigStoreKeyPair;
use sigstore::crypto::{SigStoreSigner, SigningScheme};
use stow_types::api::{ArtifactRecord, DemandFeedHour};
use stow_types::bundle::{
    ArtifactBlobConfig, BundleParts, BundleSignatureMaterial, OCI_IMAGE_MANIFEST_MEDIA_TYPE,
    SIGSTORE_CERT_ANNOTATION, SIGSTORE_OCI_MEDIA_TYPE, SIGSTORE_SIGNATURE_ANNOTATION,
    STOW_ARTIFACT_CONFIG_MEDIA_TYPE, STOW_BUNDLE_MEDIA_TYPE, STOW_PACK_MEDIA_TYPE, assemble_bundle,
    sigstore_payload_path, sigstore_signature_tag,
};
use stow_types::bundle_schema::validate_bundle_schema;
use stow_types::identity::{TargetTriple, WireRustcVersion};
use stow_types::index::{
    ARTIFACT_INDEX_FORMAT_VERSION, ArtifactIndex, ArtifactIndexHeader, ArtifactIndexRow,
    IndexChannel, STOW_FOLDED_CONFIG_MEDIA_TYPE, STOW_FOLDED_MEDIA_TYPE,
    STOW_INDEX_CONFIG_MEDIA_TYPE, STOW_INDEX_CONTENT_SHA256_ANNOTATION, STOW_INDEX_MEDIA_TYPE,
    STOW_INDEX_PREVIOUS_ANNOTATION, content_sha256,
};
use stow_types::records::{
    BuildRun, RECORDS_ARTIFACT_TYPE, RECORDS_CONFIG_MEDIA_TYPE, RECORDS_SIGNATURES_ANNOTATION,
    RECORDS_TASK_ID_ANNOTATION, RecordsSignature, RecordsSignatureEnvelope, records_tag,
};
use stow_types::registry::{bundle_oci_reference, cache_repository, sha256_digest};
use stow_types::upload_plan::{PlannedArtifact, PublishedArtifact};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

mod oidc;

const OCI_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
/// The certificate slot of a mock signature: `stow-cli` built with
/// `mock-verify` verifies against the mock public key and ignores it.
const MOCK_CERTIFICATE: &str = "mock-local";
const TOKEN_SERVICE: &str = "mock-registry";
const TOKEN_TTL_SECS: u64 = 300;

fn main() -> stow_types::error::Result<()> {
    // `sigstore`'s `sigstore-trust-root` feature pulls `tough`, which depends
    // on `rustls` with default features — that compiles in `aws_lc_rs`
    // alongside the `ring` provider selected elsewhere in the graph. `tough`'s
    // rustls dep cannot be reconfigured, so rustls cannot auto-select a
    // provider; install `ring` explicitly before any TLS client is built.
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| stow_types::error::Error::msg("install ring CryptoProvider"))?;
    install_tracing();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async_main())
}

async fn async_main() -> stow_types::error::Result<()> {
    match Cli::parse().command {
        Command::OidcToken(request) => {
            println!("{}", oidc::mint(&oidc::signing_key(), &request)?);
            Ok(())
        }
        Command::Populate(request) => populate_registry(request).await,
        Command::PublishIndex(request) => publish_index(request).await,
        Command::PublishFolded(request) => publish_folded(request).await,
        Command::IndexFromRecords(request) => index_from_records(request).await,
        Command::PushRecords(request) => push_records(request).await,
        Command::RetagRecords(request) => retag_records(request).await,
        Command::PutBlob(request) => put_blob(request).await,
        Command::Serve(request) => serve_registry(request).await,
    }
}

async fn populate_registry(request: PopulateArgs) -> stow_types::error::Result<()> {
    let plans = load_upload_plan(&request.upload_plan_path).await?;
    validate_upload_plan(&plans)?;
    create_dir_all(&request.registry_root).await?;

    let key_pair = load_key_pair(&request.private_key_path).await?;
    let signer = key_pair
        .to_sigstore_signer(&SigningScheme::ECDSA_P256_SHA256_ASN1)
        .map_err(|error| stow_types::stow_error!("create mock signer from private key: {error}"))?;

    let mut published_by_reference = BTreeMap::new();
    let mut min_glibc_by_reference = BTreeMap::new();
    for plan in &plans {
        let published = write_mock_registry_entry(&request.registry_root, &signer, plan).await?;
        published_by_reference.insert(plan.oci_reference.clone(), published);
        // Measure the same outputs the trusted publish stage does, so
        // fixture rows carry an honest floor rather than always None.
        let mut floor = None;
        for output in &plan.outputs {
            let bytes = std::fs::read(&output.path).map_err(|error| {
                stow_types::stow_error!(
                    "read {} to measure its glibc floor: {error}",
                    output.path.display()
                )
            })?;
            floor = floor.max(stow_types::glibc::min_glibc_of_elf_bytes(&bytes)?);
        }
        min_glibc_by_reference.insert(plan.oci_reference.clone(), floor);
    }

    let records = stow_types::upload_plan::build_artifact_records(
        &plans,
        &published_by_reference,
        &min_glibc_by_reference,
    )?;
    write_records_outputs(&request, &records).await?;
    tracing::info!(
        artifacts = records.len(),
        "mock registry population completed"
    );
    Ok(())
}

/// Write one signed index artifact into the on-disk registry — the mock
/// counterpart of `stow_oci::publish_index`: the index blob, a `{}` config
/// blob, the manifest under both tag and digest, and the cosign-shaped
/// signature image under `sigstore_signature_tag`.
///
/// When the published tag already carries the file's `content_sha256`
/// annotation nothing is rewritten — the same skip the production
/// publisher makes.
async fn publish_index(request: PublishIndexArgs) -> stow_types::error::Result<()> {
    let index_bytes = read(&request.file).await.map_err(|error| {
        stow_types::stow_error!("read index file {}: {error}", request.file.display())
    })?;
    let index = ArtifactIndex::decode(&index_bytes).map_err(|error| {
        stow_types::stow_error!("decode index file {}: {error}", request.file.display())
    })?;
    write_signed_index(
        &request.registry_root,
        &request.private_key_path,
        &index,
        &index_bytes,
    )
    .await
}

async fn publish_folded(request: PublishFoldedArgs) -> stow_types::error::Result<()> {
    let channel = if request.provisional {
        IndexChannel::Provisional
    } else {
        IndexChannel::Live
    };
    write_signed_folded(
        &request.registry_root,
        &request.private_key_path,
        &request.target,
        &request.rustc_version,
        &request.file,
        channel,
    )
    .await
}

/// `index-from-records` builds the signed slices a `populate` fixture
/// represents — the bench counterpart of `stow-admin index export` +
/// `index publish` against a live edge catalog, which a benchmark host
/// does not run. Records group by `(target, rustc_version)` and each
/// group publishes one slice; only rows with a pushed bundle enter, in
/// `c_metadata` order like the real export.
async fn index_from_records(request: IndexFromRecordsArgs) -> stow_types::error::Result<()> {
    let bytes = read(&request.records).await.map_err(|error| {
        stow_types::stow_error!("read records {}: {error}", request.records.display())
    })?;
    let records: stow_types::records::BuildRecords =
        serde_json::from_slice(&bytes).map_err(|error| {
            stow_types::stow_error!("decode records {}: {error}", request.records.display())
        })?;
    let mut slices: BTreeMap<(TargetTriple, WireRustcVersion), Vec<ArtifactIndexRow>> =
        BTreeMap::new();
    for record in records.artifacts {
        if record.bundle_digest.is_empty() {
            continue;
        }
        let row = stow_types::records::record_to_index_row(&record);
        slices
            .entry((record.target, record.rustc_version))
            .or_default()
            .push(row);
    }
    let mut programs = BTreeMap::<_, Vec<_>>::new();
    for program in records.local_programs {
        let key = (
            program.node.target.clone(),
            program.node.rustc_version.clone(),
        );
        slices.entry(key.clone()).or_default();
        programs.entry(key).or_default().push(program);
    }
    for ((target, rustc_version), mut rows) in slices {
        let local_programs = programs
            .remove(&(target.clone(), rustc_version.clone()))
            .unwrap_or_default();
        rows.sort_by(|a, b| a.c_metadata.cmp(&b.c_metadata));
        let (rows, build_scripts) = stow_types::index::partition_build_scripts(rows);
        let index = ArtifactIndex {
            outputs: stow_types::index::TaskOutputs::default(),
            header: ArtifactIndexHeader {
                format_version: ARTIFACT_INDEX_FORMAT_VERSION,
                target,
                rustc_version,
                rustc_full_version: records.rustc_full_version.clone(),
                provisional: records.provisional,
                generated_at: time::OffsetDateTime::now_utc()
                    .format(&time::format_description::well_known::Rfc3339)
                    .map_err(|error| stow_types::stow_error!("format generated_at: {error}"))?,
                generation: 1,
                row_count: u64::try_from(rows.len())
                    .map_err(|_| stow_types::stow_error!("row count {} exceeds u64", rows.len()))?,
            },
            rows,
            build_scripts,
            local_programs,
        };
        let index_bytes = stow_shim::encode_index(&index)
            .map_err(|error| stow_types::stow_error!("encode index: {error}"))?;
        write_signed_index(
            &request.registry_root,
            &request.private_key_path,
            &index,
            &index_bytes,
        )
        .await?;
    }
    Ok(())
}

/// `push-records` — write the task's signed records artifact the same
/// shape `stow_oci::push_records` pushes to GHCR: the JSON layer under
/// `application/vnd.stow.records.v2+json`, a `{}` config, the task-id
/// annotation on the manifest, and the mock signature image.
/// The blob's bytes are blake3's extendable output over a fixed seed, so
/// every run stores the same digest and the content does not compress
/// away to nothing on any path that would encode it.
async fn put_blob(request: PutBlobArgs) -> stow_types::error::Result<()> {
    let mut bytes = vec![0u8; request.size];
    blake3::Hasher::new()
        .update(b"stow traffic-cost bundle")
        .finalize_xof()
        .fill(&mut bytes);
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&bytes)));
    write_blob(&request.registry_root, &digest, &bytes).await?;
    println!(
        "{}",
        serde_json::json!({ "digest": digest, "size": request.size })
    );
    Ok(())
}

async fn push_records(request: PushRecordsArgs) -> stow_types::error::Result<()> {
    let bytes = read(&request.records).await.map_err(|error| {
        stow_types::stow_error!("read records {}: {error}", request.records.display())
    })?;
    let records: stow_types::records::BuildRecords =
        serde_json::from_slice(&bytes).map_err(|error| {
            stow_types::stow_error!("decode records {}: {error}", request.records.display())
        })?;
    // The signature binds the canonical GHCR reference — the same string
    // production's cosign signs — never the mock transport base.
    let rustc = WireRustcVersion::parse(&request.rustc_version)
        .map_err(|error| stow_types::stow_error!("--rustc-version: {error}"))?;
    let oci_reference = cache_repository(&rustc).reference(&records_tag(
        rustc.as_str(),
        &request.task_id,
        BuildRun {
            run_id: request.run_id,
            run_attempt: request.run_attempt,
        },
    ));

    let layer_digest = sha256_digest(&bytes);
    write_blob(&request.registry_root, &layer_digest, &bytes).await?;
    let config_bytes = b"{}".to_vec();
    let config_digest = sha256_digest(&config_bytes);
    write_blob(&request.registry_root, &config_digest, &config_bytes).await?;
    let signed_manifest = serde_json::to_string(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_IMAGE_MANIFEST_MEDIA_TYPE,
        "artifactType": RECORDS_ARTIFACT_TYPE,
        "config": {
            "mediaType": RECORDS_CONFIG_MEDIA_TYPE,
            "digest": config_digest,
            "size": config_bytes.len(),
        },
        "layers": [{
            "mediaType": RECORDS_ARTIFACT_TYPE,
            "digest": layer_digest,
            "size": bytes.len(),
        }],
        "annotations": {
            RECORDS_TASK_ID_ANNOTATION: request.task_id,
        },
    }))?;
    let signed_digest = sha256_digest(signed_manifest.as_bytes());
    let (repo, tag) = split_reference(&oci_reference)?;

    let key_pair = load_key_pair(&request.private_key_path).await?;
    let signer = key_pair
        .to_sigstore_signer(&SigningScheme::ECDSA_P256_SHA256_ASN1)
        .map_err(|error| stow_types::stow_error!("create mock signer from private key: {error}"))?;
    let (signature_b64, payload_bytes) = mock_signature(&signer, &oci_reference, &signed_digest)?;
    let envelope = RecordsSignatureEnvelope {
        signed_manifest,
        signatures: vec![RecordsSignature {
            payload: String::from_utf8(payload_bytes)
                .map_err(|error| stow_types::stow_error!("mock payload UTF-8: {error}"))?,
            signature: signature_b64,
            certificate_pem: MOCK_CERTIFICATE.to_owned(),
            rekor_bundle_json: None,
        }],
    };
    let manifest_bytes = mock_records_manifest_with_envelope(&envelope)?;
    let manifest_digest = sha256_digest(&manifest_bytes);
    write_manifest(
        &request.registry_root,
        &repo,
        &manifest_digest,
        &manifest_bytes,
    )
    .await?;
    write_manifest(&request.registry_root, &repo, &tag, &manifest_bytes).await?;
    // The `built-<rustc>-<task_id hash>` marker `push_records` also
    // points at the same manifest (stow#877): a run checking whether
    // the task's signed records already exist reads one tag, and a
    // superseding run's early exit re-tags what this marker names.
    write_manifest(
        &request.registry_root,
        &repo,
        &stow_types::records::published_tag(rustc.as_str(), &request.task_id),
        &manifest_bytes,
    )
    .await?;
    tracing::info!(
        oci_reference = %oci_reference,
        digest = %manifest_digest,
        signed_digest = %signed_digest,
        task_id = %request.task_id,
        records = records.artifacts.len(),
        "pushed mock records artifact"
    );
    Ok(())
}

/// `retag-records` — the early-exited run's publish: the `built-`
/// marker's signed inner manifest is re-signed under this run's
/// `records-` tag and written with its inline envelope (stow#877,
/// stow#1627).
async fn retag_records(request: RetagRecordsArgs) -> stow_types::error::Result<()> {
    let rustc = WireRustcVersion::parse(&request.rustc_version)
        .map_err(|error| stow_types::stow_error!("--rustc-version: {error}"))?;
    let repository = cache_repository(&rustc);
    let repo = repository.path().to_string();
    let marker_path = request.registry_root.join("manifests").join(&repo).join(
        stow_types::records::published_tag(rustc.as_str(), &request.task_id),
    );
    let marker_bytes = read(&marker_path).await.map_err(|error| {
        stow_types::stow_error!("read built- marker {}: {error}", marker_path.display())
    })?;
    let marker_json: serde_json::Value = serde_json::from_slice(&marker_bytes)?;
    let existing_envelope_json = marker_json
        .get("annotations")
        .and_then(|map| map.get(RECORDS_SIGNATURES_ANNOTATION))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            stow_types::stow_error!(
                "built- marker {} lacks {RECORDS_SIGNATURES_ANNOTATION}",
                marker_path.display()
            )
        })?;
    let existing_envelope: RecordsSignatureEnvelope = serde_json::from_str(existing_envelope_json)?;
    let signed_digest = sha256_digest(existing_envelope.signed_manifest.as_bytes());
    let oci_reference = repository.reference(&records_tag(
        rustc.as_str(),
        &request.task_id,
        BuildRun {
            run_id: request.run_id,
            run_attempt: request.run_attempt,
        },
    ));
    let key_pair = load_key_pair(&request.private_key_path).await?;
    let signer = key_pair
        .to_sigstore_signer(&SigningScheme::ECDSA_P256_SHA256_ASN1)
        .map_err(|error| stow_types::stow_error!("create mock signer from private key: {error}"))?;
    let (signature_b64, payload_bytes) = mock_signature(&signer, &oci_reference, &signed_digest)?;
    let envelope = RecordsSignatureEnvelope {
        signed_manifest: existing_envelope.signed_manifest,
        signatures: vec![RecordsSignature {
            payload: String::from_utf8(payload_bytes)
                .map_err(|error| stow_types::stow_error!("mock payload UTF-8: {error}"))?,
            signature: signature_b64,
            certificate_pem: MOCK_CERTIFICATE.to_owned(),
            rekor_bundle_json: None,
        }],
    };
    let manifest_bytes = mock_records_manifest_with_envelope(&envelope)?;
    let manifest_digest = sha256_digest(&manifest_bytes);
    write_manifest(
        &request.registry_root,
        &repo,
        &manifest_digest,
        &manifest_bytes,
    )
    .await?;
    let (_, tag) = split_reference(&oci_reference)?;
    write_manifest(&request.registry_root, &repo, &tag, &manifest_bytes).await?;
    tracing::info!(
        oci_reference = %oci_reference,
        digest = %manifest_digest,
        task_id = %request.task_id,
        "re-tagged and re-signed mock records artifact"
    );
    Ok(())
}

fn mock_records_manifest_with_envelope(
    envelope: &RecordsSignatureEnvelope,
) -> stow_types::error::Result<Vec<u8>> {
    let mut outer: serde_json::Value = serde_json::from_str(&envelope.signed_manifest)?;
    let envelope_json = serde_json::to_string(envelope)?;
    outer
        .get_mut("annotations")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| stow_types::stow_error!("signed mock records manifest lacks annotations"))?
        .insert(
            RECORDS_SIGNATURES_ANNOTATION.to_owned(),
            serde_json::Value::String(envelope_json),
        );
    Ok(serde_json::to_vec(&outer)?)
}

/// The shared tail of `publish-index` and `index-from-records`: write the
/// encoded slice's blob/manifest/signature into the on-disk registry.
async fn write_signed_index(
    registry_root: &Path,
    private_key_path: &Path,
    index: &ArtifactIndex,
    index_bytes: &[u8],
) -> stow_types::error::Result<()> {
    let content_sha256 = content_sha256(index)
        .map_err(|error| stow_types::stow_error!("digest index content: {error}"))?;
    let tag = index.header.channel().index_tag(
        index.header.target.as_str(),
        index.header.rustc_version.as_str(),
    );
    let repository = cache_repository(&index.header.rustc_version);
    let reference = repository.reference(&tag);

    let manifest_path = registry_root
        .join("manifests")
        .join(repository.as_str())
        .join(&tag);
    // The manifest this push replaces on the tag — the `previous` link
    // `stow_oci::publish_index` records the same way.
    let mut previous = None;
    if let Ok(existing) = read(&manifest_path).await {
        let published: serde_json::Value = serde_json::from_slice(&existing).map_err(|error| {
            stow_types::stow_error!(
                "parse published index manifest {}: {error}",
                manifest_path.display()
            )
        })?;
        let published_digest = published_manifest_digest(&existing)?;
        if published
            .get("annotations")
            .and_then(|annotations| annotations.get(STOW_INDEX_CONTENT_SHA256_ANNOTATION))
            .and_then(serde_json::Value::as_str)
            == Some(content_sha256.as_str())
        {
            tracing::info!(%reference, %content_sha256, "index unchanged — skipping publish");
            report_index_publish("unchanged", &published_digest);
            return Ok(());
        }
        previous = Some(published_digest);
    }
    let mut annotations = serde_json::Map::new();
    annotations.insert(
        STOW_INDEX_CONTENT_SHA256_ANNOTATION.to_owned(),
        content_sha256.into(),
    );
    if let Some(previous) = previous {
        annotations.insert(STOW_INDEX_PREVIOUS_ANNOTATION.to_owned(), previous.into());
    }

    let key_pair = load_key_pair(private_key_path).await?;
    let signer = key_pair
        .to_sigstore_signer(&SigningScheme::ECDSA_P256_SHA256_ASN1)
        .map_err(|error| stow_types::stow_error!("create mock signer from private key: {error}"))?;

    let layer_digest = sha256_digest(index_bytes);
    write_blob(registry_root, &layer_digest, index_bytes).await?;
    let config_bytes = b"{}".to_vec();
    let config_digest = sha256_digest(&config_bytes);
    write_blob(registry_root, &config_digest, &config_bytes).await?;
    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_IMAGE_MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": STOW_INDEX_CONFIG_MEDIA_TYPE,
            "digest": config_digest,
            "size": config_bytes.len(),
        },
        "layers": [{
            "mediaType": STOW_INDEX_MEDIA_TYPE,
            "digest": layer_digest,
            "size": index_bytes.len(),
        }],
        "annotations": annotations,
    }))?;
    let manifest_digest = sha256_digest(&manifest_bytes);
    write_manifest(
        registry_root,
        repository.as_str(),
        &manifest_digest,
        &manifest_bytes,
    )
    .await?;

    write_mock_signature(registry_root, &signer, &reference, &manifest_digest).await?;
    // Tagged only once signed, as `stow_oci::put_signed_manifest` pushes.
    write_manifest(registry_root, repository.as_str(), &tag, &manifest_bytes).await?;
    tracing::info!(%reference, %manifest_digest, "published mock index artifact");
    report_index_publish("published", &manifest_digest);
    Ok(())
}

/// The digest the published manifest file hashes to — derived from the
/// bytes on disk, so it is exactly what a reader re-hashes.
fn published_manifest_digest(manifest_bytes: &[u8]) -> stow_types::error::Result<String> {
    Ok(sha256_digest(manifest_bytes))
}

/// The machine-readable stdout line `stow-admin index publish` reads back.
fn report_index_publish(outcome: &str, manifest_digest: &str) {
    println!(
        "{}",
        serde_json::json!({
            "outcome": outcome,
            "manifest_digest": manifest_digest,
        })
    );
}

async fn serve_registry(request: ServeArgs) -> stow_types::error::Result<()> {
    let listener = TcpListener::bind(&request.listen).await.map_err(|error| {
        stow_types::stow_error!("bind mock registry {}: {error}", request.listen)
    })?;
    // The token challenge and the caller need the port the OS assigned.
    let listen = listener.local_addr()?.to_string();
    let app = registry_app_with_probe(
        &listen,
        request.registry_root.clone(),
        None,
        request.demand_fixtures.clone(),
    );
    writeln!(std::io::stdout().lock(), "{listen}")?;
    tracing::info!(
        %listen,
        registry_root = %request.registry_root.display(),
        "mock registry server listening"
    );
    axum::serve(listener, app)
        .await
        .map_err(|error| stow_types::stow_error!("serve mock registry: {error}"))
}

/// The mock OCI registry speaking GHCR's anonymous token exchange: asset
/// requests without a bearer get `401` + `WWW-Authenticate` challenge,
/// `GET /token` mints the bearer the challenge points at, and only
/// registry-issued unexpired tokens are served. `POST` takes the monolithic
/// blob upload and `PUT` stores manifests — the same verbs GHCR answers.
fn registry_app_with_probe(
    listen: &str,
    registry_root: PathBuf,
    probe: Option<RegistryProbe>,
    demand_fixtures: Option<PathBuf>,
) -> Router {
    Router::new()
        .route("/v2", get(v2_ping).head(v2_ping))
        .route("/v2/", get(v2_ping).head(v2_ping))
        .route(
            "/v2/{*rest}",
            get(serve_v2).head(serve_v2).post(serve_v2).put(serve_v2),
        )
        .route("/token", get(issue_token))
        .route(
            "/api/v1/bundles/{rustc_version}/{digest}",
            get(serve_edge_bundle).head(serve_edge_bundle),
        )
        .route("/analytics_engine/sql", post(analytics_engine_sql))
        .route(
            "/accounts/{account}/analytics_engine/sql",
            post(analytics_engine_sql_account),
        )
        .route("/user", get(github_user))
        .route("/.well-known/jwks", get(github_jwks))
        .route("/{owner}/{repo}/info/refs", get(github_info_refs))
        .with_state(MockRegistryState {
            registry_root,
            token_realm: format!("http://{listen}/token"),
            tokens: Arc::new(Mutex::new(TokenState::default())),
            requests: probe.as_ref().map(|probe| Arc::clone(&probe.requests)),
            refusals: probe.as_ref().map(|probe| Arc::clone(&probe.refusals)),
            toggles: probe.as_ref().map(|probe| Arc::clone(&probe.toggles)),
            demand_fixtures,
            oidc_key: crate::oidc::signing_key(),
        })
}

/// A test's handle into a running mock registry: the ordered request log
/// and the scripted refusals still owed. Production `serve` runs without
/// one — [`MockRegistryState::requests`] is `None` and nothing is
/// recorded.
#[derive(Clone)]
struct RegistryProbe {
    /// Read only by `forge_manifest`, so absent from production builds.
    #[cfg(test)]
    registry_root: PathBuf,
    requests: Arc<Mutex<Vec<RequestRecord>>>,
    refusals: Arc<Mutex<Vec<RefusalRule>>>,
    toggles: Arc<ProbeToggles>,
}

impl RegistryProbe {
    /// The registry with instrumentation attached: the app to serve, plus
    /// the probe the test reads requests through and programs `429`s into.
    #[cfg(test)]
    fn registry_app_probe(listen: &str, registry_root: PathBuf) -> (Router, Self) {
        let probe = Self {
            registry_root,
            requests: Arc::new(Mutex::new(Vec::new())),
            refusals: Arc::new(Mutex::new(Vec::new())),
            toggles: Arc::new(ProbeToggles::new()),
        };
        let root = probe.registry_root.clone();
        (
            registry_app_with_probe(listen, root, Some(probe.clone()), None),
            probe,
        )
    }

    /// One record per request the registry has seen, in arrival order.
    #[cfg(test)]
    fn request_log(&self) -> Vec<RequestRecord> {
        self.requests.lock().expect("request log poisoned").clone()
    }

    /// Answer the next `remaining` requests whose method and path match
    /// with `status` carrying the OCI error envelope `body`.
    #[cfg(test)]
    fn refuse(
        &self,
        method: Method,
        path_substr: &str,
        remaining: usize,
        status: StatusCode,
        body: serde_json::Value,
    ) {
        self.refusals
            .lock()
            .expect("refusal rules poisoned")
            .push(RefusalRule {
                method,
                path_substr: path_substr.to_owned(),
                remaining,
                status,
                body: body.to_string(),
            });
    }

    /// Refuse the next `remaining` requests whose method and path match with
    /// GHCR's rate-limit shape: `429 TOOMANYREQUESTS` carrying a
    /// `retry-after:` value inside the OCI error body.
    #[cfg(test)]
    fn rate_limit(&self, method: Method, path_substr: &str, remaining: usize) {
        self.refuse(
            method,
            path_substr,
            remaining,
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({
                "errors": [{
                    "code": "TOOMANYREQUESTS",
                    "message": "retry-after: 100ms, allowed: 2000/minute",
                }],
            }),
        );
    }

    /// Answer the next `remaining` matching requests `404` carrying the
    /// OCI `MANIFEST_UNKNOWN` envelope — a registry that has not caught up
    /// to a tag its push already returned (stow#709).
    #[cfg(test)]
    fn manifest_unknown(&self, method: Method, path_substr: &str, remaining: usize) {
        self.refuse(
            method,
            path_substr,
            remaining,
            StatusCode::NOT_FOUND,
            serde_json::json!({
                "errors": [{"code": "MANIFEST_UNKNOWN", "message": "manifest unknown"}],
            }),
        );
    }

    /// GHCR's write cap: a write arriving when `limit` writes already
    /// arrived in the trailing `window` is answered `429 TOOMANYREQUESTS`
    /// with a `retry-after:` hint, as GHCR answers its 2000-a-minute cap.
    #[cfg(test)]
    fn cap_writes(&self, limit: usize, window: Duration) {
        self.toggles.writes.lock().expect("write log poisoned").cap = Some((limit, window));
    }

    /// Every write's arrival time, in order.
    #[cfg(test)]
    fn write_arrivals(&self) -> Vec<Instant> {
        self.toggles
            .writes
            .lock()
            .expect("write log poisoned")
            .arrivals
            .clone()
    }

    /// How many writes the cap refused.
    #[cfg(test)]
    fn throttled_writes(&self) -> usize {
        self.toggles
            .writes
            .lock()
            .expect("write log poisoned")
            .throttled
    }

    /// Behave like a registry without single-`POST` upload support: every
    /// `POST /blobs/uploads` opens a session (`202` + `Location`) that only
    /// the commit `PUT` completes.
    #[cfg(test)]
    fn refuse_single_post(&self) {
        self.toggles.single_post.store(false, Ordering::Relaxed);
    }

    /// Answer `PUT /manifests` without `Docker-Content-Digest`, like a
    /// minimal registry — the client must then read the manifest back by
    /// digest and compare bytes.
    #[cfg(test)]
    fn omit_manifest_digest_header(&self) {
        self.toggles
            .manifest_digest_header
            .store(false, Ordering::Relaxed);
    }

    /// Serve `forged` bytes under `reference` while the
    /// `Docker-Content-Digest` header claims `claimed_digest` — the
    /// hostile-registry stub a digest-verifying client must reject.
    #[cfg(test)]
    fn forge_manifest(&self, reference: &str, forged: &[u8], claimed_digest: &str) {
        let (repository, name) = reference
            .split_once('@')
            .or_else(|| reference.rsplit_once(':'))
            .expect("forge target is <repo>:<tag> or <repo>@<digest>");
        let file = manifest_file_name(name);
        let path = self
            .registry_root
            .join("manifests")
            .join(repository)
            .join(&file);
        std::fs::create_dir_all(path.parent().expect("manifest parent")).expect("manifest dir");
        std::fs::write(&path, forged).expect("forged manifest");
        self.toggles
            .forged_digests
            .lock()
            .expect("forged digests poisoned")
            .insert(file, claimed_digest.to_owned());
    }
}

/// What the probe logs per request: the method and the `/v2/...` or
/// `/token` path (query excluded — the upload digest rides it).
#[derive(Clone, Debug, PartialEq, Eq)]
struct RequestRecord {
    method: Method,
    path: String,
}

/// One scripted refusal: the next `remaining` requests matching `method`
/// and containing `path_substr` get `status` with the OCI error envelope
/// `body` — drained one per request.
#[derive(Debug)]
struct RefusalRule {
    method: Method,
    path_substr: String,
    remaining: usize,
    status: StatusCode,
    body: String,
}

/// Registry behaviors a test can switch off to exercise the client's
/// spec-level fallbacks — the distribution spec's weaker forms.
#[derive(Debug)]
struct ProbeToggles {
    /// `false` makes `POST /blobs/uploads` answer `202` + a session
    /// `Location` like a registry without monolithic-upload support.
    single_post: AtomicBool,
    /// `false` makes `PUT /manifests` answer without
    /// `Docker-Content-Digest`, forcing the client to read the manifest
    /// back by digest.
    manifest_digest_header: AtomicBool,
    /// Manifest file name → the digest to claim for it while serving
    /// forged bytes — the hostile-registry stub.
    forged_digests: Mutex<HashMap<String, String>>,
    /// Session ids for opened upload sessions.
    next_upload_id: AtomicU64,
    /// GHCR's write cap, when a test sets one, and every write's arrival.
    writes: Mutex<WriteLog>,
}

/// The writes (`POST`/`PUT`/`PATCH`) the registry has seen, and the cap a
/// test set on them: at most `limit` writes in any `window`, counting
/// refused ones the way GHCR counts them.
#[derive(Debug, Default)]
struct WriteLog {
    cap: Option<(usize, Duration)>,
    arrivals: Vec<Instant>,
    throttled: usize,
}

impl ProbeToggles {
    /// Constructed only through `registry_app_probe`.
    #[cfg(test)]
    fn new() -> Self {
        Self {
            single_post: AtomicBool::new(true),
            manifest_digest_header: AtomicBool::new(true),
            forged_digests: Mutex::new(HashMap::new()),
            next_upload_id: AtomicU64::new(0),
            writes: Mutex::new(WriteLog::default()),
        }
    }

    /// Log a write arriving now; `true` when it exceeds the cap — the
    /// `limit` writes already in the trailing window.
    fn write_over_cap(&self) -> bool {
        let mut log = self.writes.lock().expect("write log poisoned");
        let now = Instant::now();
        let over = log.cap.is_some_and(|(limit, window)| {
            log.arrivals
                .iter()
                .rev()
                .take_while(|arrival| now.duration_since(**arrival) < window)
                .count()
                >= limit
        });
        log.arrivals.push(now);
        if over {
            log.throttled += 1;
        }
        over
    }
}

/// Load a plan written by `stow-build build`. Its output paths are relative
/// to the build output directory the plan file sits in, so they are resolved
/// against that directory here.
async fn load_upload_plan(path: &Path) -> stow_types::error::Result<Vec<PlannedArtifact>> {
    let bytes = read(path)
        .await
        .map_err(|error| stow_types::stow_error!("read upload plan {}: {error}", path.display()))?;
    let mut plans: Vec<PlannedArtifact> = serde_json::from_slice(&bytes).map_err(|error| {
        stow_types::stow_error!("parse upload plan {}: {error}", path.display())
    })?;
    let base = path.parent().ok_or_else(|| {
        stow_types::stow_error!("upload plan {} has no parent directory", path.display())
    })?;
    for plan in &mut plans {
        for output in &mut plan.outputs {
            output.path = base.join(&output.path);
        }
    }
    Ok(plans)
}

fn validate_upload_plan(plans: &[PlannedArtifact]) -> stow_types::error::Result<()> {
    if plans.is_empty() {
        return Err(stow_types::stow_error!("upload plan is empty"));
    }

    let mut composite_keys = BTreeSet::new();
    for plan in plans {
        if plan.outputs.is_empty() {
            return Err(stow_types::stow_error!(
                "upload plan entry {} {} has no outputs",
                plan.crate_name,
                plan.c_metadata
            ));
        }
        let composite = (
            plan.c_metadata.as_str(),
            plan.target.as_str(),
            plan.rustc_version.as_str(),
        );
        if !composite_keys.insert(composite) {
            return Err(stow_types::stow_error!(
                "upload plan contains duplicate artifact key {} {} {}",
                plan.c_metadata,
                plan.target,
                plan.rustc_version
            ));
        }
        let mut output_file_names = BTreeSet::new();
        for output in &plan.outputs {
            if !output_file_names.insert(output.bundle_file.file_name.as_str()) {
                return Err(stow_types::stow_error!(
                    "upload plan entry {} {} contains duplicate bundled output file {}",
                    plan.crate_name,
                    plan.c_metadata,
                    output.bundle_file.file_name
                ));
            }
        }
    }

    Ok(())
}

async fn load_key_pair(path: &Path) -> stow_types::error::Result<SigStoreKeyPair> {
    let bytes = read(path)
        .await
        .map_err(|error| stow_types::stow_error!("read private key {}: {error}", path.display()))?;
    SigStoreKeyPair::from_pem(&bytes).map_err(|error| {
        stow_types::stow_error!("load mock private key {}: {error}", path.display())
    })
}

async fn write_mock_registry_entry(
    registry_root: &Path,
    signer: &SigStoreSigner,
    plan: &PlannedArtifact,
) -> stow_types::error::Result<PublishedArtifact> {
    let config = ArtifactBlobConfig {
        compile_key: plan.compile_key.clone(),
        crate_name: plan.crate_name.clone(),
        crate_version: plan.crate_version.clone(),
        c_metadata: plan.c_metadata.clone(),
        extra_filename: plan.extra_filename.clone(),
        target: plan.target.clone(),
        rustc_version: plan.rustc_version.clone(),
        features_json: plan.features_json.clone(),
        dependency_c_metadata_json: plan.dependency_c_metadata_json.clone(),
        dependency_identity: plan.dependency_identity()?,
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
    };
    let config_bytes = serde_json::to_vec(&config)?;
    let config_digest = sha256_digest(&config_bytes);

    let mut named = Vec::with_capacity(plan.outputs.len());
    for output in &plan.outputs {
        let bytes = read(&output.path).await.map_err(|error| {
            stow_types::stow_error!("read artifact output {}: {error}", output.path.display())
        })?;
        named.push((output.bundle_file.file_name.clone(), bytes));
    }
    let oci_reference = plan.oci_reference.clone();
    let pack = smol::unblock(move || {
        let files = named
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
            .collect::<Vec<_>>();
        stow_shim::pack(&files).map_err(|error| error.wrap_err(format!("pack {oci_reference}")))
    })
    .await?;
    let pack_digest = sha256_digest(&pack);
    let layers = [serde_json::json!({
        "mediaType": STOW_PACK_MEDIA_TYPE,
        "digest": pack_digest,
        "size": pack.len(),
    })];

    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_IMAGE_MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": STOW_ARTIFACT_CONFIG_MEDIA_TYPE,
            "digest": config_digest,
            "size": config_bytes.len(),
        },
        "layers": layers,
    }))?;
    let manifest_digest = sha256_digest(&manifest_bytes);
    let (repo, _) = split_reference(&plan.oci_reference)?;

    let (signature_b64, payload_bytes) =
        mock_signature(signer, &plan.oci_reference, &manifest_digest)?;

    // The same bundle tar the trusted publish stage pushes as
    // `<tag>.bundle` — the only place a node is published: the edge
    // streams this blob by digest.
    let signature_material = BundleSignatureMaterial {
        payload_path: sigstore_payload_path(0),
        payload_bytes,
        signature: signature_b64,
        certificate_pem: MOCK_CERTIFICATE.to_owned(),
        rekor_bundle_json: None,
    };
    let bundle_bytes = assemble_bundle(&BundleParts {
        oci_reference: &plan.oci_reference,
        oci_digest: &manifest_digest,
        manifest_bytes: &manifest_bytes,
        config_bytes: &config_bytes,
        config: &config,
        signatures: std::slice::from_ref(&signature_material),
        pack: &pack,
    })
    .map_err(|error| {
        stow_types::stow_error!("assemble bundle for {}: {error}", plan.oci_reference)
    })?;
    validate_bundle_schema(&bundle_bytes).map_err(|error| {
        stow_types::stow_error!(
            "bundle for {} failed schema validation: {error}",
            plan.oci_reference
        )
    })?;
    let bundle_digest = sha256_digest(&bundle_bytes);
    let bundle_size = u64::try_from(bundle_bytes.len())?;
    let bundle_config_digest = sha256_digest(stow_oci::EMPTY_BUNDLE_CONFIG);
    tokio::try_join!(
        write_blob(registry_root, &bundle_digest, &bundle_bytes),
        write_blob(
            registry_root,
            &bundle_config_digest,
            stow_oci::EMPTY_BUNDLE_CONFIG
        ),
    )?;
    let bundle_manifest_bytes = stow_oci::bundle_manifest(&bundle_digest, bundle_size)?;
    let outer_digest = sha256_digest(&bundle_manifest_bytes);
    write_manifest(registry_root, &repo, &outer_digest, &bundle_manifest_bytes).await?;
    let bundle_reference =
        bundle_oci_reference(&plan.oci_reference, &bundle_digest).ok_or_else(|| {
            stow_types::stow_error!("no bundle reference fits for {}", plan.oci_reference)
        })?;
    let (_, bundle_tag) = split_reference(&bundle_reference)?;
    write_manifest(registry_root, &repo, &bundle_tag, &bundle_manifest_bytes).await?;

    Ok(PublishedArtifact {
        oci_digest: manifest_digest,
        bundle_digest,
        bundle_size,
    })
}

/// Append `payload_bytes` + `signature_b64` to the `sha256-<digest>.sig`
/// manifest — cosign's layout of one layer per signature. Several tags
/// whose manifests share a digest sign into the same `.sig`, so the
/// manifest accumulates one payload per tag; a layer whose payload is
/// already there byte-for-byte (the same tag re-published, since mock
/// signing is deterministic in content but not bytes) is skipped.
async fn append_mock_signature(
    registry_root: &Path,
    repository: &str,
    manifest_digest: &str,
    payload_bytes: &[u8],
    signature_b64: &str,
) -> stow_types::error::Result<()> {
    let signature_manifest_ref = sigstore_signature_tag(manifest_digest);
    let signature_path = registry_root
        .join("manifests")
        .join(repository)
        .join(&signature_manifest_ref);
    let mut manifest: serde_json::Value = match read(&signature_path).await {
        Ok(existing) => serde_json::from_slice(&existing).map_err(|error| {
            stow_types::stow_error!(
                "parse signature manifest {}: {error}",
                signature_path.display()
            )
        })?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let config_bytes = b"{}".to_vec();
            let config_digest = sha256_digest(&config_bytes);
            write_blob(registry_root, &config_digest, &config_bytes).await?;
            serde_json::json!({
                "schemaVersion": 2,
                "mediaType": OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                "config": {
                    "mediaType": OCI_CONFIG_MEDIA_TYPE,
                    "digest": config_digest,
                    "size": config_bytes.len(),
                },
                "layers": [],
            })
        }
        Err(error) => {
            return Err(stow_types::stow_error!(
                "read signature manifest {}: {error}",
                signature_path.display()
            ));
        }
    };
    let layers = manifest
        .get_mut("layers")
        .and_then(|layers| layers.as_array_mut())
        .ok_or_else(|| {
            stow_types::stow_error!(
                "signature manifest {} has no layers array",
                signature_path.display()
            )
        })?;
    for layer in layers.iter() {
        let Some(digest) = layer.get("digest").and_then(|digest| digest.as_str()) else {
            continue;
        };
        let blob_path = registry_root.join("blobs").join(digest.replace(':', "_"));
        if let Ok(existing) = read(&blob_path).await
            && existing == payload_bytes
        {
            return Ok(());
        }
    }
    let payload_digest = sha256_digest(payload_bytes);
    write_blob(registry_root, &payload_digest, payload_bytes).await?;
    layers.push(serde_json::json!({
        "mediaType": SIGSTORE_OCI_MEDIA_TYPE,
        "digest": payload_digest,
        "size": payload_bytes.len(),
        "annotations": {
            SIGSTORE_SIGNATURE_ANNOTATION: signature_b64,
            SIGSTORE_CERT_ANNOTATION: MOCK_CERTIFICATE,
        }
    }));
    write_manifest(
        registry_root,
        repository,
        &signature_manifest_ref,
        &serde_json::to_vec(&manifest)?,
    )
    .await
}

/// A mock signature of `manifest_digest` under `oci_reference`, published
/// nowhere: the base64 signature and the simple-signing payload bytes — what
/// a node's bundle embeds.
fn mock_signature(
    signer: &SigStoreSigner,
    oci_reference: &str,
    manifest_digest: &str,
) -> stow_types::error::Result<(String, Vec<u8>)> {
    let payload = SimpleSigning::new(&oci_reference.parse()?, manifest_digest);
    let payload_bytes = serde_json::to_vec(&payload)?;
    let signature = signer.sign(&payload_bytes).map_err(|error| {
        stow_types::stow_error!("sign mock payload for {oci_reference}: {error}")
    })?;
    Ok((
        base64::engine::general_purpose::STANDARD.encode(signature),
        payload_bytes,
    ))
}

/// The signature pair the records and index readers read back through
/// `pull_signature_materials`: the simple-signing payload as a blob and
/// the `sha256-<digest>.sig` manifest whose layers carry each tag's
/// signature and certificate annotations — appended, so a digest shared
/// by several tags accumulates them all. Returns the base64 signature
/// and the payload bytes.
async fn write_mock_signature(
    registry_root: &Path,
    signer: &SigStoreSigner,
    oci_reference: &str,
    manifest_digest: &str,
) -> stow_types::error::Result<(String, Vec<u8>)> {
    let (signature_b64, payload_bytes) = mock_signature(signer, oci_reference, manifest_digest)?;
    let (repo, _) = split_reference(oci_reference)?;
    append_mock_signature(
        registry_root,
        &repo,
        manifest_digest,
        &payload_bytes,
        &signature_b64,
    )
    .await?;
    Ok((signature_b64, payload_bytes))
}

async fn write_records_outputs(
    request: &PopulateArgs,
    records: &[ArtifactRecord],
) -> stow_types::error::Result<()> {
    if let Some(path) = request.records_output_path.as_ref() {
        if let Some(parent) = path.parent() {
            create_dir_all(parent).await?;
        }
        write(
            path,
            serde_json::to_vec_pretty(&stow_types::records::BuildRecords {
                local_build: None,
                artifacts: records.to_vec(),
                local_programs: Vec::new(),
                rustc_full_version: None,
                provisional: false,
            })?,
        )
        .await
        .map_err(|error| {
            stow_types::stow_error!("write artifact records {}: {error}", path.display())
        })?;
    }
    Ok(())
}

async fn write_blob(root: &Path, digest: &str, bytes: &[u8]) -> stow_types::error::Result<()> {
    let path = root.join("blobs").join(digest.replace(':', "_"));
    if let Some(parent) = path.parent() {
        create_dir_all(parent).await?;
    }
    write(&path, bytes)
        .await
        .map_err(|error| stow_types::stow_error!("write blob {}: {error}", path.display()))
}

async fn write_manifest(
    root: &Path,
    repo: &str,
    reference: &str,
    bytes: &[u8],
) -> stow_types::error::Result<()> {
    let file_name = if reference.starts_with("sha256:") {
        reference.replace(':', "_")
    } else {
        reference.to_owned()
    };
    let path = root.join("manifests").join(repo).join(file_name);
    if let Some(parent) = path.parent() {
        create_dir_all(parent).await?;
    }
    write(&path, bytes)
        .await
        .map_err(|error| stow_types::stow_error!("write manifest {}: {error}", path.display()))
}

/// The folded companion to `write_signed_index`: the slice's folded-tag
/// list under `folded.<target>.<rustc>`, signed the same way. The bytes
/// are deterministic (sorted tags, `{}` config), so an equal manifest
/// digest skips the rewrite — no annotation needed.
async fn write_signed_folded(
    registry_root: &Path,
    private_key_path: &Path,
    target: &str,
    rustc_version: &str,
    folded_path: &Path,
    channel: IndexChannel,
) -> stow_types::error::Result<()> {
    let folded_bytes = read(folded_path).await.map_err(|error| {
        stow_types::stow_error!("read folded file {}: {error}", folded_path.display())
    })?;
    let tag = channel.folded_tag(target, rustc_version);
    let rustc = WireRustcVersion::parse(rustc_version)
        .map_err(|error| stow_types::stow_error!("folded rustc_version: {error}"))?;
    let repository = cache_repository(&rustc);
    let reference = repository.reference(&tag);

    let layer_digest = sha256_digest(&folded_bytes);
    let config_bytes = b"{}".to_vec();
    let config_digest = sha256_digest(&config_bytes);
    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_IMAGE_MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": STOW_FOLDED_CONFIG_MEDIA_TYPE,
            "digest": config_digest,
            "size": config_bytes.len(),
        },
        "layers": [{
            "mediaType": STOW_FOLDED_MEDIA_TYPE,
            "digest": layer_digest,
            "size": folded_bytes.len(),
        }],
    }))?;
    let manifest_digest = sha256_digest(&manifest_bytes);
    let manifest_path = registry_root
        .join("manifests")
        .join(repository.as_str())
        .join(&tag);
    if let Ok(existing) = read(&manifest_path).await
        && published_manifest_digest(&existing)? == manifest_digest
    {
        tracing::info!(%reference, %manifest_digest, "folded set unchanged — skipping publish");
        return Ok(());
    }

    let key_pair = load_key_pair(private_key_path).await?;
    let signer = key_pair
        .to_sigstore_signer(&SigningScheme::ECDSA_P256_SHA256_ASN1)
        .map_err(|error| stow_types::stow_error!("create mock signer from private key: {error}"))?;

    write_blob(registry_root, &layer_digest, &folded_bytes).await?;
    write_blob(registry_root, &config_digest, &config_bytes).await?;
    write_manifest(
        registry_root,
        repository.as_str(),
        &manifest_digest,
        &manifest_bytes,
    )
    .await?;

    let payload = SimpleSigning::new(&reference.parse()?, &manifest_digest);
    let payload_bytes = serde_json::to_vec(&payload)?;
    let signature = signer.sign(&payload_bytes).map_err(|error| {
        stow_types::stow_error!("sign mock folded payload for {reference}: {error}")
    })?;
    let signature_b64 = base64::engine::general_purpose::STANDARD.encode(signature);
    append_mock_signature(
        registry_root,
        repository.as_str(),
        &manifest_digest,
        &payload_bytes,
        &signature_b64,
    )
    .await?;
    // Tagged only once signed, as `stow_oci::put_signed_manifest` pushes.
    write_manifest(registry_root, repository.as_str(), &tag, &manifest_bytes).await?;
    tracing::info!(%reference, %manifest_digest, "published mock folded artifact");
    Ok(())
}

fn split_reference(reference: &str) -> stow_types::error::Result<(String, String)> {
    let tag = stow_types::registry::oci_reference_tag(reference)
        .ok_or_else(|| stow_types::stow_error!("unexpected OCI reference shape: {reference}"))?;
    let repo = stow_types::registry::repository_path(reference).ok_or_else(|| {
        stow_types::stow_error!("missing OCI repository in reference {reference}")
    })?;
    Ok((repo.to_string(), tag.to_owned()))
}

fn install_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        // stderr, never stdout: keep diagnostics off the data stream.
        .with_writer(std::io::stderr)
        .try_init();
}

#[derive(Debug, Parser)]
#[command(name = "stow-mock-registry")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Populate(PopulateArgs),
    /// Write a signed index artifact into the registry root — phase 1 of
    /// `stow-admin index publish` under `mock-key` mode.
    PublishIndex(PublishIndexArgs),
    /// Write a signed folded-tag companion artifact into the registry root
    /// — phase 2 of `stow-admin index publish` under `mock-key` mode.
    PublishFolded(PublishFoldedArgs),
    /// Build + sign + publish the index slice for `(target, rustc_version)`
    /// straight from a `populate --records-out` file — the bench pipeline
    /// has no edge to `stow-admin index export` from.
    IndexFromRecords(IndexFromRecordsArgs),
    /// Write one build's records artifact — the records blob, the
    /// `dev.stow.records.task-id`-annotated manifest under
    /// `records-<rustc>-<task_id hash>-<run_id>-<run_attempt>`, and its
    /// mock signature — the write the production publish stage performs
    /// on GHCR once a build's records live there (stow#455).
    PushRecords(PushRecordsArgs),
    /// Re-tag the `built-` marker's manifest under another run's
    /// `records-<rustc>-<task_id hash>-<run_id>-<run_attempt>` tag AND
    /// sign it — production's early-exited run re-signs via
    /// `put_signed_manifest`, since every reader binds the signature
    /// to the tag it pulled (stow#877).
    RetagRecords(RetagRecordsArgs),
    /// Store one deterministic blob of `--size` bytes and print its
    /// digest — a bundle-sized body the edge's byte path can stream,
    /// for the traffic-cost CPU measurement (`scripts/traffic-cost.sh`).
    PutBlob(PutBlobArgs),
    /// Print a GitHub Actions OIDC token for one workflow run, signed by
    /// the issuer key `serve` publishes at `/.well-known/jwks` — the
    /// credential the mock edge's mutating routes require (stow#955).
    OidcToken(oidc::OidcTokenArgs),
    Serve(ServeArgs),
}

#[derive(Debug, Clone, Args)]
struct PutBlobArgs {
    /// Blob length in bytes.
    #[arg(long)]
    size: usize,
    #[arg(long = "registry-root")]
    registry_root: PathBuf,
}

#[derive(Debug, Clone, Args)]
struct PushRecordsArgs {
    /// `populate --records-out` JSON file — the task's `BuildRecords`.
    #[arg(long)]
    records: PathBuf,
    /// The task the records belong to — the tag and annotation carry it.
    #[arg(long = "task-id")]
    task_id: String,
    /// The rustc the task ran under — the tag's `records-<rustc>-` half.
    #[arg(long = "rustc-version")]
    rustc_version: String,
    /// The run the build published under — the tag's `run_id` leg.
    #[arg(long = "run-id")]
    run_id: u64,
    /// The run's attempt — the tag's last leg.
    #[arg(long = "run-attempt")]
    run_attempt: u32,
    #[arg(long = "registry-root")]
    registry_root: PathBuf,
    #[arg(long = "private-key")]
    private_key_path: PathBuf,
}

#[derive(Debug, Clone, Args)]
struct RetagRecordsArgs {
    /// The task whose `built-` marker points at the manifest.
    #[arg(long = "task-id")]
    task_id: String,
    /// The rustc the task ran under.
    #[arg(long = "rustc-version")]
    rustc_version: String,
    /// The run the re-tag publishes under.
    #[arg(long = "run-id")]
    run_id: u64,
    /// The run's attempt.
    #[arg(long = "run-attempt")]
    run_attempt: u32,
    #[arg(long = "registry-root")]
    registry_root: PathBuf,
    #[arg(long = "private-key")]
    private_key_path: PathBuf,
}

#[derive(Debug, Clone, Args)]
struct PublishIndexArgs {
    /// The encoded (`zstd` JSON) index file `stow-admin index export` wrote.
    #[arg(long)]
    file: PathBuf,
    #[arg(long)]
    registry_root: PathBuf,
    #[arg(long = "private-key")]
    private_key_path: PathBuf,
}

#[derive(Debug, Clone, Args)]
struct PublishFoldedArgs {
    /// Compilation target triple of the slice (`folded.<target>.<rustc>`).
    #[arg(long)]
    target: String,
    /// Rustc version of the slice (`folded.<target>.<rustc>`).
    #[arg(long = "rustc-version")]
    rustc_version: String,
    /// The slice's folded-tag list JSON written under `folded.<target>.<rustc>`.
    #[arg(long)]
    file: PathBuf,
    /// Write under `provisional-folded.<target>.<rustc>` instead of `folded.<target>.<rustc>`.
    #[arg(long)]
    provisional: bool,
    #[arg(long)]
    registry_root: PathBuf,
    #[arg(long = "private-key")]
    private_key_path: PathBuf,
}

#[derive(Debug, Clone, Args)]
struct PopulateArgs {
    #[arg(long = "upload-plan")]
    upload_plan_path: PathBuf,
    #[arg(long = "registry-root")]
    registry_root: PathBuf,
    #[arg(long = "private-key")]
    private_key_path: PathBuf,
    #[arg(long = "records-out")]
    records_output_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
struct IndexFromRecordsArgs {
    /// `populate --records-out` JSON file.
    #[arg(long)]
    records: PathBuf,
    #[arg(long)]
    registry_root: PathBuf,
    #[arg(long = "private-key")]
    private_key_path: PathBuf,
}

#[derive(Debug, Clone, Args)]
struct ServeArgs {
    #[arg(long)]
    registry_root: PathBuf,
    #[arg(long, default_value = "127.0.0.1:28123")]
    listen: String,
    /// Optional directory of per-hour demand-feed provider documents
    /// (`YYYY-MM-DDTHH.json`, served verbatim — a harness may write a
    /// truncated or corrupt file). Absent keeps the built-in scripted
    /// documents. Every served (or refused) demand query appends one
    /// JSON line to `registry_root/demand-queries.log` so a harness
    /// proves a query ran — or did not.
    #[arg(long)]
    demand_fixtures: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct MockRegistryState {
    registry_root: PathBuf,
    /// Realm the `WWW-Authenticate` challenge points at — this server's
    /// own `/token` endpoint.
    token_realm: String,
    tokens: Arc<Mutex<TokenState>>,
    /// The probe's request log — `Some` only when a test attached one.
    requests: Option<Arc<Mutex<Vec<RequestRecord>>>>,
    /// The probe's scripted refusals — `Some` only when a test attached
    /// one.
    refusals: Option<Arc<Mutex<Vec<RefusalRule>>>>,
    /// The probe's behavior toggles — `None` means the well-behaved
    /// registry: single `POST` uploads, digest headers, honest serving.
    toggles: Option<Arc<ProbeToggles>>,
    /// The optional per-hour demand-feed fixture directory — `None`
    /// keeps the built-in scripted `analytics_engine/sql` documents.
    demand_fixtures: Option<PathBuf>,
    /// The mock's GitHub Actions OIDC issuer, whose public key
    /// `/.well-known/jwks` serves (stow#955).
    oidc_key: rsa::RsaPrivateKey,
}

/// Issued bearer tokens and their expirations; `Instant` is enough
/// because the map dies with the process anyway.
#[derive(Debug, Default)]
struct TokenState {
    issued: HashMap<String, IssuedToken>,
    /// Monotonic salt so back-to-back mints never collide.
    next: u64,
}

/// `GET /v2/` — GHCR answers the version ping with `401` plus the Bearer
/// challenge, which is how the registry client discovers the token realm;
/// a bare `200` leaves clients with no way to authenticate.
async fn v2_ping(State(state): State<MockRegistryState>) -> Response<Body> {
    state.record(&Method::GET, "/v2/");
    unauthorized(&state.token_realm, None)
}

/// Whether `repository`'s package exists — the `manifests/<repo>` dir the
/// first manifest push creates, mirroring GHCR creating a package on its
/// first `build-crate.yml` publish. Blobs alone do not make one.
fn package_exists(registry_root: &Path, repository: &str) -> bool {
    registry_root.join("manifests").join(repository).is_dir()
}

/// GHCR's answer to an anonymous pull against a package that does not
/// exist — or is not public; it refuses to say which: `403` carrying
/// the OCI `DENIED` code, on the token exchange and the asset request
/// alike.
fn package_denied() -> Response<Body> {
    let mut response = Response::new(Body::from(
        serde_json::json!({
            "errors": [{
                "code": "DENIED",
                "message": "requested access to the resource is denied",
            }],
        })
        .to_string(),
    ));
    *response.status_mut() = StatusCode::FORBIDDEN;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

/// A minted bearer: its expiry, and whether its exchange was anonymous —
/// GHCR answers an anonymous read against a package that does not exist
/// `403 DENIED`, while a credentialed one (a publish's) reads it as absent.
#[derive(Debug)]
struct IssuedToken {
    expires_at: Instant,
    anonymous: bool,
}

/// What a request's bearer is: missing, unknown or expired, or a live
/// token minted anonymously or with credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bearer {
    Unauthorized,
    Anonymous,
    Credentialed,
}

/// `GET /token?service=…&scope=…` — mints an anonymous bearer exactly the
/// way GHCR does for public packages. The mock grants every requested
/// scope whose package exists; the token is recorded with its expiry and
/// later `/v2/` requests are served only when they present it. Like GHCR,
/// an anonymous (no `Authorization`) exchange for a package that does not
/// exist is refused `403 DENIED`, while a credentialed exchange mints —
/// pushing creates the package.
async fn issue_token(
    State(state): State<MockRegistryState>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Response<Body> {
    state.record(&Method::GET, "/token");
    // A `repository:<path>:<actions>` scope names the package; an
    // anonymous exchange for a package that does not exist is GHCR's
    // `403 DENIED`. Credentialed exchanges (any `Authorization` header)
    // mint — a publish creates the package.
    if !headers.contains_key(header::AUTHORIZATION)
        && let Some(repository) = params
            .get("scope")
            .and_then(|scope| scope.strip_prefix("repository:"))
            .and_then(|rest| rest.rsplit_once(':'))
            .map(|(repository, _actions)| repository)
        && !package_exists(&state.registry_root, repository)
    {
        return package_denied();
    }
    let mut tokens = state
        .tokens
        .lock()
        .expect("mock registry token map poisoned");
    let serial = tokens.next;
    tokens.next += 1;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let token = format!(
        "mock.{}",
        hex::encode(sha2::Sha256::digest(format!("{serial}:{nanos}").as_bytes()))
    );
    tokens.issued.insert(
        token.clone(),
        IssuedToken {
            expires_at: Instant::now() + Duration::from_secs(TOKEN_TTL_SECS),
            anonymous: !headers.contains_key(header::AUTHORIZATION),
        },
    );
    tracing::info!(
        service = params.get("service"),
        scope = params.get("scope"),
        "minted mock registry token"
    );
    Json(serde_json::json!({
        "token": token,
        "expires_in": TOKEN_TTL_SECS,
    }))
    .into_response()
}

async fn serve_v2(
    State(state): State<MockRegistryState>,
    method: Method,
    headers: HeaderMap,
    AxumPath(rest): AxumPath<String>,
    Query(query): Query<BTreeMap<String, String>>,
    body: Body,
) -> Result<Response<Body>, StatusCode> {
    let path = format!("/v2/{rest}");
    state.record(&method, &path);
    if let Some(refusal) = state.write_throttle(&method) {
        return Ok(refusal);
    }
    if let Some(refusal) = state.scripted_refusal(&method, &path) {
        return Ok(refusal);
    }
    let asset = parse_registry_asset(&rest).map_err(|error| {
        tracing::warn!(path = %rest, %error, "invalid mock registry path");
        StatusCode::BAD_REQUEST
    })?;
    let bearer = state.bearer(&headers);
    if matches!(bearer, Bearer::Unauthorized) {
        return Ok(unauthorized(&state.token_realm, Some(asset.repository())));
    }
    // GHCR answers an anonymous read against a package that does not
    // exist with `403 DENIED`, not `404` — an anonymous bearer for it can
    // only be a stale one minted before the package went. A credentialed
    // read (a publish's blob HEAD before its first push) sees the plain
    // absence, and writes create the package.
    if matches!(bearer, Bearer::Anonymous)
        && matches!(method, Method::GET | Method::HEAD)
        && matches!(
            asset,
            RegistryAsset::Manifest { .. }
                | RegistryAsset::Blob { .. }
                | RegistryAsset::TagsList { .. }
        )
        && !package_exists(&state.registry_root, asset.repository())
    {
        return Ok(package_denied());
    }
    match (method.clone(), asset) {
        (
            Method::GET | Method::HEAD,
            asset @ (RegistryAsset::Manifest { .. } | RegistryAsset::Blob { .. }),
        ) => serve_asset(&state, asset, method).await,
        (Method::POST, RegistryAsset::BlobUpload { repository }) => {
            store_blob_upload(&state, &repository, &query, body).await
        }
        (Method::PUT, RegistryAsset::BlobUploadSession { repository }) => {
            commit_blob_upload(&state, &repository, &query, body).await
        }
        (
            Method::PUT,
            RegistryAsset::Manifest {
                repository,
                reference,
            },
        ) => store_manifest(&state, &repository, &reference, body).await,
        (Method::GET, RegistryAsset::TagsList { repository }) => {
            list_tags(&state, &repository, &query).await
        }
        _ => Err(StatusCode::METHOD_NOT_ALLOWED),
    }
}

/// `GET /v2/{repo}/tags/list` — every manifest file that is a tag (digest
/// files land as `sha256_*`, so they cannot leak in), honoring the spec's
/// `n`/`last` window: a page under the limit is the whole list, one at
/// the limit answers `Link: rel="next"` so the caller continues.
/// GHCR's listing is not ordered by name and rejects a `last` that is not
/// a tag (`{"tags": null}`), so tags come in ascending SHA-256 of the name
/// and `last` continues after that tag in this order only when it exists.
async fn list_tags(
    state: &MockRegistryState,
    repository: &str,
    query: &BTreeMap<String, String>,
) -> Result<Response<Body>, StatusCode> {
    let dir = state.registry_root.join("manifests").join(repository);
    let mut names: Vec<String> = Vec::new();
    let mut entries = std::fs::read_dir(&dir).map_err(|error| {
        tracing::warn!(path = %dir.display(), %error, "mock registry manifests dir missing");
        StatusCode::NOT_FOUND
    })?;
    while let Some(entry) = entries.next().transpose().map_err(|error| {
        tracing::warn!(%error, "mock registry manifests dir read failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })? {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("sha256_") {
            names.push(name);
        }
    }
    names.sort_by_cached_key(|name| sha2::Sha256::digest(name.as_bytes()));
    let limit: usize = query
        .get("n")
        .and_then(|value| value.parse().ok())
        .unwrap_or(usize::MAX);
    let start = match query.get("last") {
        None => Some(0),
        Some(last) => names
            .iter()
            .position(|name| name == last)
            .map(|position| position + 1),
    };
    let Some(start) = start else {
        let mut response = Response::new(Body::from(
            serde_json::to_vec(&serde_json::json!({ "name": repository, "tags": null }))
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        ));
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        return Ok(response);
    };
    let window: Vec<String> = names.into_iter().skip(start).take(limit).collect();
    let has_more = window.len() == limit;
    let body = serde_json::json!({
        "name": repository,
        "tags": window,
    });
    let mut response = Response::new(Body::from(
        serde_json::to_vec(&body).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    ));
    *response.status_mut() = StatusCode::OK;
    if has_more && let Some(last) = body["tags"].as_array().and_then(|tags| tags.last()) {
        response.headers_mut().insert(
            header::LINK,
            HeaderValue::from_str(&format!(
                "</v2/{repository}/tags/list?n={}&last={}>; rel=\"next\"",
                limit,
                last.as_str().unwrap_or_default(),
            ))
            .expect("link header value"),
        );
    }
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(response)
}

/// `GET|HEAD` of a stored manifest or blob — the file-serving side of
/// [`serve_v2`].
async fn serve_asset(
    state: &MockRegistryState,
    asset: RegistryAsset,
    method: Method,
) -> Result<Response<Body>, StatusCode> {
    let path = match &asset {
        RegistryAsset::Manifest {
            repository,
            reference,
        } => state
            .registry_root
            .join("manifests")
            .join(repository)
            .join(manifest_file_name(reference)),
        RegistryAsset::Blob { digest, .. } => state
            .registry_root
            .join("blobs")
            .join(digest.replace(':', "_")),
        RegistryAsset::BlobUpload { .. }
        | RegistryAsset::BlobUploadSession { .. }
        | RegistryAsset::TagsList { .. } => {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
    };
    let bytes = read(&path).await.map_err(|error| {
        tracing::warn!(path = %path.display(), %error, "mock registry asset missing");
        StatusCode::NOT_FOUND
    })?;
    let mut response = if method == Method::HEAD {
        Response::new(Body::empty())
    } else {
        Response::new(Body::from(bytes.clone()))
    };
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&bytes.len().to_string()).expect("content-length header"),
    );
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    // Manifests carry the content digest like GHCR does, so a HEAD
    // freshness probe (`fetch_manifest_digest`) never falls back to a
    // full GET — unless the probe forged a claim, which is the point of
    // the forgery tests.
    if let RegistryAsset::Manifest { reference, .. } = &asset {
        let claimed = state.forged_digest(&manifest_file_name(reference));
        let digest = claimed.unwrap_or_else(|| sha256_digest(&bytes));
        response.headers_mut().insert(
            HeaderName::from_static("docker-content-digest"),
            HeaderValue::from_str(&digest).expect("digest header value"),
        );
    }
    Ok(response)
}

/// `POST /v2/{repo}/blobs/uploads/?digest=<sha256:…>` — the monolithic
/// upload the distribution spec defines: the whole blob in the request
/// body, `201` when the bytes hash to the promised digest. When the probe
/// disables single `POST`s the same request opens an upload session —
/// `202` plus the session's `Location` — which only the commit `PUT`
/// completes, exactly like a registry that never learned the one-shot
/// form.
async fn store_blob_upload(
    state: &MockRegistryState,
    repository: &str,
    query: &BTreeMap<String, String>,
    body: Body,
) -> Result<Response<Body>, StatusCode> {
    if let Some(toggles) = &state.toggles
        && !toggles.single_post.load(Ordering::Relaxed)
    {
        let session = toggles.next_upload_id.fetch_add(1, Ordering::Relaxed) + 1;
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::ACCEPTED;
        response.headers_mut().insert(
            header::LOCATION,
            HeaderValue::from_str(&format!("/v2/{repository}/blobs/uploads/{session}"))
                .expect("location header value"),
        );
        return Ok(response);
    }
    let Some(digest) = query.get("digest") else {
        tracing::warn!("blob upload POST carried no digest query");
        return Err(StatusCode::BAD_REQUEST);
    };
    finish_blob_upload(state, repository, digest, body).await
}

/// `PUT /v2/{repo}/blobs/uploads/{session}?digest=<sha256:…>` — the commit
/// that completes an upload session the `202` opened: the body is the blob
/// and the digest query is the promise, identical to the single `POST`.
async fn commit_blob_upload(
    state: &MockRegistryState,
    repository: &str,
    query: &BTreeMap<String, String>,
    body: Body,
) -> Result<Response<Body>, StatusCode> {
    let Some(digest) = query.get("digest") else {
        tracing::warn!("blob upload commit carried no digest query");
        return Err(StatusCode::BAD_REQUEST);
    };
    finish_blob_upload(state, repository, digest, body).await
}

/// Store the uploaded bytes as `digest`'s blob, answering `201` + the
/// blob's `Location` + `Docker-Content-Digest` — the shared tail of the
/// single `POST` and the session commit `PUT`.
async fn finish_blob_upload(
    state: &MockRegistryState,
    repository: &str,
    digest: &str,
    body: Body,
) -> Result<Response<Body>, StatusCode> {
    let bytes = to_bytes(body, usize::MAX)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if sha256_digest(&bytes) != *digest {
        tracing::warn!(%digest, "blob upload body hashes differently than promised");
        return Err(StatusCode::BAD_REQUEST);
    }
    write_blob(&state.registry_root, digest, &bytes)
        .await
        .map_err(|error| {
            tracing::warn!(%digest, %error, "blob upload store failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::CREATED;
    response.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(&format!("/v2/{repository}/blobs/{digest}"))
            .expect("location header value"),
    );
    response.headers_mut().insert(
        HeaderName::from_static("docker-content-digest"),
        HeaderValue::from_str(digest).expect("digest header value"),
    );
    Ok(response)
}

/// `PUT /v2/{repo}/manifests/{reference}` — stores the bytes under the tag
/// (or digest) named and, like a real registry, under their own content
/// digest so digest-addressed pulls resolve.
async fn store_manifest(
    state: &MockRegistryState,
    repository: &str,
    reference: &str,
    body: Body,
) -> Result<Response<Body>, StatusCode> {
    let bytes = to_bytes(body, usize::MAX)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let manifest: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
        tracing::warn!(%reference, %error, "manifest PUT body is not JSON");
        StatusCode::BAD_REQUEST
    })?;
    if manifest
        .get("schemaVersion")
        .and_then(serde_json::Value::as_u64)
        != Some(2)
    {
        tracing::warn!(%reference, "manifest PUT lacks schemaVersion 2");
        return Err(StatusCode::BAD_REQUEST);
    }
    let digest = sha256_digest(&bytes);
    let store = |reference: &str, bytes: &[u8]| {
        let root = state.registry_root.clone();
        let repository = repository.to_owned();
        let reference = reference.to_owned();
        let bytes = bytes.to_vec();
        async move {
            write_manifest(&root, &repository, &reference, &bytes)
                .await
                .map_err(|error| {
                    tracing::warn!(%reference, %error, "manifest PUT store failed");
                    StatusCode::INTERNAL_SERVER_ERROR
                })
        }
    };
    store(reference, &bytes).await?;
    if !reference.starts_with("sha256:") {
        store(&digest, &bytes).await?;
    }
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::CREATED;
    response.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(&format!("/v2/{repository}/manifests/{digest}"))
            .expect("location header value"),
    );
    // A minimal registry answers the PUT without reporting the stored
    // digest — the probe reproduces that so the client's read-back is
    // exercised.
    if state
        .toggles
        .as_ref()
        .is_none_or(|toggles| toggles.manifest_digest_header.load(Ordering::Relaxed))
    {
        response.headers_mut().insert(
            HeaderName::from_static("docker-content-digest"),
            HeaderValue::from_str(&digest).expect("digest header value"),
        );
    }
    Ok(response)
}

/// The Analytics Engine SQL API the mock deploy's `STOW_STATS_SQL_URL`
/// points at. `POST /analytics_engine/sql` takes a `stats_*.sql` body
/// and answers one union row covering every column alias the edge's
/// stats queries decode — serde drops the fields a given query does
/// not name, so one row serves all six. The row keeps Analytics
/// Engine's real `FORMAT JSON` shape (quoted `UInt64`s) so the public
/// stats route exercises its genuine SQL-API path end to end.
/// The hour a feed demand query asks for: the `toDateTime('…')`
/// argument the checked-in `edge/templates/demand_feed.sql` renders on
/// both window bounds — `timestamp >= toDateTime('…')` and
/// `timestamp < toDateTime('…') + INTERVAL '1' HOUR`. `Ok(None)` means
/// the query isn't the demand query (e.g. the stats miss count, which
/// shares `stow_cache_misses` but carries no bound); `Err` means a
/// malformed or ambiguous bound the harness should hear about.
fn demand_query_hour(body: &str) -> Result<Option<String>, String> {
    const MARKER: &str = "toDateTime('";
    if !body.contains(MARKER) {
        return Ok(None);
    }
    // The feed query's contract is exactly a lower+upper bound pair on
    // ONE canonical hour: collect every `toDateTime('…')` argument
    // (closed by `')`) and refuse any other shape — a single bound, a
    // third bound, two different bounds, or an unterminated call are
    // all provider malformations, never guesses.
    let mut args: Vec<&str> = Vec::new();
    let mut rest = body;
    while let Some(open) = rest.find(MARKER) {
        rest = &rest[open + MARKER.len()..];
        let Some((arg, after)) = rest.split_once("')") else {
            return Err("demand query's toDateTime bound is unterminated".to_owned());
        };
        args.push(arg);
        rest = after;
    }
    if args.len() != 2 || args[0] != args[1] {
        return Err(format!(
            "demand query carries {} toDateTime bounds ({args:?}), \
             expected the lower+upper pair on one canonical hour",
            args.len(),
        ));
    }
    let arg = args[0];
    let literal = arg.strip_suffix(":00:00").ok_or_else(|| {
        format!("demand hour bound {arg:?} is not the canonical `:00:00` timestamp")
    })?;
    let hour = literal.replace(' ', "T");
    DemandFeedHour::parse(&hour)
        .map_err(|error| format!("demand hour bound {arg:?} is not a valid hour: {error}"))?;
    Ok(Some(hour))
}

/// One JSONL record in one append write —
/// `registry_root/demand-queries.log` is the harness's proof of which
/// hours the provider actually answered. A log failure is a provider
/// failure, never a swallowed line.
async fn log_demand_query(
    registry_root: &std::path::Path,
    hour: &str,
    served: bool,
) -> Result<(), Box<Response<Body>>> {
    use tokio::io::AsyncWriteExt as _;
    let record = format!("{}\n", serde_json::json!({"hour": hour, "served": served}));
    let path = registry_root.join("demand-queries.log");
    let outcome = async {
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .await?;
        file.write_all(record.as_bytes()).await?;
        file.flush().await
    }
    .await;
    outcome.map_err(|error| {
        tracing::error!(%error, path = %path.display(), "demand query log write failed");
        Box::new(
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({
                    "errors": [{"code": 1, "message": format!("demand query log: {error}")}],
                })),
            )
                .into_response(),
        )
    })
}

async fn analytics_engine_sql(
    State(state): State<MockRegistryState>,
    body: String,
) -> Response<Body> {
    analytics_engine_sql_answer(&state, None, &body).await
}

/// `POST /accounts/{account}/analytics_engine/sql` — the account-scoped
/// shape `stow-admin` posts (the watchdog, `preheat missed`, the launch
/// model). The account id carries the scripting knob: names containing
/// `overloaded` answer a breaching fault count, names containing
/// `empty` a dead dataset, anything else the live-clear answer.
async fn analytics_engine_sql_account(
    State(state): State<MockRegistryState>,
    AxumPath(account): AxumPath<String>,
    body: String,
) -> Response<Body> {
    analytics_engine_sql_answer(&state, Some(&account), &body).await
}

async fn analytics_engine_sql_answer(
    state: &MockRegistryState,
    account: Option<&str>,
    body: &str,
) -> Response<Body> {
    // Fixture mode (stow#523 harness): the optional `--demand-fixtures`
    // directory carries one verbatim document per requested hour —
    // `YYYY-MM-DDTHH.json` — so the harness edits a file between runs
    // to change the provider's answer (including deliberately corrupt
    // or truncated bytes). Every demand query appends one JSON line to
    // `registry_root/demand-queries.log`: the hour it asked for and
    // whether a fixture answered, which is how a lost-ACK resume
    // proves NO new query ran. Without the flag the built-in scripted
    // documents below answer exactly as before.
    if let Some(fixtures) = &state.demand_fixtures
        && body.contains("stow_cache_misses")
    {
        match demand_query_hour(body) {
            // A demand query whose bound is malformed or ambiguous is a
            // provider-side failure, never a guess.
            Err(message) => {
                return (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    axum::Json(serde_json::json!({
                        "errors": [{"code": 1, "message": message}],
                    })),
                )
                    .into_response();
            }
            // Not a demand query (e.g. the stats miss count): the
            // scripted documents below keep their ordinary path.
            Ok(None) => {}
            Ok(Some(hour)) => {
                let file = fixtures.join(format!("{hour}.json"));
                let bytes = tokio::fs::read(&file).await.ok();
                if let Err(response) =
                    log_demand_query(&state.registry_root, &hour, bytes.is_some()).await
                {
                    return *response;
                }
                return match bytes {
                    Some(bytes) => (
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        bytes,
                    )
                        .into_response(),
                    // No fixture: a provider-side failure the materializer
                    // must surface, never a silent empty hour.
                    None => (
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                        axum::Json(serde_json::json!({
                            "errors": [{"code": 1, "message": format!("no demand fixture for {hour}")}],
                        })),
                    )
                        .into_response(),
                };
            }
        }
    }
    // The demand feed's hourly leg (stow#523) posts the same endpoint:
    // its query is the only one carrying `LIMIT ALL … FORMAT JSON`
    // over `stow_cache_misses`. The document answers in Analytics
    // Engine's legacy `FORMAT JSON` shape — `meta`/`data`/`rows` —
    // with the six-column contract the materializer validates, so the
    // mock-e2e pass exercises the real admin -> workerd -> storage
    // path. Deterministic per-hour shapes make every leg assertable:
    // '2020-01-01 00' carries the 520-row multi-page document, '01'
    // an empty hour, '02' a small one-page document, and '09' a
    // schema-broken `meta` the materializer must refuse — a provider
    // shape change with no page applied.
    if body.contains("stow_cache_misses") && body.contains("LIMIT ALL") {
        let rows = if body.contains("'2020-01-01 00'") {
            520
        } else if body.contains("'2020-01-01 02'") {
            10
        } else {
            0
        };
        if body.contains("'2020-01-01 09'") {
            // A provider-side shape change: `demand` arrives as the
            // dataset's raw integer, not Float64 — the strict meta
            // contract refuses before any page stages.
            return Json(serde_json::json!({
                "meta": [
                    {"name": "crate_name", "type": "String"},
                    {"name": "version", "type": "String"},
                    {"name": "features_json", "type": "String"},
                    {"name": "target", "type": "String"},
                    {"name": "rustc_version", "type": "String"},
                    {"name": "demand", "type": "UInt64"}
                ],
                "data": [],
                "rows": 0
            }))
            .into_response();
        }
        let data: Vec<serde_json::Value> = (0..rows)
            .map(|n| {
                serde_json::json!({
                    "crate_name": format!("mock-demand-{n:04}"),
                    "version": format!("1.{}.0", n % 5),
                    "features_json": "[]",
                    "target": "x86_64-unknown-linux-gnu",
                    "rustc_version": "1.86.0",
                    "demand": ((n % 7) + 1) as f64
                })
            })
            .collect();
        return Json(serde_json::json!({
            "meta": [
                {"name": "crate_name", "type": "String"},
                {"name": "version", "type": "String"},
                {"name": "features_json", "type": "String"},
                {"name": "target", "type": "String"},
                {"name": "rustc_version", "type": "String"},
                {"name": "demand", "type": "Float64"}
            ],
            "data": data,
            "rows": data.len()
        }))
        .into_response();
    }
    // The watchdog's overload query (stow#888): `index1='#fault'`
    // points in `stow_cache_misses`. The account path selects the
    // scripted answer — `overloaded` breaches, `empty` is the
    // dead-dataset case, anything else is live and clear — so a
    // harness drives all three by setting `CF_ACCOUNT_ID`.
    if body.contains("stow_cache_misses") && body.contains("'#fault'") {
        let (events, points) = match account {
            Some(account) if account.contains("overloaded") => ("3", "17"),
            Some(account) if account.contains("empty") => ("0", "0"),
            _ => ("0", "42"),
        };
        return Json(serde_json::json!({
            "meta": [
                {"name": "events", "type": "Float64"},
                {"name": "points", "type": "UInt64"}
            ],
            "data": [{"events": events, "points": points}],
            "rows": 1
        }))
        .into_response();
    }
    Json(serde_json::json!({
        "success": true,
        "errors": [],
        "messages": [],
        "data": [{
            "builds_24h": 42.0,
            "hits_24h": 420.0,
            "misses_24h": 30.0,
            "cpu_millis_saved_30d": 3_600_000.0,
            "install_days_7d": "140",
            "install_days": "30",
            "name": "mock-crate",
            "hits": 420.0
        }]
    }))
    .into_response()
}

/// The login the GitHub stub reports for any presented user credential —
/// the trusted lanes' caller label. The operator's real login is not
/// knowable to the mock and never needed.
const MOCK_GITHUB_LOGIN: &str = "stow-mock-operator";

/// GitHub's error envelope — `{"message": …}` at `status`.
fn github_error(status: StatusCode, message: &str) -> Response<Body> {
    (status, Json(serde_json::json!({ "message": message }))).into_response()
}

/// `GET /user` — the label half of the edge's bearer check
/// (`edge/src/github_auth.rs`, stow#793). Every presented user
/// credential answers the fixed [`MOCK_GITHUB_LOGIN`]: the mock cannot
/// resolve the operator's real login and never needs it. An absent
/// credential is GitHub's 401, and an installation token (`ghs_`, what
/// CI's `GITHUB_TOKEN` is) is GitHub's 403 — user endpoints refuse it,
/// so the edge falls back to its credential-class label exactly as in
/// production.
async fn github_user(State(state): State<MockRegistryState>, headers: HeaderMap) -> Response<Body> {
    state.record(&Method::GET, "/user");
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return github_error(StatusCode::UNAUTHORIZED, "Requires authentication");
    };
    if token.starts_with("ghs_") {
        return github_error(
            StatusCode::FORBIDDEN,
            "Resource not accessible by integration",
        );
    }
    Json(serde_json::json!({ "login": MOCK_GITHUB_LOGIN })).into_response()
}

/// `GET /{owner}/{repo}.git/info/refs?service=git-receive-pack` — the
/// smart-HTTP probe the edge's bearer check uses for push capability:
/// GitHub answers the advertisement only when the credential may write,
/// and the mock answers it for every presented credential — the mock
/// stack's operators all hold push. The probe keys on the status alone
/// and never reads the body, so the answer is the pkt-line flush of an
/// empty advertisement under the advertisement media type.
async fn github_info_refs(
    State(state): State<MockRegistryState>,
    headers: HeaderMap,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
) -> Response<Body> {
    let path = format!("/{owner}/{repo}/info/refs");
    state.record(&Method::GET, &path);
    if repo.strip_suffix(".git").is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !headers.contains_key(header::AUTHORIZATION) {
        return github_error(StatusCode::UNAUTHORIZED, "Requires authentication");
    }
    (
        [(
            header::CONTENT_TYPE,
            "application/x-git-receive-pack-advertisement",
        )],
        "0000",
    )
        .into_response()
}

/// `GET /.well-known/jwks` — the issuer's key set the edge's OIDC
/// verifier fetches from the GitHub API stub (`STOW_GITHUB_API_URL`).
async fn github_jwks(State(state): State<MockRegistryState>) -> Response<Body> {
    state.record(&Method::GET, "/.well-known/jwks");
    axum::Json(oidc::jwks(&state.oidc_key)).into_response()
}

/// The edge byte path for hosts that run no worker (the bench lane):
/// `GET|HEAD /api/v1/bundles/{rustc_version}/{digest}` serves the blob the
/// digest names —
/// the same contract the real edge answers between its Cache API and the
/// registry, so `STOW_EDGE_URL` can point here.
async fn serve_edge_bundle(
    State(state): State<MockRegistryState>,
    method: Method,
    AxumPath((rustc_version, digest)): AxumPath<(String, String)>,
) -> Result<Response<Body>, StatusCode> {
    if WireRustcVersion::parse(&rustc_version).is_err() {
        tracing::warn!(%rustc_version, "byte path: malformed rustc version");
        return Err(StatusCode::BAD_REQUEST);
    }
    if !stow_types::registry::is_sha256_digest(&digest) {
        tracing::warn!(%digest, "byte path: malformed bundle digest");
        return Err(StatusCode::BAD_REQUEST);
    }
    let path = state
        .registry_root
        .join("blobs")
        .join(digest.replace(':', "_"));
    let bytes = read(&path).await.map_err(|error| {
        tracing::warn!(path = %path.display(), %error, "byte path: bundle blob missing");
        StatusCode::NOT_FOUND
    })?;
    let mut response = if method == Method::HEAD {
        Response::new(Body::empty())
    } else {
        Response::new(Body::from(bytes.clone()))
    };
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&bytes.len().to_string()).expect("content-length header"),
    );
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(STOW_BUNDLE_MEDIA_TYPE),
    );
    response.headers_mut().insert(
        HeaderName::from_static("x-stow-cache"),
        HeaderValue::from_static("miss"),
    );
    Ok(response)
}

impl MockRegistryState {
    /// The digest the probe claims for a forged manifest file, if the
    /// test registered one — served in place of the bytes' real hash.
    fn forged_digest(&self, file_name: &str) -> Option<String> {
        self.toggles.as_ref().and_then(|toggles| {
            toggles
                .forged_digests
                .lock()
                .expect("forged digests poisoned")
                .get(file_name)
                .cloned()
        })
    }

    /// Log one request when a probe is attached; a `None` log costs a
    /// branch per request.
    fn record(&self, method: &Method, path: &str) {
        if let Some(requests) = &self.requests {
            requests
                .lock()
                .expect("request log poisoned")
                .push(RequestRecord {
                    method: method.clone(),
                    path: path.to_owned(),
                });
        }
    }

    /// GHCR's answer to a write over the cap a test set — `None` for a
    /// read, a write under the cap, and a registry without a probe.
    fn write_throttle(&self, method: &Method) -> Option<Response<Body>> {
        let toggles = self.toggles.as_ref()?;
        if !matches!(*method, Method::POST | Method::PUT | Method::PATCH)
            || !toggles.write_over_cap()
        {
            return None;
        }
        let mut response = Response::new(Body::from(
            serde_json::json!({
                "errors": [{
                    "code": "TOOMANYREQUESTS",
                    "message": "retry-after: 100ms, allowed: 2000/minute",
                }],
            })
            .to_string(),
        ));
        *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        Some(response)
    }

    /// The scripted refusal a matching rule still owes — drained one
    /// `remaining` per answer. `None` when no rule has hits left for this
    /// request.
    fn scripted_refusal(&self, method: &Method, path: &str) -> Option<Response<Body>> {
        let refusals = self.refusals.as_ref()?;
        let mut rules = refusals.lock().expect("refusal rules poisoned");
        let rule = rules.iter_mut().find(|rule| {
            rule.remaining > 0 && rule.method == *method && path.contains(&rule.path_substr)
        })?;
        rule.remaining -= 1;
        let mut response = Response::new(Body::from(rule.body.clone()));
        *response.status_mut() = rule.status;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        Some(response)
    }

    /// What `Authorization: Bearer` presents: a token this server minted
    /// that has not expired, and how it was minted. Expired entries are
    /// evicted on sight.
    fn bearer(&self, headers: &HeaderMap) -> Bearer {
        let Some(token) = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
        else {
            return Bearer::Unauthorized;
        };
        let mut tokens = self
            .tokens
            .lock()
            .expect("mock registry token map poisoned");
        match tokens.issued.get(token) {
            Some(issued) if issued.expires_at > Instant::now() => {
                if issued.anonymous {
                    Bearer::Anonymous
                } else {
                    Bearer::Credentialed
                }
            }
            Some(_) => {
                tokens.issued.remove(token);
                Bearer::Unauthorized
            }
            None => Bearer::Unauthorized,
        }
    }
}

/// `401` carrying the Bearer challenge the edge's token exchange parses:
/// realm is this server's `/token`, scope the request's repository when the
/// path named one (`repository:<repo>:pull`) — the `/v2/` ping names none.
fn unauthorized(realm: &str, repository: Option<&str>) -> Response<Body> {
    let challenge = match repository {
        Some(repository) => format!(
            "Bearer realm=\"{realm}\",service=\"{TOKEN_SERVICE}\",scope=\"repository:{repository}:pull\""
        ),
        None => format!("Bearer realm=\"{realm}\",service=\"{TOKEN_SERVICE}\""),
    };
    let body = serde_json::json!({
        "errors": [{
            "code": "UNAUTHORIZED",
            "message": "authentication required",
            "detail": [{"Type": "repository", "Name": repository.unwrap_or(""), "Action": "pull"}],
        }],
    });
    let mut response = Response::new(Body::from(body.to_string()));
    *response.status_mut() = StatusCode::UNAUTHORIZED;
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_str(&challenge).expect("challenge header value"),
    );
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn manifest_file_name(reference: &str) -> String {
    if reference.starts_with("sha256:") {
        reference.replace(':', "_")
    } else {
        reference.to_owned()
    }
}

/// `/v2/<repository>/(manifests|blobs|tags)/<id>` — the mock serves any
/// number of repositories: the `manifests`/`blobs`/`tags` anchor segment
/// splits the variable-length repository path from the asset, manifests
/// store per repository (`manifests/<repo>/<ref>`), and the
/// content-addressed blob store is shared. Only the upload endpoint's own
/// trailing slash is allowed to leave an empty segment: GHCR answers any
/// other empty segment (`<repo>//blobs/…`) with a `301` to the canonical
/// path, which turns a `POST` into a refused `GET`, so the mock refuses it
/// too.
fn parse_registry_asset(rest: &str) -> stow_types::error::Result<RegistryAsset> {
    let segments = rest
        .strip_suffix('/')
        .unwrap_or(rest)
        .split('/')
        .collect::<Vec<_>>();
    if segments.iter().any(|segment| segment.is_empty()) {
        return Err(stow_types::stow_error!(
            "non-canonical registry path /v2/{rest}: an empty path segment"
        ));
    }
    // The asset kind anchors on the tail: the repository is every segment
    // before it and must be non-empty.
    let split_tail = |tail_len: usize| -> Option<(String, &[&str])> {
        let (repository, asset) = segments.split_at(segments.len().checked_sub(tail_len)?);
        (!repository.is_empty()).then(|| (repository.join("/"), asset))
    };
    let Some((repository, asset)) = split_tail(2) else {
        return Err(stow_types::stow_error!(
            "registry path /v2/{rest} carries no repository"
        ));
    };
    match asset {
        ["tags", "list"] => Ok(RegistryAsset::TagsList { repository }),
        ["manifests", reference] => Ok(RegistryAsset::Manifest {
            repository,
            reference: (*reference).to_owned(),
        }),
        ["blobs", "uploads"] => Ok(RegistryAsset::BlobUpload { repository }),
        ["blobs", digest] => Ok(RegistryAsset::Blob {
            repository,
            digest: (*digest).to_owned(),
        }),
        _ => {
            // `blobs/uploads/<session>` is the only three-segment tail.
            if let Some((repository, ["blobs", "uploads", _])) = split_tail(3) {
                return Ok(RegistryAsset::BlobUploadSession { repository });
            }
            Err(stow_types::stow_error!(
                "expected /v2/<repository>/(manifests|blobs|tags)/<id>, got /v2/{rest}"
            ))
        }
    }
}

enum RegistryAsset {
    Manifest {
        repository: String,
        reference: String,
    },
    Blob {
        repository: String,
        digest: String,
    },
    /// `GET .../tags/list` — the distribution spec's tag listing.
    TagsList {
        repository: String,
    },
    /// `POST .../blobs/uploads/` — the monolithic or session-opening
    /// upload endpoint.
    BlobUpload {
        repository: String,
    },
    /// `PUT .../blobs/uploads/{session}` — the commit of an upload a `202`
    /// opened.
    BlobUploadSession {
        repository: String,
    },
}

impl RegistryAsset {
    /// The repository path the request addressed — what the 401 challenge
    /// scope names.
    fn repository(&self) -> &str {
        match self {
            Self::Manifest { repository, .. }
            | Self::Blob { repository, .. }
            | Self::TagsList { repository }
            | Self::BlobUpload { repository }
            | Self::BlobUploadSession { repository } => repository,
        }
    }
}

#[cfg(test)]
mod tests {
    mod keyless;

    use axum::body::to_bytes;
    use axum::http::{Method, Request, StatusCode, header};
    use sha2::Digest as _;
    use stow_types::api::ArtifactRecord;
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::bundle::{
        ArtifactBundleFile, ArtifactBundleManifest, OCI_IMAGE_MANIFEST_MEDIA_TYPE,
        STOW_ARTIFACT_CONFIG_MEDIA_TYPE, STOW_BUNDLE_MANIFEST_PATH, STOW_BUNDLE_MEDIA_TYPE,
        STOW_OCI_CONFIG_PATH, STOW_OCI_MANIFEST_PATH, STOW_RLIB_MEDIA_TYPE, SigstoreSignature,
        sigstore_signature_tag,
    };
    use stow_types::identity::{
        CMetadata, CrateName, DependencyCMetadataJson, FeaturesJson, WireRustcVersion,
    };
    use stow_types::index::{
        ARTIFACT_INDEX_FORMAT_VERSION, ArtifactIndex, ArtifactIndexHeader, ArtifactIndexRow,
        STOW_INDEX_MEDIA_TYPE, index_tag,
    };
    use stow_types::platform::{PanicStrategy, Profile, StripLevel};
    use stow_types::registry::{CacheRepository, cache_repository, sha256_digest};
    use stow_types::upload_plan::{PlannedArtifact, PlannedArtifactOutput};
    use tower::ServiceExt as _;

    async fn write_public_key(
        path: &Path,
        key_pair: &SigStoreKeyPair,
    ) -> stow_types::error::Result<()> {
        if let Some(parent) = path.parent() {
            create_dir_all(parent).await?;
        }
        let public_key = key_pair.public_key_to_pem().map_err(|error| {
            stow_types::stow_error!("encode mock public key {}: {error}", path.display())
        })?;
        write(path, public_key.as_bytes()).await.map_err(|error| {
            stow_types::stow_error!("write public key {}: {error}", path.display())
        })
    }

    use super::{
        Arc, Body, MockRegistryState, Mutex, Path, RegistryProbe, SigStoreKeyPair, SigningScheme,
        TokenState, analytics_engine_sql, analytics_engine_sql_answer, bundle_oci_reference,
        create_dir_all, demand_query_hour, log_demand_query, manifest_file_name, mock_signature,
        registry_app_with_probe, split_reference, write, write_blob, write_manifest,
        write_mock_signature,
    };

    const MANIFEST_URI: &str = "/v2/water-rs/stow-cache-v2-1.98.0/manifests/latest";

    fn manifest_request() -> Request<Body> {
        Request::builder()
            .uri(MANIFEST_URI)
            .body(Body::empty())
            .expect("request builds")
    }

    /// The protocol the edge's anonymous pull drives: challenge → token →
    /// served, and a bearer the registry never issued is still a 401.
    #[tokio::test]
    async fn challenge_exchange_then_served() {
        let root = tempfile::tempdir().expect("registry root");
        std::fs::create_dir_all(root.path().join("manifests/water-rs/stow-cache-v2-1.98.0"))
            .expect("manifest dir");
        std::fs::write(
            root.path()
                .join("manifests/water-rs/stow-cache-v2-1.98.0/latest"),
            b"{\"schemaVersion\":2}",
        )
        .expect("manifest file");
        let app = registry_app_with_probe("127.0.0.1:28123", root.path().to_path_buf(), None, None);

        // 1. Unauthenticated asset request → 401 + Bearer challenge
        // scoped to the request's repository. The version ping names no
        // repository, so its challenge carries none — that is still how
        // the registry client discovers the realm before its first asset
        // pull.
        for (request, challenge) in [
            (
                manifest_request(),
                "Bearer realm=\"http://127.0.0.1:28123/token\",service=\"mock-registry\",scope=\"repository:water-rs/stow-cache-v2-1.98.0:pull\"",
            ),
            (
                Request::builder()
                    .uri("/v2/")
                    .body(Body::empty())
                    .expect("ping request builds"),
                "Bearer realm=\"http://127.0.0.1:28123/token\",service=\"mock-registry\"",
            ),
        ] {
            let response = app.clone().oneshot(request).await.expect("401 response");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            let header = response
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .expect("challenge header")
                .to_str()
                .expect("challenge is a string")
                .to_owned();
            assert_eq!(header, challenge);
        }

        // 2. The realm mints a bearer anonymously.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/token?service=mock-registry&scope=repository:water-rs/stow-cache-v2-1.98.0:pull")
                    .body(Body::empty())
                    .expect("token request builds"),
            )
            .await
            .expect("token response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("token body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("token json");
        let token = body["token"].as_str().expect("token field");
        assert_eq!(body["expires_in"], 300);

        // 3. The issued bearer is served.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(MANIFEST_URI)
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("authorized request builds"),
            )
            .await
            .expect("served response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("manifest body");
        assert_eq!(body.as_ref(), b"{\"schemaVersion\":2}");

        // 4. A bearer the registry never issued is still a 401.
        let response = app
            .oneshot(
                Request::builder()
                    .uri(MANIFEST_URI)
                    .header(header::AUTHORIZATION, "Bearer mock.forged")
                    .body(Body::empty())
                    .expect("forged request builds"),
            )
            .await
            .expect("forged response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// One `tags/list` answer for `query` over a package holding `tags`:
    /// the body and its `Link` header.
    async fn tags_answer(tags: &[&str], query: &str) -> (serde_json::Value, Option<String>) {
        let root = tempfile::tempdir().expect("registry root");
        let dir = root.path().join("manifests/water-rs/stow-cache-v2-1.98.0");
        std::fs::create_dir_all(&dir).expect("manifest dir");
        for tag in tags {
            std::fs::write(dir.join(tag), b"{}").expect("tag file");
        }
        let app = registry_app_with_probe("127.0.0.1:28123", root.path().to_path_buf(), None, None);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/token?service=mock-registry&scope=repository:water-rs/stow-cache-v2-1.98.0:pull")
                    .body(Body::empty())
                    .expect("token request builds"),
            )
            .await
            .expect("token response");
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("token body");
        let token =
            serde_json::from_slice::<serde_json::Value>(&body).expect("token json")["token"]
                .as_str()
                .expect("token field")
                .to_owned();
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/v2/water-rs/stow-cache-v2-1.98.0/tags/list{query}"
                    ))
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("tags request builds"),
            )
            .await
            .expect("tags response");
        assert_eq!(response.status(), StatusCode::OK);
        let link = response
            .headers()
            .get(header::LINK)
            .map(|value| value.to_str().expect("link header").to_owned());
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("tags body");
        (serde_json::from_slice(&body).expect("tags json"), link)
    }

    /// The listing is ordered by the SHA-256 of the tag name, not the
    /// name, and `last=<tag>` pages continue after that tag in that order
    /// with a `Link` while more remain.
    #[tokio::test]
    async fn tags_list_in_hash_order_and_continue_after_a_listed_tag() {
        let tags = ["records-a", "index.x", "folded.x", "records-b", "zeta"];
        let mut expected = tags.map(str::to_owned).to_vec();
        expected.sort_by_cached_key(|name| sha2::Sha256::digest(name.as_bytes()));
        assert_ne!(expected, {
            let mut sorted = expected.clone();
            sorted.sort();
            sorted
        });

        let (body, link) = tags_answer(&tags, "").await;
        assert_eq!(body["tags"], serde_json::json!(expected));
        assert_eq!(link, None);

        let (body, link) = tags_answer(&tags, "?n=2").await;
        assert_eq!(body["tags"], serde_json::json!(expected[..2]));
        assert_eq!(
            link.as_deref(),
            Some(
                format!(
                    "</v2/water-rs/stow-cache-v2-1.98.0/tags/list?n=2&last={}>; rel=\"next\"",
                    expected[1]
                )
                .as_str()
            )
        );

        let (body, link) = tags_answer(&tags, &format!("?n=2&last={}", expected[1])).await;
        assert_eq!(body["tags"], serde_json::json!(expected[2..4]));
        assert!(link.is_some());

        let (body, link) = tags_answer(&tags, &format!("?n=2&last={}", expected[3])).await;
        assert_eq!(body["tags"], serde_json::json!(expected[4..]));
        assert_eq!(link, None);
    }

    /// GHCR rejects a `last` that is not a tag of the repository: the
    /// answer is `"tags": null` with no `Link`, a bare prefix included.
    #[tokio::test]
    async fn tags_list_answers_null_for_a_cursor_that_is_not_a_tag() {
        let (body, link) = tags_answer(&["records-a", "records-b"], "?n=1&last=records-").await;
        assert!(body["tags"].is_null(), "{body}");
        assert_eq!(link, None);
    }

    /// stow#844: a package that was never published answers the way GHCR
    /// answers — the anonymous token exchange gets `403` carrying the OCI
    /// `DENIED` code, while a credentialed exchange still mints (a publish
    /// creates the package) and its reads see the plain `404`.
    #[tokio::test]
    async fn a_missing_package_denies_the_anonymous_exchange() {
        let root = tempfile::tempdir().expect("registry root");
        let app = registry_app_with_probe("127.0.0.1:28123", root.path().to_path_buf(), None, None);
        let scope = "repository:water-rs/stow-cache-v2-9.99.9:pull";

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/token?service=mock-registry&scope={scope}"))
                    .body(Body::empty())
                    .expect("token request builds"),
            )
            .await
            .expect("token response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("denied body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("denied json");
        assert_eq!(body["errors"][0]["code"], "DENIED");

        // A credentialed exchange mints — a publish creates the package.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/token?service=mock-registry&scope={scope}"))
                    .header(header::AUTHORIZATION, "Basic dGVzdDp0ZXN0")
                    .body(Body::empty())
                    .expect("credentialed token request builds"),
            )
            .await
            .expect("credentialed token response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("token body");
        let token =
            serde_json::from_slice::<serde_json::Value>(&body).expect("token json")["token"]
                .as_str()
                .expect("token field")
                .to_owned();

        // A credentialed read — a publish's HEAD before its first push —
        // sees the plain absence, never DENIED: only anonymous reads of a
        // missing package are refused.
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v2/water-rs/stow-cache-v2-9.99.9/tags/list")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("tags request builds"),
            )
            .await
            .expect("tags response");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// stow#844: every index reader on `stow-oci` treats a missing
    /// package as the empty index — the manifest pull classifies as
    /// absent and `list_tags` yields no tags — while a `403` with any
    /// other body and a `401` stay refusals.
    #[tokio::test]
    async fn a_missing_package_reads_as_the_empty_index() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let (listen, probe) = serve_probe_registry(root.path()).await;
        let base =
            stow_oci::RegistryBase::parse(&format!("http://{listen}")).expect("registry base");
        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let repository =
            cache_repository(&WireRustcVersion::parse("9.99.9").expect("rustc version"));
        let session = base.session(&repository, &http);

        // The token exchange's 403 DENIED is the package's absence —
        // both classifications agree.
        let reference = session
            .reference("index.x86_64-unknown-linux-gnu.9.99.9")
            .expect("reference");
        let error = session
            .pull_manifest(&reference)
            .await
            .expect_err("a missing package is a refusal, not a manifest");
        assert!(error.is_package_missing(), "{error}");
        assert!(error.is_not_found(), "{error}");

        // `index export`'s tag listing reads the same emptiness.
        let tags = session
            .list_tags()
            .await
            .expect("a missing package lists no tags");
        assert!(tags.is_empty());

        // A 403 that is not DENIED — and a 401 — are refusals, not
        // absence. They must reach the manifest pull, so this session
        // opens on a package that exists: the exchange mints and the
        // scripted refusals answer the asset requests.
        std::fs::create_dir_all(root.path().join("manifests").join(REPOSITORY))
            .expect("package dir");
        let session = base.session(&test_cache_repository(), &http);
        let reference = session.reference("forged-tag").expect("reference");
        probe.refuse(
            Method::GET,
            "/manifests/",
            1,
            StatusCode::FORBIDDEN,
            serde_json::json!({"errors": [{"code": "TOOMANYREQUESTS", "message": "slow down"}]}),
        );
        let error = session
            .pull_manifest(&reference)
            .await
            .expect_err("a non-DENIED 403 must fail");
        assert!(
            !error.is_not_found() && !error.is_package_missing(),
            "{error}"
        );
        // A 401 triggers one bearer re-mint before the refusal is final;
        // script the retried request too.
        probe.refuse(
            Method::GET,
            "/manifests/",
            2,
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"errors": [{"code": "UNAUTHORIZED", "message": "bad token"}]}),
        );
        let error = session
            .pull_manifest(&reference)
            .await
            .expect_err("a persistent 401 must fail");
        assert!(
            !error.is_not_found() && !error.is_package_missing(),
            "{error}"
        );
    }

    /// The GitHub trust stub (stow#793): `/user` and
    /// `{owner}/{repo}.git/info/refs` are the endpoints the edge's
    /// bearer check calls — both refuse an absent credential, a user
    /// token earns the fixed login and push capability, and an
    /// installation token gets GitHub's user-endpoint 403.
    #[tokio::test]
    async fn github_trust_stub() {
        let root = tempfile::tempdir().expect("registry root");
        let app = registry_app_with_probe("127.0.0.1:28123", root.path().to_path_buf(), None, None);

        // Unauthenticated: GitHub's 401 on both endpoints.
        for uri in [
            "/user",
            "/water-rs/stow.git/info/refs?service=git-receive-pack",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .body(Body::empty())
                        .expect("request builds"),
                )
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
        }

        // A user token: `/user` answers the fixed login.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/user")
                    .header(header::AUTHORIZATION, "Bearer ghp_mock-token")
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("user response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("user body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("user json");
        assert_eq!(body["login"], "stow-mock-operator");

        // An installation token: GitHub's user-endpoint 403 — the
        // edge then labels the caller by credential class.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/user")
                    .header(header::AUTHORIZATION, "Bearer ghs_mock-installation")
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("installation response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        // The push probe sends Basic — any presented credential passes.
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/water-rs/stow.git/info/refs?service=git-receive-pack")
                    .header(header::AUTHORIZATION, "Basic eC1hY2Nlc3MtdG9rZW46bW9jaw==")
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("probe response");
        assert_eq!(response.status(), StatusCode::OK);
    }

    const TARGET: &str = "x86_64-unknown-linux-gnu";
    const RUSTC: &str = "1.98.0";
    /// The GHCR package `RUSTC` derives: `water-rs/stow-cache-v2-<rustc>`.
    const REPOSITORY: &str = "water-rs/stow-cache-v2-1.98.0";
    /// `ghcr.io/<repository>` — the base signed references are built on.
    const REFERENCE_BASE: &str = "ghcr.io/water-rs/stow-cache-v2-1.98.0";
    const C_METADATA: &str = "aabbccddeeff0011";

    /// `RUSTC`'s package as the session APIs want it.
    fn test_cache_repository() -> CacheRepository {
        cache_repository(&WireRustcVersion::parse(RUSTC).expect("rustc version"))
    }

    /// Publish one index slice pinning one bundle blob into `root`, the
    /// way `index-from-records` and `populate` lay them out.
    async fn publish_slice(root: &std::path::Path, bundle: &[u8]) {
        let bundle_digest = sha256_digest(bundle);
        write_blob(root, &bundle_digest, bundle)
            .await
            .expect("bundle blob");
        let index = slice_pinning(bundle);
        let index_bytes = stow_shim::encode_index(&index).expect("encode index");
        let layer_digest = sha256_digest(&index_bytes);
        write_blob(root, &layer_digest, &index_bytes)
            .await
            .expect("index blob");
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "layers": [{ "mediaType": STOW_INDEX_MEDIA_TYPE, "digest": layer_digest, "size": index_bytes.len() }],
        }))
        .expect("manifest json");
        write_manifest(root, REPOSITORY, &index_tag(TARGET, RUSTC), &manifest)
            .await
            .expect("index manifest");
    }

    /// stow#1581: each index push links the manifest it replaces on the
    /// tag, the replaced manifest stays pullable by that digest, and an
    /// unchanged slice pushes nothing.
    #[tokio::test]
    async fn an_index_push_links_the_manifest_it_replaces() {
        let root = tempfile::tempdir().expect("registry root");
        let key_pair = SigStoreKeyPair::ECDSA(
            sigstore::crypto::signing_key::ecdsa::ECDSAKeys::new(
                sigstore::crypto::signing_key::ecdsa::EllipticCurve::P256,
            )
            .expect("ecdsa key pair"),
        );
        let private_key_path = root.path().join("private.pem");
        write(
            &private_key_path,
            key_pair
                .private_key_to_pem()
                .expect("encode private key")
                .as_bytes(),
        )
        .await
        .expect("write private key");
        let first = slice_pinning(b"a bundle");
        let mut second = first.clone();
        second.rows.clear();
        second.header.generation = 2;
        second.header.row_count = 0;
        for index in [&first, &second, &second] {
            super::write_signed_index(
                root.path(),
                &private_key_path,
                index,
                &stow_shim::encode_index(index).expect("encode index"),
            )
            .await
            .expect("publish the slice");
        }

        let (listen, _probe) = serve_probe_registry(root.path()).await;
        let session = stow_oci::RegistryBase::parse(&format!("http://{listen}"))
            .expect("registry base")
            .session(
                &test_cache_repository(),
                &stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
                    .await
                    .expect("registry http"),
            );
        let live = stow_oci::pull_index(&session, TARGET, RUSTC)
            .await
            .expect("pull the live slice")
            .expect("the slice is published");
        assert_eq!(
            ArtifactIndex::decode(&live.bytes).expect("decode").header,
            second.header
        );
        let previous = live.previous.expect("the second push links the first");
        let linked = stow_oci::pull_index_by_digest(&session, &previous)
            .await
            .expect("the replaced manifest stays pullable");
        assert_eq!(
            ArtifactIndex::decode(&linked.bytes).expect("decode").header,
            first.header
        );
        assert_eq!(linked.previous, None, "the first push links nothing");
    }

    /// One index slice pinning `bundle` at generation 1.
    fn slice_pinning(bundle: &[u8]) -> ArtifactIndex {
        let bundle_digest = sha256_digest(bundle);
        ArtifactIndex {
            outputs: stow_types::index::TaskOutputs::default(),
            header: ArtifactIndexHeader {
                format_version: ARTIFACT_INDEX_FORMAT_VERSION,
                target: TARGET.parse().expect("target"),
                rustc_version: RUSTC.parse().expect("rustc"),
                rustc_full_version: None,
                provisional: false,
                generated_at: "2026-09-20T00:00:00Z".to_owned(),
                generation: 1,
                row_count: 1,
            },
            rows: vec![ArtifactIndexRow {
                output_instance: None,
                crate_name: CrateName::parse("serde").expect("name"),
                version: "1.0.0".parse().expect("version"),
                features_json: FeaturesJson::default(),
                dependency_c_metadata_json: DependencyCMetadataJson::default(),
                dependency_task_ids: Vec::new(),
                c_metadata: CMetadata::parse(C_METADATA).expect("c_metadata"),
                compile_key: format!("{C_METADATA}{C_METADATA}"),
                bundle_digest,
                bundle_size: u64::try_from(bundle.len()).expect("bundle size"),
                compile_millis: 0,
                artifact_kind: ArtifactKind::Rlib,
                unit_shape: stow_types::public_cache::UnitShape {
                    side: stow_types::public_cache::UnitSide::Target,
                    invocation: stow_types::public_cache::UnitInvocation::Target,
                    kind: stow_types::public_cache::UnitKind::Linked,
                },
                crate_types: vec![RustCrateType::Rlib],
                profile: Profile {
                    opt_level: "0".to_owned(),
                    debuginfo: 0,
                    debug_assertions: true,
                    overflow_checks: true,
                    panic: PanicStrategy::Unwind,
                    strip: StripLevel::None,
                },
                emit: vec!["link".to_owned()],
                min_glibc: None,
                node_profile: stow_types::node_profile::NodeProfile::Dev,
            }],
            build_scripts: Vec::new(),
            local_programs: Vec::new(),
        }
    }

    /// The edge byte-path stand-in serves blobs by digest under the
    /// bundle's rustc — the same contract the worker answers in front of
    /// the registry: the blob for a digest it holds, 404 for a
    /// well-formed digest that names none, 400 for a malformed rustc or
    /// digest, and HEAD carries the length without the body.
    #[tokio::test]
    async fn byte_path_serves_bundles_by_digest() {
        let root = tempfile::tempdir().expect("registry root");
        let bundle = b"not really a tar, but the bytes the index pins".to_vec();
        publish_slice(root.path(), &bundle).await;
        let app = registry_app_with_probe("127.0.0.1:28123", root.path().to_path_buf(), None, None);
        let digest = sha256_digest(&bundle);
        let uri = format!("/api/v1/bundles/{RUSTC}/{digest}");

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("served response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            STOW_BUNDLE_MEDIA_TYPE
        );
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("bundle body");
        assert_eq!(body.as_ref(), bundle.as_slice());

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::HEAD)
                    .uri(&uri)
                    .body(Body::empty())
                    .expect("head request builds"),
            )
            .await
            .expect("head response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_LENGTH],
            bundle.len().to_string()
        );
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("head body");
        assert!(body.is_empty());

        // A well-formed digest no blob is stored under is a registry miss.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/bundles/{RUSTC}/sha256:{}", "1".repeat(64)))
                    .body(Body::empty())
                    .expect("miss request builds"),
            )
            .await
            .expect("miss response");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        // A malformed digest is rejected before any blob lookup.
        for malformed in [
            "sha256:zz",
            "notadigest",
            "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/v1/bundles/{RUSTC}/{malformed}"))
                        .body(Body::empty())
                        .expect("malformed request builds"),
                )
                .await
                .expect("malformed response");
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{malformed}");
        }

        // A rustc segment outside the wire-version alphabet is rejected
        // the same way.
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/bundles/not~a~rustc/{digest}"))
                    .body(Body::empty())
                    .expect("malformed rustc request builds"),
            )
            .await
            .expect("malformed rustc response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    /// Bind an ephemeral loopback port, serve the probe-instrumented
    /// registry on it, and return its `127.0.0.1:port` address with the
    /// probe. The realm must carry the bound port, so the app is built
    /// after the listener — and `stow_oci::RegistrySession` speaks real
    /// HTTP, unlike the `oneshot` fixtures above.
    async fn serve_probe_registry(root: &std::path::Path) -> (String, RegistryProbe) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let listen = listener.local_addr().expect("local addr").to_string();
        let (app, probe) = RegistryProbe::registry_app_probe(&listen, root.to_path_buf());
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve mock registry");
        });
        (listen, probe)
    }

    fn bundle_tag(reference: &str, digest: &str) -> String {
        let tagged = bundle_oci_reference(reference, digest).expect("bundle reference");
        split_reference(&tagged).expect("tagged reference").1
    }

    /// A minimal one-layer plan pushing `serde 1.0.0` — enough shape to
    /// drive every verb the push path sends.
    fn test_plan(root: &std::path::Path) -> PlannedArtifact {
        let output_bytes = b"the rlib the mock uploads".to_vec();
        let file_name = format!("libserde-{C_METADATA}.rlib");
        let output_path = root.join(&file_name);
        std::fs::write(&output_path, &output_bytes).expect("output file");
        PlannedArtifact {
            shared_invocations: false,
            compile_key: format!("{C_METADATA}{C_METADATA}"),
            crate_name: CrateName::parse("serde").expect("name"),
            crate_version: "1.0.0".parse().expect("version"),
            c_metadata: CMetadata::parse(C_METADATA).expect("c_metadata"),
            dependency_task_ids: Vec::new(),
            extra_filename: format!("-{C_METADATA}"),
            features_json: FeaturesJson::default(),
            dependency_c_metadata_json: DependencyCMetadataJson::default(),
            dependency_compile_keys_json: "[]".to_owned(),
            unit_shape: stow_types::public_cache::UnitShape {
                side: stow_types::public_cache::UnitSide::Target,
                invocation: stow_types::public_cache::UnitInvocation::Target,
                kind: stow_types::public_cache::UnitKind::Linked,
            },
            target: TARGET.parse().expect("target"),
            rustc_version: RUSTC.parse().expect("rustc"),
            profile: Profile {
                opt_level: "0".to_owned(),
                debuginfo: 0,
                debug_assertions: true,
                overflow_checks: true,
                panic: PanicStrategy::Unwind,
                strip: StripLevel::None,
            },
            emit: vec!["link".to_owned()],
            oci_reference: format!(
                "{REFERENCE_BASE}:serde.1.0.0-x86_64-linux-gnu-1_98.0-000000-{C_METADATA}"
            ),
            kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Rlib],
            artifact_size: u64::try_from(output_bytes.len()).expect("size"),
            compile_millis: 1,
            outputs: vec![PlannedArtifactOutput {
                path: output_path,
                bundle_file: ArtifactBundleFile {
                    file_name,
                    media_type: STOW_RLIB_MEDIA_TYPE.to_owned(),
                    sha256: hex::encode(sha2::Sha256::digest(&output_bytes)),
                },
            }],
            native: None,
            env_deps: Vec::new(),
            node_profile: stow_types::node_profile::NodeProfile::Dev,
        }
    }

    /// A credentialed `pull,push` session on the served mock, its writes
    /// spending `writes`.
    fn push_session(
        listen: &str,
        http: &stow_oci::RegistryHttp,
        writes: &stow_oci::WriteBudget,
    ) -> stow_oci::RegistrySession {
        let base =
            stow_oci::RegistryBase::parse(&format!("http://{listen}")).expect("registry base");
        let credentials = stow_oci::RegistryCredentials {
            username: "mock".to_owned(),
            password: "mock".to_owned(),
        };
        base.push_session(&test_cache_repository(), &credentials, http, writes)
    }

    /// The identity the records readers pin. The mock key verifies without
    /// consulting it; the policy only has to exist.
    fn build_identity() -> stow_oci::verify::ReleaseIdentity {
        stow_oci::verify::ReleaseIdentity::new(stow_types::trusted_builder::TrustedWorkflow::BUILD)
    }

    /// The budget of the tests that do not exercise it: far above
    /// anything they write.
    fn ample_writes() -> stow_oci::WriteBudget {
        stow_oci::WriteBudget::per_minute(std::num::NonZeroU32::new(6_000_000).expect("rate"))
    }

    fn mock_signature_material(
        (signature, payload_bytes): (String, Vec<u8>),
    ) -> stow_types::bundle::BundleSignatureMaterial {
        stow_types::bundle::BundleSignatureMaterial {
            payload_path: stow_types::bundle::sigstore_payload_path(0),
            payload_bytes,
            signature,
            certificate_pem: super::MOCK_CERTIFICATE.to_owned(),
            rekor_bundle_json: None,
        }
    }

    /// Sign under a fresh mock key and return the material to the publisher,
    /// writing nothing: a node's signature lives only in its bundle.
    fn mock_sign() -> impl Fn(
        String,
        String,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = stow_types::error::Result<stow_types::bundle::BundleSignatureMaterial>,
                > + Send,
        >,
    > {
        move |oci_reference: String, manifest_digest: String| {
            Box::pin(async move {
                let signer = SigningScheme::ECDSA_P256_SHA256_ASN1
                    .create_signer()
                    .map_err(|error| stow_types::stow_error!("create mock signer: {error}"))?;
                mock_signature(&signer, &oci_reference, &manifest_digest)
                    .map(mock_signature_material)
            })
        }
    }

    /// The push path's request count against a served registry: the
    /// challenge ping and a single token mint for the whole push, one HEAD
    /// per blob with a monolithic `POST ?digest=` per miss, one PUT per
    /// manifest, without reading the new signature back — never a chunked session or
    /// a per-operation token.
    #[tokio::test]
    async fn one_push_is_one_token_and_monolithic_uploads() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let plan = test_plan(root.path());
        let (listen, probe) = serve_probe_registry(root.path()).await;

        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = push_session(&listen, &http, &ample_writes());
        stow_oci::push_artifacts_with(&session, &[plan], mock_sign())
            .await
            .expect("push succeeds");

        let log = probe.request_log();
        let count = |method: Method, marker: &str| {
            log.iter()
                .filter(|record| record.method == method && record.path.contains(marker))
                .count()
        };
        assert_eq!(
            log.iter()
                .filter(|record| record.path == "/v2/" && record.method == Method::GET)
                .count(),
            1,
            "one challenge ping"
        );
        assert_eq!(
            count(Method::GET, "/token"),
            1,
            "one bearer minted for the whole push"
        );
        assert_eq!(
            count(Method::HEAD, "/blobs/"),
            2,
            "a HEAD per blob: the bundle layer and its config"
        );
        assert_eq!(
            count(Method::POST, "/blobs/uploads"),
            2,
            "one monolithic POST per missing blob: {log:?}"
        );
        let manifest_puts: Vec<&str> = log
            .iter()
            .filter(|record| record.method == Method::PUT && record.path.contains("/manifests/"))
            .map(|record| record.path.as_str())
            .collect();
        assert_eq!(
            manifest_puts.len(),
            1,
            "the bundle tag alone: {manifest_puts:?}"
        );
        assert!(
            manifest_puts[0].ends_with(".bundle"),
            "the one manifest is the bundle: {manifest_puts:?}"
        );
        assert_eq!(
            count(Method::GET, "/manifests/"),
            0,
            "no signature manifest read-back"
        );
        assert_eq!(
            count(Method::GET, "/blobs/"),
            0,
            "no signature payload read-back"
        );
        assert!(
            !log.iter().any(|record| record.method == Method::PATCH),
            "no chunked upload session"
        );
        assert_eq!(log.len(), 7, "the full push in seven requests");
    }

    #[tokio::test]
    async fn populated_bundle_keeps_the_publisher_manifest_by_digest_after_untagging() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let plan = test_plan(root.path());
        let signer = SigStoreKeyPair::ECDSA(
            sigstore::crypto::signing_key::ecdsa::ECDSAKeys::new(
                sigstore::crypto::signing_key::ecdsa::EllipticCurve::P256,
            )
            .expect("ecdsa key pair"),
        )
        .to_sigstore_signer(&SigningScheme::ECDSA_P256_SHA256_ASN1)
        .expect("mock signer");
        let published = super::write_mock_registry_entry(root.path(), &signer, &plan)
            .await
            .expect("populate");
        let (repo, _) = split_reference(&plan.oci_reference).expect("reference");
        let tag = bundle_tag(&plan.oci_reference, &published.bundle_digest);
        let path = root.path().join("manifests").join(repo).join(&tag);
        let bytes = async_fs::read(&path).await.unwrap();
        assert_eq!(
            bytes,
            stow_oci::bundle_manifest(&published.bundle_digest, published.bundle_size).unwrap()
        );
        async_fs::remove_file(&path).await.unwrap();
        assert_eq!(
            bytes,
            async_fs::read(path.with_file_name(manifest_file_name(&sha256_digest(&bytes))))
                .await
                .unwrap()
        );
    }

    /// The signer runs before anything of the node is written, and the
    /// node is published only as its bundle: neither the artifact tag nor
    /// its manifest digest ever exists in the registry.
    #[tokio::test]
    async fn push_signs_before_it_tags_and_publishes_only_the_bundle() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let plan = test_plan(root.path());
        let (listen, probe) = serve_probe_registry(root.path()).await;
        let manifests = root.path().join("manifests");
        let sign = mock_sign();

        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = push_session(&listen, &http, &ample_writes());
        let signed_writes = std::sync::atomic::AtomicUsize::new(usize::MAX);
        let outcome = stow_oci::push_artifacts_with(
            &session,
            std::slice::from_ref(&plan),
            |oci_reference: String, manifest_digest: String| {
                signed_writes.store(
                    probe.write_arrivals().len(),
                    std::sync::atomic::Ordering::SeqCst,
                );
                sign(oci_reference, manifest_digest)
            },
        )
        .await
        .expect("push succeeds");
        assert_eq!(
            signed_writes.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "nothing was written before the node was signed"
        );

        let published = &outcome.published_by_reference[&plan.oci_reference];
        let (repo, tag) = split_reference(&plan.oci_reference).expect("tagged reference");
        for absent in [tag.clone(), manifest_file_name(&published.oci_digest)] {
            assert!(
                !manifests.join(&repo).join(&absent).exists(),
                "{absent} must never be published"
            );
        }
        let storage = bundle_tag(&plan.oci_reference, &published.bundle_digest);
        assert!(
            manifests.join(&repo).join(storage).exists(),
            "the bundle is tagged"
        );
    }

    /// A task's artifacts publish together: each signature completes only
    /// once both artifacts' signs are in flight, so a one-by-one publish
    /// times out instead of finishing.
    #[tokio::test]
    async fn artifacts_publish_concurrently() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let first = test_plan(root.path());
        let mut second = test_plan(root.path());
        second.oci_reference = second.oci_reference.replace("serde.1.0.0", "serde.1.0.1");
        assert_ne!(first.oci_reference, second.oci_reference);
        let (listen, _probe) = serve_probe_registry(root.path()).await;
        let sign = mock_sign();
        let both_signing = tokio::sync::Barrier::new(2);

        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = push_session(&listen, &http, &ample_writes());
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            stow_oci::push_artifacts_with(
                &session,
                &[first.clone(), second.clone()],
                |oci_reference: String, manifest_digest: String| {
                    let (sign, both_signing) = (&sign, &both_signing);
                    async move {
                        both_signing.wait().await;
                        sign(oci_reference, manifest_digest).await
                    }
                },
            ),
        )
        .await
        .expect("both artifacts reach signing together")
        .expect("push succeeds");

        assert_eq!(outcome.newly_pushed, 2);
        assert_eq!(
            outcome
                .published_by_reference
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
            vec![first.oci_reference.clone(), second.oci_reference.clone()]
        );
    }

    /// Either bundle blob's refusal prevents tagging the bundle.
    #[tokio::test]
    async fn failed_blob_upload_never_publishes_a_manifest() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let plan = test_plan(root.path());
        let (listen, probe) = serve_probe_registry(root.path()).await;
        probe.refuse(
            Method::POST,
            "/blobs/uploads",
            1,
            StatusCode::BAD_REQUEST,
            serde_json::json!({"errors": [{"code": "BLOB_UPLOAD_INVALID", "message": "refused"}]}),
        );
        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = push_session(&listen, &http, &ample_writes());
        let error = stow_oci::push_artifacts_with(&session, &[plan], mock_sign())
            .await
            .expect_err("refused blob");
        assert!(error.to_string().contains("400"), "{error}");
        assert!(probe.request_log().iter().all(|request| {
            request.method != Method::PUT || !request.path.contains("/manifests/")
        }));
    }

    /// Failed signing writes nothing, whether the node's bundle tag is new
    /// or already serves a signed bundle; nor does a signed manifest whose
    /// signature fails.
    #[tokio::test]
    async fn failed_signing_preserves_existing_and_absent_tags() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let plan = test_plan(root.path());
        let mut unpublished = test_plan(root.path());
        unpublished.oci_reference = unpublished
            .oci_reference
            .replace("serde.1.0.0", "serde.1.0.1");
        let (listen, probe) = serve_probe_registry(root.path()).await;
        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = push_session(&listen, &http, &ample_writes());
        let outcome =
            stow_oci::push_artifacts_with(&session, std::slice::from_ref(&plan), mock_sign())
                .await
                .expect("initial signed bundle");
        let digest = &outcome.published_by_reference[&plan.oci_reference].bundle_digest;
        let existing = session
            .reference(&bundle_tag(&plan.oci_reference, digest))
            .expect("bundle reference");
        let absent = session
            .reference(&bundle_tag(&unpublished.oci_reference, digest))
            .expect("new reference");
        let (manifest, digest) = session.pull_manifest(&existing).await.expect("manifest");
        let writes = || probe.write_arrivals().len();
        let before = writes();
        for plan in [&plan, &unpublished] {
            let error =
                stow_oci::push_artifacts_with(&session, std::slice::from_ref(plan), |_, _| async {
                    Err::<stow_types::bundle::BundleSignatureMaterial, _>(stow_types::stow_error!(
                        "signing refused"
                    ))
                })
                .await
                .expect_err("failed signature");
            assert!(error.to_string().contains("signing refused"), "{error}");
        }
        let records = session.reference("records-unpublished").expect("reference");
        let error = stow_oci::put_signed_manifest(&session, &records, &manifest, |_| async {
            Err::<(), _>(stow_types::stow_error!("signing refused"))
        })
        .await
        .expect_err("failed signature");
        assert!(error.to_string().contains("signing refused"), "{error}");
        assert_eq!(writes(), before, "failed signing writes nothing");
        assert_eq!(
            session.pull_manifest(&existing).await.expect("old tag"),
            (manifest, digest)
        );
        for tag in [&absent, &records] {
            assert!(
                session
                    .pull_manifest(tag)
                    .await
                    .expect_err("absent tag")
                    .is_not_found()
            );
        }
    }

    /// GHCR's cap shape — `429 TOOMANYREQUESTS` carrying
    /// `retry-after: 100ms` in the error body — refuses the first three
    /// blob uploads; the push still lands because the client retries the
    /// refused request, not the whole publish.
    #[tokio::test]
    async fn push_retries_rate_limited_uploads() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let plan = test_plan(root.path());
        let (listen, probe) = serve_probe_registry(root.path()).await;
        probe.rate_limit(Method::POST, "/blobs/uploads", 3);

        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = push_session(&listen, &http, &ample_writes());
        stow_oci::push_artifacts_with(&session, &[plan], mock_sign())
            .await
            .expect("push succeeds after retries");

        let uploads = probe
            .request_log()
            .iter()
            .filter(|record| {
                record.method == Method::POST && record.path.contains("/blobs/uploads")
            })
            .count();
        assert_eq!(uploads, 5, "three refused uploads retried, two accepted");
    }

    /// A registry that answers `202` + a session `Location` — the
    /// distribution spec's answer to a single `POST` it does not
    /// implement — still gets every blob through the commit `PUT`.
    #[tokio::test]
    async fn push_falls_back_to_the_upload_session_put() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let plan = test_plan(root.path());
        let (listen, probe) = serve_probe_registry(root.path()).await;
        probe.refuse_single_post();

        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = push_session(&listen, &http, &ample_writes());
        stow_oci::push_artifacts_with(&session, &[plan], mock_sign())
            .await
            .expect("push succeeds through commit PUTs");

        let count = |method: Method, marker: &str| {
            probe
                .request_log()
                .iter()
                .filter(|record| record.method == method && record.path.contains(marker))
                .count()
        };
        assert_eq!(
            count(Method::POST, "/blobs/uploads"),
            2,
            "each missing blob opened an upload session"
        );
        assert_eq!(
            count(Method::PUT, "/blobs/uploads/"),
            2,
            "each session committed with one PUT"
        );
        assert_eq!(
            count(Method::PUT, "/manifests/"),
            1,
            "manifest puts are unchanged by the upload fallback: the bundle alone"
        );
    }

    /// A `PUT` answer without `Docker-Content-Digest` makes the client
    /// read the manifest back under the pushed bytes' own digest and
    /// require the same bytes.
    #[tokio::test]
    async fn push_verifies_manifest_bytes_without_digest_header() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let plan = test_plan(root.path());
        let (listen, probe) = serve_probe_registry(root.path()).await;
        probe.omit_manifest_digest_header();

        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = push_session(&listen, &http, &ample_writes());
        stow_oci::push_artifacts_with(&session, &[plan], mock_sign())
            .await
            .expect("push verifies manifests by read-back");

        let read_backs = probe
            .request_log()
            .iter()
            .filter(|record| {
                record.method == Method::GET && record.path.contains("/manifests/sha256:")
            })
            .count();
        assert_eq!(
            read_backs, 1,
            "the bundle's manifest PUT verified by digest"
        );
    }

    /// A hostile registry serving forged manifest bytes under a real
    /// `Docker-Content-Digest` is rejected — whether the pull names the
    /// manifest by tag or by the digest the header claims.
    #[tokio::test]
    async fn pull_rejects_forged_manifest_bodies() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let (listen, probe) = serve_probe_registry(root.path()).await;

        let real =
            br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}"#;
        let forged =
            br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}"#;
        let real_digest = sha256_digest(real);
        probe.forge_manifest(&format!("{REPOSITORY}:forged-tag"), forged, &real_digest);
        probe.forge_manifest(&format!("{REPOSITORY}@{real_digest}"), forged, &real_digest);

        let base =
            stow_oci::RegistryBase::parse(&format!("http://{listen}")).expect("registry base");
        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = base.session(&test_cache_repository(), &http);

        let tag_reference = session.reference("forged-tag").expect("tag reference");
        let error = session
            .pull_manifest(&tag_reference)
            .await
            .expect_err("forged body under a tag is rejected");
        assert!(
            !error.is_not_found(),
            "a forged body is a refusal, not an absence: {error}"
        );

        let digest_reference = session
            .digest_reference(&real_digest)
            .expect("digest reference");
        let error = session
            .pull_manifest(&digest_reference)
            .await
            .expect_err("forged body under its claimed digest is rejected");
        assert!(
            !error.is_not_found(),
            "a forged body is a refusal, not an absence: {error}"
        );
    }

    /// Two tags whose manifests share a digest sign into the same
    /// `.sig` manifest — cosign's layout of one layer per signature.
    /// Both layers must land and verify, and re-publishing a tag must
    /// not grow the manifest.
    #[tokio::test]
    async fn shared_digest_signature_manifest_carries_every_tag() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let key_pair = sigstore::crypto::signing_key::SigStoreKeyPair::ECDSA(
            sigstore::crypto::signing_key::ecdsa::ECDSAKeys::new(
                sigstore::crypto::signing_key::ecdsa::EllipticCurve::P256,
            )
            .expect("ecdsa key pair"),
        );
        let signer = key_pair
            .to_sigstore_signer(&SigningScheme::ECDSA_P256_SHA256_ASN1)
            .expect("mock signer");
        let public_key_path = root.path().join("public.pem");
        write_public_key(&public_key_path, &key_pair)
            .await
            .expect("public key");

        let digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let tag_a = "folded.aarch64-apple-darwin.1.98.1";
        let tag_b = "folded.x86_64-pc-windows-msvc.1.98.1";
        for tag in [tag_a, tag_b, tag_a] {
            write_mock_signature(
                root.path(),
                &signer,
                &format!("{REFERENCE_BASE}:{tag}"),
                digest,
            )
            .await
            .expect("sign");
        }

        let (listen, _probe) = serve_probe_registry(root.path()).await;
        let base =
            stow_oci::RegistryBase::parse(&format!("http://{listen}")).expect("registry base");
        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = base.session(&test_cache_repository(), &http);
        let reference = session.reference(tag_a).expect("reference");
        let materials = stow_oci::pull_signature_materials(&session, &reference, digest)
            .await
            .expect("signature materials");
        assert_eq!(
            materials.len(),
            2,
            "one layer per tag — the byte-identical re-publish adds none"
        );

        let trust = stow_oci::verify::Trust::MockKey(public_key_path);
        for tag in [tag_a, tag_b] {
            stow_oci::verify::verify_materials(
                &trust,
                &format!("{REFERENCE_BASE}:{tag}"),
                digest,
                &materials,
                &build_identity(),
            )
            .unwrap_or_else(|error| panic!("{tag} must verify: {error}"));
        }
    }

    // ---- repack of nodes published one layer per file ----

    /// A mock signer with a known key, and the trust that accepts it.
    async fn keyed_signer(
        root: &std::path::Path,
    ) -> (
        impl Fn(
            String,
            String,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = stow_types::error::Result<
                            stow_types::bundle::BundleSignatureMaterial,
                        >,
                    > + Send,
            >,
        >,
        stow_oci::verify::Trust,
    ) {
        let key_pair = SigStoreKeyPair::ECDSA(
            sigstore::crypto::signing_key::ecdsa::ECDSAKeys::new(
                sigstore::crypto::signing_key::ecdsa::EllipticCurve::P256,
            )
            .expect("ecdsa key pair"),
        );
        let public_key_path = root.join("trusted.pem");
        write_public_key(&public_key_path, &key_pair)
            .await
            .expect("public key");
        let sign = move |oci_reference: String, manifest_digest: String| {
            let signer = key_pair
                .to_sigstore_signer(&SigningScheme::ECDSA_P256_SHA256_ASN1)
                .expect("mock signer");
            Box::pin(async move {
                mock_signature(&signer, &oci_reference, &manifest_digest)
                    .map(mock_signature_material)
            })
                as std::pin::Pin<
                    Box<
                        dyn std::future::Future<
                                Output = stow_types::error::Result<
                                    stow_types::bundle::BundleSignatureMaterial,
                                >,
                            > + Send,
                    >,
                >
        };
        (sign, stow_oci::verify::Trust::MockKey(public_key_path))
    }

    /// Publish `packed`'s node again in the retired layout — one zstd layer
    /// per file, `layer_bytes` standing in for the files' contents — signed
    /// by `sign`, as the bundle the retired assembler wrote: each layer at
    /// `files/<file name>`. Returns the record naming that bundle.
    async fn publish_retired_layout<S, Fut>(
        session: &stow_oci::RegistrySession,
        plan: &PlannedArtifact,
        packed: &ArtifactRecord,
        layer_bytes: &[u8],
        sign: &S,
    ) -> ArtifactRecord
    where
        S: Fn(String, String) -> Fut,
        Fut: std::future::Future<
                Output = stow_types::error::Result<stow_types::bundle::BundleSignatureMaterial>,
            >,
    {
        let node = stow_oci::pull_bundle(session, packed)
            .await
            .expect("packed bundle");
        let stored = stow_shim::compress(layer_bytes).expect("compress layer");
        let file = &plan.outputs[0].bundle_file;
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": STOW_ARTIFACT_CONFIG_MEDIA_TYPE,
                "digest": sha256_digest(&node.config_bytes),
                "size": node.config_bytes.len(),
            },
            "layers": [{
                "mediaType": format!("{}+zstd", file.media_type),
                "digest": sha256_digest(&stored),
                "size": stored.len(),
            }],
        }))
        .expect("manifest bytes");
        let oci_digest = sha256_digest(&manifest);
        let signature = sign(packed.oci_reference.clone(), oci_digest.clone())
            .await
            .expect("sign the retired manifest");
        let bundle_manifest = serde_json::to_vec(&ArtifactBundleManifest {
            oci_reference: packed.oci_reference.clone(),
            oci_digest: oci_digest.clone(),
            config: node.config.clone(),
            sigstore_signatures: vec![SigstoreSignature {
                payload_path: signature.payload_path.clone(),
                signature: signature.signature.clone(),
                certificate_pem: signature.certificate_pem.clone(),
                rekor_bundle_json: signature.rekor_bundle_json.clone(),
            }],
        })
        .expect("bundle manifest");
        let mut tar = tar::Builder::new(Vec::new());
        for (path, bytes) in [
            (
                STOW_BUNDLE_MANIFEST_PATH.to_owned(),
                bundle_manifest.as_slice(),
            ),
            (STOW_OCI_MANIFEST_PATH.to_owned(), manifest.as_slice()),
            (
                STOW_OCI_CONFIG_PATH.to_owned(),
                node.config_bytes.as_slice(),
            ),
            (
                signature.payload_path.clone(),
                signature.payload_bytes.as_slice(),
            ),
            (format!("files/{}", file.file_name), stored.as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(u64::try_from(bytes.len()).expect("entry size"));
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, path, bytes)
                .expect("append bundle entry");
        }
        let bundle = tar.into_inner().expect("retired bundle");
        let bundle_digest = sha256_digest(&bundle);
        session
            .push_blob(&bundle_digest, &bundle)
            .await
            .expect("push retired bundle");
        ArtifactRecord {
            oci_digest,
            bundle_digest,
            bundle_size: u64::try_from(bundle.len()).expect("bundle size"),
            ..packed.clone()
        }
    }

    /// A node stored one layer per file is repacked into exactly what a
    /// build now publishes — same pack, same manifest, same bundle — and
    /// a node already packed is left alone.
    #[tokio::test]
    async fn repack_turns_a_per_file_node_into_what_a_build_publishes() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let plan = test_plan(root.path());
        let (listen, _probe) = serve_probe_registry(root.path()).await;
        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = push_session(&listen, &http, &ample_writes());
        let (sign, trust) = keyed_signer(root.path()).await;

        let outcome = stow_oci::push_artifacts_with(&session, std::slice::from_ref(&plan), &sign)
            .await
            .expect("a build publishes");
        let packed = stow_types::upload_plan::build_artifact_records(
            std::slice::from_ref(&plan),
            &outcome.published_by_reference,
            &std::collections::BTreeMap::from([(plan.oci_reference.clone(), None)]),
        )
        .expect("records")
        .remove(0);

        assert_eq!(
            stow_oci::repack_record(&session, &trust, &build_identity(), &packed, &sign)
                .await
                .expect("a packed node is accepted"),
            None,
            "a node already packed is not rewritten"
        );

        for instance in [None, Some("0".repeat(64))] {
            let mut stale = packed.clone();
            stale.output_instance = instance;
            assert!(stow_oci::pull_bundle(&session, &stale).await.is_err());
        }
        let mut stale = packed.clone();
        stale
            .dependency_task_ids
            .push("unexpected-child".to_owned());
        assert!(stow_oci::pull_bundle(&session, &stale).await.is_err());

        let retired = publish_retired_layout(
            &session,
            &plan,
            &packed,
            b"the rlib the mock uploads",
            &sign,
        )
        .await;
        assert_ne!(retired.oci_digest, packed.oci_digest);
        let repacked =
            stow_oci::repack_record(&session, &trust, &build_identity(), &retired, &sign)
                .await
                .expect("the retired layout repacks")
                .expect("and is rewritten");
        assert_eq!(
            ArtifactRecord {
                bundle_digest: packed.bundle_digest.clone(),
                bundle_size: packed.bundle_size,
                ..repacked.clone()
            },
            packed,
            "repack preserves the node; a fresh signature may change bundle bytes"
        );
        stow_oci::pull_bundle(&session, &repacked)
            .await
            .expect("the repacked bundle reads")
            .verify(&trust, &build_identity())
            .expect("repacked signature verifies");

        assert_eq!(
            stow_oci::repack_record(&session, &trust, &build_identity(), &repacked, &sign)
                .await
                .expect("the repacked node is accepted"),
            None,
            "a second sweep finds nothing to do"
        );
    }

    /// The repack signs nothing it has not checked: a file that differs
    /// from the hash the signed config records, and a signature that is
    /// not the trusted one, each stop it before anything is published.
    #[tokio::test]
    async fn repack_refuses_a_tampered_file_and_an_untrusted_signature() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let plan = test_plan(root.path());
        let (listen, probe) = serve_probe_registry(root.path()).await;
        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = push_session(&listen, &http, &ample_writes());
        let (sign, trust) = keyed_signer(root.path()).await;

        let outcome = stow_oci::push_artifacts_with(&session, std::slice::from_ref(&plan), &sign)
            .await
            .expect("a build publishes");
        let packed = stow_types::upload_plan::build_artifact_records(
            std::slice::from_ref(&plan),
            &outcome.published_by_reference,
            &std::collections::BTreeMap::from([(plan.oci_reference.clone(), None)]),
        )
        .expect("records")
        .remove(0);

        let tampered =
            publish_retired_layout(&session, &plan, &packed, b"not the rlib", &sign).await;
        let manifest_puts = || {
            probe
                .request_log()
                .iter()
                .filter(|record| {
                    record.method == Method::PUT && record.path.contains("/manifests/")
                })
                .count()
        };
        let puts_before = manifest_puts();
        let error = stow_oci::repack_record(&session, &trust, &build_identity(), &tampered, &sign)
            .await
            .expect_err("a file the config does not record is refused");
        assert!(
            error.to_string().contains("the signed config records"),
            "{error}"
        );

        let untrusted = publish_retired_layout(
            &session,
            &plan,
            &packed,
            b"the rlib the mock uploads",
            &mock_sign(),
        )
        .await;
        let error = stow_oci::repack_record(&session, &trust, &build_identity(), &untrusted, &sign)
            .await
            .expect_err("a signature of another key is refused");
        assert!(
            error.to_string().contains("verify the signature"),
            "{error}"
        );
        assert_eq!(
            manifest_puts(),
            puts_before,
            "a refused node pushes nothing"
        );
    }

    // ---- signature publication and absence tests ----

    /// How many `GET /manifests/{signature_tag}` requests the served
    /// registry saw — the pulls a signature read made.
    fn signature_manifest_pulls(probe: &RegistryProbe, signature_tag: &str) -> usize {
        let path = format!("/v2/{REPOSITORY}/manifests/{signature_tag}");
        probe
            .request_log()
            .iter()
            .filter(|record| record.method == Method::GET && record.path == path)
            .count()
    }

    /// Bundle assembly uses the signer's material even when signature
    /// reads remain unavailable after publication.
    #[tokio::test]
    async fn publication_does_not_read_back_its_signature() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        let plan = test_plan(root.path());
        let (listen, probe) = serve_probe_registry(root.path()).await;
        probe.manifest_unknown(Method::GET, "/manifests/sha256-", usize::MAX);
        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = push_session(&listen, &http, &ample_writes());
        let outcome = stow_oci::push_artifacts_with(&session, &[plan], mock_sign())
            .await
            .expect("publish without signature read-back");
        let artifact = outcome
            .published_by_reference
            .values()
            .next()
            .expect("artifact");
        assert_eq!(
            signature_manifest_pulls(&probe, &sigstore_signature_tag(&artifact.oci_digest)),
            0
        );
        assert!(!artifact.bundle_digest.is_empty());
    }

    /// A signature nobody pushed is absent, not retryable — the plain
    /// read asks once and takes the `404` as the answer.
    #[tokio::test]
    async fn a_published_signature_that_is_absent_is_not_retried() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().expect("registry root");
        // The package exists — only the signature is absent; a missing
        // package is GHCR's anonymous `403 DENIED` instead (stow#844).
        std::fs::create_dir_all(root.path().join("manifests").join(REPOSITORY))
            .expect("package dir");
        let (listen, probe) = serve_probe_registry(root.path()).await;
        let digest = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        let signature_tag = sigstore_signature_tag(digest);
        probe.manifest_unknown(
            Method::GET,
            &format!("/manifests/{signature_tag}"),
            usize::MAX,
        );

        let base =
            stow_oci::RegistryBase::parse(&format!("http://{listen}")).expect("registry base");
        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let session = base.session(&test_cache_repository(), &http);
        let tag = "serde.1.0.0-x86_64-linux-gnu-1_98.0-000000-aabbccddeeff0011";
        let reference = session.reference(tag).expect("reference");
        let error = stow_oci::pull_signature_materials(&session, &reference, digest)
            .await
            .expect_err("an absent signature is the answer, not a retry");
        assert_eq!(
            signature_manifest_pulls(&probe, &signature_tag),
            1,
            "one pull and the 404 is final"
        );
        assert!(
            error
                .to_string()
                .contains(&format!("{REPOSITORY}:{signature_tag}")),
            "the error names the signature reference: {error}"
        );
    }

    // ---- stow#523 demand-fixture provider tests ----

    /// The checked-in `edge/templates/demand_feed.sql` rendered at a
    /// known hour — `'miss'`/`'semantic'`/`'graph'` literals precede
    /// the timestamp in the real WHERE clause, so the extraction must
    /// key off `toDateTime('…')`, never off quote position.
    fn rendered_feed_query(hour_sql_literal: &str) -> String {
        // Compile-time literal of the checked-in template — the test
        // renders the exact query the edge posts, never a paraphrase.
        const TEMPLATE: &str = include_str!("../../edge/templates/demand_feed.sql");
        TEMPLATE.replace("{{ hour.sql_literal() }}", hour_sql_literal)
    }

    #[test]
    fn demand_hour_from_the_real_rendered_template() {
        let query = rendered_feed_query("2020-01-01 05");
        assert!(
            query.contains("'miss'") && query.contains("'semantic'"),
            "identity literals precede the hour in the real query"
        );
        assert_eq!(
            demand_query_hour(&query).expect("valid bound"),
            Some("2020-01-01T05".to_owned())
        );
    }

    #[test]
    fn demand_hour_rejects_malformed_and_ambiguous_bounds() {
        // One bound only — ambiguous.
        let single =
            "SELECT 1 FROM stow_cache_misses WHERE timestamp >= toDateTime('2020-01-01 05:00:00')";
        assert!(demand_query_hour(single).is_err());
        // Not the canonical hourly `:00:00` timestamp.
        let off_hour = rendered_feed_query("2020-01-01 05").replace("05:00:00", "05:30:00");
        assert!(demand_query_hour(&off_hour).is_err());
        // Two DIFFERENT bounds — no canonical hour to serve.
        let divergent = "timestamp >= toDateTime('2020-01-01 05:00:00') AND timestamp < toDateTime('2020-01-01 06:00:00')";
        assert!(demand_query_hour(divergent).is_err());
        // A third bound makes the pair ambiguous even when the first
        // two agree.
        let three = "toDateTime('2020-01-01 05:00:00') + toDateTime('2020-01-01 05:00:00') + toDateTime('2020-01-01 06:00:00')";
        assert!(demand_query_hour(three).is_err());
        // Unterminated call — no closing `')` at all.
        let unterminated = "timestamp >= toDateTime('2020-01-01 05:00:00";
        assert!(demand_query_hour(unterminated).is_err());
        // Malformed closers: the quote closes but `')` never arrives;
        // and an arg that runs to end-of-string with no close at all.
        // (A call missing the OPENING quote has no `toDateTime('`
        // marker at all — it takes the same `Ok(None)` no-marker path
        // as the stats queries, covered below.)
        assert!(demand_query_hour("toDateTime('2020-01-01 05:00:00' x)").is_err());
        assert!(demand_query_hour("toDateTime('2020-01-01 05:00:00").is_err());
        // Garbage argument.
        let garbage = "toDateTime('not-a-date') + toDateTime('not-a-date')";
        assert!(demand_query_hour(garbage).is_err());
        // No toDateTime at all — not a demand query.
        let stats = "SELECT count() FROM stow_cache_misses";
        assert_eq!(demand_query_hour(stats), Ok(None));
    }

    /// One shared current-thread runtime for the sync tests that
    /// drive the production async handler/log helpers.
    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(future)
    }

    #[test]
    fn demand_query_log_writes_one_record_per_call() {
        // tempfile::TempDir owns a unique directory and drops it — no
        // fixed temp_dir()+PID path, no stale records between runs.
        let root = tempfile::TempDir::new().expect("temp dir");
        let log_path = root.path().join("demand-queries.log");
        let root_path = root.path().to_path_buf();
        block_on(async move {
            log_demand_query(&root_path, "2020-01-01T05", true)
                .await
                .expect("log write");
            log_demand_query(&root_path, "2020-01-01T06", false)
                .await
                .expect("log write");
            let log = tokio::fs::read_to_string(&log_path).await.expect("log");
            let lines: Vec<&str> = log.lines().collect();
            assert_eq!(lines.len(), 2);
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(lines[0]).expect("jsonl")["hour"],
                "2020-01-01T05"
            );
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(lines[1]).expect("jsonl")["served"],
                false
            );
        });
    }

    #[test]
    fn demand_fixture_hit_and_miss_through_the_handler() {
        let root = tempfile::TempDir::new().expect("temp dir");
        let fixtures = root.path().join("fixtures");
        std::fs::create_dir_all(&fixtures).expect("fixtures dir");
        std::fs::write(fixtures.join("2020-01-01T05.json"), b"{\"data\":[]}").expect("fixture");
        let state = MockRegistryState {
            registry_root: root.path().to_path_buf(),
            token_realm: "http://127.0.0.1/token".to_owned(),
            tokens: Arc::new(Mutex::new(TokenState::default())),
            requests: None,
            refusals: None,
            toggles: None,
            demand_fixtures: Some(fixtures),
            oidc_key: crate::oidc::signing_key(),
        };
        let body = rendered_feed_query("2020-01-01 05");
        let miss_body = rendered_feed_query("2020-01-01 07");
        let log_path = root.path().join("demand-queries.log");
        block_on(async move {
            // Hit: the verbatim fixture body answers.
            let response = analytics_engine_sql(axum::extract::State(state.clone()), body).await;
            assert_eq!(response.status(), StatusCode::OK);
            // Miss: a provider 500, and the log still records the query.
            let response = analytics_engine_sql(axum::extract::State(state), miss_body).await;
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let log = tokio::fs::read_to_string(&log_path).await.expect("log");
            assert_eq!(log.lines().count(), 2);
            assert!(log.contains("\"served\":false"));
        });
    }

    /// The watchdog's overload query (`stow_cache_misses` +
    /// `index1='#fault'`, stow#888) gets the three scripted answers its
    /// cases need, keyed on the account the SQL base path carries:
    /// `overloaded` breaches, `empty` is the dead dataset, and anything
    /// else — including the unscoped route — is live and clear.
    #[test]
    fn watchdog_fault_query_answers_the_three_scripted_cases() {
        let root = tempfile::TempDir::new().expect("temp dir");
        let state = MockRegistryState {
            registry_root: root.path().to_path_buf(),
            token_realm: "http://127.0.0.1/token".to_owned(),
            tokens: Arc::new(Mutex::new(TokenState::default())),
            requests: None,
            refusals: None,
            toggles: None,
            demand_fixtures: None,
            oidc_key: crate::oidc::signing_key(),
        };
        let sql = "SELECT sumIf(_sample_interval * double1, index1 = '#fault' AND blob1 = 'overloaded') AS events, count() AS points FROM stow_cache_misses WHERE timestamp >= NOW() - INTERVAL '1' HOUR FORMAT JSON";
        block_on(async move {
            for (account, events, points) in [
                (Some("mock-overloaded-account"), "3", "17"),
                (Some("mock-empty-account"), "0", "0"),
                (Some("mock-live-account"), "0", "42"),
                (None, "0", "42"),
            ] {
                let response = analytics_engine_sql_answer(&state, account, sql).await;
                assert_eq!(response.status(), StatusCode::OK, "{account:?}");
                let bytes = to_bytes(response.into_body(), usize::MAX)
                    .await
                    .expect("body");
                let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
                assert_eq!(json["data"][0]["events"], events, "{account:?}");
                assert_eq!(json["data"][0]["points"], points, "{account:?}");
            }
        });
    }
}
