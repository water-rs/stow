//! Read-only inventory verification for a pinned slice. A bitmap over the
//! sorted distinct bundle digests keeps the selection within Actions inputs.
use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use serde::Deserialize;
use stow_oci::{RegistryBase, RegistryHttp, RegistrySession, TransportPolicy};
use stow_types::{
    bundle::ArtifactBlobConfig,
    error::Result,
    identity::{TargetTriple, WireRustcVersion},
    index::{ArtifactIndex, ArtifactIndexRow, index_tag},
    registry::{cache_repository, sha256_digest, verify_oci_digest},
    trusted_builder::TrustedWorkflow,
};

use crate::fetch;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    target: TargetTriple,
    rustc: WireRustcVersion,
    manifest: String,
    bitmap: String,
    /// Digest of the selected, sorted, fixed-width OCI digests.
    selected: String,
}

struct Invocations<'a> {
    first: &'a ArtifactIndexRow,
    others: Vec<&'a ArtifactIndexRow>,
}

fn inventory<'a>(
    rows: impl IntoIterator<Item = &'a ArtifactIndexRow>,
) -> Result<BTreeMap<&'a str, Invocations<'a>>> {
    use std::collections::btree_map::Entry;
    let mut unique = BTreeMap::new();
    for row in rows {
        let digest = row.bundle_digest.as_str();
        match unique.entry(digest) {
            Entry::Vacant(slot) => {
                slot.insert(Invocations {
                    first: row,
                    others: Vec::new(),
                });
            }
            Entry::Occupied(mut slot) => {
                let group = slot.get_mut();
                let prior = group.first;
                if prior.compile_key != row.compile_key
                    || prior.output_instance != row.output_instance
                    || prior.bundle_size != row.bundle_size
                    || prior.c_metadata != row.c_metadata
                    || prior.crate_name != row.crate_name
                {
                    return Err(stow_types::stow_error!("conflicting rows for {digest}"));
                }
                group.others.push(row);
            }
        }
    }
    Ok(unique)
}

fn select<T>(rows: BTreeMap<&str, T>, bits: &[u8], expected: &str) -> Result<Vec<T>> {
    let n = rows.len();
    if bits.len() != n.div_ceil(8) || (n % 8 != 0 && bits[n / 8] >> (n % 8) != 0) {
        return Err(stow_types::stow_error!("invalid bitmap for {n} bundles"));
    }
    let (names, selected): (String, Vec<_>) = rows
        .into_iter()
        .enumerate()
        .filter(|(i, _)| bits[i / 8] & (1 << (i % 8)) != 0)
        .map(|(_, pair)| pair)
        .unzip();
    if selected.is_empty() || sha256_digest(names.as_bytes()) != expected {
        return Err(stow_types::stow_error!(
            "bundle selection does not match the requested inventory"
        ));
    }
    Ok(selected)
}

async fn download(
    session: &RegistrySession,
    row: &ArtifactIndexRow,
) -> Result<fetch::ArtifactBundle> {
    let digest = &row.bundle_digest;
    let bytes = session.pull_blob(digest).await?;
    if bytes.len() as u64 != row.bundle_size {
        return Err(stow_types::stow_error!("size mismatch for {digest}"));
    }
    let key = digest.to_owned();
    let bytes = smol::unblock(move || {
        verify_oci_digest(&bytes, &key)?;
        Ok::<_, stow_types::error::Error>(bytes)
    })
    .await?;
    fetch::parse_downloaded_bundle(bytes, digest).await
}

async fn verify_rows(
    session: &RegistrySession,
    trust: &super::Trust,
    plan: &Selection,
    rows: Invocations<'_>,
) -> Result<(String, ([String; 2], ArtifactBlobConfig))> {
    let row = rows.first;
    let digest = &row.bundle_digest;
    let bundle = download(session, row).await?;
    fetch::validate_bundle_identity(
        &bundle,
        row.crate_name.as_str(),
        row.c_metadata.as_str(),
        plan.target.as_str(),
        plan.rustc.as_str(),
    )?;
    let material = trust.sigstore()?;
    let manifest = smol::unblock(move || {
        super::verify_bundle_signature_github_ci_blocking(&material, &bundle)?;
        Ok::<_, stow_types::error::Error>(bundle.manifest)
    })
    .await?;
    let config = manifest.config;
    // One digest can be shared by several invocations. Check every
    // spelling against the same verified files before counting it once.
    let instance = row.verify_config(&config)?;
    for candidate in rows.others {
        candidate.verify_config(&config)?;
    }
    if config.native_archive.is_some() {
        return Err(stow_types::stow_error!(
            "unexpected signed output for {digest}"
        ));
    }
    Ok((digest.clone(), ([manifest.oci_digest, instance], config)))
}

#[test]
#[ignore = "read a signed inventory selection from stdin on the audit runner"]
fn audit() -> Result<()> {
    let plan: Selection = serde_json::from_reader(std::io::stdin().lock())?;
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("set TLS provider");
    let receipts = tokio::runtime::Runtime::new()?.block_on(verify(&plan))?;
    let mut writer = zstd::Encoder::new(std::fs::File::create_new("receipts.json.zst")?, 0)?;
    serde_json::to_writer(&mut writer, &receipts)?;
    writer.finish()?;
    Ok(())
}

async fn verify(plan: &Selection) -> Result<BTreeMap<String, ([String; 2], ArtifactBlobConfig)>> {
    let repo = cache_repository(&plan.rustc);
    let (http, trust) = tokio::try_join!(
        RegistryHttp::new(TransportPolicy::PATIENT),
        stow_oci::verify::records_trust()
    )?;
    let session = RegistryBase::production()?.session(&repo, &http);
    let tag = index_tag(plan.target.as_str(), plan.rustc.as_str());
    let pulled = stow_oci::pull_index_by_digest(&session, &plan.manifest).await?;
    assert_eq!(pulled.manifest_digest, plan.manifest);
    stow_oci::verify_artifact_signature(
        &session,
        &trust,
        &session.reference(&tag)?,
        &repo.reference(&tag),
        &pulled.manifest_digest,
        &super::ReleaseIdentity::new(TrustedWorkflow::INDEX),
    )
    .await?;
    let index = smol::unblock(move || ArtifactIndex::decode(&pulled.bytes)).await?;
    assert!(!index.header.provisional);
    assert_eq!(index.header.target, plan.target);
    assert_eq!(index.header.rustc_version, plan.rustc);
    let rows = inventory(index.rows.iter().chain(&index.build_scripts))?;
    let selected = select(rows, &STANDARD.decode(&plan.bitmap)?, &plan.selected)?;
    let count = selected.len();
    let receipts = stream::iter(selected)
        .map(|rows| verify_rows(&session, &trust, plan, rows))
        .buffer_unordered(std::thread::available_parallelism()?.get())
        .try_collect::<BTreeMap<_, _>>()
        .await?;
    assert_eq!(receipts.len(), count);
    Ok(receipts)
}

#[test]
fn selection_is_exact() {
    let rows = BTreeMap::from([("c", 3), ("b", 2), ("a", 1)]);
    let expected = sha256_digest(b"ac");
    for invalid in [&[][..], &[5, 0], &[13], &[3], &[0]] {
        assert!(select(rows.clone(), invalid, &expected).is_err());
    }
    assert_eq!(select(rows, &[5], &expected).unwrap(), [1, 3]);
}

#[tokio::test]
async fn bytes_must_match_both_digest_and_pack() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let bytes = fetch::tests::sample_bundle_tar();
    let mut row = crate::index::index_test_row("aabbccddeeff0011");
    row.bundle_size = bytes.len() as u64;
    row.bundle_digest = sha256_digest(&bytes);
    let truncated = bytes[..bytes.len() / 2].to_vec();
    let short = sha256_digest(&truncated);
    let mut damaged = bytes.clone();
    damaged[0] ^= 1;
    let mut replies = [bytes, damaged, truncated.clone(), truncated].into_iter();
    let registry = crate::test_edge::serve_with(move |line, _| {
        let body = if line.starts_with("GET /v2/ ") {
            Vec::new()
        } else {
            assert!(line.contains("/blobs/"));
            replies.next().unwrap()
        };
        crate::test_edge::Reply::new("200 OK", body)
    });
    let http = RegistryHttp::new(TransportPolicy::PATIENT).await.unwrap();
    let repo = cache_repository(&WireRustcVersion::parse("1.91.1").unwrap());
    let session = RegistryBase::parse(registry.url())
        .unwrap()
        .session(&repo, &http);
    download(&session, &row).await.unwrap();
    assert!(
        download(&session, &row)
            .await
            .unwrap_err()
            .to_string()
            .contains("digest mismatch")
    );
    assert!(
        download(&session, &row)
            .await
            .unwrap_err()
            .to_string()
            .contains("size mismatch")
    );
    row.bundle_size /= 2;
    row.bundle_digest = short;
    assert!(download(&session, &row).await.is_err());
    assert_eq!(
        registry
            .requests()
            .iter()
            .filter(|line| line.contains("/blobs/"))
            .count(),
        4
    );
}

#[test]
fn duplicate_digests_must_agree() {
    let row = crate::index::index_test_row("1234567890abcdef");
    let mut other = row.clone();
    other.unit_shape.invocation = stow_types::public_cache::UnitInvocation::Target;
    let groups = inventory([&row, &other]).unwrap();
    assert_eq!(groups.len(), 1);
    let group = &groups[row.bundle_digest.as_str()];
    assert_eq!(group.first, &row);
    assert_eq!(group.others, [&other]);
    other.output_instance = None;
    assert!(inventory([&row, &other]).is_err());
}
