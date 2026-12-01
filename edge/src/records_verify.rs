//! Shared signed-records manifest verification for the webhook and
//! in-edge reconciliation paths (stow#526, stow#1071).
//!
//! Both `POST /api/v1/github/workflow-run` (`webhook.rs`) and the scheduler's
//! lost-delivery reconcile (`scheduler/routes.rs`) call this verifier before
//! authorizing a successful build completion. An unsigned manifest or one
//! carrying plausible annotations without a valid signature binding the
//! canonical unsigned manifest digest, OCI reference, and pinned build
//! workflow identity is always rejected.

use base64::Engine as _;
#[cfg(not(target_arch = "wasm32"))]
use p256::ecdsa::signature::Verifier as _;
#[cfg(not(target_arch = "wasm32"))]
use p256::pkcs8::DecodePublicKey as _;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use stow_types::records::{
    BuildRun, RECORDS_ARTIFACT_TYPE, RECORDS_SIGNATURES_ANNOTATION, RECORDS_TASK_ID_ANNOTATION,
    RecordsSignature, RecordsSignatureEnvelope, records_tag,
};
use stow_types::registry::{cache_repository, sha256_digest};
use stow_types::trusted_builder::{CERTIFICATE_ISSUER, TrustedWorkflow};
use x509_cert::Certificate;
use x509_cert::der::asn1::Utf8StringRef;
use x509_cert::der::pem::PemLabel as _;
use x509_cert::der::{Decode as _, Encode as _, oid::ObjectIdentifier};
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

/// Trust policy governing how [`verify_records_manifest`] checks embedded
/// signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustMode {
    /// Production policy: require a Fulcio leaf certificate with the GitHub
    /// Actions OIDC issuer and a SAN matching [`TrustedWorkflow::BUILD`], a
    /// matching Rekor `hashedrekord` bundle whose integrated time falls inside
    /// the certificate's validity window, and a valid cryptographic signature
    /// over the cosign `SimpleSigning` payload.
    FulcioBuildWorkflow,
    /// Local mock-stack policy (only enabled when `STOW_LOCAL_CI_URL` is set):
    /// still enforces full outer/inner manifest coherence, canonical
    /// `signed_manifest` digest binding, `SimpleSigning` `docker-reference`
    /// and `docker-manifest-digest` binding, and a non-empty base64 signature.
    MockEnvelope,
}

/// Outcome of verifying a run's records artifact in GHCR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordsVerdict {
    /// Records manifest exists and verified cleanly.
    Verified,
    /// Tag (or package) does not exist in GHCR (`404` / `403 DENIED`).
    Missing,
    /// Manifest exists but failed structural, digest, identity, or signature
    /// verification; never authorizes completion.
    Invalid(String),
}

/// Shared verifier seam for a run's signed records artifact in GHCR — used by
/// BOTH `POST /api/v1/github/workflow-run` (`webhook.rs`) and the scheduler's
/// lost-delivery reconcile (`scheduler/routes.rs`, stow#526, stow#1071).
pub trait RecordsVerifier: Sync {
    /// Transient registry fetch error — never conflated with [`RecordsVerdict::Missing`]
    /// or [`RecordsVerdict::Invalid`].
    type Error: std::fmt::Display;

    /// Verify GHCR's records artifact for this exact `build` of `task_id`.
    fn verify_records_artifact<'a>(
        &'a self,
        rustc_version: &'a str,
        task_id: &'a str,
        build: BuildRun,
    ) -> impl std::future::Future<Output = Result<RecordsVerdict, Self::Error>> + Send + 'a;
}

#[cfg(target_arch = "wasm32")]
impl RecordsVerifier for crate::api::GhcrConfig {
    type Error = crate::ghcr::FetchError;

    fn verify_records_artifact<'a>(
        &'a self,
        rustc_version: &'a str,
        task_id: &'a str,
        build: BuildRun,
    ) -> impl std::future::Future<Output = Result<RecordsVerdict, Self::Error>> + Send + 'a {
        use skyzen_cloudflare::worker::send::IntoSendFuture as _;
        async move {
            crate::ghcr::verify_records_artifact(
                self,
                rustc_version,
                task_id,
                build,
                &crate::fetch_guard::OutboundPool::new(),
            )
            .await
        }
        .into_send()
    }
}

const FULCIO_OIDC_ISSUER_V1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.1");
const FULCIO_OIDC_ISSUER_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.8");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const MOCK_CERTIFICATE: &str = "mock-local";
const HASHED_REKORD_KIND: &str = "hashedrekord";
const HASHED_REKORD_SHA256: &str = "sha256";

#[derive(Debug, Deserialize)]
struct OciManifest {
    #[serde(rename = "artifactType")]
    artifact_type: Option<String>,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
    annotations: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: i64,
}

#[derive(Debug, Deserialize)]
struct SimpleSigningPayload {
    critical: SimpleSigningCritical,
}

#[derive(Debug, Deserialize)]
struct SimpleSigningCritical {
    identity: SimpleSigningIdentity,
    image: SimpleSigningImage,
}

#[derive(Debug, Deserialize)]
struct SimpleSigningIdentity {
    #[serde(rename = "docker-reference")]
    docker_reference: String,
}

#[derive(Debug, Deserialize)]
struct SimpleSigningImage {
    #[serde(rename = "docker-manifest-digest")]
    docker_manifest_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RekorBundle {
    payload: RekorPayload,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RekorPayload {
    body: String,
    integrated_time: i64,
}

#[derive(Debug, Deserialize)]
struct HashedRekordBody {
    kind: String,
    spec: HashedRekordSpec,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HashedRekordSpec {
    signature: HashedRekordSignature,
    data: HashedRekordData,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HashedRekordSignature {
    content: String,
    public_key: HashedRekordPublicKey,
}

#[derive(Debug, Deserialize)]
struct HashedRekordPublicKey {
    content: String,
}

#[derive(Debug, Deserialize)]
struct HashedRekordData {
    hash: HashedRekordHash,
}

#[derive(Debug, Deserialize)]
struct HashedRekordHash {
    algorithm: String,
    value: String,
}

/// Verify a fetched GHCR records manifest JSON body for `(rustc_version,
/// task_id, build)` under `trust_mode`.
///
/// Enforces:
/// 1. Outer manifest `artifactType == RECORDS_ARTIFACT_TYPE`, single layer of
///    `RECORDS_ARTIFACT_TYPE`, and `RECORDS_TASK_ID_ANNOTATION == task_id`.
/// 2. Inline `RECORDS_SIGNATURES_ANNOTATION` decodes as a non-empty
///    [`RecordsSignatureEnvelope`].
/// 3. Inner `envelope.signed_manifest` matches the outer `artifactType`,
///    `task_id`, and single layer `(mediaType, digest, size)`.
/// 4. At least one embedded signature binds the canonical OCI reference
///    (`ghcr.io/water-rs/stow-cache-v2-<rustc>:<records_tag>`) and
///    `sha256(envelope.signed_manifest)`, and passes `trust_mode`.
#[must_use]
pub async fn verify_records_manifest(
    body: &str,
    rustc_version: &str,
    task_id: &str,
    build: BuildRun,
    trust_mode: TrustMode,
) -> RecordsVerdict {
    let Ok(rustc) = stow_types::identity::WireRustcVersion::parse(rustc_version) else {
        return RecordsVerdict::Invalid(format!("malformed records rustc {rustc_version:?}"));
    };
    let expected_reference =
        cache_repository(&rustc).reference(&records_tag(rustc_version, task_id, build));
    let manifest: OciManifest = match serde_json::from_str(body) {
        Ok(manifest) => manifest,
        Err(error) => {
            return RecordsVerdict::Invalid(format!("parse records manifest JSON: {error}"));
        }
    };
    let (envelope, signed_digest) = match parse_coherent_envelope(&manifest, task_id) {
        Ok(parsed) => parsed,
        Err(reason) => return RecordsVerdict::Invalid(reason),
    };
    let mut last_error = String::from("no signature entries in envelope");
    for signature in &envelope.signatures {
        match verify_one_signature(signature, &expected_reference, &signed_digest, trust_mode).await
        {
            Ok(()) => return RecordsVerdict::Verified,
            Err(reason) => last_error = reason,
        }
    }
    RecordsVerdict::Invalid(format!(
        "records manifest for {task_id} failed signature verification: {last_error}"
    ))
}

fn parse_coherent_envelope(
    outer: &OciManifest,
    expected_task_id: &str,
) -> Result<(RecordsSignatureEnvelope, String), String> {
    if outer.artifact_type.as_deref() != Some(RECORDS_ARTIFACT_TYPE) {
        return Err(format!(
            "outer records manifest has artifactType {:?}, expected {RECORDS_ARTIFACT_TYPE}",
            outer.artifact_type
        ));
    }
    let annotations = outer
        .annotations
        .as_ref()
        .ok_or_else(|| "records manifest carries no annotations".to_owned())?;
    let outer_task_id = annotations
        .get(RECORDS_TASK_ID_ANNOTATION)
        .ok_or_else(|| format!("records manifest lacks {RECORDS_TASK_ID_ANNOTATION}"))?;
    if outer_task_id != expected_task_id {
        return Err(format!(
            "records manifest names task {outer_task_id}, expected {expected_task_id}"
        ));
    }
    let envelope_json = annotations
        .get(RECORDS_SIGNATURES_ANNOTATION)
        .ok_or_else(|| format!("records manifest lacks {RECORDS_SIGNATURES_ANNOTATION}"))?;
    let envelope: RecordsSignatureEnvelope = serde_json::from_str(envelope_json)
        .map_err(|error| format!("decode {RECORDS_SIGNATURES_ANNOTATION}: {error}"))?;
    if envelope.signatures.is_empty() {
        return Err(format!("{RECORDS_SIGNATURES_ANNOTATION} is empty"));
    }
    let [outer_layer] = outer.layers.as_slice() else {
        return Err(format!(
            "records manifest has {} layers, expected 1",
            outer.layers.len()
        ));
    };
    if outer_layer.media_type != RECORDS_ARTIFACT_TYPE {
        return Err(format!(
            "records manifest layer mediaType is {}, expected {RECORDS_ARTIFACT_TYPE}",
            outer_layer.media_type
        ));
    }

    let inner: OciManifest = serde_json::from_str(&envelope.signed_manifest)
        .map_err(|error| format!("decode signed inner manifest: {error}"))?;
    if inner.artifact_type.as_deref() != Some(RECORDS_ARTIFACT_TYPE) {
        return Err(format!(
            "signed inner manifest has artifactType {:?}",
            inner.artifact_type
        ));
    }
    let inner_task_id = inner
        .annotations
        .as_ref()
        .and_then(|map| map.get(RECORDS_TASK_ID_ANNOTATION))
        .ok_or_else(|| format!("signed inner manifest lacks {RECORDS_TASK_ID_ANNOTATION}"))?;
    if inner_task_id != expected_task_id {
        return Err(format!(
            "signed inner manifest names task {inner_task_id}, expected {expected_task_id}"
        ));
    }
    let [inner_layer] = inner.layers.as_slice() else {
        return Err(format!(
            "signed inner manifest has {} layers, expected 1",
            inner.layers.len()
        ));
    };
    if inner_layer.media_type != outer_layer.media_type
        || inner_layer.digest != outer_layer.digest
        || inner_layer.size != outer_layer.size
    {
        return Err(format!(
            "signed inner manifest layer {} ({} B) disagrees with outer layer {} ({} B)",
            inner_layer.digest, inner_layer.size, outer_layer.digest, outer_layer.size
        ));
    }
    let signed_digest = sha256_digest(envelope.signed_manifest.as_bytes());
    Ok((envelope, signed_digest))
}

async fn verify_one_signature(
    signature: &RecordsSignature,
    expected_reference: &str,
    signed_digest: &str,
    trust_mode: TrustMode,
) -> Result<(), String> {
    let payload: SimpleSigningPayload = serde_json::from_str(&signature.payload)
        .map_err(|error| format!("parse SimpleSigning payload: {error}"))?;
    if payload.critical.identity.docker_reference != expected_reference {
        return Err(format!(
            "signature docker-reference mismatch: expected {expected_reference}, got {}",
            payload.critical.identity.docker_reference
        ));
    }
    if payload.critical.image.docker_manifest_digest != signed_digest {
        return Err(format!(
            "signature docker-manifest-digest mismatch: expected {signed_digest}, got {}",
            payload.critical.image.docker_manifest_digest
        ));
    }
    let sig_bytes = decode_base64(&signature.signature, "signature")?;
    if sig_bytes.is_empty() {
        return Err("empty signature bytes".to_owned());
    }

    match trust_mode {
        TrustMode::MockEnvelope => {
            if signature.certificate_pem != MOCK_CERTIFICATE {
                return Err(format!(
                    "mock envelope expected `{MOCK_CERTIFICATE}` marker, got {:?}",
                    signature.certificate_pem
                ));
            }
            Ok(())
        }
        TrustMode::FulcioBuildWorkflow => verify_fulcio_signature(signature, &sig_bytes).await,
    }
}

fn decode_certificate_pem(pem_bytes: &[u8], what: &str) -> Result<Vec<u8>, String> {
    let (label, der) = x509_cert::der::pem::decode_vec(pem_bytes)
        .map_err(|error| format!("parse {what}: {error}"))?;
    if label != Certificate::PEM_LABEL {
        return Err(format!(
            "parse {what}: unexpected PEM label `{label}`, expected `{}`",
            Certificate::PEM_LABEL
        ));
    }
    Ok(der)
}

async fn verify_fulcio_signature(
    signature: &RecordsSignature,
    sig_bytes: &[u8],
) -> Result<(), String> {
    if signature.certificate_pem == MOCK_CERTIFICATE {
        return Err("mock-local certificate rejected in production mode".to_owned());
    }
    let cert_der =
        decode_certificate_pem(signature.certificate_pem.as_bytes(), "Fulcio certificate")?;
    let cert = Certificate::from_der(&cert_der)
        .map_err(|error| format!("parse Fulcio certificate: {error}"))?;
    verify_fulcio_identity(&cert)?;

    let rekor_json = signature
        .rekor_bundle_json
        .as_deref()
        .ok_or_else(|| "signature carries no Rekor bundle".to_owned())?;
    let bundle: RekorBundle =
        serde_json::from_str(rekor_json).map_err(|error| format!("parse Rekor bundle: {error}"))?;
    verify_rekor_binding(&bundle, &cert_der, sig_bytes, signature.payload.as_bytes())?;

    let integrated_time = u64::try_from(bundle.payload.integrated_time).map_err(|_| {
        format!(
            "Rekor integrated_time {} is negative",
            bundle.payload.integrated_time
        )
    })?;
    let not_before = cert
        .tbs_certificate
        .validity
        .not_before
        .to_unix_duration()
        .as_secs();
    let not_after = cert
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs();
    if integrated_time < not_before || integrated_time > not_after {
        return Err(format!(
            "Rekor integrated_time {integrated_time} outside certificate validity {not_before}..={not_after}"
        ));
    }

    verify_leaf_crypto_signature(&cert, signature.payload.as_bytes(), sig_bytes).await
}

fn verify_fulcio_identity(cert: &Certificate) -> Result<(), String> {
    let extensions = cert
        .tbs_certificate
        .extensions
        .as_ref()
        .ok_or_else(|| "certificate carries no X.509 extensions".to_owned())?;
    let issuer = extensions
        .iter()
        .find_map(|ext| {
            if ext.extn_id == FULCIO_OIDC_ISSUER_V2 {
                Utf8StringRef::from_der(ext.extn_value.as_bytes())
                    .ok()
                    .map(|s| s.as_str().to_owned())
            } else if ext.extn_id == FULCIO_OIDC_ISSUER_V1 {
                std::str::from_utf8(ext.extn_value.as_bytes())
                    .ok()
                    .map(str::to_owned)
            } else {
                None
            }
        })
        .ok_or_else(|| "certificate carries no Fulcio OIDC issuer extension".to_owned())?;
    if issuer != CERTIFICATE_ISSUER {
        return Err(format!(
            "certificate OIDC issuer `{issuer}` does not match `{CERTIFICATE_ISSUER}`"
        ));
    }
    let san: SubjectAltName = cert
        .tbs_certificate
        .get()
        .map_err(|error| format!("decode SubjectAltName: {error}"))?
        .map(|(_, san)| san)
        .ok_or_else(|| "certificate carries no SubjectAltName extension".to_owned())?;
    let uris: Vec<&str> = san
        .0
        .iter()
        .filter_map(|name| match name {
            GeneralName::UniformResourceIdentifier(uri) => Some(uri.as_str()),
            _ => None,
        })
        .collect();
    if uris.iter().any(|uri| TrustedWorkflow::BUILD.matches(uri)) {
        return Ok(());
    }
    Err(format!(
        "certificate SAN {:?} does not match pinned build workflow {}",
        uris,
        TrustedWorkflow::BUILD.san_prefix()
    ))
}

fn verify_rekor_binding(
    bundle: &RekorBundle,
    cert_der: &[u8],
    sig_bytes: &[u8],
    payload_bytes: &[u8],
) -> Result<(), String> {
    let body_bytes = decode_base64(&bundle.payload.body, "rekor entry body")?;
    let body: HashedRekordBody = serde_json::from_slice(&body_bytes)
        .map_err(|error| format!("parse Rekor hashedrekord body: {error}"))?;
    if body.kind != HASHED_REKORD_KIND {
        return Err(format!(
            "Rekor entry kind {:?}, expected {HASHED_REKORD_KIND}",
            body.kind
        ));
    }
    if body.spec.data.hash.algorithm != HASHED_REKORD_SHA256 {
        return Err(format!(
            "Rekor entry hash algorithm {:?}, expected {HASHED_REKORD_SHA256}",
            body.spec.data.hash.algorithm
        ));
    }
    let payload_digest = hex::encode(Sha256::digest(payload_bytes));
    if !body
        .spec
        .data
        .hash
        .value
        .eq_ignore_ascii_case(&payload_digest)
    {
        return Err(format!(
            "Rekor entry digest {} does not match payload digest {payload_digest}",
            body.spec.data.hash.value
        ));
    }
    let entry_sig = decode_base64(&body.spec.signature.content, "rekor entry signature")?;
    if entry_sig != sig_bytes {
        return Err("Rekor entry signature does not match records signature".to_owned());
    }
    let entry_cert_pem = decode_base64(
        &body.spec.signature.public_key.content,
        "rekor entry certificate",
    )?;
    let entry_der = decode_certificate_pem(&entry_cert_pem, "certificate in Rekor entry")?;
    if entry_der != cert_der {
        return Err("Rekor entry certificate does not match leaf certificate".to_owned());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EcdsaCurve {
    P256,
    P384,
}

impl EcdsaCurve {
    #[cfg(any(target_arch = "wasm32", test))]
    const fn coord_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
        }
    }

    #[cfg(target_arch = "wasm32")]
    const fn webcrypto_named_curve(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
        }
    }

    #[cfg(target_arch = "wasm32")]
    const fn webcrypto_hash(self) -> &'static str {
        match self {
            Self::P256 => "SHA-256",
            Self::P384 => "SHA-384",
        }
    }
}

fn ecdsa_curve_from_spki(cert: &Certificate) -> Result<EcdsaCurve, String> {
    let alg = &cert.tbs_certificate.subject_public_key_info.algorithm;
    if alg.oid != OID_EC_PUBLIC_KEY {
        return Err(
            "unsupported certificate public key algorithm (expected ECDSA P-256 or P-384)"
                .to_owned(),
        );
    }
    let curve_oid = alg
        .parameters
        .as_ref()
        .and_then(|params| params.decode_as::<ObjectIdentifier>().ok());
    match curve_oid {
        Some(OID_SECP256R1) => Ok(EcdsaCurve::P256),
        Some(OID_SECP384R1) => Ok(EcdsaCurve::P384),
        _ => Err(
            "unsupported certificate public key algorithm (expected ECDSA P-256 or P-384)"
                .to_owned(),
        ),
    }
}

/// Convert an ASN.1 DER `Ecdsa-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`)
/// into the fixed-width IEEE P1363 `r || s` representation required by
/// `WebCrypto`'s `SubtleCrypto.verify("ECDSA", ...)`.
#[cfg(any(target_arch = "wasm32", test))]
fn der_ecdsa_sig_to_p1363(der: &[u8], coord_len: usize) -> Result<Vec<u8>, String> {
    use x509_cert::der::{Reader as _, SliceReader, asn1::UintRef};

    let mut reader =
        SliceReader::new(der).map_err(|error| format!("parse ECDSA ASN.1 signature: {error}"))?;
    let (r, s) = reader
        .sequence(|seq| {
            let r = UintRef::decode(seq)?;
            let s = UintRef::decode(seq)?;
            Ok((r, s))
        })
        .map_err(|error| format!("parse ECDSA ASN.1 signature: {error}"))?;
    reader
        .finish(())
        .map_err(|error| format!("trailing bytes in ECDSA ASN.1 signature: {error}"))?;

    let mut out = vec![0u8; coord_len * 2];
    copy_ecdsa_scalar(r.as_bytes(), &mut out[..coord_len], "r")?;
    copy_ecdsa_scalar(s.as_bytes(), &mut out[coord_len..], "s")?;
    Ok(out)
}

#[cfg(any(target_arch = "wasm32", test))]
fn copy_ecdsa_scalar(bytes: &[u8], dst: &mut [u8], name: &str) -> Result<(), String> {
    if bytes.len() > dst.len() {
        return Err(format!(
            "ECDSA signature {name} component is {} bytes, expected at most {}",
            bytes.len(),
            dst.len()
        ));
    }
    let offset = dst.len() - bytes.len();
    dst[offset..].copy_from_slice(bytes);
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
#[expect(
    clippy::unused_async,
    reason = "matches the wasm32 WebCrypto async signature so callers share one signature"
)]
async fn verify_leaf_crypto_signature(
    cert: &Certificate,
    payload_bytes: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    let curve = ecdsa_curve_from_spki(cert)?;
    let spki_der = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|error| format!("encode SPKI DER: {error}"))?;
    match curve {
        EcdsaCurve::P256 => {
            let key = p256::ecdsa::VerifyingKey::from_public_key_der(&spki_der)
                .map_err(|error| format!("parse P-256 public key: {error}"))?;
            let sig = p256::ecdsa::DerSignature::from_bytes(sig_bytes)
                .map_err(|error| format!("parse P-256 ASN.1 signature: {error}"))?;
            key.verify(payload_bytes, &sig)
                .map_err(|error| format!("verify P-256 signature: {error}"))
        }
        EcdsaCurve::P384 => {
            let key = p384::ecdsa::VerifyingKey::from_public_key_der(&spki_der)
                .map_err(|error| format!("parse P-384 public key: {error}"))?;
            let sig = p384::ecdsa::DerSignature::from_bytes(sig_bytes)
                .map_err(|error| format!("parse P-384 ASN.1 signature: {error}"))?;
            key.verify(payload_bytes, &sig)
                .map_err(|error| format!("verify P-384 signature: {error}"))
        }
    }
}

#[cfg(target_arch = "wasm32")]
async fn verify_leaf_crypto_signature(
    cert: &Certificate,
    payload_bytes: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    use skyzen_cloudflare::worker::send::{IntoSendFuture as _, SendWrapper};
    use wasm_bindgen::{JsCast as _, JsValue};

    let curve = ecdsa_curve_from_spki(cert)?;
    let spki_der = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|error| format!("encode SPKI DER: {error}"))?;
    let p1363_sig = der_ecdsa_sig_to_p1363(sig_bytes, curve.coord_len())?;
    let curve_name = curve.webcrypto_named_curve();

    let subtle = SendWrapper::new({
        let crypto: web_sys::Crypto =
            js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("crypto"))
                .map_err(|error| format!("webcrypto global: {error:?}"))?
                .unchecked_into();
        crypto.subtle()
    });

    let import_promise = {
        let import_alg = js_sys::Object::new();
        js_sys::Reflect::set(
            &import_alg,
            &JsValue::from_str("name"),
            &JsValue::from_str("ECDSA"),
        )
        .map_err(|error| format!("set ECDSA import algorithm: {error:?}"))?;
        js_sys::Reflect::set(
            &import_alg,
            &JsValue::from_str("namedCurve"),
            &JsValue::from_str(curve_name),
        )
        .map_err(|error| format!("set ECDSA namedCurve: {error:?}"))?;
        let key_data: js_sys::Object =
            js_sys::Uint8Array::from(spki_der.as_slice()).unchecked_into();
        let usages: JsValue = js_sys::Array::of1(&JsValue::from_str("verify")).into();
        subtle
            .import_key_with_object("spki", &key_data, &import_alg, false, &usages)
            .map_err(|error| format!("import {curve_name} SPKI key: {error:?}"))?
    };
    let key = SendWrapper::new(
        wasm_bindgen_futures::JsFuture::from(import_promise)
            .into_send()
            .await
            .map_err(|error| format!("import {curve_name} SPKI key: {error:?}"))?
            .unchecked_into::<web_sys::CryptoKey>(),
    );

    let verify_promise = {
        let verify_alg = js_sys::Object::new();
        js_sys::Reflect::set(
            &verify_alg,
            &JsValue::from_str("name"),
            &JsValue::from_str("ECDSA"),
        )
        .map_err(|error| format!("set ECDSA verify algorithm: {error:?}"))?;
        js_sys::Reflect::set(
            &verify_alg,
            &JsValue::from_str("hash"),
            &JsValue::from_str(curve.webcrypto_hash()),
        )
        .map_err(|error| format!("set ECDSA hash: {error:?}"))?;
        subtle
            .verify_with_object_and_u8_array_and_u8_array(
                &verify_alg,
                &key,
                &p1363_sig,
                payload_bytes,
            )
            .map_err(|error| format!("verify {curve_name} signature: {error:?}"))?
    };
    let valid = wasm_bindgen_futures::JsFuture::from(verify_promise)
        .into_send()
        .await
        .map_err(|error| format!("verify {curve_name} signature: {error:?}"))?;
    if valid.is_truthy() {
        Ok(())
    } else {
        Err(format!("verify {curve_name} signature: invalid signature"))
    }
}

fn decode_base64(value: &str, what: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|error| format!("decode base64 {what}: {error}"))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::DecodePrivateKey as _;
    use rcgen::{CertificateParams, CustomExtension, KeyPair, SanType};

    const RUSTC: &str = "1.99.0";
    const TASK_ID: &str = "serde-1.0.0-abc-x86_64_unknown_linux_gnu-1_99_0-d0";
    const BUILD: BuildRun = BuildRun {
        run_id: 42,
        run_attempt: 1,
    };

    fn signed_manifest_json(task_id: &str) -> String {
        serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "artifactType": RECORDS_ARTIFACT_TYPE,
            "config": {
                "mediaType": stow_types::records::RECORDS_CONFIG_MEDIA_TYPE,
                "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
                "size": 2
            },
            "layers": [{
                "mediaType": RECORDS_ARTIFACT_TYPE,
                "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "size": 32
            }],
            "annotations": {
                RECORDS_TASK_ID_ANNOTATION: task_id
            }
        })
        .to_string()
    }

    fn make_fulcio_signed_manifest(
        san_uri: &str,
        issuer: &str,
        signed_digest_override: Option<&str>,
        tamper_sig: bool,
    ) -> String {
        let rcgen_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("rcgen key");
        let signing_key = SigningKey::from_pkcs8_der(rcgen_key.serialized_der()).expect("p256 key");
        let mut params = CertificateParams::new(Vec::new()).expect("params");
        params.subject_alt_names = vec![SanType::URI(san_uri.try_into().expect("uri"))];
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::minutes(5);
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57264, 1, 1],
                issuer.as_bytes().to_vec(),
            ));
        let cert = params.self_signed(&rcgen_key).expect("self-signed");
        let cert_pem = cert.pem();

        let inner = signed_manifest_json(TASK_ID);
        let actual_digest = sha256_digest(inner.as_bytes());
        let rustc = stow_types::identity::WireRustcVersion::parse(RUSTC).expect("rustc");
        let oci_ref = cache_repository(&rustc).reference(&records_tag(RUSTC, TASK_ID, BUILD));
        let payload = serde_json::json!({
            "critical": {
                "identity": { "docker-reference": oci_ref },
                "image": { "docker-manifest-digest": signed_digest_override.unwrap_or(&actual_digest) },
                "type": "cosign container image signature"
            },
            "optional": null
        })
        .to_string();

        let sig: p256::ecdsa::DerSignature = signing_key.sign(payload.as_bytes());
        let mut sig_bytes = sig.as_bytes().to_vec();
        if tamper_sig {
            let last = sig_bytes.last_mut().expect("non-empty");
            *last ^= 0xFF;
        }
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(&sig_bytes);
        let cert_b64 = base64::engine::general_purpose::STANDARD.encode(cert_pem.as_bytes());
        let body = serde_json::json!({
            "kind": "hashedrekord",
            "spec": {
                "signature": {
                    "content": sig_b64,
                    "publicKey": { "content": cert_b64 }
                },
                "data": {
                    "hash": {
                        "algorithm": "sha256",
                        "value": hex::encode(Sha256::digest(payload.as_bytes()))
                    }
                }
            }
        });
        let body_b64 = base64::engine::general_purpose::STANDARD.encode(body.to_string());
        let rekor_bundle = serde_json::json!({
            "SignedEntryTimestamp": "AAAA",
            "Payload": {
                "body": body_b64,
                "integratedTime": now.unix_timestamp(),
                "logIndex": 1,
                "logID": "00"
            }
        })
        .to_string();

        let envelope = RecordsSignatureEnvelope {
            signed_manifest: inner.clone(),
            signatures: vec![RecordsSignature {
                payload,
                signature: sig_b64,
                certificate_pem: cert_pem,
                rekor_bundle_json: Some(rekor_bundle),
            }],
        };
        let mut outer: serde_json::Value = serde_json::from_str(&inner).expect("inner");
        outer["annotations"][RECORDS_SIGNATURES_ANNOTATION] =
            serde_json::Value::String(serde_json::to_string(&envelope).expect("env"));
        outer.to_string()
    }

    #[tokio::test]
    async fn unsigned_manifest_with_plausible_annotations_is_rejected() {
        let unsigned = signed_manifest_json(TASK_ID);
        assert!(matches!(
            verify_records_manifest(
                &unsigned,
                RUSTC,
                TASK_ID,
                BUILD,
                TrustMode::FulcioBuildWorkflow
            )
            .await,
            RecordsVerdict::Invalid(_)
        ));
        assert!(matches!(
            verify_records_manifest(&unsigned, RUSTC, TASK_ID, BUILD, TrustMode::MockEnvelope)
                .await,
            RecordsVerdict::Invalid(_)
        ));
    }

    #[tokio::test]
    async fn valid_fulcio_signed_records_manifest_verifies() {
        let san = format!("{}1.2.3", TrustedWorkflow::BUILD.san_prefix());
        let manifest = make_fulcio_signed_manifest(&san, CERTIFICATE_ISSUER, None, false);
        assert_eq!(
            verify_records_manifest(
                &manifest,
                RUSTC,
                TASK_ID,
                BUILD,
                TrustMode::FulcioBuildWorkflow
            )
            .await,
            RecordsVerdict::Verified
        );
    }

    #[tokio::test]
    async fn valid_p384_fulcio_signed_records_manifest_verifies() {
        let san = format!("{}1.2.3", TrustedWorkflow::BUILD.san_prefix());
        let rcgen_key =
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("rcgen p384 key");
        let signing_key =
            p384::ecdsa::SigningKey::from_pkcs8_der(rcgen_key.serialized_der()).expect("p384 key");
        let mut params = CertificateParams::new(Vec::new()).expect("params");
        params.subject_alt_names = vec![SanType::URI(san.try_into().expect("uri"))];
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::minutes(5);
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57264, 1, 1],
                CERTIFICATE_ISSUER.as_bytes().to_vec(),
            ));
        let cert = params.self_signed(&rcgen_key).expect("self-signed p384");
        let cert_pem = cert.pem();

        let inner = signed_manifest_json(TASK_ID);
        let actual_digest = sha256_digest(inner.as_bytes());
        let rustc = stow_types::identity::WireRustcVersion::parse(RUSTC).expect("rustc");
        let oci_ref = cache_repository(&rustc).reference(&records_tag(RUSTC, TASK_ID, BUILD));
        let payload = serde_json::json!({
            "critical": {
                "identity": { "docker-reference": oci_ref },
                "image": { "docker-manifest-digest": actual_digest },
                "type": "cosign container image signature"
            },
            "optional": null
        })
        .to_string();

        let sig: p384::ecdsa::DerSignature = signing_key.sign(payload.as_bytes());
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.as_bytes());
        let cert_b64 = base64::engine::general_purpose::STANDARD.encode(cert_pem.as_bytes());
        let body = serde_json::json!({
            "kind": "hashedrekord",
            "spec": {
                "signature": {
                    "content": sig_b64,
                    "publicKey": { "content": cert_b64 }
                },
                "data": {
                    "hash": {
                        "algorithm": "sha256",
                        "value": hex::encode(Sha256::digest(payload.as_bytes()))
                    }
                }
            }
        });
        let body_b64 = base64::engine::general_purpose::STANDARD.encode(body.to_string());
        let rekor_bundle = serde_json::json!({
            "SignedEntryTimestamp": "AAAA",
            "Payload": {
                "body": body_b64,
                "integratedTime": now.unix_timestamp(),
                "logIndex": 1,
                "logID": "00"
            }
        })
        .to_string();

        let envelope = RecordsSignatureEnvelope {
            signed_manifest: inner.clone(),
            signatures: vec![RecordsSignature {
                payload,
                signature: sig_b64,
                certificate_pem: cert_pem,
                rekor_bundle_json: Some(rekor_bundle),
            }],
        };
        let mut outer: serde_json::Value = serde_json::from_str(&inner).expect("inner");
        outer["annotations"][RECORDS_SIGNATURES_ANNOTATION] =
            serde_json::Value::String(serde_json::to_string(&envelope).expect("env"));
        let manifest = outer.to_string();

        assert_eq!(
            verify_records_manifest(
                &manifest,
                RUSTC,
                TASK_ID,
                BUILD,
                TrustMode::FulcioBuildWorkflow
            )
            .await,
            RecordsVerdict::Verified
        );
    }

    #[tokio::test]
    async fn tampered_signature_wrong_builder_identity_and_wrong_digest_are_rejected() {
        let good_san = format!("{}1.2.3", TrustedWorkflow::BUILD.san_prefix());
        let bad_sig = make_fulcio_signed_manifest(&good_san, CERTIFICATE_ISSUER, None, true);
        assert!(matches!(
            verify_records_manifest(
                &bad_sig,
                RUSTC,
                TASK_ID,
                BUILD,
                TrustMode::FulcioBuildWorkflow
            )
            .await,
            RecordsVerdict::Invalid(_)
        ));

        let wrong_workflow = format!("{}1.2.3", TrustedWorkflow::INDEX.san_prefix());
        let bad_id = make_fulcio_signed_manifest(&wrong_workflow, CERTIFICATE_ISSUER, None, false);
        assert!(matches!(
            verify_records_manifest(
                &bad_id,
                RUSTC,
                TASK_ID,
                BUILD,
                TrustMode::FulcioBuildWorkflow
            )
            .await,
            RecordsVerdict::Invalid(_)
        ));

        let bad_issuer =
            make_fulcio_signed_manifest(&good_san, "https://evil.example.com", None, false);
        assert!(matches!(
            verify_records_manifest(
                &bad_issuer,
                RUSTC,
                TASK_ID,
                BUILD,
                TrustMode::FulcioBuildWorkflow
            )
            .await,
            RecordsVerdict::Invalid(_)
        ));

        let bad_digest = make_fulcio_signed_manifest(
            &good_san,
            CERTIFICATE_ISSUER,
            Some("sha256:0000000000000000000000000000000000000000000000000000000000000000"),
            false,
        );
        assert!(matches!(
            verify_records_manifest(
                &bad_digest,
                RUSTC,
                TASK_ID,
                BUILD,
                TrustMode::FulcioBuildWorkflow
            )
            .await,
            RecordsVerdict::Invalid(_)
        ));
    }

    /// Build a DER `SEQUENCE { INTEGER r_der, INTEGER s_der }` from raw
    /// ASN.1 INTEGER value octets (including any leading sign byte).
    fn der_seq(r_val: &[u8], s_val: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for val in [r_val, s_val] {
            body.push(0x02);
            body.push(u8::try_from(val.len()).expect("short len"));
            body.extend_from_slice(val);
        }
        let mut out = vec![0x30, u8::try_from(body.len()).expect("short seq")];
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn der_to_p1363_strips_leading_sign_zero_and_zero_pads_short_scalars() {
        // P-256: r has MSB=1 (33 DER bytes with leading 0x00), s is short (31 bytes).
        let mut r_der = vec![0x00, 0x80];
        r_der.extend(std::iter::repeat_n(0xAB, 31));
        assert_eq!(r_der.len(), 33);

        let mut s_der = vec![0x7F];
        s_der.extend(std::iter::repeat_n(0xCD, 30));
        assert_eq!(s_der.len(), 31);

        let der = der_seq(&r_der, &s_der);
        let p1363 = der_ecdsa_sig_to_p1363(&der, EcdsaCurve::P256.coord_len()).expect("convert");
        assert_eq!(p1363.len(), 64);
        assert_eq!(&p1363[..32], &r_der[1..]);
        assert_eq!(p1363[32], 0x00);
        assert_eq!(&p1363[33..], s_der.as_slice());

        // P-384: r is 1 byte (0x01 -> 47 leading zeros), s has MSB=1 (49 DER bytes).
        let r384_der = [0x01u8];
        let mut s384_der = vec![0x00, 0xFF];
        s384_der.extend(std::iter::repeat_n(0x42, 47));
        assert_eq!(s384_der.len(), 49);

        let der384 = der_seq(&r384_der, &s384_der);
        let p1363_384 =
            der_ecdsa_sig_to_p1363(&der384, EcdsaCurve::P384.coord_len()).expect("convert p384");
        assert_eq!(p1363_384.len(), 96);
        assert!(p1363_384[..47].iter().all(|&b| b == 0));
        assert_eq!(p1363_384[47], 0x01);
        assert_eq!(&p1363_384[48..], &s384_der[1..]);
    }

    #[test]
    fn der_to_p1363_matches_p256_and_p384_fixed_signatures() {
        let p256_rcgen = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("p256");
        let p256_key = SigningKey::from_pkcs8_der(p256_rcgen.serialized_der()).expect("p256 key");
        for i in 0..16_u8 {
            let msg = [i; 32];
            let der_sig: p256::ecdsa::DerSignature = p256_key.sign(&msg);
            let fixed = p256::ecdsa::Signature::from_der(der_sig.as_bytes()).expect("p256 fixed");
            let converted =
                der_ecdsa_sig_to_p1363(der_sig.as_bytes(), EcdsaCurve::P256.coord_len())
                    .expect("p256 convert");
            assert_eq!(converted.as_slice(), fixed.to_bytes().as_slice());
        }

        let p384_rcgen = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("p384");
        let p384_key =
            p384::ecdsa::SigningKey::from_pkcs8_der(p384_rcgen.serialized_der()).expect("p384 key");
        for i in 0..16_u8 {
            let msg = [i; 48];
            let der_sig: p384::ecdsa::DerSignature = p384_key.sign(&msg);
            let fixed = p384::ecdsa::Signature::from_der(der_sig.as_bytes()).expect("p384 fixed");
            let converted =
                der_ecdsa_sig_to_p1363(der_sig.as_bytes(), EcdsaCurve::P384.coord_len())
                    .expect("p384 convert");
            assert_eq!(converted.as_slice(), fixed.to_bytes().as_slice());
        }
    }

    #[test]
    fn der_to_p1363_rejects_malformed_or_oversized_signatures() {
        // Negative integer (MSB=1 without leading 0x00).
        let negative = der_seq(&[0x80, 0x01], &[0x01]);
        assert!(der_ecdsa_sig_to_p1363(&negative, 32).is_err());

        // Non-canonical leading zero (0x00 followed by 0x7F).
        let non_canonical = der_seq(&[0x00, 0x7F], &[0x01]);
        assert!(der_ecdsa_sig_to_p1363(&non_canonical, 32).is_err());

        // Oversized scalar (33 significant bytes for P-256).
        let oversized = der_seq(&[0x01; 33], &[0x01]);
        assert!(der_ecdsa_sig_to_p1363(&oversized, 32).is_err());

        // Trailing bytes after SEQUENCE.
        let mut trailing = der_seq(&[0x01], &[0x02]);
        trailing.push(0x00);
        assert!(der_ecdsa_sig_to_p1363(&trailing, 32).is_err());

        // Truncated DER.
        let truncated = &der_seq(&[0x01], &[0x02])[..4];
        assert!(der_ecdsa_sig_to_p1363(truncated, 32).is_err());

        // Extra third INTEGER inside SEQUENCE.
        let extra = [
            0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03,
        ];
        assert!(der_ecdsa_sig_to_p1363(&extra, 32).is_err());
    }

    #[test]
    fn use_encode_import_in_test() {
        // Keep clippy clean if Encode is imported in tests.
        let _ = x509_cert::der::asn1::Null.to_der().expect("der");
    }
}
