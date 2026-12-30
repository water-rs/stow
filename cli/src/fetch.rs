use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::Cursor;
use std::path::{Component, Path};
use std::time::Duration;

/// Floor on the per-unit compile-cost download deadline (stow#676): even a
/// fast leaf crate gets enough room for a healthy edge round trip, without
/// waiting out the full 15s `request_timeout` on a stalled network.
pub const MIN_COMPILE_COST_DOWNLOAD_DEADLINE: Duration = Duration::from_millis(500);

/// Multiplier applied to an index row's recorded `compile_millis` when
/// bounding a wrapper's wait on a remote download or in-flight prefetch
/// (`3 / 2 = 1.5x`, stow#676).
const COMPILE_COST_DEADLINE_NUMERATOR: u64 = 3;
const COMPILE_COST_DEADLINE_DENOMINATOR: u64 = 2;

/// Compute the soft per-unit wrapper download wait deadline from an index row's
/// recorded `compile_millis` (stow#676).
///
/// Returns `None` when `compile_millis == 0` or when the scaled/floored
/// deadline is at least `request_timeout`, letting the HTTP client's own
/// `request_timeout` govern so genuine network timeouts still record failures
/// and feed the circuit breaker instead of being misclassified as a soft
/// compile-cost yield. Otherwise scales `compile_millis` by `1.5x`, floored at
/// `MIN_COMPILE_COST_DOWNLOAD_DEADLINE`.
#[must_use]
pub fn download_wait_deadline(compile_millis: u64, request_timeout: Duration) -> Option<Duration> {
    if compile_millis == 0 {
        return None;
    }
    let scaled_ms = compile_millis.saturating_mul(COMPILE_COST_DEADLINE_NUMERATOR)
        / COMPILE_COST_DEADLINE_DENOMINATOR;
    let deadline = Duration::from_millis(scaled_ms).max(MIN_COMPILE_COST_DOWNLOAD_DEADLINE);
    (deadline < request_timeout).then_some(deadline)
}

use oci_spec::image::ImageManifest;
use semver::Version;
use sha2::{Digest, Sha256};
use stow_types::bundle::{
    ArtifactBlobConfig, ArtifactBundleFile, ArtifactBundleManifest, STOW_BUNDLE_MANIFEST_PATH,
    STOW_BUNDLE_PACK_PATH, STOW_OCI_CONFIG_PATH, STOW_OCI_MANIFEST_PATH, STOW_PACK_MEDIA_TYPE,
    STOW_SIGSTORE_PAYLOAD_DIR, SigstoreSignature,
};
use stow_types::error::Context;
use tar::Archive;
use zenwave::Client as _;

use crate::config::StowConfig;

#[derive(Debug, Clone)]
pub struct FetchRequest<'a> {
    pub target: &'a str,
    pub rustc_version: &'a str,
    pub c_metadata: &'a str,
}

/// One bundle on the edge byte path: the `sha256:…` digest the signed
/// index pins is the request address; the remaining fields key the local
/// cache entry the verified bundle lands under.
#[derive(Debug, Clone)]
pub struct BundleRef<'a> {
    pub target: &'a str,
    pub rustc_version: &'a str,
    pub c_metadata: &'a str,
    pub bundle_digest: &'a str,
}

impl<'a> BundleRef<'a> {
    /// The byte-path coordinates of an index row under its slice's
    /// `(target, rustc_version)`.
    pub fn from_index_row(
        target: &'a str,
        rustc_version: &'a str,
        row: &'a stow_types::index::ArtifactIndexRow,
    ) -> Self {
        Self {
            target,
            rustc_version,
            c_metadata: row.c_metadata.as_str(),
            bundle_digest: &row.bundle_digest,
        }
    }

    /// The exact-key request the local cache stores the bundle under.
    pub const fn fetch_request(&self) -> FetchRequest<'a> {
        FetchRequest {
            target: self.target,
            rustc_version: self.rustc_version,
            c_metadata: self.c_metadata,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SemanticFetchRequest {
    pub crate_name: String,
    pub version: String,
    pub features_json: String,
    pub dependency_c_metadata_json: String,
    pub target: String,
    pub rustc_version: String,
    pub profile: stow_types::platform::Profile,
    pub emit: Vec<String>,
    pub kind: stow_types::artifact::ArtifactKind,
    pub crate_types: Vec<stow_types::artifact::RustCrateType>,
    /// What the requesting invocation compiles with beyond the typed
    /// fields above: its own cfgs, extra codegen and link options.
    pub consumer: stow_types::upload_plan::ConsumerInputs,
    /// What the requesting invocation's own build script put on its
    /// command line.
    pub build_script: stow_types::upload_plan::BuildScriptInputs,
    /// Non-additive features of this package detected from its unpacked
    /// source directory (stow#1668).
    pub non_additive_features: stow_types::non_additive::FeatureEvidence,
    /// Only graph-approved candidates may change the requested feature set.
    pub allowed_supersets: BTreeSet<String>,
}

/// The recorded identity of an artifact a semantic match proposes to
/// serve, as the proof it was compiled like the request needs it.
#[derive(Debug)]
pub struct SemanticCandidate<'a> {
    pub crate_name: &'a str,
    pub crate_version: &'a str,
    pub features_json: &'a str,
    pub dependency_c_metadata_json: &'a str,
    pub emit: &'a [String],
    pub compile_key: &'a str,
}

impl SemanticFetchRequest {
    /// The build-script inputs a candidate is judged under when they are
    /// known without opening it: a candidate of the request's own version
    /// and feature set differs from the request in its emit set alone, so
    /// it ran the same build script and the request's output stands for
    /// it. Any other candidate was built with its own build-script output,
    /// which only its captured native block says (`None` here).
    #[must_use]
    pub fn build_script_of_same_build(
        &self,
        crate_version: &str,
        features_json: &str,
    ) -> Option<&stow_types::upload_plan::BuildScriptInputs> {
        (crate_version == self.version && features_json == self.features_json)
            .then_some(&self.build_script)
    }

    /// A remote bundle must prove its inputs even for a same-build hit.
    /// A local same-build entry is already bound by the local fingerprint.
    pub(crate) fn semantic_script(
        &self,
        version: &str,
        features: &str,
        provenance: crate::artifact_cache::ArtifactProvenance,
        native: Option<&stow_types::artifact::NativeArtifacts>,
    ) -> stow_types::error::Result<std::borrow::Cow<'_, stow_types::upload_plan::BuildScriptInputs>>
    {
        use crate::artifact_cache::ArtifactProvenance;
        use std::borrow::Cow;
        use stow_types::upload_plan::BuildScriptInputs;

        if let Some(own) = self.build_script_of_same_build(version, features) {
            if provenance == ArtifactProvenance::Remote
                && let Some((field, index)) = BuildScriptInputs::of(native).exact_mismatch(own)
            {
                return Err(stow_types::stow_error!(
                    "semantic bundle build-script inputs differ from the request at {field}[{index}]"
                ));
            }
            return Ok(Cow::Borrowed(own));
        }
        let inputs = BuildScriptInputs::of(native);
        if !inputs.superset_honours(&self.build_script) {
            return Err(stow_types::stow_error!(
                "semantic bundle build-script inputs differ from the request"
            ));
        }
        Ok(Cow::Owned(inputs))
    }

    /// Whether `candidate` was compiled with exactly the inputs the
    /// request carries that no typed match compares (stow#1047): the key
    /// it would have carried under the consumer's cfgs, codegen and link
    /// options plus `build_script` is the key it does carry.
    ///
    /// # Errors
    /// Fails when the recomputed identity cannot be serialized.
    pub fn candidate_honours_consumer(
        &self,
        candidate: &SemanticCandidate<'_>,
        build_script: &stow_types::upload_plan::BuildScriptInputs,
    ) -> stow_types::error::Result<bool> {
        let recomputed = stow_types::upload_plan::candidate_compile_key(
            &stow_types::upload_plan::CandidateIdentity {
                crate_name: candidate.crate_name,
                crate_version: candidate.crate_version,
                target: &self.target,
                rustc_version: &self.rustc_version,
                features_json: candidate.features_json,
                dependency_c_metadata_json: candidate.dependency_c_metadata_json,
                kind: &self.kind,
                profile: &self.profile,
                crate_types: &self.crate_types,
                emit: candidate.emit,
            },
            &self.consumer,
            build_script,
        )?;
        Ok(recomputed == candidate.compile_key)
    }
}

#[derive(Debug, Clone)]
pub struct ArtifactBundle {
    /// SHA-256 of the wire bytes, checked before parsing.
    pub bundle_digest: String,
    pub manifest: ArtifactBundleManifest,
    pub files: BTreeMap<String, Vec<u8>>,
}

/// The edge byte-path URL for one bundle — the slice's rustc and the
/// `sha256:…` digest the signed index pins are the whole address.
fn artifact_url(bundle: &BundleRef<'_>, edge_url: &str) -> String {
    format!(
        "{}/api/v1/bundles/{}/{}",
        edge_url.trim_end_matches('/'),
        bundle.rustc_version,
        bundle.bundle_digest
    )
}

/// Stream one bundle through the edge byte path and require the bytes to
/// hash to the digest the signed index pins — the edge (and the Workers
/// Cache copy it serves from) is untrusted, so the index is what vouches
/// for the bytes before the cosign verification inside them even runs.
///
/// A transient failure of a reachable edge — see
/// [`FetchError::is_transient`] — is retried under the shared
/// [`stow_types::transient::Backoff`] budget before it is returned, so a
/// caller that counts failures counts a download that outlived its
/// retries, not each attempt. The GET is a plain read of a
/// content-addressed blob, so replaying it is safe.
///
/// # Errors
///
/// `NotFound` when the registry holds no blob under the digest (the index
/// is ahead of a pruned registry object), `Digest` when the body does not
/// hash to the index's `bundle_digest`, transport and HTTP failures
/// otherwise.
pub async fn download_bundle_bytes(
    config: &StowConfig,
    bundle: &BundleRef<'_>,
) -> Result<Vec<u8>, FetchError> {
    crate::retry::with_backoff(bundle.bundle_digest, || async {
        match download_bundle_bytes_once(config, bundle).await {
            Ok(bytes) => crate::retry::Attempt::Done(bytes),
            Err(error) if error.is_transient() => {
                let retry_after = error.retry_after();
                crate::retry::Attempt::Transient { error, retry_after }
            }
            Err(error) => crate::retry::Attempt::Final(error),
        }
    })
    .await
}

/// One attempt at [`download_bundle_bytes`].
async fn download_bundle_bytes_once(
    config: &StowConfig,
    bundle: &BundleRef<'_>,
) -> Result<Vec<u8>, FetchError> {
    let url = artifact_url(bundle, &config.edge_url);
    let mut client = crate::edge_client::untimed_client(config)
        .map_err(|error| FetchError::Other(error.to_string()))?;
    let request = client.get(&url).map_err(classify_transport_error)?;
    // The request bound is a tokio timeout so the awaited error stays the
    // concrete `zenwave::Error` — the timeout middleware's wrapper would
    // hide the response, and with it the `Retry-After` hint.
    let response = tokio::time::timeout(config.request_timeout, async move { request.await })
        .await
        .map_err(|_| FetchError::Timeout)?
        .map_err(classify_client_error)?;
    // The edge answered, so a body cut off mid-stream is worth another
    // GET.
    let bytes = response
        .into_body()
        .into_bytes()
        .await
        .map_err(|error| FetchError::Interrupted(format!("read artifact response body: {error}")))?
        .to_vec();
    // One pass over the whole bundle — megabytes for a large crate — so
    // the hash runs on a blocking thread like the parse behind it
    // (stow#624).
    let (bytes, actual) = smol::unblock(move || {
        let actual = sha256_prefixed(&bytes);
        (bytes, actual)
    })
    .await;
    if actual != bundle.bundle_digest {
        return Err(FetchError::Digest {
            expected: bundle.bundle_digest.to_owned(),
            actual,
        });
    }
    Ok(bytes)
}

/// Stream, digest-check and parse the bundle the index row names.
///
/// # Errors
///
/// See [`download_bundle_bytes`]; a body that is not a well-formed stow
/// bundle is `Bundle`.
pub async fn download_bundle(
    config: &StowConfig,
    bundle: &BundleRef<'_>,
) -> Result<ArtifactBundle, FetchError> {
    let bytes = download_bundle_bytes(config, bundle).await?;
    parse_downloaded_bundle(bytes, bundle.bundle_digest)
        .await
        .map_err(FetchError::Bundle)
}

fn classify_transport_error(error: zenwave::Error) -> FetchError {
    match error {
        zenwave::Error::Http { status, .. } if status.as_u16() == 404 => FetchError::NotFound,
        zenwave::Error::Timeout => FetchError::Timeout,
        zenwave::Error::Http { status, .. } => FetchError::Http {
            status: status.as_u16(),
            retry_after: None,
        },
        other if other.is_network_error() => FetchError::Network(other.to_string()),
        other => FetchError::Other(other.to_string()),
    }
}

/// Classify a failed request. zenwave lifts 4xx/5xx answers into `Err`
/// with the response attached, so the status and the `Retry-After` hint
/// come from it; any other failure after the request was built — a
/// refused or reset connection, a TLS or protocol error — never produced
/// an answer and is a network failure.
fn classify_client_error(error: crate::edge_client::EdgeError) -> FetchError {
    let error = match error {
        zenwave::middleware::MiddlewareError::Endpoint(error) => error,
        // The header middleware's error type is `Infallible`.
        zenwave::middleware::MiddlewareError::Middleware(never) => match never {},
    };
    match error {
        zenwave::Error::Http {
            status, response, ..
        } => {
            let status = status.as_u16();
            if status == 404 {
                FetchError::NotFound
            } else if status == 408 || status == 504 {
                FetchError::Timeout
            } else {
                FetchError::Http {
                    status,
                    retry_after: stow_types::transient::retry_after_hint(
                        response.response.headers(),
                    ),
                }
            }
        }
        zenwave::Error::Timeout => FetchError::Timeout,
        other => FetchError::Network(other.to_string()),
    }
}

/// Why a byte-path pull produced no usable bundle. `NotFound` is the one
/// outcome the wrapper records in its negative cache rather than counting
/// against the edge circuit.
#[derive(Debug)]
pub enum FetchError {
    NotFound,
    /// The build's circuit opened while the request was in flight — the
    /// edge was already known unreachable, so the wait was abandoned
    /// rather than ridden out to `request_timeout` (stow#977).
    CircuitOpen,
    /// The wrapper's per-unit compile-cost wait deadline expired before the
    /// bundle arrived (stow#676). Soft bailout: compile locally without
    /// tripping the circuit breaker.
    CompileCostDeadline(Duration),
    Timeout,
    /// The edge answered with a status other than success or not-found;
    /// `retry_after` is the answer's `Retry-After` hint, when it carried
    /// one.
    Http {
        status: u16,
        retry_after: Option<std::time::Duration>,
    },
    /// The request never got an answer: a refused, reset or unreachable
    /// connection.
    Network(String),
    /// The edge answered and the body was cut off mid-stream.
    Interrupted(String),
    /// The streamed body does not hash to the digest the signed index pins.
    Digest {
        expected: String,
        actual: String,
    },
    Bundle(stow_types::error::Error),
    /// Intact bytes that cannot satisfy the selected invocation.
    Binding(stow_types::error::Error),
    Other(String),
}

impl FetchError {
    /// Whether another attempt is worth its wait: the edge answered and
    /// the answer can change — a body cut off mid-stream, and the
    /// statuses [`stow_types::transient::is_transient_status`] names
    /// (408, 429, 5xx). A request that got no answer at all is not
    /// retried: an unreachable edge is the build circuit's to carry, and
    /// retrying each unit against it would hold the build (stow#977). A
    /// missing blob, a digest or bundle that does not verify, and every
    /// other 4xx are final.
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        match self {
            Self::Interrupted(_) => true,
            Self::Http { status, .. } => stow_types::transient::is_transient_status(*status),
            Self::Timeout
            | Self::Network(_)
            | Self::NotFound
            | Self::CircuitOpen
            | Self::CompileCostDeadline(_)
            | Self::Digest { .. }
            | Self::Bundle(_)
            | Self::Binding(_)
            | Self::Other(_) => false,
        }
    }

    /// The server's `Retry-After` hint, when the failed answer carried one.
    #[must_use]
    pub const fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            Self::Http { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "artifact not found"),
            Self::CircuitOpen => write!(f, "artifact fetch abandoned: circuit opened"),
            Self::CompileCostDeadline(deadline) => write!(
                f,
                "artifact fetch exceeded compile-cost deadline ({}ms)",
                deadline.as_millis()
            ),
            Self::Timeout => write!(f, "artifact fetch timed out"),
            Self::Http { status, .. } => write!(f, "artifact fetch returned HTTP {status}"),
            Self::Network(message) => write!(f, "artifact fetch network error: {message}"),
            Self::Interrupted(message) => write!(f, "artifact fetch interrupted: {message}"),
            Self::Digest { expected, actual } => write!(
                f,
                "artifact bundle digest mismatch: index pins {expected}, body hashes to {actual}"
            ),
            Self::Bundle(error) => write!(f, "artifact bundle parse failed: {error}"),
            Self::Binding(error) => write!(f, "artifact binding failed: {error}"),
            Self::Other(message) => write!(f, "artifact fetch failed: {message}"),
        }
    }
}

impl std::error::Error for FetchError {}

pub async fn parse_downloaded_bundle(
    bytes: Vec<u8>,
    digest: &str,
) -> stow_types::error::Result<ArtifactBundle> {
    // CPU-bound tar walk over owned bytes: keep it off the async workers so
    // concurrent prefetch futures are not stalled behind unpacking.
    let digest = digest.to_owned();
    tokio::task::spawn_blocking(move || parse_bundle_sync(bytes, digest))
        .await
        .wrap_err("join bundle parse task")?
}

pub fn validate_bundle_identity(
    bundle: &ArtifactBundle,
    crate_name: &str,
    c_metadata: &str,
    target: &str,
    rustc_version: &str,
) -> stow_types::error::Result<()> {
    if bundle.manifest.config.target != target {
        return Err(stow_types::stow_error!(
            "downloaded bundle target mismatch: expected {}, got {}",
            target,
            bundle.manifest.config.target
        ));
    }
    if bundle.manifest.config.rustc_version != rustc_version {
        return Err(stow_types::stow_error!(
            "downloaded bundle rustc mismatch: expected {}, got {}",
            rustc_version,
            bundle.manifest.config.rustc_version
        ));
    }
    if bundle.manifest.config.c_metadata != c_metadata {
        return Err(stow_types::stow_error!(
            "downloaded bundle c_metadata mismatch: expected {}, got {}",
            c_metadata,
            bundle.manifest.config.c_metadata
        ));
    }
    if canonical_crate_name(bundle.manifest.config.crate_name.as_str())
        != canonical_crate_name(crate_name)
    {
        return Err(stow_types::stow_error!(
            "downloaded bundle crate mismatch: expected {}, got {}",
            crate_name,
            bundle.manifest.config.crate_name
        ));
    }
    Ok(())
}

pub fn validate_semantic_bundle_identity(
    bundle: &ArtifactBundle,
    request: &SemanticFetchRequest,
    allow_superset: bool,
) -> stow_types::error::Result<()> {
    if bundle.manifest.config.target.as_str() != request.target {
        return Err(stow_types::stow_error!(
            "downloaded semantic bundle target mismatch: expected {}, got {}",
            request.target,
            bundle.manifest.config.target
        ));
    }
    if bundle.manifest.config.rustc_version.as_str() != request.rustc_version {
        return Err(stow_types::stow_error!(
            "downloaded semantic bundle rustc mismatch: expected {}, got {}",
            request.rustc_version,
            bundle.manifest.config.rustc_version
        ));
    }
    validate_semantic_bundle_version(
        &request.version,
        &bundle.manifest.config.crate_version.to_string(),
    )?;
    validate_semantic_bundle_features(
        request,
        &bundle.manifest.config.features_json,
        allow_superset,
    )?;
    if bundle.manifest.config.dependency_c_metadata_json.raw() != request.dependency_c_metadata_json
    {
        return Err(stow_types::stow_error!(
            "downloaded semantic bundle dependency_c_metadata_json mismatch"
        ));
    }
    if bundle.manifest.config.profile != request.profile {
        return Err(stow_types::stow_error!(
            "downloaded semantic bundle profile mismatch: bundle {:?}, request {:?}",
            bundle.manifest.config.profile,
            request.profile
        ));
    }
    if !emit_covers_request(&bundle.manifest.config.emit, &request.emit) {
        return Err(stow_types::stow_error!(
            "downloaded semantic bundle emit mismatch"
        ));
    }
    if bundle.manifest.config.kind != request.kind {
        return Err(stow_types::stow_error!(
            "downloaded semantic bundle artifact kind mismatch: expected {}, got {}",
            request.kind.as_str(),
            bundle.manifest.config.kind.as_str()
        ));
    }
    if bundle.manifest.config.crate_types != request.crate_types {
        return Err(stow_types::stow_error!(
            "downloaded semantic bundle crate types mismatch"
        ));
    }
    if canonical_crate_name(bundle.manifest.config.crate_name.as_str())
        != canonical_crate_name(&request.crate_name)
    {
        return Err(stow_types::stow_error!(
            "downloaded semantic bundle crate mismatch: expected {}, got {}",
            request.crate_name,
            bundle.manifest.config.crate_name
        ));
    }
    let config = &bundle.manifest.config;
    let features_json = config.features_json.raw();
    let crate_version = config.crate_version.to_string();
    let dependency_c_metadata_json = config.dependency_c_metadata_json.raw();
    let build_script = request.semantic_script(
        &crate_version,
        &features_json,
        crate::artifact_cache::ArtifactProvenance::Remote,
        config.native.as_ref(),
    )?;
    if !request.candidate_honours_consumer(
        &SemanticCandidate {
            crate_name: config.crate_name.as_str(),
            crate_version: &crate_version,
            features_json: &features_json,
            dependency_c_metadata_json: &dependency_c_metadata_json,
            emit: &config.emit,
            compile_key: &config.compile_key,
        },
        &build_script,
    )? {
        return Err(stow_types::stow_error!(
            "downloaded semantic bundle was compiled with different cfgs, codegen or link options than the request"
        ));
    }
    Ok(())
}

fn canonical_crate_name(name: &str) -> String {
    name.replace('-', "_")
}

fn emit_covers_request(candidate_emit: &[String], requested_emit: &[String]) -> bool {
    let candidate = candidate_emit.iter().collect::<BTreeSet<_>>();
    requested_emit
        .iter()
        .all(|requested| candidate.contains(requested))
}

fn validate_semantic_bundle_features(
    request: &SemanticFetchRequest,
    candidate: &stow_types::identity::FeaturesJson,
    allow_superset: bool,
) -> stow_types::error::Result<()> {
    let features_ok = if allow_superset {
        let requested: Vec<String> = serde_json::from_str(&request.features_json)
            .wrap_err("parse semantic request features_json")?;
        stow_types::feature_sets::contains_additively(
            candidate.features(),
            &requested,
            &request.non_additive_features,
        )
    } else {
        candidate.raw() == request.features_json
    };
    if !features_ok {
        return Err(stow_types::stow_error!(
            "downloaded semantic bundle features mismatch: expected {}, got {}",
            request.features_json,
            candidate
        ));
    }
    Ok(())
}

fn validate_semantic_bundle_version(
    requested_version: &str,
    bundle_version: &str,
) -> stow_types::error::Result<()> {
    let requested = Version::parse(requested_version)
        .wrap_err_with(|| format!("parse requested semantic version {requested_version}"))?;
    let actual = Version::parse(bundle_version)
        .wrap_err_with(|| format!("parse bundle semantic version {bundle_version}"))?;
    if actual == requested {
        return Ok(());
    }
    Err(stow_types::stow_error!(
        "downloaded semantic bundle version mismatch: expected {}, got {}",
        requested_version,
        bundle_version
    ))
}

fn parse_bundle_sync(
    bytes: Vec<u8>,
    bundle_digest: String,
) -> stow_types::error::Result<ArtifactBundle> {
    let mut archive = Archive::new(Cursor::new(bytes));
    let mut manifest: Option<ArtifactBundleManifest> = None;
    let mut files = BTreeMap::new();

    for entry in archive.entries().wrap_err("read artifact bundle entries")? {
        let mut entry = entry.wrap_err("read artifact bundle entry")?;
        let path = entry
            .path()
            .wrap_err("read artifact bundle entry path")?
            .to_string_lossy()
            .to_string();
        let mut contents = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut contents)
            .wrap_err_with(|| format!("read artifact bundle entry {path}"))?;

        if path == STOW_BUNDLE_MANIFEST_PATH {
            if manifest.is_some() {
                return Err(stow_types::stow_error!(
                    "artifact bundle contains duplicate entry {}",
                    STOW_BUNDLE_MANIFEST_PATH
                ));
            }
            manifest = Some(parse_bundle_manifest_json(&contents)?);
            continue;
        }
        if files.insert(path.clone(), contents).is_some() {
            return Err(stow_types::stow_error!(
                "artifact bundle contains duplicate entry {}",
                path
            ));
        }
    }

    finalize_bundle(bundle_digest, manifest, files)
}

fn finalize_bundle(
    bundle_digest: String,
    manifest: Option<ArtifactBundleManifest>,
    mut files: BTreeMap<String, Vec<u8>>,
) -> stow_types::error::Result<ArtifactBundle> {
    let manifest = manifest
        .ok_or_else(|| stow_types::stow_error!("artifact bundle is missing manifest.json"))?;
    manifest.config.published_dependencies()?;
    validate_sigstore_payload_paths(&manifest.sigstore_signatures)?;
    validate_output_file_names(&manifest)?;
    let config = &manifest.config;
    stow_types::bundle_schema::validate_library_outputs(
        &config.crate_types,
        &config.emit,
        &config.outputs,
    )
    .map_err(|e| stow_types::stow_error!("{e}"))?;
    validate_declared_bundle_entries(&manifest, &files)?;
    validate_oci_manifest(&manifest, &files)?;
    unpack_outputs(&manifest, &mut files)?;
    validate_output_entries_present(
        &manifest.config.outputs,
        manifest.config.native_archive.as_ref(),
        &files,
    )?;
    Ok(ArtifactBundle {
        bundle_digest,
        manifest,
        files,
    })
}

/// The exact set of tar entry paths a bundle may carry besides
/// `manifest.json`: the signature-bound OCI manifest and config, the pack
/// holding every file the config declares, and the sigstore payload blobs.
/// Tar entries outside this set are unsigned data the serving edge
/// appended on top of a validly signed bundle, so `files` must match this
/// set exactly.
fn declared_bundle_paths(manifest: &ArtifactBundleManifest) -> BTreeSet<String> {
    let mut paths = BTreeSet::from([
        STOW_OCI_MANIFEST_PATH.to_owned(),
        STOW_OCI_CONFIG_PATH.to_owned(),
        STOW_BUNDLE_PACK_PATH.to_owned(),
    ]);
    for signature in &manifest.sigstore_signatures {
        paths.insert(signature.payload_path.clone());
    }
    paths
}

fn validate_declared_bundle_entries(
    manifest: &ArtifactBundleManifest,
    files: &BTreeMap<String, Vec<u8>>,
) -> stow_types::error::Result<()> {
    let declared = declared_bundle_paths(manifest);
    for path in files.keys() {
        if !declared.contains(path) {
            return Err(stow_types::stow_error!(
                "artifact bundle contains undeclared entry {path}"
            ));
        }
    }
    for path in &declared {
        if !files.contains_key(path) {
            return Err(stow_types::stow_error!(
                "artifact bundle is missing declared entry {path}"
            ));
        }
    }
    Ok(())
}

/// Output file names are signature-bound, but they still become cache
/// paths, so each must be exactly one path component: never empty, rooted
/// or traversing.
fn validate_output_file_names(manifest: &ArtifactBundleManifest) -> stow_types::error::Result<()> {
    for file in manifest
        .config
        .outputs
        .iter()
        .chain(manifest.config.native_archive.as_ref())
    {
        let mut components = Path::new(&file.file_name).components();
        let valid =
            matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none();
        if !valid {
            return Err(stow_types::stow_error!(
                "artifact bundle output file name {:?} is not a single path component",
                file.file_name
            ));
        }
    }
    Ok(())
}

/// Sigstore payload paths join the declared-entry set, so they must be
/// confined to `sigstore/<name>`: a single `Normal` component under the
/// payload directory, never rooted or traversing out of it.
fn validate_sigstore_payload_paths(
    signatures: &[SigstoreSignature],
) -> stow_types::error::Result<()> {
    for signature in signatures {
        let mut components = Path::new(&signature.payload_path).components();
        let valid = matches!(
            components.next(),
            Some(Component::Normal(dir)) if dir == OsStr::new(STOW_SIGSTORE_PAYLOAD_DIR)
        ) && matches!(components.next(), Some(Component::Normal(_)))
            && components.next().is_none();
        if !valid {
            return Err(stow_types::stow_error!(
                "sigstore payload path {} is not a single file under {STOW_SIGSTORE_PAYLOAD_DIR}/",
                signature.payload_path
            ));
        }
    }
    Ok(())
}

fn parse_bundle_manifest_json(
    contents: &[u8],
) -> stow_types::error::Result<ArtifactBundleManifest> {
    serde_json::from_slice(contents).map_err(|error| {
        let preview_len = contents.len().min(32);
        stow_types::stow_error!(
            "parse artifact bundle manifest json: {error}; len={}; first_bytes_hex={}",
            contents.len(),
            hex::encode(&contents[..preview_len]),
        )
    })
}

fn validate_oci_manifest(
    bundle_manifest: &ArtifactBundleManifest,
    files: &BTreeMap<String, Vec<u8>>,
) -> stow_types::error::Result<()> {
    let manifest_bytes = files.get(STOW_OCI_MANIFEST_PATH).ok_or_else(|| {
        stow_types::stow_error!("artifact bundle is missing {STOW_OCI_MANIFEST_PATH}")
    })?;
    let config_bytes = files.get(STOW_OCI_CONFIG_PATH).ok_or_else(|| {
        stow_types::stow_error!("artifact bundle is missing {STOW_OCI_CONFIG_PATH}")
    })?;
    let manifest_digest = sha256_prefixed(manifest_bytes);
    if manifest_digest != bundle_manifest.oci_digest {
        return Err(stow_types::stow_error!(
            "bundle OCI manifest digest mismatch: expected {}, got {}",
            bundle_manifest.oci_digest,
            manifest_digest
        ));
    }

    let manifest: ImageManifest =
        serde_json::from_slice(manifest_bytes).wrap_err("parse OCI manifest json")?;
    if manifest.config().digest().to_string() != sha256_prefixed(config_bytes) {
        return Err(stow_types::stow_error!("bundle OCI config digest mismatch"));
    }

    // The identity fields the CLI trusts (crate name/version, target,
    // rustc_version, c_metadata, features, dependency identities, profile,
    // emit, kind) live in manifest.json, which is NOT covered by the cosign
    // signature. `oci/config.json` IS covered (signature -> manifest digest
    // -> config digest), so the unsigned copy must describe the same
    // artifact as the signed one or a tamperer could relabel a
    // validly-signed bundle as a different artifact.
    //
    // The comparison is over the decoded config, not the raw JSON. A config
    // blob signed before a field was added carries no value for it while
    // every reader fills the documented default, so comparing bytes rejects
    // every artifact published before the schema last grew — which is what
    // `compile_millis` did to the entire published pool.
    let signed_config: ArtifactBlobConfig =
        serde_json::from_slice(config_bytes).wrap_err("parse signature-bound OCI config json")?;
    if signed_config != bundle_manifest.config {
        return Err(stow_types::stow_error!(
            "bundle manifest config does not match the signature-bound OCI config — \
             artifact identity may have been tampered with"
        ));
    }

    // One layer: the pack. The cosign signature covers it through the
    // manifest digest, and the config's per-file hashes cover what it
    // unpacks to.
    let [descriptor] = manifest.layers().as_slice() else {
        return Err(stow_types::stow_error!(
            "bundle OCI manifest carries {} layers, expected the one pack layer",
            manifest.layers().len()
        ));
    };
    if descriptor.media_type().to_string() != STOW_PACK_MEDIA_TYPE {
        return Err(stow_types::stow_error!(
            "bundle OCI layer is {}, expected {STOW_PACK_MEDIA_TYPE}",
            descriptor.media_type()
        ));
    }
    let pack = files
        .get(STOW_BUNDLE_PACK_PATH)
        .ok_or_else(|| stow_types::stow_error!("artifact bundle is missing the pack"))?;
    if descriptor.digest().to_string() != sha256_prefixed(pack) {
        return Err(stow_types::stow_error!(
            "bundle OCI pack layer digest mismatch"
        ));
    }

    Ok(())
}

/// Replace the pack in `files` with the files it unpacks to, each under
/// `files/<name>` and verified against the SHA-256 the signature-bound
/// config records.
fn unpack_outputs(
    manifest: &ArtifactBundleManifest,
    files: &mut BTreeMap<String, Vec<u8>>,
) -> stow_types::error::Result<()> {
    let pack = files
        .remove(STOW_BUNDLE_PACK_PATH)
        .ok_or_else(|| stow_types::stow_error!("artifact bundle is missing the pack"))?;
    let declared = manifest.config.packed_files().collect::<Vec<_>>();
    let unpacked = stow_shim::unpack(&pack, &declared)?;
    for (file, contents) in declared.into_iter().zip(unpacked) {
        files.insert(bundle_file_path(&file.file_name), contents);
    }
    Ok(())
}

fn validate_output_entries_present(
    outputs: &[ArtifactBundleFile],
    native_archive: Option<&ArtifactBundleFile>,
    files: &BTreeMap<String, Vec<u8>>,
) -> stow_types::error::Result<()> {
    let mut seen_paths = BTreeSet::new();
    for file in outputs.iter().chain(native_archive) {
        let path = bundle_file_path(&file.file_name);
        if !seen_paths.insert(path.clone()) {
            return Err(stow_types::stow_error!(
                "artifact bundle config contains duplicate output path {}",
                path
            ));
        }
        if !files.contains_key(&path) {
            return Err(stow_types::stow_error!("artifact bundle is missing {path}"));
        }
    }
    Ok(())
}

pub fn bundle_file_path(file_name: &str) -> String {
    format!("files/{file_name}")
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

#[cfg(test)]
pub mod tests {
    use std::collections::BTreeMap;

    use sha2::{Digest as _, Sha256};
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::bundle::{
        ArtifactBlobConfig, ArtifactBundleFile, ArtifactBundleManifest, STOW_BUNDLE_PACK_PATH,
        STOW_OCI_CONFIG_PATH, STOW_OCI_MANIFEST_PATH, STOW_PACK_MEDIA_TYPE, SigstoreSignature,
    };

    use super::{
        bundle_file_path, emit_covers_request, finalize_bundle, sha256_prefixed,
        validate_oci_manifest, validate_output_entries_present, validate_semantic_bundle_version,
    };

    /// stow#1047: a downloaded stand-in is accepted only when its key is
    /// the one it would carry under the request's own cfgs, codegen and
    /// link options.
    #[test]
    fn a_downloaded_semantic_bundle_must_carry_the_requests_cfgs() {
        let mut bundle = crate::artifact_cache::tests::sample_bundle("aaaabbbbccccdddd", "x.rmeta");
        let config = &mut bundle.manifest.config;
        let consumer = stow_types::upload_plan::ConsumerInputs::stock();
        let build_script = stow_types::upload_plan::BuildScriptInputs::default();
        config.compile_key = stow_types::upload_plan::candidate_compile_key(
            &stow_types::upload_plan::CandidateIdentity {
                crate_name: "demo",
                crate_version: "1.0.0",
                target: "aarch64-apple-darwin",
                rustc_version: "1.91.1",
                features_json: &config.features_json.raw(),
                dependency_c_metadata_json: &config.dependency_c_metadata_json.raw(),
                kind: &config.kind,
                profile: &config.profile,
                crate_types: &config.crate_types,
                emit: &config.emit,
            },
            &consumer,
            &build_script,
        )
        .expect("key");
        let config = &bundle.manifest.config;
        let mut request = super::SemanticFetchRequest {
            crate_name: "demo".to_owned(),
            version: "1.0.0".to_owned(),
            features_json: config.features_json.raw(),
            dependency_c_metadata_json: config.dependency_c_metadata_json.raw(),
            target: "aarch64-apple-darwin".to_owned(),
            rustc_version: "1.91.1".to_owned(),
            profile: config.profile.clone(),
            emit: config.emit.clone(),
            kind: config.kind.clone(),
            crate_types: config.crate_types.clone(),
            consumer,
            build_script,
            allowed_supersets: std::collections::BTreeSet::new(),
            non_additive_features: std::collections::BTreeSet::new().into(),
        };
        super::validate_semantic_bundle_identity(&bundle, &request, false)
            .expect("same inputs serve");
        request
            .build_script
            .feature_cfgs
            .insert("script_only".into());
        assert!(super::validate_semantic_bundle_identity(&bundle, &request, false).is_err());
        request.build_script.feature_cfgs.clear();
        request.consumer.cfgs = vec!["custom".to_owned()];
        assert!(super::validate_semantic_bundle_identity(&bundle, &request, false).is_err());

        // stow#1668: a superset bundle (`["dlopen"]`) whose build script
        // omitted the consumer's `-lfontconfig` or enabled a non-additive
        // feature must never validate for a `[]` request.
        request.consumer.cfgs.clear();
        let mut dlopen_bundle = bundle.clone();
        dlopen_bundle.manifest.config.features_json =
            stow_types::identity::FeaturesJson::canonicalize(vec!["dlopen".to_owned()])
                .expect("canonical features");
        request.features_json = "[]".to_owned();
        request.build_script.link_libs = vec!["fontconfig".to_owned()];
        assert!(
            super::validate_semantic_bundle_identity(&dlopen_bundle, &request, true).is_err(),
            "superset bundle with mismatched build-script link libs must be rejected"
        );
        request.build_script.link_libs.clear();
        request.non_additive_features = stow_types::non_additive::FeatureEvidence::default();
        assert!(
            super::validate_semantic_bundle_features(
                &request,
                &dlopen_bundle.manifest.config.features_json,
                true
            )
            .is_err()
        );
        assert!(
            super::validate_semantic_bundle_features(
                &request,
                &bundle.manifest.config.features_json,
                true
            )
            .is_ok()
        );
        request.non_additive_features =
            std::collections::BTreeSet::from(["dlopen".to_owned()]).into();
        assert!(
            super::validate_semantic_bundle_identity(&dlopen_bundle, &request, true).is_err(),
            "superset bundle adding a non-additive feature must be rejected"
        );
    }

    /// One canned answer from the stub edge for any request it serves.
    fn serve_once(status: &'static str, body: &[u8]) -> crate::test_edge::StubEdge {
        crate::test_edge::serve(vec![crate::test_edge::Route {
            path: "",
            status,
            body: body.to_vec(),
        }])
    }

    fn stub_config(edge_url: String) -> crate::config::StowConfig {
        crate::config::StowConfig {
            cache: crate::config::CacheLayers::default(),
            edge_url,
            registry_base_url: String::new(),
            cache_dir: std::path::PathBuf::new(),
            request_timeout: crate::test_edge::REQUEST_TIMEOUT,
            negative_cache_ttl: std::time::Duration::from_secs(0),
            circuit_reset_after: std::time::Duration::from_secs(0),
            circuit_trip_threshold: 0,
            artifact_cache_max_bytes: 0,
            index_refresh_interval: std::time::Duration::from_secs(0),
            build_dir_idle: crate::config::DEFAULT_BUILD_DIR_IDLE,
            build_dir_max_bytes: crate::config::DEFAULT_BUILD_DIR_MAX_BYTES,
            build_dir_min_free_bytes: crate::config::DEFAULT_BUILD_DIR_MIN_FREE_BYTES,
            fuse: false,
            verify_mode: crate::config::VerifyMode::GithubCi,
            switches: crate::config::Switches::default(),
            state_db: crate::state_db::StateDb::default(),
            trust_material: std::sync::Arc::default(),
            registry_http: std::sync::Arc::default(),
            artifact_cache_staging: std::sync::Arc::default(),
            version_leases: crate::artifact_cache::SharedVersionLeases::default(),
            bucket: None,
            bucket_handles: crate::bucket_cache::BucketCacheHandles::default(),
            non_additive_cache: std::sync::Arc::default(),
            stats_buffer: None,
            inflight_prefetches: crate::prefetch::InflightPrefetches::default(),
            exec_write_gate: crate::wrapper_shim::ExecWriteGate::default(),
        }
    }

    fn test_bundle_ref(bundle_digest: &str) -> super::BundleRef<'_> {
        super::BundleRef {
            target: "x86_64-unknown-linux-gnu",
            rustc_version: "1.85.0",
            c_metadata: "eeeeeeeeeeeeeeee",
            bundle_digest,
        }
    }

    /// The byte-path request addresses the bundle by the index row's
    /// `bundle_digest` alone — crate name and key travel only for the
    /// local side of the pipeline — and the served bytes must hash to it.
    #[test]
    fn download_bundle_bytes_requests_the_index_digest() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        runtime.block_on(async {
            let body = b"the bundle bytes the stub edge serves".to_vec();
            let digest = sha256_prefixed(&body);
            let edge = serve_once("200 OK", &body);
            let bytes = super::download_bundle_bytes(
                &stub_config(edge.url().to_owned()),
                &test_bundle_ref(&digest),
            )
            .await
            .expect("bundle downloads");
            assert_eq!(bytes, body);
            let request_line = edge.requests().into_iter().next().expect("a request");
            assert_eq!(
                request_line.trim_end(),
                format!("GET /api/v1/bundles/1.85.0/{digest} HTTP/1.1"),
            );
        });
    }

    /// A body that does not hash to the pinned digest is rejected, and a
    /// 404 is the miss signal the caller falls back on.
    #[test]
    fn download_bundle_bytes_verifies_the_digest() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        runtime.block_on(async {
            let digest = sha256_prefixed(b"the promised bytes");
            let edge = serve_once("200 OK", b"other bytes");
            let error = super::download_bundle_bytes(
                &stub_config(edge.url().to_owned()),
                &test_bundle_ref(&digest),
            )
            .await
            .expect_err("mismatched bytes are rejected");
            assert!(matches!(error, super::FetchError::Digest { .. }), "{error}");

            let edge = serve_once("404 Not Found", b"");
            let error = super::download_bundle_bytes(
                &stub_config(edge.url().to_owned()),
                &test_bundle_ref(&digest),
            )
            .await
            .expect_err("a missing blob is a miss");
            assert!(matches!(error, super::FetchError::NotFound), "{error}");
        });
    }

    /// A well-formed bundle as the edge serves it: the manifest and the
    /// declared entries in one tar.
    pub fn sample_bundle_tar() -> Vec<u8> {
        let (manifest, files) = declared_bundle_parts();
        let mut builder = tar::Builder::new(Vec::new());
        let mut append = |path: &str, bytes: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, bytes)
                .expect("append a bundle entry");
        };
        append(
            super::STOW_BUNDLE_MANIFEST_PATH,
            &serde_json::to_vec(&manifest).expect("serialize the manifest"),
        );
        for (path, bytes) in &files {
            append(path, bytes);
        }
        builder.into_inner().expect("finish the bundle tar")
    }

    /// stow#1455: a body cut off mid-stream fails the read, not the
    /// bundle — the same GET is sent again and the second answer serves.
    #[tokio::test]
    async fn a_body_cut_off_mid_stream_is_fetched_again() {
        let tar = sample_bundle_tar();
        let digest = sha256_prefixed(&tar);
        let served = tar.clone();
        let edge = crate::test_edge::serve_with(move |_, answered| {
            let mut reply = crate::test_edge::Reply::new("200 OK", served.clone());
            if answered == 0 {
                reply.cut_body_at = Some(served.len() / 2);
            }
            reply
        });
        let bundle = super::download_bundle(
            &stub_config(edge.url().to_owned()),
            &test_bundle_ref(&digest),
        )
        .await
        .expect("the second answer serves the bundle");
        assert_eq!(bundle.manifest.config.crate_name.as_str(), "demo");
        assert_eq!(edge.requests().len(), 2, "one cut-off answer, one retry");
    }

    /// stow#1455: an answer no retry changes — a missing blob, any 4xx
    /// but 429, a body that does not hash to the pinned digest — is
    /// asked for once.
    #[tokio::test]
    async fn a_final_failure_is_not_retried() {
        let digest = sha256_prefixed(b"the promised bytes");
        for status in ["404 Not Found", "400 Bad Request", "403 Forbidden"] {
            let edge = serve_once(status, b"");
            super::download_bundle_bytes(
                &stub_config(edge.url().to_owned()),
                &test_bundle_ref(&digest),
            )
            .await
            .expect_err("a final status fails");
            assert_eq!(edge.requests().len(), 1, "{status} was retried");
        }
        let edge = serve_once("200 OK", b"other bytes");
        let error = super::download_bundle_bytes(
            &stub_config(edge.url().to_owned()),
            &test_bundle_ref(&digest),
        )
        .await
        .expect_err("a digest mismatch fails");
        assert!(matches!(error, super::FetchError::Digest { .. }), "{error}");
        assert_eq!(edge.requests().len(), 1, "a digest mismatch was retried");
    }

    /// stow#1455: a 429 is retried and its `Retry-After` hint sets the
    /// wait — longer than the backoff's own first delay.
    #[tokio::test]
    async fn a_rate_limited_answer_waits_out_its_retry_after() {
        let body = b"the bundle bytes the stub edge serves".to_vec();
        let digest = sha256_prefixed(&body);
        let edge = crate::test_edge::serve_with(move |_, answered| {
            if answered == 0 {
                let mut reply = crate::test_edge::Reply::new("429 Too Many Requests", Vec::new());
                reply.headers = "retry-after: 1\r\n";
                reply
            } else {
                crate::test_edge::Reply::new("200 OK", body.clone())
            }
        });
        let started = std::time::Instant::now();
        super::download_bundle_bytes(
            &stub_config(edge.url().to_owned()),
            &test_bundle_ref(&digest),
        )
        .await
        .expect("the retry after the hint serves");
        assert!(
            started.elapsed() >= std::time::Duration::from_secs(1),
            "the retry came before the Retry-After hint: {:?}",
            started.elapsed()
        );
        assert_eq!(edge.requests().len(), 2);
    }

    /// stow#1455: a transient failure that outlives the shared backoff
    /// budget — the first try plus three retries — is returned as the
    /// last answer's error.
    #[tokio::test]
    async fn a_failure_that_outlives_the_backoff_is_returned() {
        let digest = sha256_prefixed(b"the promised bytes");
        let edge = serve_once("503 Service Unavailable", b"");
        let error = super::download_bundle_bytes(
            &stub_config(edge.url().to_owned()),
            &test_bundle_ref(&digest),
        )
        .await
        .expect_err("a persistent 503 fails");
        assert!(
            matches!(error, super::FetchError::Http { status: 503, .. }),
            "{error}"
        );
        assert_eq!(edge.requests().len(), 4);
    }

    #[test]
    fn semantic_emit_accepts_superset() {
        assert!(emit_covers_request(
            &[
                "dep-info".to_owned(),
                "link".to_owned(),
                "metadata".to_owned()
            ],
            &["dep-info".to_owned(), "metadata".to_owned()],
        ));
        assert!(!emit_covers_request(
            &["dep-info".to_owned(), "metadata".to_owned()],
            &[
                "dep-info".to_owned(),
                "link".to_owned(),
                "metadata".to_owned()
            ],
        ));
    }

    #[test]
    fn semantic_version_requires_exact_release() {
        validate_semantic_bundle_version("1.4.3", "1.4.3").unwrap();
        validate_semantic_bundle_version("0.2.120", "0.2.120").unwrap();
        validate_semantic_bundle_version("0.0.5", "0.0.5").unwrap();
        assert!(validate_semantic_bundle_version("0.2.120", "0.2.130").is_err());
        assert!(validate_semantic_bundle_version("1.4.3", "1.4.9").is_err());
    }

    #[test]
    fn semantic_version_rejects_incompatible_bundle() {
        assert!(validate_semantic_bundle_version("1.4.3", "2.0.0").is_err());
        assert!(validate_semantic_bundle_version("0.9.1", "0.10.0").is_err());
        assert!(validate_semantic_bundle_version("0.0.5", "0.0.6").is_err());
        assert!(validate_semantic_bundle_version("1.4.3", "1.4.2").is_err());
    }

    #[test]
    fn duplicate_bundle_output_paths_are_rejected() {
        let outputs = vec![
            ArtifactBundleFile {
                file_name: "libslug-abc.rlib".to_owned(),
                media_type: stow_types::bundle::STOW_RLIB_MEDIA_TYPE.to_owned(),
                sha256: "deadbeef".to_owned(),
            },
            ArtifactBundleFile {
                file_name: "libslug-abc.rlib".to_owned(),
                media_type: stow_types::bundle::STOW_RLIB_MEDIA_TYPE.to_owned(),
                sha256: "cafebabe".to_owned(),
            },
        ];
        let mut files = BTreeMap::new();
        files.insert("files/libslug-abc.rlib".to_owned(), vec![1, 2, 3]);

        let error = validate_output_entries_present(&outputs, None, &files)
            .expect_err("duplicate path must fail");
        assert!(
            error
                .to_string()
                .contains("artifact bundle config contains duplicate output path")
        );
    }

    #[test]
    fn bundle_with_exactly_declared_entries_is_accepted() {
        let (manifest, files) = declared_bundle_parts();
        let bundle = finalize_bundle(String::new(), Some(manifest), files)
            .expect("declared bundle must pass");
        assert_eq!(
            bundle
                .files
                .get(&bundle_file_path("libdemo-aabbccddeeff0011.rmeta")),
            Some(&b"demo-artifact".to_vec()),
            "the pack unpacks to the verified file"
        );
        assert!(
            !bundle.files.contains_key(STOW_BUNDLE_PACK_PATH),
            "the pack is replaced by its files"
        );
    }

    /// An empty output is a valid output: the pack verifies every file
    /// against the hash the signed config records, so an empty file the
    /// config declares is exactly what was built and signed.
    #[test]
    fn an_empty_declared_output_is_accepted() {
        let (manifest, files) = bundle_parts(b"", b"");
        let bundle =
            finalize_bundle(String::new(), Some(manifest), files).expect("empty output must pass");
        assert_eq!(
            bundle
                .files
                .get(&bundle_file_path("libdemo-aabbccddeeff0011.rmeta")),
            Some(&Vec::new())
        );
    }

    /// The pack is verified against the hashes the signed config records:
    /// a pack holding other bytes than the config declares is refused
    /// even though its layer digest matches the signed manifest.
    #[test]
    fn a_packed_file_that_differs_from_the_config_hash_is_rejected() {
        let (manifest, files) = bundle_parts(b"demo-artifact", b"tampered-artifact");
        let error = finalize_bundle(String::new(), Some(manifest), files)
            .expect_err("hash mismatch must fail");
        assert!(error.to_string().contains("hashes to"), "{error}");
    }

    /// A bundle in the retired one-layer-per-file layout is not read.
    #[test]
    fn a_per_file_layer_bundle_is_rejected() {
        let (manifest, mut files) = declared_bundle_parts();
        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": sha256_prefixed(&files[STOW_OCI_CONFIG_PATH]),
                "size": files[STOW_OCI_CONFIG_PATH].len(),
            },
            "layers": [{
                "mediaType": "application/vnd.stow.rmeta.v1+zstd",
                "digest": sha256_prefixed(&files[STOW_BUNDLE_PACK_PATH]),
                "size": files[STOW_BUNDLE_PACK_PATH].len(),
            }],
        }))
        .expect("serialize OCI manifest");
        let mut manifest = manifest;
        manifest.oci_digest = sha256_prefixed(&manifest_bytes);
        files.insert(STOW_OCI_MANIFEST_PATH.to_owned(), manifest_bytes);
        let error = finalize_bundle(String::new(), Some(manifest), files)
            .expect_err("old layout must fail");
        assert!(
            error
                .to_string()
                .contains("expected application/vnd.stow.pack.v1+tar+zstd"),
            "{error}"
        );
    }

    #[test]
    fn traversing_output_file_name_is_rejected() {
        let (mut manifest, files) = declared_bundle_parts();
        manifest.config.outputs[0].file_name = "../escape.rlib".to_owned();
        let error =
            finalize_bundle(String::new(), Some(manifest), files).expect_err("traversal must fail");
        assert!(
            error.to_string().contains("is not a single path component"),
            "{error}"
        );
    }

    #[test]
    fn undeclared_bundle_entry_is_rejected() {
        let (manifest, mut files) = declared_bundle_parts();
        files.insert("files/extra.txt".to_owned(), b"canary".to_vec());
        let error = finalize_bundle(String::new(), Some(manifest), files)
            .expect_err("undeclared entry must fail");
        assert_eq!(
            error.to_string(),
            "artifact bundle contains undeclared entry files/extra.txt"
        );
    }

    #[test]
    fn aliased_bundle_entry_path_is_rejected() {
        // Tar entry paths are compared as strings: `files/./x` aliases the
        // declared `files/x` once it hits the filesystem but is not in the
        // declared set.
        let (manifest, mut files) = declared_bundle_parts();
        files.insert(
            "files/./libdemo-aabbccddeeff0011.rmeta".to_owned(),
            b"canary".to_vec(),
        );
        let error = finalize_bundle(String::new(), Some(manifest), files)
            .expect_err("aliased entry must fail");
        assert_eq!(
            error.to_string(),
            "artifact bundle contains undeclared entry files/./libdemo-aabbccddeeff0011.rmeta"
        );
    }

    #[test]
    fn sigstore_payload_paths_outside_sigstore_dir_are_rejected() {
        for payload_path in ["../payload.json", "sigstore/../x.json", "sigstore/a/b.json"] {
            let (mut manifest, mut files) = declared_bundle_parts();
            let payload = files
                .remove("sigstore/payload-0.json")
                .expect("sigstore payload entry");
            manifest.sigstore_signatures[0].payload_path = payload_path.to_owned();
            files.insert(payload_path.to_owned(), payload);
            let error = finalize_bundle(String::new(), Some(manifest), files)
                .expect_err("payload path outside sigstore/ must fail");
            assert!(
                error.to_string().contains("sigstore payload path"),
                "payload_path {payload_path}: {error}"
            );
        }
    }

    /// The unsigned `manifest.json` copy claiming a different artifact than
    /// the signed `oci/config.json` is the tampering this check exists for.
    #[test]
    fn a_relabelled_manifest_config_is_rejected() {
        let (mut manifest, files) = declared_bundle_parts();
        manifest.config.crate_version =
            stow_types::identity::CrateVersion::new(semver::Version::parse("9.9.9").unwrap());

        let error = validate_oci_manifest(&manifest, &files)
            .expect_err("a relabelled config must be refused");
        assert!(
            error.to_string().contains("may have been tampered with"),
            "{error}"
        );
    }

    /// stow#578: the bundle's `crate_name` is the package name — an
    /// invocation whose lib target is renamed (`[lib] name`) validates
    /// under the package name its registry path carries, never under the
    /// lib name rustc reports.
    #[test]
    fn validate_bundle_identity_matches_the_package_name() {
        let (manifest, files) = declared_bundle_parts();
        let bundle = super::ArtifactBundle {
            bundle_digest: String::new(),
            manifest,
            files,
        };

        super::validate_bundle_identity(
            &bundle,
            "demo",
            "aabbccddeeff0011",
            "aarch64-apple-darwin",
            "1.91.1",
        )
        .expect("the package name is the bundle's identity");
        let error = super::validate_bundle_identity(
            &bundle,
            "debug_unreachable",
            "aabbccddeeff0011",
            "aarch64-apple-darwin",
            "1.91.1",
        )
        .expect_err("a lib name that is not the package name must not match");
        assert!(error.to_string().contains("crate mismatch"), "{error}");
    }

    /// A bundle whose `files` map is exactly the declared set, with OCI
    /// manifest and config digests consistent enough to pass
    /// `validate_oci_manifest`.
    fn declared_bundle_parts() -> (ArtifactBundleManifest, BTreeMap<String, Vec<u8>>) {
        bundle_parts(b"demo-artifact", b"demo-artifact")
    }

    /// [`declared_bundle_parts`] with the pack holding `packed` where the
    /// signed config declares `declared`.
    fn bundle_parts(
        declared: &[u8],
        packed: &[u8],
    ) -> (ArtifactBundleManifest, BTreeMap<String, Vec<u8>>) {
        let output_contents = declared.to_vec();
        let pack = stow_shim::pack(&[("libdemo-aabbccddeeff0011.rmeta", packed)])
            .expect("pack the fixture");
        let config = ArtifactBlobConfig {
            dependency_identity: stow_types::identity::DependencyIdentity::leaf()
                .expect("leaf identity"),
            compile_key: "compile-key".to_owned(),
            crate_name: stow_types::identity::CrateName::parse("demo").unwrap(),
            crate_version: stow_types::identity::CrateVersion::new(
                semver::Version::parse("1.0.0").unwrap(),
            ),
            c_metadata: stow_types::identity::CMetadata::parse("aabbccddeeff0011").unwrap(),
            extra_filename: "-aabbccddeeff0011".to_owned(),
            target: stow_types::identity::TargetTriple::parse("aarch64-apple-darwin").unwrap(),
            rustc_version: stow_types::identity::WireRustcVersion::parse("1.91.1").unwrap(),
            features_json: stow_types::identity::FeaturesJson::default(),
            dependency_c_metadata_json: stow_types::identity::DependencyCMetadataJson::default(),
            dependency_compile_keys_json: "[]".to_owned(),
            profile: stow_types::platform::Profile {
                opt_level: "0".to_owned(),
                debuginfo: 0,
                debug_assertions: true,
                overflow_checks: true,
                panic: stow_types::platform::PanicStrategy::Unwind,
                strip: stow_types::platform::StripLevel::None,
            },
            emit: vec!["metadata".to_owned()],
            artifact_size: output_contents.len() as u64,
            compile_millis: 0,
            kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Lib],
            outputs: vec![ArtifactBundleFile {
                file_name: "libdemo-aabbccddeeff0011.rmeta".to_owned(),
                media_type: stow_types::bundle::STOW_RMETA_MEDIA_TYPE.to_owned(),
                sha256: hex::encode(Sha256::digest(&output_contents)),
            }],
            native: None,
            env_deps: Vec::new(),
            native_archive: None,
        };
        let config_bytes = serde_json::to_vec(&config).expect("serialize bundle config");
        let oci_manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": sha256_prefixed(&config_bytes),
                "size": config_bytes.len(),
            },
            "layers": [{
                "mediaType": STOW_PACK_MEDIA_TYPE,
                "digest": sha256_prefixed(&pack),
                "size": pack.len(),
            }],
        }))
        .expect("serialize OCI manifest");
        let manifest = ArtifactBundleManifest {
            oci_reference: "ghcr.io/water-rs/stow-cache-v2-1.91.1:demo.test".to_owned(),
            oci_digest: sha256_prefixed(&oci_manifest_bytes),
            config,
            sigstore_signatures: vec![SigstoreSignature {
                payload_path: "sigstore/payload-0.json".to_owned(),
                signature: "MEUCIQDUMMY".to_owned(),
                certificate_pem: "mock-local".to_owned(),
                rekor_bundle_json: None,
            }],
        };
        let files = BTreeMap::from([
            (STOW_OCI_MANIFEST_PATH.to_owned(), oci_manifest_bytes),
            (STOW_OCI_CONFIG_PATH.to_owned(), config_bytes),
            (STOW_BUNDLE_PACK_PATH.to_owned(), pack),
            ("sigstore/payload-0.json".to_owned(), b"{}".to_vec()),
        ]);
        (manifest, files)
    }

    #[test]
    fn download_wait_deadline_scales_with_compile_cost_and_clamps() {
        let timeout = std::time::Duration::from_secs(15);
        // Unmeasured row (0ms) defers to the HTTP client's request_timeout.
        assert_eq!(super::download_wait_deadline(0, timeout), None);
        // Tiny leaf crate (50ms) gets floored at MIN_COMPILE_COST_DOWNLOAD_DEADLINE (500ms).
        assert_eq!(
            super::download_wait_deadline(50, timeout),
            Some(super::MIN_COMPILE_COST_DOWNLOAD_DEADLINE)
        );
        // Medium crate (2000ms) waits 1.5x = 3000ms.
        assert_eq!(
            super::download_wait_deadline(2_000, timeout),
            Some(std::time::Duration::from_millis(3_000))
        );
        // Heavy crate (20_000ms) exceeds request_timeout (15_000ms), so no soft
        // compile-cost timer races the hard HTTP request_timeout.
        assert_eq!(super::download_wait_deadline(20_000, timeout), None);
        // Very tight request_timeout shorter than the floor also defers to
        // request_timeout so real network timeouts still feed the circuit breaker.
        let tiny_timeout = std::time::Duration::from_millis(120);
        assert_eq!(super::download_wait_deadline(50, tiny_timeout), None);
    }

    /// stow#678 (direction 1): a new bundle omits `native_archive` on the wire
    /// (keeping only `cargo_directives` when a build script emitted any) and
    /// packs only compiler outputs, which released CLIs accept via
    /// `#[serde(default)]`.
    #[test]
    fn new_bundle_omits_native_archive_and_keeps_build_script_directives() {
        let (mut new_manifest, mut new_files) = bundle_parts(b"rmeta", b"rmeta");
        new_manifest.config.native = Some(stow_types::artifact::NativeArtifacts {
            static_libs: Vec::new(),
            cargo_directives: vec!["cargo:rustc-cfg=has_feature".to_owned()],
            dep_env_vars: BTreeMap::new(),
            out_dir_files: Vec::new(),
            original_out_dir: std::path::PathBuf::new(),
        });
        let new_config_bytes =
            serde_json::to_vec(&new_manifest.config).expect("serialize new config");
        let new_config_json: serde_json::Value =
            serde_json::from_slice(&new_config_bytes).expect("parse new config");
        assert!(
            new_config_json.get("native_archive").is_none(),
            "new bundle must omit native_archive on the wire"
        );
        let new_pack = new_files
            .get(STOW_BUNDLE_PACK_PATH)
            .expect("pack bytes")
            .clone();
        let new_oci_manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": sha256_prefixed(&new_config_bytes),
                "size": new_config_bytes.len(),
            },
            "layers": [{
                "mediaType": STOW_PACK_MEDIA_TYPE,
                "digest": sha256_prefixed(&new_pack),
                "size": new_pack.len(),
            }],
        }))
        .expect("serialize new OCI manifest");
        new_manifest.oci_digest = sha256_prefixed(&new_oci_manifest);
        new_files.insert(STOW_OCI_CONFIG_PATH.to_owned(), new_config_bytes);
        new_files.insert(STOW_OCI_MANIFEST_PATH.to_owned(), new_oci_manifest);
        let finalized_new = finalize_bundle(String::new(), Some(new_manifest), new_files)
            .expect("finalize new bundle");
        assert!(finalized_new.manifest.config.native_archive.is_none());
        assert_eq!(
            stow_types::upload_plan::BuildScriptInputs::of(
                finalized_new.manifest.config.native.as_ref()
            )
            .cfgs,
            vec!["has_feature".to_owned()]
        );
    }

    /// stow#678 (direction 2): a legacy already-published bundle carrying
    /// `native_archive` and its trailing tar member inside the pack still
    /// verifies and unpacks on this CLI.
    #[test]
    fn legacy_bundle_with_native_archive_still_verifies_and_unpacks() {
        let legacy_archive_bytes = b"legacy-native-tar";
        let legacy_pack = stow_shim::pack(&[
            ("libdemo-aabbccddeeff0011.rmeta", b"rmeta"),
            ("stow-native-aabbccddeeff0011.tar", legacy_archive_bytes),
        ])
        .expect("pack legacy bundle");
        let (mut legacy_manifest, mut legacy_files) = bundle_parts(b"rmeta", b"rmeta");
        legacy_manifest.config.native = Some(stow_types::artifact::NativeArtifacts {
            static_libs: vec![stow_types::artifact::NativeLib {
                name: "libdemo.a".to_owned(),
                bytes_sha256: "00".repeat(32),
            }],
            cargo_directives: vec!["cargo:rustc-link-lib=static=demo".to_owned()],
            dep_env_vars: BTreeMap::new(),
            out_dir_files: vec![stow_types::artifact::OutDirFile {
                relative_path: "libdemo.a".to_owned(),
                sha256: "00".repeat(32),
            }],
            original_out_dir: std::path::PathBuf::from("/ci/out"),
        });
        legacy_manifest.config.native_archive = Some(ArtifactBundleFile {
            file_name: "stow-native-aabbccddeeff0011.tar".to_owned(),
            media_type: stow_types::bundle::STOW_NATIVE_ARCHIVE_MEDIA_TYPE.to_owned(),
            sha256: hex::encode(Sha256::digest(legacy_archive_bytes)),
        });
        let legacy_config_bytes =
            serde_json::to_vec(&legacy_manifest.config).expect("serialize legacy config");
        let legacy_oci_manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": sha256_prefixed(&legacy_config_bytes),
                "size": legacy_config_bytes.len(),
            },
            "layers": [{
                "mediaType": STOW_PACK_MEDIA_TYPE,
                "digest": sha256_prefixed(&legacy_pack),
                "size": legacy_pack.len(),
            }],
        }))
        .expect("serialize legacy OCI manifest");
        legacy_manifest.oci_digest = sha256_prefixed(&legacy_oci_manifest);
        legacy_files.insert(STOW_OCI_CONFIG_PATH.to_owned(), legacy_config_bytes);
        legacy_files.insert(STOW_OCI_MANIFEST_PATH.to_owned(), legacy_oci_manifest);
        legacy_files.insert(STOW_BUNDLE_PACK_PATH.to_owned(), legacy_pack);
        let finalized_legacy = finalize_bundle(String::new(), Some(legacy_manifest), legacy_files)
            .expect("finalize legacy bundle");
        assert!(finalized_legacy.manifest.config.native_archive.is_some());
        assert_eq!(
            finalized_legacy
                .files
                .get("files/libdemo-aabbccddeeff0011.rmeta")
                .map(Vec::as_slice),
            Some(b"rmeta".as_slice())
        );
    }
}
