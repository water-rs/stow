//! The per-build artifact records as a signed OCI artifact (stow#455).
//!
//! The trusted publish stage pushes each build's `BuildRecords` as
//! one signed artifact — the `records-<rustc>-<task_id hash>-<run_id>-<run_attempt>`
//! tag in the same `water-rs/stow-cache-v2-<rustc>` namespace the bundles use —
//! instead of posting records to the edge. The tag names the Actions run
//! that published it, so a second build of the same task lands on a new
//! tag rather than overwriting the first's rows (stow#655). The index
//! export and the D1 catalog sync both read that artifact back from GHCR,
//! so the registry plus cosign is the only record store and no
//! `STOW_EDGE_URL` reaches `build-crate.yml`.

use crate::api::ArtifactRecord;
use crate::index::ArtifactIndexRow;
use crate::registry::MAX_OCI_TAG_LEN;

/// Immutable bundle digests withdrawn by the operator. A replacement
/// remains eligible under the same task and compile keys.
#[derive(Debug, Default)]
pub struct Withdrawals(std::collections::BTreeSet<String>);

fn bound(instance: Option<&str>) -> bool {
    instance.is_some_and(|digest| blake3::Hash::from_hex(digest).is_ok())
}

impl Withdrawals {
    /// Read the same policy for index export and both build marker checks.
    ///
    /// # Errors
    /// A configured file must be readable and contain full OCI SHA-256 digests.
    pub fn load() -> crate::error::Result<Self> {
        // The release jobs install a verified policy before invoking any
        // consumer. Local mock registries have no withdrawals by default.
        let Some(path) = std::env::var_os("STOW_WITHDRAWAL_FILE") else {
            return Ok(Self::default());
        };
        Self::from_file(std::path::Path::new(&path))
    }

    fn from_file(path: &std::path::Path) -> crate::error::Result<Self> {
        let list = std::fs::read_to_string(path)
            .map_err(|err| crate::stow_error!("read withdrawals {}: {err}", path.display()))?;
        let policy = Self::parse(&list)?;
        if policy.0.is_empty() {
            return Err(crate::stow_error!(
                "empty withdrawal file {}",
                path.display()
            ));
        }
        Ok(policy)
    }

    /// Parse the whitespace-separated list used by the release jobs.
    ///
    /// # Errors
    /// Rejects malformed or abbreviated digests.
    pub fn parse(value: &str) -> crate::error::Result<Self> {
        let mut digests = std::collections::BTreeSet::new();
        for digest in value.split_whitespace() {
            if !crate::registry::is_sha256_digest(digest) {
                return Err(crate::stow_error!(
                    "invalid withdrawn bundle digest {digest:?}"
                ));
            }
            digests.insert(digest.to_owned());
        }
        Ok(Self(digests))
    }

    /// Whether a marker can still vouch for this artifact.
    #[must_use]
    pub fn excludes_record(&self, record: &ArtifactRecord) -> bool {
        self.contains(&record.bundle_digest) || !bound(record.output_instance.as_deref())
    }

    /// Old index rows do not say whether a leaf contains native inputs.
    /// Require the same signed output binding as for a build marker.
    #[must_use]
    pub fn excludes_row(&self, row: &ArtifactIndexRow) -> bool {
        self.contains(&row.bundle_digest) || !bound(row.output_instance.as_deref())
    }

    /// Whether to exclude this digest from a signed slice or marker.
    #[must_use]
    pub fn contains(&self, digest: &str) -> bool {
        self.0.contains(digest)
    }
}

/// The signed result of one node build. Programs tied to their source
/// directory complete the node without publishing a downloadable binary.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct BuildRecords {
    /// A standalone proof of conflicting inputs. Never accompanies a bundle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_build: Option<crate::eligibility::GeneratedConflict>,
    /// Relocatable outputs with verified bundle coordinates.
    pub artifacts: Vec<ArtifactRecord>,
    /// Proc macros whose compile reads `CARGO_MANIFEST_DIR` and which
    /// consumers must compile in their own source directory.
    pub local_programs: Vec<LocalProcMacro>,
    /// Full `rustc --version` string (including commit hash and date, e.g.
    /// `"rustc 1.99.0 (a1b2c3d4e 2026-08-17)"`) of the compiler that built
    /// this batch. Recorded by `stow-build publish` so pre-release batches
    /// can be verified against the shipped release on release day (stow#282).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rustc_full_version: Option<String>,
    /// Whether this build ran against a pre-release toolchain from
    /// `dev-static.rust-lang.org` rather than a shipped `static.rust-lang.org`
    /// release (stow#282). Provisional records never enter a live
    /// `index.<target>.<rustc>` slice until promoted against a matching
    /// shipped `rustc_full_version`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub provisional: bool,
}

impl BuildRecords {
    /// Bind an evidence-only layer to its signed manifest and compiler.
    ///
    /// # Errors
    /// Reject mixed outcomes and evidence naming a different task or compiler.
    pub fn validate_outcome(&self, task_id: &str) -> crate::error::Result<()> {
        if let Some(proof) = &self.local_build {
            proof.validate(task_id)?;
            let full = self
                .rustc_full_version
                .as_deref()
                .ok_or_else(|| crate::stow_error!("missing evidence toolchain"))?;
            if !self.artifacts.is_empty()
                || !self.local_programs.is_empty()
                || proof.rustc_full_version != full
            {
                return Err(crate::stow_error!(
                    "inconsistent build evidence for {task_id}"
                ));
            }
        }
        Ok(())
    }
}

/// A completed proc-macro unit whose binary cannot leave its source tree.
/// It has no bundle coordinates: consumers use its signed identity to
/// permit a local compile while still serving its dependencies.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct LocalProcMacro {
    /// The semantic node identity at which the program was compiled.
    pub node: crate::task_graph::TaskNodeIdentity,
    /// Direct edges committing the node to its resolved dependency tree.
    pub dependency_task_ids: Vec<String>,
    /// Compiler dependency identities needed to traverse the artifact closure.
    pub dependency_c_metadata_json: crate::identity::DependencyCMetadataJson,
    /// Stable identity of the captured compiler invocation.
    pub compile_key: String,
    /// Cargo metadata identity used by the program's consumers.
    pub c_metadata: crate::identity::CMetadata,
    /// The invocation and linking shape this completed unit covers.
    pub unit_shape: crate::public_cache::UnitShape,
}

impl LocalProcMacro {
    /// Verify the host program's compiler key and exact graph before
    /// projecting a signed declaration into a local build decision.
    ///
    /// # Errors
    /// Reject target libraries, metadata-only captures and mismatched keys.
    pub fn verified_task_id(&self) -> crate::error::Result<String> {
        use crate::public_cache::{UnitKind, UnitSide, stable_c_metadata_for_compile_key};
        if !self.node.host_side
            || self.unit_shape.side != UnitSide::Host
            || self.unit_shape.kind != UnitKind::Linked
        {
            return Err(crate::stow_error!(
                "local program {} must be a linked host proc macro",
                self.node.crate_name
            ));
        }
        if stable_c_metadata_for_compile_key(&self.compile_key)? != self.c_metadata.as_str() {
            return Err(crate::stow_error!(
                "local proc macro {} has inconsistent compile identity",
                self.node.crate_name
            ));
        }
        self.task_id()
    }

    /// Derive the dependency digest from the carried edges.
    ///
    /// # Errors
    /// Rejects malformed dependency task identities.
    pub fn dependency_identity(&self) -> crate::error::Result<crate::identity::DependencyIdentity> {
        crate::identity::DependencyIdentity::from_task_ids(
            self.dependency_task_ids.iter().map(String::as_str),
        )
    }

    /// Derive the completed node's task id.
    ///
    /// # Errors
    /// Mirrors [`Self::dependency_identity`].
    pub fn task_id(&self) -> crate::error::Result<String> {
        Ok(self.node.task_id(&self.dependency_identity()?))
    }
}

/// `artifactType` (and single-layer media type) of a records artifact: a
/// JSON [`BuildRecords`] object — the full set of rows one
/// `build-crate.yml` run's publish job pushed.
pub const RECORDS_ARTIFACT_TYPE: &str = "application/vnd.stow.records.v2+json";

/// Media type of the records artifact's empty OCI config blob.
pub const RECORDS_CONFIG_MEDIA_TYPE: &str = "application/vnd.stow.records.config.v1+json";

/// Manifest annotation carrying the task id the artifact belongs to —
/// readers never parse the tag for it.
pub const RECORDS_TASK_ID_ANNOTATION: &str = "dev.stow.records.task-id";

/// Manifest annotation carrying the JSON [`RecordsSignatureEnvelope`] —
/// the canonical unsigned manifest bytes and the Sigstore signatures
/// binding them to the records tag (stow#1627).
pub const RECORDS_SIGNATURES_ANNOTATION: &str = "dev.stow.records.signatures";

/// Inline Sigstore signature material carried on a records manifest's
/// [`RECORDS_SIGNATURES_ANNOTATION`] so neither a build publish nor a
/// duplicate-dispatch retag pushes a standalone `.sig` image (stow#1627).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecordsSignatureEnvelope {
    /// Exact UTF-8 JSON bytes of the unsigned records OCI manifest whose
    /// SHA-256 digest each entry in [`Self::signatures`] binds.
    pub signed_manifest: String,
    /// Sigstore signatures over `sha256(signed_manifest)`.
    pub signatures: Vec<RecordsSignature>,
}

/// One Sigstore simple-signing entry inside [`RecordsSignatureEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecordsSignature {
    /// Exact simple-signing JSON payload the signer signed.
    pub payload: String,
    /// Base64 signature over `payload`.
    pub signature: String,
    /// PEM-encoded Fulcio leaf certificate of the signing identity.
    pub certificate_pem: String,
    /// Rekor transparency-log bundle JSON, when uploaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekor_bundle_json: Option<String>,
}

impl RecordsSignature {
    /// Encode one [`crate::bundle::BundleSignatureMaterial`] for inline
    /// manifest storage.
    ///
    /// # Errors
    /// Fails when `material.payload_bytes` is not UTF-8 JSON.
    pub fn from_material(
        material: &crate::bundle::BundleSignatureMaterial,
    ) -> crate::error::Result<Self> {
        let payload = String::from_utf8(material.payload_bytes.clone()).map_err(|error| {
            crate::stow_error!("records signature payload is not UTF-8: {error}")
        })?;
        Ok(Self {
            payload,
            signature: material.signature.clone(),
            certificate_pem: material.certificate_pem.clone(),
            rekor_bundle_json: material.rekor_bundle_json.clone(),
        })
    }

    /// Convert back to [`crate::bundle::BundleSignatureMaterial`] for
    /// `stow_oci::verify`.
    #[must_use]
    pub fn to_material(&self, index: usize) -> crate::bundle::BundleSignatureMaterial {
        crate::bundle::BundleSignatureMaterial {
            payload_path: crate::bundle::sigstore_payload_path(index),
            payload_bytes: self.payload.as_bytes().to_vec(),
            signature: self.signature.clone(),
            certificate_pem: self.certificate_pem.clone(),
            rekor_bundle_json: self.rekor_bundle_json.clone(),
        }
    }
}

impl RecordsSignatureEnvelope {
    /// Every carried signature as [`crate::bundle::BundleSignatureMaterial`].
    #[must_use]
    pub fn materials(&self) -> Vec<crate::bundle::BundleSignatureMaterial> {
        self.signatures
            .iter()
            .enumerate()
            .map(|(index, sig)| sig.to_material(index))
            .collect()
    }
}

/// The `run-name` `build-crate.yml` stamps on its run —
/// `<rustc>-<task_id>`, unhashed.
///
/// The public cache builds only stable Rust releases (`1.99.0`), which
/// never contain `-`, so the title splits at the first `-`: the rustc
/// version selects which records an export pass considers, the task id
/// identifies the run. `index-publish-cron.yml`'s `split("-")[0]`
/// extracts the rustc from recent completed `build-crate.yml` runs.
#[must_use]
pub fn run_title(rustc_version: &str, task_id: &str) -> String {
    debug_assert!(
        crate::identity::is_stable_rustc_version(rustc_version),
        "rustc version {rustc_version:?} cannot lead a run title"
    );
    format!("{rustc_version}-{task_id}")
}

/// The `(rustc_version, task_id)` a run title names — the inverse of
/// [`run_title`]. `None` when the title is not `<stable-rustc>-<task_id>`:
/// the run is not one ours could have made, or its name was hand-edited.
#[must_use]
pub fn parse_run_title(title: &str) -> Option<(&str, &str)> {
    let (rustc_version, task_id) = title.split_once('-')?;
    (crate::identity::is_stable_rustc_version(rustc_version) && !task_id.is_empty())
        .then_some((rustc_version, task_id))
}

/// The `run-name` `resolve-request.yml` stamps on its run —
/// `resolve-a<attempt>-<request_id>`.
///
/// The `a<attempt>` leg pins the record's dispatch epoch so a stale
/// run's `workflow_run` events cannot land on a re-request's live
/// attempt, and the `resolve-` leg keeps the title's first-dash split
/// disjoint from `build-crate.yml`'s `<rustc>-<task_id>`.
#[must_use]
pub fn resolve_run_title(attempt: u32, request_id: &str) -> String {
    format!("resolve-a{attempt}-{request_id}")
}

/// The `(attempt, request_id)` a resolve run title names — the inverse
/// of [`resolve_run_title`].
///
/// `None` when the title is not `resolve-a<attempt>-<request_id>`: not
/// one of our resolve runs, or its name was hand-edited.
#[must_use]
pub fn parse_resolve_run_title(title: &str) -> Option<(u32, &str)> {
    let (attempt, request_id) = title.strip_prefix("resolve-")?.split_once('-')?;
    let attempt = attempt.strip_prefix('a')?.parse().ok()?;
    (!request_id.is_empty()).then_some((attempt, request_id))
}

/// The GitHub Actions run a records artifact published under.
///
/// `run_id` is the run's `GITHUB_RUN_ID` and `run_attempt` its
/// `GITHUB_RUN_ATTEMPT`. Every build publishes under its own tag —
/// `records-<rustc>-<task_id hash>-<run_id>-<run_attempt>` — so nothing
/// overwrites a records tag and a rebuilt task's rows always reach the
/// index (stow#655).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct BuildRun {
    /// The Actions workflow run id.
    pub run_id: u64,
    /// The run's attempt number — `1` on the first run.
    pub run_attempt: u32,
}

/// Tag prefix a records artifact publishes under:
/// `records-<rustc>-<task_id hash>-<run_id>-<run_attempt>`.
///
/// The leading `records-` keeps the tag namespace disjoint from bundle
/// and index tags, and starts with a letter so it always satisfies the
/// OCI tag grammar. The embedded rustc lets an export pass select its
/// records by tag alone.
pub const RECORDS_TAG_PREFIX: &str = "records-";

/// Hex-encoded blake3 digest of `task_id`, the fixed-length segment carried
/// by [`records_tag`] and [`published_tag`].
#[must_use]
pub fn task_id_hash(task_id: &str) -> String {
    blake3::hash(task_id.as_bytes()).to_hex().to_string()
}

/// The OCI tag of `task_id`'s records artifact as `build` published it
/// at `rustc_version`.
///
/// A task id is the full `<crate>-<version>-<features>-<target>-<rustc>`
/// string — well past OCI's tag limit at long crate names — so the tag
/// carries its blake3 hash instead: `records-<rustc>-<task_id
/// hash>-<run_id>-<run_attempt>` is 8 + ≤10 + 1 + 64 + 1 + ≤20 + 1 +
/// ≤10 characters, always under [`MAX_OCI_TAG_LEN`]. The full task id
/// rides on the manifest's [`RECORDS_TASK_ID_ANNOTATION`].
///
/// # Panics
///
/// When the produced tag exceeds [`MAX_OCI_TAG_LEN`].
#[must_use]
pub fn records_tag(rustc_version: &str, task_id: &str, build: BuildRun) -> String {
    let digest = blake3::hash(task_id.as_bytes()).to_hex();
    let tag = format!(
        "{RECORDS_TAG_PREFIX}{rustc_version}-{digest}-{}-{}",
        build.run_id, build.run_attempt
    );
    assert!(
        tag.len() <= MAX_OCI_TAG_LEN,
        "records tag {tag:?} exceeds {MAX_OCI_TAG_LEN} chars"
    );
    tag
}

/// `built-<rustc>-<task_id hash>` — the published-records marker tag.
///
/// A publish points it at the task's records manifest, so a
/// `build-crate.yml` run learns "this task's signed records already
/// exist" in one manifest fetch (stow#877): two submitters naming the
/// same task race to one build, and the superseded or following run
/// exits without building by re-tagging the manifest this tag names
/// instead of compiling. The tag space stays disjoint from `records-`,
/// which the index export folds.
///
/// # Panics
///
/// When the produced tag exceeds [`MAX_OCI_TAG_LEN`].
#[must_use]
pub fn published_tag(rustc_version: &str, task_id: &str) -> String {
    let digest = blake3::hash(task_id.as_bytes()).to_hex();
    let tag = format!("built-{rustc_version}-{digest}");
    assert!(
        tag.len() <= MAX_OCI_TAG_LEN,
        "published tag {tag:?} exceeds {MAX_OCI_TAG_LEN} chars"
    );
    tag
}

/// Whether `field` is a decimal literal — non-empty ASCII digits, so no
/// sign and no leading `+` pass.
fn is_decimal(field: &str) -> bool {
    !field.is_empty() && field.bytes().all(|byte| byte.is_ascii_digit())
}

/// What a `records-*` tag names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordsTag<'a> {
    /// The rustc the build ran under.
    pub rustc_version: &'a str,
    /// The blake3 of the task id, as 64 hex digits.
    pub task_hash: &'a str,
    /// The run that published the artifact. `None` on a tag with no
    /// build suffix — the shape every build published before tags named
    /// their build (stow#655). Such a tag was shared by every build of
    /// its task, so what it holds is older than any named build of that
    /// task, and `None` orders first.
    pub build: Option<BuildRun>,
}

/// The parts of a `records-*` tag — the inverse of [`records_tag`], and
/// the reader of the suffix-less tags still in the registry.
///
/// `None` when the tag is not a records tag. The task id the tag names
/// is the blake3 the digest hashes, so it can never be read back out; a
/// caller needing it takes the manifest's
/// [`RECORDS_TASK_ID_ANNOTATION`].
#[must_use]
pub fn parse_records_tag(tag: &str) -> Option<RecordsTag<'_>> {
    let (rustc_version, rest) = tag.strip_prefix(RECORDS_TAG_PREFIX)?.split_once('-')?;
    let (task_hash, build) = match rest.split_once('-') {
        Some((task_hash, build)) => {
            let (run_id, run_attempt) = build.split_once('-')?;
            if !is_decimal(run_id) || !is_decimal(run_attempt) {
                return None;
            }
            let build = BuildRun {
                run_id: run_id.parse().ok()?,
                run_attempt: run_attempt.parse().ok()?,
            };
            (task_hash, Some(build))
        }
        None => (rest, None),
    };
    (crate::identity::is_stable_rustc_version(rustc_version)
        && task_hash.len() == 64
        && task_hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
    .then_some(RecordsTag {
        rustc_version,
        task_hash,
        build,
    })
}

/// Whether `tag` names a records artifact — the tag-space selector the
/// admin export lists and pulls.
#[must_use]
pub fn is_records_tag(tag: &str) -> bool {
    tag.starts_with(RECORDS_TAG_PREFIX)
}

/// The failure a `success`-concluded build earns when its records
/// artifact is not in GHCR.
///
/// The claim is not the record, so a task is done only once the
/// artifact exists (stow#655). The run's completion reports the
/// wording verbatim.
#[must_use]
pub fn missing_records_error(task_id: &str) -> String {
    format!("GitHub reports success but the records artifact for task {task_id} is not in GHCR")
}

/// One record as one index row. A record always carries its pushed
/// bundle's digest — the publish writes it — so every record maps.
#[must_use]
pub fn record_to_index_row(record: &ArtifactRecord) -> ArtifactIndexRow {
    ArtifactIndexRow {
        output_instance: record.output_instance.clone(),
        crate_name: record.crate_name.clone(),
        version: record.version.clone(),
        features_json: record.features_json.clone(),
        dependency_c_metadata_json: record.dependency_c_metadata_json.clone(),
        dependency_task_ids: record.dependency_task_ids.clone(),
        c_metadata: record.c_metadata.clone(),
        compile_key: record.compile_key.clone(),
        bundle_digest: record.bundle_digest.clone(),
        bundle_size: record.bundle_size,
        compile_millis: record.compile_millis,
        artifact_kind: record.artifact_kind.clone(),
        crate_types: record.crate_types.clone(),
        profile: record.profile.clone(),
        node_profile: record.node_profile.clone(),
        emit: record.emit.clone(),
        min_glibc: record.min_glibc,
        unit_shape: record.unit_shape,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn withdrawals_are_content_addressed() {
        let old = crate::registry::sha256_digest(b"bad");
        let list = super::Withdrawals::parse(&format!(" {old}\n{old}")).unwrap();
        assert!(list.contains(&old));
        assert!(!list.contains(&crate::registry::sha256_digest(b"fixed")));
        assert!(super::Withdrawals::parse("sha256:abc").is_err());
    }

    use super::*;

    #[test]
    fn withdrawal_file_must_be_complete_and_can_exceed_environment_limits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("withdrawals");
        let load = || super::Withdrawals::from_file(&path);
        assert!(load().is_err());
        for invalid in ["", " ", "sha256:abc"] {
            std::fs::write(&path, invalid).unwrap();
            assert!(load().is_err());
        }
        let digests: Vec<_> = (0_u32..3000)
            .map(|i| crate::registry::sha256_digest(&i.to_le_bytes()))
            .collect();
        std::fs::write(&path, digests.join("\n")).unwrap();
        let policy = load().unwrap();
        assert!(digests.iter().all(|digest| policy.contains(digest)));
        assert!(!policy.contains(&crate::registry::sha256_digest(b"replacement")));
    }

    #[test]
    fn run_title_round_trips() {
        let task_id = "serde-1.0.0-deadbeef-x86_64_unknown-linux-gnu-1_99_0";
        assert_eq!(run_title("1.99.0", task_id), format!("1.99.0-{task_id}"));
        assert_eq!(
            parse_run_title(&format!("1.99.0-{task_id}")),
            Some(("1.99.0", task_id))
        );
    }

    /// A run title parses only as `<stable-rustc>-<task_id>` — no dash,
    /// an empty half, a non-stable rustc prefix, or a trailing-only split
    /// are all refused.
    #[test]
    fn parse_run_title_refuses_malformed_titles() {
        for title in [
            "nodash",
            "1.99.0-",
            "-some-task-id",
            "nightly-serde-1.0.0",
            "resolve-a1-req-serde",
            "1.99-serde-1.0.0",
        ] {
            assert_eq!(parse_run_title(title), None, "{title}");
        }
    }

    const BUILD: BuildRun = BuildRun {
        run_id: 9,
        run_attempt: 1,
    };

    #[test]
    fn records_tag_round_trips() {
        let tag = records_tag("1.99.0", "serde-1.0.0-abc", BUILD);
        assert!(is_records_tag(&tag));
        let parsed = parse_records_tag(&tag).expect("per-build tag parses");
        assert_eq!(parsed.rustc_version, "1.99.0");
        assert_eq!(
            parsed.task_hash,
            blake3::hash(b"serde-1.0.0-abc").to_hex().as_str()
        );
        assert_eq!(parsed.build, Some(BUILD));
    }

    /// A tag parses only as one of the two shapes a records artifact
    /// was ever published under: a malformed build suffix or task hash
    /// is not a records tag, never a tag with part of its name ignored.
    #[test]
    fn parse_records_tag_refuses_malformed_tags() {
        let digest = blake3::hash(b"serde-1.0.0-abc").to_hex();
        for tag in [
            // A non-numeric run id.
            format!("records-1.99.0-{digest}-abc-1"),
            // A missing run attempt.
            format!("records-1.99.0-{digest}-9"),
            // A signed or empty field is not a decimal.
            format!("records-1.99.0-{digest}-+9-1"),
            format!("records-1.99.0-{digest}--1"),
            // A wrong-length task hash, with and without a build.
            "records-1.99.0-deadbeef-9-1".to_owned(),
            "records-1.99.0-deadbeef".to_owned(),
            // Not ours at all.
            "index.x86_64-unknown-linux-gnu.1.91.1".to_owned(),
            "records-1.99.0-serde-1.0.0-abc".to_owned(),
        ] {
            assert_eq!(parse_records_tag(&tag), None, "{tag}");
        }
    }

    /// The suffix-less tags in the registry still parse, as a build
    /// older than every named build of the same task.
    #[test]
    fn a_tag_without_a_build_is_its_tasks_oldest() {
        let digest = blake3::hash(b"serde-1.0.0-abc").to_hex();
        let tag = format!("records-1.99.0-{digest}");
        let unnamed = parse_records_tag(&tag).expect("suffix-less tag parses");
        assert_eq!(unnamed.rustc_version, "1.99.0");
        assert_eq!(unnamed.task_hash, digest.as_str());
        assert_eq!(unnamed.build, None);
        let first = BuildRun {
            run_id: 0,
            run_attempt: 0,
        };
        assert!(unnamed.build < Some(first));
    }

    /// `BuildRun` orders numerically on run id, then attempt — a
    /// run-9 build folds before a run-10 build regardless of how the
    /// tag strings would sort.
    #[test]
    fn build_run_orders_numerically() {
        let run9 = BuildRun {
            run_id: 9,
            run_attempt: 1,
        };
        let run10 = BuildRun {
            run_id: 10,
            run_attempt: 1,
        };
        assert!(run9 < run10, "run id 9 sorts before run id 10");
        assert!(
            BuildRun {
                run_id: 9,
                run_attempt: 2
            } < run10,
            "attempt orders within one run id"
        );
    }

    /// The gate mock-e2e ran into: a real task id — `<crate>-<version>
    /// with prerelease>-<features>-<target>-<rustc>` — blows past OCI's
    /// 128-character tag limit at a 64-character crate name, so the tag
    /// carries the task id's blake3 and stays legal by construction.
    /// The scheduler's run resolution computes the same tag off
    /// the task's id and the run identity, which is exactly what
    /// `push_records` signed the artifact under.
    #[test]
    fn a_long_task_id_still_produces_a_legal_tag() {
        let task_id = format!(
            "{}-{}-{}-{}-{}",
            "x".repeat(64),
            "1.0.0-alpha.1+build.metadata",
            "deadbeefcafe",
            "x86_64-unknown-linux-gnu",
            "1.99.0"
        );
        assert!(task_id.len() > MAX_OCI_TAG_LEN - "records-".len());
        let tag = records_tag("1.99.0", &task_id, BUILD);
        assert!(tag.len() <= MAX_OCI_TAG_LEN, "tag {tag:?} overflows");
        assert_eq!(
            parse_records_tag(&tag).map(|parsed| parsed.rustc_version),
            Some("1.99.0")
        );
    }

    #[test]
    fn is_records_tag_matches_only_the_prefix() {
        assert!(is_records_tag("records-anything"));
        assert!(!is_records_tag("index.x86_64-unknown-linux-gnu.1.91.1"));
        assert!(!is_records_tag("serde.1.0.0.bundle"));
    }

    #[test]
    fn build_records_round_trips_provisional_and_rustc_full_version() {
        let live = BuildRecords::default();
        let live_json = serde_json::to_string(&live).expect("serialize live");
        assert!(!live_json.contains("provisional"), "{live_json}");
        assert!(!live_json.contains("rustc_full_version"), "{live_json}");

        let provisional = BuildRecords {
            local_build: None,
            artifacts: Vec::new(),
            local_programs: Vec::new(),
            rustc_full_version: Some("rustc 1.99.0 (a1b2c3d4e 2026-08-17)".to_owned()),
            provisional: true,
        };
        let encoded = serde_json::to_string(&provisional).expect("serialize provisional");
        let decoded: BuildRecords = serde_json::from_str(&encoded).expect("decode provisional");
        assert!(decoded.provisional);
        assert_eq!(
            decoded.rustc_full_version.as_deref(),
            Some("rustc 1.99.0 (a1b2c3d4e 2026-08-17)")
        );
    }
}
