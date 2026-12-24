//! GHCR OCI reference construction and parsing for stow artifacts.

use sha2::Digest as _;

use crate::artifact::ArtifactKey;
use crate::identity::WireRustcVersion;

/// The two literals every GHCR path derives from, so the host and the
/// package stem can only ever be spelled once. `concat!` needs literals,
/// hence the macros.
macro_rules! ghcr_host {
    () => {
        "ghcr.io"
    };
}
macro_rules! ghcr_cache_stem {
    () => {
        "water-rs/stow-cache-v2-"
    };
}

/// The registry host every stow cache package lives under.
pub const GHCR_HOST: &str = ghcr_host!();
/// The repository stem every cache package is named from — the owner and
/// the `stow-cache-v2-` prefix the rustc version completes.
pub const GHCR_CACHE_STEM: &str = ghcr_cache_stem!();
/// The production registry root — `scheme://host` with no repository; every
/// pull or push appends `/v2/<repository>` for the rustc's own package.
pub const GHCR_REGISTRY_URL: &str = concat!("https://", ghcr_host!());

/// The GHCR package one rustc's whole cache lives in —
/// `water-rs/stow-cache-v2-<rustc>`, referenced as
/// `ghcr.io/water-rs/stow-cache-v2-<rustc>`.
///
/// The public cache is one package per storage schema and rustc version:
/// every artifact, bundle, signature, records artifact, index slice and folded set built
/// for a rustc is a tag of its package. The first push creates a private
/// package linked to `water-rs/stow`. Repository access permissions are
/// inherited, but visibility is not: an operator makes the new package
/// public before anonymous readers can use it. A retired rustc's package
/// is deleted whole in the
/// package settings; single versions are never deleted.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheRepository {
    /// `water-rs/stow-cache-v2-<rustc>` — the repository path.
    repository: String,
}

/// Derive the cache package of `rustc` — `water-rs/stow-cache-v2-<rustc>`.
#[must_use]
pub fn cache_repository(rustc: &WireRustcVersion) -> CacheRepository {
    CacheRepository {
        repository: format!("{GHCR_CACHE_STEM}{rustc}"),
    }
}

impl CacheRepository {
    /// `water-rs/stow-cache-v2-<rustc>` — the path `repository:…` token scopes
    /// and `/v2/<repository>/…` request URLs name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.repository
    }

    /// The repository as the [`RepositoryPath`] pull scopes name.
    #[must_use]
    pub fn path(&self) -> RepositoryPath<'_> {
        RepositoryPath(&self.repository)
    }

    /// `ghcr.io/water-rs/stow-cache-v2-<rustc>` — the canonical reference base
    /// every tag of the package extends.
    #[must_use]
    pub fn reference_base(&self) -> String {
        format!("{GHCR_HOST}/{}", self.repository)
    }

    /// The canonical `ghcr.io/water-rs/stow-cache-v2-<rustc>:<tag>` reference —
    /// the reference the publisher signs under.
    #[must_use]
    pub fn reference(&self, tag: &str) -> String {
        format!("{}:{tag}", self.reference_base())
    }
}

impl std::fmt::Display for CacheRepository {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.repository)
    }
}

/// Suffix identifying the outer, single-layer bundle manifest.
pub const BUNDLE_TAG_SUFFIX: &str = ".bundle";

/// The OCI distribution spec's tag limit, which GHCR enforces:
/// `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`.
pub const MAX_OCI_TAG_LEN: usize = 128;

/// Whether `tag` is a legal OCI tag.
fn is_oci_tag(tag: &str) -> bool {
    let mut chars = tag.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    tag.len() <= MAX_OCI_TAG_LEN
        && (first.is_ascii_alphanumeric() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

/// `ghcr.io/water-rs/stow-cache-v2-` — what every canonical stow reference
/// starts with; the rustc version completes the repository and `:` splits
/// it from the tag.
const CANONICAL_REFERENCE_PREFIX: &str = concat!(ghcr_host!(), "/", ghcr_cache_stem!());

/// The tag of a canonical stow `oci_reference` produced by [`oci_reference`]
/// — everything after `ghcr.io/water-rs/stow-cache-v2-<rustc>:`. The edge
/// builds `/manifests/<tag>` request URLs from it.
///
/// Returns `None` when the reference lacks the canonical prefix, when the
/// `<rustc>` segment is not a wire rustc version, or when what follows the
/// `:` is not a legal OCI tag — so a reference carrying a second `:`, an
/// `@digest`, a path separator, or an over-long tag is rejected here rather
/// than becoming a request URL that can only 404.
#[must_use]
pub fn oci_reference_tag(reference: &str) -> Option<&str> {
    let (rustc, tag) = reference
        .strip_prefix(CANONICAL_REFERENCE_PREFIX)?
        .split_once(':')?;
    (WireRustcVersion::parse(rustc).is_ok() && is_oci_tag(tag)).then_some(tag)
}

/// Extract the crate-name segment from a canonical stow `oci_reference`
/// produced by [`oci_reference`].
///
/// The crate is the tag's first `.`-separated segment: crates.io names are
/// `[A-Za-z0-9_-]` and never contain `.`, so `sha-1.0.10.0-…` splits
/// unambiguously into crate `sha-1` and version `0.10.0`.
///
/// Returns `None` when the reference lacks the canonical
/// `ghcr.io/water-rs/stow-cache-v2-<rustc>:` prefix, when the crate segment is
/// empty, or when nothing follows the first `.`.
#[must_use]
pub fn oci_reference_name(reference: &str) -> Option<&str> {
    let tag = oci_reference_tag(reference)?;
    let (name, rest) = tag.split_once('.')?;
    (!name.is_empty() && !rest.is_empty()).then_some(name)
}

/// The repository path of an OCI reference.
///
/// The segments between the registry host and the tag or digest
/// (`water-rs/stow-cache-v2-1.99.0` in
/// `ghcr.io/water-rs/stow-cache-v2-1.99.0:serde.1.0.0-…`).
/// Registry `pull` scopes name this path (`repository:<path>:pull`), not the
/// crate segment inside the tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RepositoryPath<'a>(&'a str);

impl<'a> RepositoryPath<'a> {
    /// The full `a/b/c` repository path.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

impl std::fmt::Display for RepositoryPath<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

/// Extract the repository path from an OCI reference.
///
/// `ghcr.io/water-rs/stow-cache-v2-1.99.0:serde.1.0.0-…` →
/// `water-rs/stow-cache-v2-1.99.0`.
/// Both `:tag` and `@digest` reference forms are accepted, and a leading
/// `scheme://` is ignored.
///
/// Returns `None` when the reference is not `<host>/<path>` followed by a
/// tag or digest.
#[must_use]
pub fn repository_path(reference: &str) -> Option<RepositoryPath<'_>> {
    let without_scheme = reference
        .split_once("://")
        .map_or(reference, |(_, rest)| rest);
    let path = match without_scheme.split_once('@') {
        Some((head, _digest)) => head,
        None => without_scheme
            .rsplit_once(':')
            .map_or(without_scheme, |(head, _tag)| head),
    };
    let (_host, repository) = path.split_once('/')?;
    (!repository.is_empty()).then_some(RepositoryPath(repository))
}

/// `sha256:<hex>` of `bytes` — the OCI digest form manifests and blobs are
/// addressed by (`manifests/<digest>`, `blobs/<digest>`).
#[must_use]
pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)))
}

/// Content addressed by a digest did not hash to it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("OCI digest mismatch: expected {expected}, content hashes to {actual}")]
pub struct OciDigestMismatch {
    /// The digest the content was addressed by.
    pub expected: String,
    /// The digest the content actually hashes to.
    pub actual: String,
}

/// Whether `digest` is `sha256:` plus exactly 64 lowercase hex digits.
///
/// The only shape a digest-addressed request path may carry, and the
/// shape [`sha256_digest`] produces. Checked before the value is ever
/// interpolated into a registry URL.
#[must_use]
pub fn is_sha256_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// Verify that `bytes` hash to the `sha256:<hex>` `expected` digest.
///
/// A digest reference is only as trustworthy as the content behind it —
/// registries can serve inconsistent bytes, so a fetch by
/// `manifests/<digest>` must recompute and compare rather than assume.
///
/// # Errors
///
/// [`OciDigestMismatch`] carrying both digests when they differ.
pub fn verify_oci_digest(bytes: &[u8], expected: &str) -> Result<(), OciDigestMismatch> {
    let actual = sha256_digest(bytes);
    if actual != expected {
        return Err(OciDigestMismatch {
            expected: expected.to_owned(),
            actual,
        });
    }
    Ok(())
}

/// Compute the OCI reference for an artifact.
///
/// Format: `ghcr.io/water-rs/stow-cache-v2-<rustc>:{name}.{version}-{target_short}-{rustc_short}-{feat_hash}-{c_metadata}{kind_suffix}`
///
/// Every artifact is a tag of its rustc's `water-rs/stow-cache-v2-<rustc>`
/// package; the crate name is the tag's first `.`-separated segment, so
/// `sha-1.0.10.0-…` is crate `sha-1`, version `0.10.0`.
///
/// Tags are capped at [`MAX_OCI_TAG_LEN`]. Short forms for target and rustc
/// and a short hash of the feature set keep a typical tag near 50 characters
/// after the crate name, but neither the crate name (up to 128 by
/// [`crate::identity::CrateName`]) nor a semver prerelease is bounded
/// tightly enough to guarantee that. Truncate the readable head to
/// preserve the compile key prefix in the tail. Distinct bundles can
/// share this signed reference.
#[must_use]
pub fn oci_reference(key: &ArtifactKey, c_metadata: &str) -> String {
    artifact_reference(
        &key.crate_id.name,
        &key.crate_id.version,
        &key.target,
        &key.rustc_version.wire(),
        &key.features,
        &key.kind,
        c_metadata,
    )
}

/// Reconstruct the signed artifact reference from a verified index row.
#[must_use]
pub fn row_oci_reference(
    header: &crate::index::ArtifactIndexHeader,
    row: &crate::index::ArtifactIndexRow,
) -> String {
    artifact_reference(
        row.crate_name.as_str(),
        row.version.as_semver(),
        &crate::platform::Target(header.target.to_string()),
        &header.rustc_version,
        &crate::crate_info::FeatureSet(row.features_json.features().iter().cloned().collect()),
        &row.artifact_kind,
        row.c_metadata.as_str(),
    )
}

fn artifact_reference(
    crate_name: &str,
    crate_version: &semver::Version,
    target: &crate::platform::Target,
    rustc: &WireRustcVersion,
    features: &crate::crate_info::FeatureSet,
    kind: &crate::artifact::ArtifactKind,
    c_metadata: &str,
) -> String {
    let name = crate_tag_segment(crate_name);
    let version = sanitize_oci_tag_component(&crate_version.to_string());
    let target_short = target.short();
    let rustc_short = rustc.as_str();
    let feat_hash = features.short_hash();
    let kind_suffix = match kind {
        crate::artifact::ArtifactKind::Rlib => "",
        crate::artifact::ArtifactKind::Dylib => "-dy",
        crate::artifact::ArtifactKind::ProcMacro => "-pm",
        crate::artifact::ArtifactKind::Cdylib => "-cd",
        crate::artifact::ArtifactKind::Staticlib => "-sl",
        crate::artifact::ArtifactKind::BuildScript => "-bs",
    };

    let tail = format!("-{target_short}-{rustc_short}-{feat_hash}-{c_metadata}{kind_suffix}");
    let mut head = format!("{name}.{version}");
    // Every component is ASCII by construction — crate names are
    // `[A-Za-z0-9_-]` and `sanitize_oci_tag_component` maps anything else to
    // `_` — so truncating by bytes cannot split a character. The budget
    // is part of the signed artifact reference. Keep its length stable
    // when changing the outer storage tag.
    head.truncate(MAX_OCI_TAG_LEN.saturating_sub(tail.len() + BUNDLE_TAG_SUFFIX.len()));
    cache_repository(rustc).reference(&format!("{head}{tail}"))
}

/// The registry tag that retains the signed bundle.
///
/// Identical compiler inputs can have distinct owners or signatures, so
/// the complete digest of the signed bundle belongs in the storage tag.
/// Only the readable prefix may be truncated.
///
/// Returns `None` for an invalid artifact reference or bundle digest.
#[must_use]
pub fn bundle_oci_reference(reference: &str, digest: &str) -> Option<String> {
    let tag = oci_reference_tag(reference)?;
    if !is_sha256_digest(digest) {
        return None;
    }
    let hash = digest.strip_prefix("sha256:")?;
    let suffix = format!(".{hash}{BUNDLE_TAG_SUFFIX}");
    let prefix = &tag[..tag.len().min(MAX_OCI_TAG_LEN - suffix.len())];
    let base = &reference[..reference.len() - tag.len() - 1];
    Some(format!("{base}:{prefix}{suffix}"))
}

/// The crate segment stays lowercase even though OCI tags are
/// case-sensitive and crate names need not be (`Inflector`, `RustyXML`, …).
/// crates.io already rejects a new name that differs from a published one
/// only by case (or by `-` vs `_`), so folding case cannot make two distinct
/// published crates collide on one tag prefix.
fn crate_tag_segment(name: &str) -> String {
    name.to_ascii_lowercase()
}

pub(crate) fn sanitize_oci_tag_component(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

/// Whether `status`/`body` is the registry answering "the package does
/// not exist".
///
/// GHCR refuses an anonymous pull of a package that does
/// not exist (or is not public — it refuses to say which) with a `403`
/// carrying the OCI `DENIED` code, on the token exchange or the asset
/// request alike; a spec registry answers `404`/`NAME_UNKNOWN` for an
/// unknown repository. A `403` with any other body is a real
/// authorization failure, and `401` and every other status stay errors.
#[must_use]
pub fn package_missing(status: u16, body: &str) -> bool {
    let code = match status {
        403 => "DENIED",
        404 => "NAME_UNKNOWN",
        _ => return false,
    };
    let Ok(envelope) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    envelope
        .get("errors")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|errors| {
            errors
                .iter()
                .any(|entry| entry.get("code").and_then(serde_json::Value::as_str) == Some(code))
        })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::artifact::{ArtifactKey, ArtifactKind, RustCrateType};
    use crate::crate_info::{CrateId, FeatureSet};
    use crate::platform::{PanicStrategy, Profile, RustcVersion, Target};

    #[test]
    fn oci_reference_format() {
        let key = ArtifactKey {
            crate_id: CrateId {
                name: "serde".into(),
                version: semver::Version::new(1, 0, 210),
            },
            features: FeatureSet(BTreeSet::from(["derive".into()])),
            crate_types: vec![RustCrateType::Rlib],
            target: Target("x86_64-unknown-linux-gnu".into()),
            rustc_version: RustcVersion {
                version: semver::Version::new(1, 83, 0),
                commit_hash: "90b35a623".into(),
                llvm_version: "19.1.4".into(),
            },
            profile: Profile {
                opt_level: "0".into(),
                debuginfo: 2,
                debug_assertions: true,
                overflow_checks: true,
                panic: PanicStrategy::Unwind,
                strip: crate::platform::StripLevel::None,
            },
            kind: ArtifactKind::Rlib,
        };

        let reference = oci_reference(&key, "abcdef0123456789");
        assert!(reference.starts_with("ghcr.io/water-rs/stow-cache-v2-1.83.0:serde."));
        assert!(reference.contains("1.0.210"));
        assert!(reference.contains("x86_64-linux"));
        assert!(reference.contains("1.83.0"));
        assert!(reference.contains("abcdef0123456789"));
        assert_eq!(oci_reference_name(&reference), Some("serde"));
        // Should not end with -pm for Rlib
        assert!(!reference.ends_with("-pm"));
    }

    #[test]
    fn oci_reference_name_splits_at_first_dot() {
        // `sha-1` 0.10.0: crate names never contain `.`, so the first `.`
        // splits `sha-1` from `0.10.0-…` unambiguously.
        let key = ArtifactKey {
            crate_id: CrateId {
                name: "sha-1".into(),
                version: semver::Version::new(0, 10, 0),
            },
            features: FeatureSet::new(),
            crate_types: vec![RustCrateType::Rlib],
            target: Target("x86_64-unknown-linux-gnu".into()),
            rustc_version: RustcVersion {
                version: semver::Version::new(1, 83, 0),
                commit_hash: "90b35a623".into(),
                llvm_version: "19.1.4".into(),
            },
            profile: Profile {
                opt_level: "0".into(),
                debuginfo: 2,
                debug_assertions: true,
                overflow_checks: true,
                panic: PanicStrategy::Unwind,
                strip: crate::platform::StripLevel::None,
            },
            kind: ArtifactKind::Rlib,
        };

        let reference = oci_reference(&key, "abcdef0123456789");
        assert!(reference.starts_with("ghcr.io/water-rs/stow-cache-v2-1.83.0:sha-1.0.10.0-"));
        assert_eq!(oci_reference_name(&reference), Some("sha-1"));
    }

    #[test]
    fn proc_macro_has_pm_suffix() {
        let key = ArtifactKey {
            crate_id: CrateId {
                name: "serde_derive".into(),
                version: semver::Version::new(1, 0, 210),
            },
            features: FeatureSet::new(),
            crate_types: vec![RustCrateType::ProcMacro],
            target: Target("x86_64-unknown-linux-gnu".into()),
            rustc_version: RustcVersion {
                version: semver::Version::new(1, 83, 0),
                commit_hash: "90b35a623".into(),
                llvm_version: "19.1.4".into(),
            },
            profile: Profile {
                opt_level: "3".into(),
                debuginfo: 0,
                debug_assertions: false,
                overflow_checks: false,
                panic: PanicStrategy::Unwind,
                strip: crate::platform::StripLevel::None,
            },
            kind: ArtifactKind::ProcMacro,
        };

        let reference = oci_reference(&key, "abcdef0123456789");
        assert!(reference.ends_with("-pm"));
    }

    #[test]
    fn oci_tag_within_128_chars() {
        let key = ArtifactKey {
            crate_id: CrateId {
                name: "some-really-long-crate-name-that-exists".into(),
                version: semver::Version::new(99, 99, 99),
            },
            features: FeatureSet(BTreeSet::from([
                "feature1".into(),
                "feature2".into(),
                "feature3".into(),
            ])),
            crate_types: vec![RustCrateType::Rlib],
            target: Target("x86_64-unknown-linux-gnu".into()),
            rustc_version: RustcVersion {
                version: semver::Version::new(1, 83, 0),
                commit_hash: "90b35a623".into(),
                llvm_version: "19.1.4".into(),
            },
            profile: Profile {
                opt_level: "0".into(),
                debuginfo: 2,
                debug_assertions: true,
                overflow_checks: true,
                panic: PanicStrategy::Unwind,
                strip: crate::platform::StripLevel::None,
            },
            kind: ArtifactKind::Rlib,
        };

        let reference = oci_reference(&key, "abcdef0123456789");
        // The tag is the part after the last ':'
        let tag = reference.rsplit_once(':').unwrap().1;
        assert!(
            tag.len() <= 128,
            "OCI tag too long: {} chars ({})",
            tag.len(),
            tag
        );
    }

    /// The worst case the identity newtypes admit: a 128-char crate name
    /// and a long prerelease. The head gives way, the identity-bearing tail
    /// survives whole, and the tag stays a legal OCI tag.
    #[test]
    fn a_long_name_and_prerelease_truncate_the_head_not_the_identity() {
        let key = ArtifactKey {
            crate_id: CrateId {
                name: "x".repeat(128),
                version: semver::Version::parse("1.0.0-alpha.20260918.build-candidate.7")
                    .expect("prerelease version"),
            },
            features: FeatureSet(BTreeSet::from(["derive".into()])),
            crate_types: vec![RustCrateType::Rlib],
            target: Target("x86_64-pc-windows-msvc".into()),
            rustc_version: RustcVersion {
                version: semver::Version::parse("1.93.0-beta.5").expect("beta version"),
                commit_hash: "90b35a623".into(),
                llvm_version: "19.1.4".into(),
            },
            profile: Profile {
                opt_level: "0".into(),
                debuginfo: 2,
                debug_assertions: true,
                overflow_checks: true,
                panic: PanicStrategy::Unwind,
                strip: crate::platform::StripLevel::None,
            },
            kind: ArtifactKind::ProcMacro,
        };

        let reference = oci_reference(&key, "fedcba9876543210");
        let tag = oci_reference_tag(&reference).expect("a legal, canonical tag");
        // Preserve the signed artifact tag even when the outer tag is longer.
        assert_eq!(tag.len(), MAX_OCI_TAG_LEN - BUNDLE_TAG_SUFFIX.len());
        assert!(tag.ends_with("-fedcba9876543210-pm"), "{tag}");
        assert!(tag.starts_with("xxxx"), "{tag}");
        let digest = sha256_digest(b"first bundle");
        let bundle = bundle_oci_reference(&reference, &digest).expect("bundle tag fits");
        assert_ne!(
            Some(&bundle),
            bundle_oci_reference(&reference, &sha256_digest(b"second bundle")).as_ref()
        );
        assert!(bundle_oci_reference(&reference, "sha256:bad").is_none());
        assert!(bundle_oci_reference("bad", &digest).is_none());
        let bundle_tag = bundle
            .rsplit_once(':')
            .map(|(_, tag)| tag)
            .expect("bundle reference has a tag");
        assert_eq!(bundle_tag.len(), MAX_OCI_TAG_LEN);
        assert!(bundle_tag.ends_with(&format!(".{}{BUNDLE_TAG_SUFFIX}", &digest[7..])));
        assert!(bundle_tag.starts_with("xxxx"));
    }

    /// A tag the builder never emits must not be accepted as canonical: the
    /// edge turns it into a `/manifests/<tag>` URL, and the register path
    /// gates on the same parser.
    #[test]
    fn illegal_tags_are_not_canonical_references() {
        let over_long = format!(
            "ghcr.io/water-rs/stow-cache-v2-1.91.1:s.{}",
            "1".repeat(MAX_OCI_TAG_LEN)
        );
        for reference in [
            // A second `:` — a tag cannot contain one.
            "ghcr.io/water-rs/stow-cache-v2-1.91.1:serde.1.0.0:extra",
            // A digest form, not a tag.
            "ghcr.io/water-rs/stow-cache-v2-1.91.1:sha256@abc",
            // A path separator, which would escape the manifests URL.
            "ghcr.io/water-rs/stow-cache-v2-1.91.1:serde.1.0.0/../../evil",
            // A tag may not start with `.` or `-`.
            "ghcr.io/water-rs/stow-cache-v2-1.91.1:.serde.1.0.0",
            over_long.as_str(),
        ] {
            assert_eq!(oci_reference_tag(reference), None, "{reference}");
            assert_eq!(oci_reference_name(reference), None, "{reference}");
        }
    }

    #[test]
    fn oci_crate_segment_is_lowercased() {
        let key = ArtifactKey {
            crate_id: CrateId {
                name: "Inflector".into(),
                version: semver::Version::new(0, 11, 4),
            },
            features: FeatureSet::new(),
            crate_types: vec![RustCrateType::Rlib],
            target: Target("x86_64-unknown-linux-gnu".into()),
            rustc_version: RustcVersion {
                version: semver::Version::new(1, 83, 0),
                commit_hash: "90b35a623".into(),
                llvm_version: "19.1.4".into(),
            },
            profile: Profile {
                opt_level: "0".into(),
                debuginfo: 2,
                debug_assertions: true,
                overflow_checks: true,
                panic: PanicStrategy::Unwind,
                strip: crate::platform::StripLevel::None,
            },
            kind: ArtifactKind::Rlib,
        };

        let reference = oci_reference(&key, "abcdef0123456789");
        let name = oci_reference_name(&reference).expect("canonical reference shape");
        assert_eq!(name, "inflector");
        assert!(
            !oci_reference_tag(&reference)
                .expect("canonical reference shape")
                .split('.')
                .next()
                .expect("tag is non-empty")
                .chars()
                .any(char::is_uppercase)
        );
    }

    #[test]
    fn oci_reference_tag_yields_the_tag() {
        assert_eq!(
            oci_reference_tag(
                "ghcr.io/water-rs/stow-cache-v2-1.91.1:serde.1.0.0-x86_64-linux-1.91.1-abcdef012345-0123"
            ),
            Some("serde.1.0.0-x86_64-linux-1.91.1-abcdef012345-0123")
        );
    }

    #[test]
    fn canonical_parsers_reject_non_canonical_references() {
        for reference in [
            // Previous storage schemas are never accepted as current artifacts.
            "ghcr.io/water-rs/stow-cache-1.91.1:serde.1.0.0",
            "ghcr.io/water-rs/stow-cache-v1-1.91.1:serde.1.0.0",
            // The retired per-crate layout.
            "ghcr.io/water-rs/stow-cache-v2-1.91.1/serde:1.0.0",
            "ghcr.io/water-rs/other:serde.1.0.0",
            "ghcr.io/water-rs/stow-cache-v2-1.91.1:",
            "ghcr.io/water-rs/stow-cache-v2-1.91.1",
            "",
        ] {
            assert_eq!(
                oci_reference_tag(reference),
                None,
                "reference should fail: {reference}"
            );
            assert_eq!(
                oci_reference_name(reference),
                None,
                "reference should fail: {reference}"
            );
        }
        // The tag parses but there is no `{crate}.{rest}` split.
        for reference in [
            "ghcr.io/water-rs/stow-cache-v2-1.91.1:.1.0.0",
            "ghcr.io/water-rs/stow-cache-v2-1.91.1:serde",
            "ghcr.io/water-rs/stow-cache-v2-1.91.1:serde.",
        ] {
            assert_eq!(
                oci_reference_name(reference),
                None,
                "reference should fail: {reference}"
            );
        }
    }

    #[test]
    fn sha256_digest_shape() {
        let valid = sha256_digest(b"bytes");
        assert!(is_sha256_digest(&valid));
        let over_long = format!("{valid}0");
        let upper_hex = format!("sha256:{}", "A".repeat(64));
        for digest in [
            "",
            "sha256:",
            "sha256:zzzz",
            "sha512:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &valid[..valid.len() - 1],
            over_long.as_str(),
            upper_hex.as_str(),
            "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(!is_sha256_digest(digest), "{digest}");
        }
    }

    #[test]
    fn content_hashing_to_the_digest_verifies() {
        let bytes =
            br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}"#;
        let digest = sha256_digest(bytes);
        assert!(digest.starts_with("sha256:"));
        assert_eq!(digest.len(), "sha256:".len() + 64);
        verify_oci_digest(bytes, &digest).expect("content hashes to its digest");
    }

    #[test]
    fn content_hashing_to_a_different_digest_is_rejected() {
        let registered = sha256_digest(b"the manifest the row was registered for");
        let error = verify_oci_digest(b"repushed manifest bytes", &registered)
            .expect_err("content not hashing to the expected digest must fail");
        assert_eq!(error.expected, registered);
        assert_eq!(error.actual, sha256_digest(b"repushed manifest bytes"));
    }

    #[test]
    fn repository_path_from_tag_reference() {
        let path = repository_path(
            "ghcr.io/water-rs/stow-cache-v2-1.91.1:serde.1.0.0-x86_64-linux-1.91.1-abcdef012345-0123",
        )
        .expect("canonical reference");
        assert_eq!(path.as_str(), "water-rs/stow-cache-v2-1.91.1");
        assert_eq!(path.to_string(), "water-rs/stow-cache-v2-1.91.1");
    }

    #[test]
    fn repository_path_from_digest_reference() {
        let path = repository_path("ghcr.io/water-rs/stow-cache-v2-1.91.1@sha256:deadbeef")
            .expect("digest reference");
        assert_eq!(path.as_str(), "water-rs/stow-cache-v2-1.91.1");
    }

    #[test]
    fn repository_path_handles_scheme_and_single_segment_repo() {
        let path =
            repository_path("https://registry.local/serde:tag").expect("single-segment repo");
        assert_eq!(path.as_str(), "serde");
    }

    #[test]
    fn repository_path_rejects_non_reference() {
        for reference in ["ghcr.io", "ghcr.io/", "serde", "serde:tag", ""] {
            assert_eq!(
                repository_path(reference),
                None,
                "reference should fail: {reference}"
            );
        }
    }

    #[test]
    fn oci_tag_sanitizes_build_metadata() {
        let key = ArtifactKey {
            crate_id: CrateId {
                name: "libgit2-sys".into(),
                version: semver::Version::parse("0.17.0+1.8.1").expect("valid semver"),
            },
            features: FeatureSet::new(),
            crate_types: vec![RustCrateType::Lib],
            target: Target("aarch64-apple-darwin".into()),
            rustc_version: RustcVersion {
                version: semver::Version::new(1, 91, 1),
                commit_hash: "ed61e7d7e".into(),
                llvm_version: "21.0.0".into(),
            },
            profile: Profile {
                opt_level: "0".into(),
                debuginfo: 2,
                debug_assertions: true,
                overflow_checks: true,
                panic: PanicStrategy::Unwind,
                strip: crate::platform::StripLevel::None,
            },
            kind: ArtifactKind::Rlib,
        };

        let reference = oci_reference(&key, "d44626168446442d");
        let tag = reference.rsplit_once(':').expect("tag separator").1;
        assert!(tag.contains("0.17.0_1.8.1"));
        assert!(!tag.contains('+'));
    }

    /// The current schema's cache package is derived from the rustc version:
    /// `water-rs/stow-cache-v2-<rustc>` under `ghcr.io`, one package per
    /// rustc.
    #[test]
    fn cache_repository_derives_per_rustc_package() {
        let rustc = WireRustcVersion::parse("1.99.0").expect("rustc");
        let repository = cache_repository(&rustc);
        assert_eq!(repository.as_str(), "water-rs/stow-cache-v2-1.99.0");
        assert_eq!(repository.path().as_str(), "water-rs/stow-cache-v2-1.99.0");
        assert_eq!(
            repository.reference_base(),
            "ghcr.io/water-rs/stow-cache-v2-1.99.0"
        );
        assert_eq!(
            repository.reference("index.x86_64-unknown-linux-gnu.1.99.0"),
            "ghcr.io/water-rs/stow-cache-v2-1.99.0:index.x86_64-unknown-linux-gnu.1.99.0"
        );
        assert_eq!(repository.to_string(), "water-rs/stow-cache-v2-1.99.0");

        let beta = cache_repository(&WireRustcVersion::parse("1.93.0-beta.5").expect("beta"));
        assert_eq!(beta.as_str(), "water-rs/stow-cache-v2-1.93.0-beta.5");
    }

    /// stow#844: GHCR's `403 DENIED` envelope — on the token exchange or
    /// an asset request — and a spec registry's `404 NAME_UNKNOWN` both
    /// name a package that does not exist; every other status or body is
    /// a refusal, never absence.
    #[test]
    fn package_missing_reads_only_the_denied_answers() {
        let denied = r#"{"errors":[{"code":"DENIED","message":"requested access to the resource is denied"}]}"#;
        assert!(package_missing(403, denied));
        assert!(package_missing(
            404,
            r#"{"errors":[{"code":"NAME_UNKNOWN","message":"repository name not known"}]}"#
        ));
        for (status, body) in [
            (
                403,
                r#"{"errors":[{"code":"TOOMANYREQUESTS","message":"slow down"}]}"#,
            ),
            (403, "plain text refusal"),
            (403, ""),
            (401, denied),
            (404, denied),
            (
                404,
                r#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}"#,
            ),
            (500, denied),
        ] {
            assert!(!package_missing(status, body), "{status} {body}");
        }
    }
}
