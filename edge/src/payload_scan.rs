//! Zero-allocation JSON passthrough extractor and payload scanners for
//! DO-forwarded write routes.
//!
//! `POST /api/v1/admin/index/published`, `POST /api/v1/scheduler/tasks/submit`,
//! and `POST /api/v1/scheduler/requests/{request_id}/outcome` forward large
//! JSON payloads straight to the scheduler Durable Object. Deserializing a
//! 512 KiB report into owned domain structs only to re-serialize it back to
//! JSON wastes Worker CPU and heap memory; instead, [`RawJsonBody`] captures
//! the bounded raw request bytes and the scanners here verify JSON syntax,
//! enforce stable `rustc_version` values, and count slices/rows/nodes in a
//! single pass without allocating domain structs.

use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use skyzen::Request;
use skyzen::extract::Extractor;
use skyzen::header::{CONTENT_TYPE, HeaderValue};
use skyzen::utils::Bytes;
use skyzen::utils::error::JsonContentTypeError;
use skyzen::utils::json::JsonRejection;
use stow_types::identity::{WireRustcVersion, is_stable_rustc_version};

use crate::errors::GetArtifactError;

/// Raw JSON request body bytes (`application/json` or `application/*+json`)
/// capped at [`skyzen::RequestBodyLimit`] without deserializing into a full
/// domain struct.
#[derive(Debug, Clone)]
pub struct RawJsonBody(pub Bytes);

impl Extractor for RawJsonBody {
    type Error = JsonRejection;

    async fn extract(request: &mut Request) -> Result<Self, Self::Error> {
        if let Some(content_type) = request.headers().get(CONTENT_TYPE) {
            if !is_json_content_type(content_type) {
                return Err(JsonRejection::Parse(JsonContentTypeError::Unsupported));
            }
        } else {
            return Err(JsonRejection::Parse(JsonContentTypeError::Missing));
        }

        let bytes = skyzen_core::take_body_bytes::<Self>(request).await?;
        Ok(Self(bytes))
    }
}

/// Accept `application/json` as well as any `application/*+json` media type
/// (e.g. `application/problem+json`), matching `skyzen::utils::Json`.
fn is_json_content_type(value: &HeaderValue) -> bool {
    value
        .to_str()
        .ok()
        .and_then(|raw| raw.split(';').next())
        .is_some_and(|mime| {
            const PREFIX: &[u8] = b"application/";
            const SUFFIX: &[u8] = b"+json";
            let mime = mime.trim();
            if mime.eq_ignore_ascii_case("application/json") {
                return true;
            }
            let bytes = mime.as_bytes();
            bytes.len() > PREFIX.len() + SUFFIX.len()
                && bytes
                    .get(..PREFIX.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(PREFIX))
                && bytes
                    .get(bytes.len() - SUFFIX.len()..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(SUFFIX))
        })
}

/// Counts extracted while scanning a `PublishedRunReport` JSON payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishedRunScan {
    /// Number of entries in `slices`.
    pub slices: usize,
    /// Total `added.len() + retired.len()` across all slices.
    pub rows: usize,
}

/// Counts extracted while scanning a `Vec<SubmissionTree>` JSON payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubmissionTreesScan {
    /// Number of submission trees in the top-level array.
    pub trees: usize,
    /// Total `nodes.len()` across all trees.
    pub nodes: usize,
}

/// Validate a raw `PublishedRunReport` JSON body in a single streaming pass:
/// checks full JSON syntax, requires `slices` and each slice's `rustc_version`
/// and `added` array, verifies every `rustc_version` is a stable release, and
/// returns the slice and row counts for logging.
///
/// # Errors
/// Returns `400 Bad Request` on malformed JSON, missing required fields, or a
/// malformed `rustc_version` wire string, and
/// [`GetArtifactError::UnsupportedRustcVersion`] on a valid non-stable rustc
/// version.
pub fn scan_published_run_report(bytes: &[u8]) -> Result<PublishedRunScan, GetArtifactError> {
    let mut first_non_stable = None;
    let scan = run_scan(
        bytes,
        PublishedRunReportSeed {
            first_non_stable: &mut first_non_stable,
        },
    )?;
    if let Some(rustc_version) = first_non_stable {
        return Err(GetArtifactError::UnsupportedRustcVersion { rustc_version });
    }
    Ok(scan)
}

/// Validate a raw `Vec<SubmissionTree>` JSON body in a single streaming pass:
/// checks full JSON syntax, requires each tree's `nodes` array and each node's
/// `rustc_version`, verifies every `rustc_version` is a stable release, and
/// returns the tree and total node counts.
///
/// # Errors
/// Returns `400 Bad Request` on malformed JSON, missing required fields, or a
/// malformed `rustc_version` wire string, and
/// [`GetArtifactError::UnsupportedRustcVersion`] on a valid non-stable rustc
/// version.
pub fn scan_submission_trees(bytes: &[u8]) -> Result<SubmissionTreesScan, GetArtifactError> {
    let mut first_non_stable = None;
    let scan = run_scan(
        bytes,
        SubmissionTreesSeed {
            first_non_stable: &mut first_non_stable,
        },
    )?;
    if let Some(rustc_version) = first_non_stable {
        return Err(GetArtifactError::UnsupportedRustcVersion { rustc_version });
    }
    Ok(scan)
}

/// Validate a raw `RequestOutcomeReport` JSON body in a single streaming pass:
/// checks full JSON syntax, requires `attempt` and `outcome` (with `kind`),
/// and when `outcome.kind == "resolved"` requires `trees` and verifies every
/// node's `rustc_version` is a stable release.
///
/// # Errors
/// Returns `400 Bad Request` on malformed JSON, missing required fields, an
/// unknown outcome kind, or a malformed `rustc_version` wire string, and
/// [`GetArtifactError::UnsupportedRustcVersion`] on a valid non-stable rustc
/// version inside a `resolved` outcome.
pub fn scan_request_outcome_report(bytes: &[u8]) -> Result<(), GetArtifactError> {
    let mut first_non_stable = None;
    run_scan(
        bytes,
        RequestOutcomeReportSeed {
            first_non_stable: &mut first_non_stable,
        },
    )?;
    if let Some(rustc_version) = first_non_stable {
        return Err(GetArtifactError::UnsupportedRustcVersion { rustc_version });
    }
    Ok(())
}

/// Drive `seed` over `bytes` and ensure no trailing non-whitespace tokens exist.
fn run_scan<'de, S>(bytes: &'de [u8], seed: S) -> Result<S::Value, GetArtifactError>
where
    S: DeserializeSeed<'de>,
{
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = seed.deserialize(&mut deserializer).map_err(|error| {
        GetArtifactError::BadRequestWithMessage(format!("Failed to parse JSON payload: {error}"))
    })?;
    deserializer.end().map_err(|error| {
        GetArtifactError::BadRequestWithMessage(format!("Failed to parse JSON payload: {error}"))
    })?;
    Ok(value)
}

/// Validates a `rustc_version` JSON string in place without allocating on the
/// stable fast path. Records the first valid non-stable version so full JSON
/// syntax validation completes before surfacing `UnsupportedRustcVersion`.
struct RustcVersionSeed<'a> {
    first_non_stable: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for RustcVersionSeed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        struct RustcVersionVisitor<'a>(&'a mut Option<String>);

        impl Visitor<'_> for RustcVersionVisitor<'_> {
            type Value = ();

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a rustc version string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
                if is_stable_rustc_version(value) {
                    return Ok(());
                }
                let parsed = WireRustcVersion::parse(value).map_err(E::custom)?;
                if self.0.is_none() {
                    *self.0 = Some(parsed.into_inner());
                }
                Ok(())
            }
        }

        deserializer.deserialize_str(RustcVersionVisitor(self.first_non_stable))
    }
}

/// Counts elements of a JSON array while validating each element's JSON syntax
/// via [`IgnoredAny`].
struct CountSeq;

impl<'de> DeserializeSeed<'de> for CountSeq {
    type Value = usize;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<usize, D::Error> {
        struct CountSeqVisitor;

        impl<'de> Visitor<'de> for CountSeqVisitor {
            type Value = usize;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<usize, A::Error> {
                let mut count = 0usize;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    count = count
                        .checked_add(1)
                        .ok_or_else(|| de::Error::custom("array element count overflow"))?;
                }
                Ok(count)
            }
        }

        deserializer.deserialize_seq(CountSeqVisitor)
    }
}

/* ---- PublishedRunReport scanner ---- */

struct PublishedRunReportSeed<'a> {
    first_non_stable: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for PublishedRunReportSeed<'_> {
    type Value = PublishedRunScan;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<PublishedRunScan, D::Error> {
        enum Field {
            Slices,
            Ignore,
        }

        impl<'de> serde::Deserialize<'de> for Field {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct FieldVisitor;

                impl Visitor<'_> for FieldVisitor {
                    type Value = Field;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str("a PublishedRunReport field name")
                    }

                    fn visit_str<E: de::Error>(self, value: &str) -> Result<Field, E> {
                        Ok(match value {
                            "slices" => Field::Slices,
                            _ => Field::Ignore,
                        })
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
            }
        }

        struct ReportVisitor<'a>(&'a mut Option<String>);

        impl<'de> Visitor<'de> for ReportVisitor<'_> {
            type Value = PublishedRunScan;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a PublishedRunReport JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<PublishedRunScan, A::Error> {
                let mut scan: Option<PublishedRunScan> = None;
                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Slices => {
                            if scan.is_some() {
                                return Err(de::Error::duplicate_field("slices"));
                            }
                            scan = Some(map.next_value_seed(PublishedSlicesSeqSeed {
                                first_non_stable: self.0,
                            })?);
                        }
                        Field::Ignore => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                scan.ok_or_else(|| de::Error::missing_field("slices"))
            }
        }

        deserializer.deserialize_map(ReportVisitor(self.first_non_stable))
    }
}

struct PublishedSlicesSeqSeed<'a> {
    first_non_stable: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for PublishedSlicesSeqSeed<'_> {
    type Value = PublishedRunScan;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<PublishedRunScan, D::Error> {
        struct SlicesVisitor<'a>(&'a mut Option<String>);

        impl<'de> Visitor<'de> for SlicesVisitor<'_> {
            type Value = PublishedRunScan;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an array of PublishedSlice objects")
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<PublishedRunScan, A::Error> {
                let mut slices = 0usize;
                let mut rows = 0usize;
                while let Some(slice_rows) = seq.next_element_seed(PublishedSliceSeed {
                    first_non_stable: self.0,
                })? {
                    slices = slices
                        .checked_add(1)
                        .ok_or_else(|| de::Error::custom("slice count overflow"))?;
                    rows = rows
                        .checked_add(slice_rows)
                        .ok_or_else(|| de::Error::custom("row count overflow"))?;
                }
                Ok(PublishedRunScan { slices, rows })
            }
        }

        deserializer.deserialize_seq(SlicesVisitor(self.first_non_stable))
    }
}

struct PublishedSliceSeed<'a> {
    first_non_stable: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for PublishedSliceSeed<'_> {
    type Value = usize;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<usize, D::Error> {
        enum Field {
            RustcVersion,
            Added,
            Retired,
            Ignore,
        }

        impl<'de> serde::Deserialize<'de> for Field {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct FieldVisitor;

                impl Visitor<'_> for FieldVisitor {
                    type Value = Field;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str("a PublishedSlice field name")
                    }

                    fn visit_str<E: de::Error>(self, value: &str) -> Result<Field, E> {
                        Ok(match value {
                            "rustc_version" => Field::RustcVersion,
                            "added" => Field::Added,
                            "retired" => Field::Retired,
                            _ => Field::Ignore,
                        })
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
            }
        }

        struct SliceVisitor<'a>(&'a mut Option<String>);

        impl<'de> Visitor<'de> for SliceVisitor<'_> {
            type Value = usize;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a PublishedSlice JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<usize, A::Error> {
                let mut seen_rustc = false;
                let mut added: Option<usize> = None;
                let mut retired: Option<usize> = None;

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::RustcVersion => {
                            if seen_rustc {
                                return Err(de::Error::duplicate_field("rustc_version"));
                            }
                            map.next_value_seed(RustcVersionSeed {
                                first_non_stable: self.0,
                            })?;
                            seen_rustc = true;
                        }
                        Field::Added => {
                            if added.is_some() {
                                return Err(de::Error::duplicate_field("added"));
                            }
                            added = Some(map.next_value_seed(CountSeq)?);
                        }
                        Field::Retired => {
                            if retired.is_some() {
                                return Err(de::Error::duplicate_field("retired"));
                            }
                            retired = Some(map.next_value_seed(CountSeq)?);
                        }
                        Field::Ignore => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                if !seen_rustc {
                    return Err(de::Error::missing_field("rustc_version"));
                }
                let added = added.ok_or_else(|| de::Error::missing_field("added"))?;
                added
                    .checked_add(retired.unwrap_or(0))
                    .ok_or_else(|| de::Error::custom("slice row count overflow"))
            }
        }

        deserializer.deserialize_map(SliceVisitor(self.first_non_stable))
    }
}

/* ---- Vec<SubmissionTree> scanner ---- */

struct SubmissionTreesSeed<'a> {
    first_non_stable: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for SubmissionTreesSeed<'_> {
    type Value = SubmissionTreesScan;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<SubmissionTreesScan, D::Error> {
        struct TreesVisitor<'a>(&'a mut Option<String>);

        impl<'de> Visitor<'de> for TreesVisitor<'_> {
            type Value = SubmissionTreesScan;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an array of SubmissionTree objects")
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<SubmissionTreesScan, A::Error> {
                let mut trees = 0usize;
                let mut nodes = 0usize;
                while let Some(tree_nodes) = seq.next_element_seed(SubmissionTreeSeed {
                    first_non_stable: self.0,
                })? {
                    trees = trees
                        .checked_add(1)
                        .ok_or_else(|| de::Error::custom("tree count overflow"))?;
                    nodes = nodes
                        .checked_add(tree_nodes)
                        .ok_or_else(|| de::Error::custom("node count overflow"))?;
                }
                Ok(SubmissionTreesScan { trees, nodes })
            }
        }

        deserializer.deserialize_seq(TreesVisitor(self.first_non_stable))
    }
}

struct SubmissionTreeSeed<'a> {
    first_non_stable: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for SubmissionTreeSeed<'_> {
    type Value = usize;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<usize, D::Error> {
        enum Field {
            Nodes,
            Ignore,
        }

        impl<'de> serde::Deserialize<'de> for Field {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct FieldVisitor;

                impl Visitor<'_> for FieldVisitor {
                    type Value = Field;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str("a SubmissionTree field name")
                    }

                    fn visit_str<E: de::Error>(self, value: &str) -> Result<Field, E> {
                        Ok(match value {
                            "nodes" => Field::Nodes,
                            _ => Field::Ignore,
                        })
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
            }
        }

        struct TreeVisitor<'a>(&'a mut Option<String>);

        impl<'de> Visitor<'de> for TreeVisitor<'_> {
            type Value = usize;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a SubmissionTree JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<usize, A::Error> {
                let mut nodes: Option<usize> = None;
                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Nodes => {
                            if nodes.is_some() {
                                return Err(de::Error::duplicate_field("nodes"));
                            }
                            nodes = Some(map.next_value_seed(SubmissionNodesSeqSeed {
                                first_non_stable: self.0,
                            })?);
                        }
                        Field::Ignore => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                nodes.ok_or_else(|| de::Error::missing_field("nodes"))
            }
        }

        deserializer.deserialize_map(TreeVisitor(self.first_non_stable))
    }
}

struct SubmissionNodesSeqSeed<'a> {
    first_non_stable: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for SubmissionNodesSeqSeed<'_> {
    type Value = usize;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<usize, D::Error> {
        struct NodesVisitor<'a>(&'a mut Option<String>);

        impl<'de> Visitor<'de> for NodesVisitor<'_> {
            type Value = usize;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an array of SubmissionNode objects")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<usize, A::Error> {
                let mut count = 0usize;
                while seq
                    .next_element_seed(SubmissionNodeSeed {
                        first_non_stable: self.0,
                    })?
                    .is_some()
                {
                    count = count
                        .checked_add(1)
                        .ok_or_else(|| de::Error::custom("node count overflow"))?;
                }
                Ok(count)
            }
        }

        deserializer.deserialize_seq(NodesVisitor(self.first_non_stable))
    }
}

struct SubmissionNodeSeed<'a> {
    first_non_stable: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for SubmissionNodeSeed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        enum Field {
            RustcVersion,
            Ignore,
        }

        impl<'de> serde::Deserialize<'de> for Field {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct FieldVisitor;

                impl Visitor<'_> for FieldVisitor {
                    type Value = Field;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str("a SubmissionNode field name")
                    }

                    fn visit_str<E: de::Error>(self, value: &str) -> Result<Field, E> {
                        Ok(match value {
                            "rustc_version" => Field::RustcVersion,
                            _ => Field::Ignore,
                        })
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
            }
        }

        struct NodeVisitor<'a>(&'a mut Option<String>);

        impl<'de> Visitor<'de> for NodeVisitor<'_> {
            type Value = ();

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a SubmissionNode JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                let mut seen_rustc = false;
                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::RustcVersion => {
                            if seen_rustc {
                                return Err(de::Error::duplicate_field("rustc_version"));
                            }
                            map.next_value_seed(RustcVersionSeed {
                                first_non_stable: self.0,
                            })?;
                            seen_rustc = true;
                        }
                        Field::Ignore => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                if !seen_rustc {
                    return Err(de::Error::missing_field("rustc_version"));
                }
                Ok(())
            }
        }

        deserializer.deserialize_map(NodeVisitor(self.first_non_stable))
    }
}

/* ---- RequestOutcomeReport scanner ---- */

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutcomeKind {
    Resolved,
    Failed,
}

impl<'de> serde::Deserialize<'de> for OutcomeKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KindVisitor;

        impl Visitor<'_> for KindVisitor {
            type Value = OutcomeKind;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("`resolved` or `failed`")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<OutcomeKind, E> {
                match value {
                    "resolved" => Ok(OutcomeKind::Resolved),
                    "failed" => Ok(OutcomeKind::Failed),
                    other => Err(de::Error::unknown_variant(other, &["resolved", "failed"])),
                }
            }
        }

        deserializer.deserialize_str(KindVisitor)
    }
}

struct RequestOutcomeReportSeed<'a> {
    first_non_stable: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for RequestOutcomeReportSeed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        enum Field {
            Attempt,
            Outcome,
            Ignore,
        }

        impl<'de> serde::Deserialize<'de> for Field {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct FieldVisitor;

                impl Visitor<'_> for FieldVisitor {
                    type Value = Field;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str("a RequestOutcomeReport field name")
                    }

                    fn visit_str<E: de::Error>(self, value: &str) -> Result<Field, E> {
                        Ok(match value {
                            "attempt" => Field::Attempt,
                            "outcome" => Field::Outcome,
                            _ => Field::Ignore,
                        })
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
            }
        }

        struct ReportVisitor<'a>(&'a mut Option<String>);

        impl<'de> Visitor<'de> for ReportVisitor<'_> {
            type Value = ();

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a RequestOutcomeReport JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                let mut seen_attempt = false;
                let mut seen_outcome = false;

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Attempt => {
                            if seen_attempt {
                                return Err(de::Error::duplicate_field("attempt"));
                            }
                            let _attempt = map.next_value::<u32>()?;
                            seen_attempt = true;
                        }
                        Field::Outcome => {
                            if seen_outcome {
                                return Err(de::Error::duplicate_field("outcome"));
                            }
                            map.next_value_seed(RequestOutcomeSeed {
                                first_non_stable: self.0,
                            })?;
                            seen_outcome = true;
                        }
                        Field::Ignore => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                if !seen_attempt {
                    return Err(de::Error::missing_field("attempt"));
                }
                if !seen_outcome {
                    return Err(de::Error::missing_field("outcome"));
                }
                Ok(())
            }
        }

        deserializer.deserialize_map(ReportVisitor(self.first_non_stable))
    }
}

struct RequestOutcomeSeed<'a> {
    first_non_stable: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for RequestOutcomeSeed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        enum Field {
            Kind,
            Trees,
            Ignore,
        }

        impl<'de> serde::Deserialize<'de> for Field {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct FieldVisitor;

                impl Visitor<'_> for FieldVisitor {
                    type Value = Field;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str("a RequestOutcome field name")
                    }

                    fn visit_str<E: de::Error>(self, value: &str) -> Result<Field, E> {
                        Ok(match value {
                            "kind" => Field::Kind,
                            "trees" => Field::Trees,
                            _ => Field::Ignore,
                        })
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
            }
        }

        struct OutcomeVisitor<'a>(&'a mut Option<String>);

        impl<'de> Visitor<'de> for OutcomeVisitor<'_> {
            type Value = ();

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a RequestOutcome JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                let mut kind: Option<OutcomeKind> = None;
                let mut seen_trees = false;
                let mut trees_non_stable: Option<String> = None;

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Kind => {
                            if kind.is_some() {
                                return Err(de::Error::duplicate_field("kind"));
                            }
                            kind = Some(map.next_value::<OutcomeKind>()?);
                        }
                        Field::Trees => {
                            if seen_trees {
                                return Err(de::Error::duplicate_field("trees"));
                            }
                            if kind == Some(OutcomeKind::Failed) {
                                map.next_value::<IgnoredAny>()?;
                            } else {
                                map.next_value_seed(SubmissionTreesSeed {
                                    first_non_stable: &mut trees_non_stable,
                                })?;
                            }
                            seen_trees = true;
                        }
                        Field::Ignore => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                let kind = kind.ok_or_else(|| de::Error::missing_field("kind"))?;
                if kind == OutcomeKind::Resolved {
                    if !seen_trees {
                        return Err(de::Error::missing_field("trees"));
                    }
                    if let Some(version) = trees_non_stable
                        && self.0.is_none()
                    {
                        *self.0 = Some(version);
                    }
                }
                Ok(())
            }
        }

        deserializer.deserialize_map(OutcomeVisitor(self.first_non_stable))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        PublishedRunScan, RawJsonBody, SubmissionTreesScan, scan_published_run_report,
        scan_request_outcome_report, scan_submission_trees,
    };
    use crate::errors::GetArtifactError;
    use skyzen::extract::Extractor as _;
    use skyzen::header::{CONTENT_TYPE, HeaderValue};
    use skyzen::{Body, HttpError as _, Method, Request, StatusCode};
    use stow_types::api::{
        PublishedRunReport, PublishedSlice, PublishedSliceRow, RequestOutcome,
        RequestOutcomeReport, RequestRootOutcome, SubmissionNode, SubmissionSource, SubmissionTree,
    };
    use stow_types::identity::{
        CrateName, CrateVersion, DependencyIdentity, FeaturesJson, TargetTriple, WireRustcVersion,
    };
    use stow_types::node_profile::NodeProfile;
    use stow_types::public_cache::{
        ExplicitSpelling, UnitInvocation, UnitKind, UnitShape, UnitSide,
    };

    fn sample_digest(hex_char: char) -> DependencyIdentity {
        let raw: String = std::iter::repeat_n(hex_char, 64).collect();
        DependencyIdentity::parse(raw).expect("valid digest")
    }

    fn sample_published_row(crate_name: &str, hex_char: char) -> PublishedSliceRow {
        PublishedSliceRow {
            local_build: None,
            crate_name: CrateName::parse(crate_name).expect("valid crate name"),
            version: CrateVersion::new(semver::Version::new(1, 0, 219)),
            features_json: FeaturesJson::from_sorted(vec!["default".to_owned()])
                .expect("valid features"),
            node_profile: NodeProfile::Dev,
            unit_shape: UnitShape {
                side: UnitSide::Target,
                invocation: UnitInvocation::Native,
                kind: UnitKind::Linked,
            },
            dependency_identity: sample_digest(hex_char),
        }
    }

    fn sample_published_report() -> PublishedRunReport {
        PublishedRunReport {
            slices: vec![
                PublishedSlice {
                    target: TargetTriple::parse("x86_64-unknown-linux-gnu").expect("target"),
                    rustc_version: WireRustcVersion::parse("1.99.1").expect("rustc"),
                    base_generation: Some(4),
                    generation: 5,
                    part: 0,
                    parts: 1,
                    added: vec![
                        sample_published_row("serde", '1'),
                        sample_published_row("tokio", '2'),
                    ],
                    retired: vec![sample_published_row("old_crate", '3')],
                },
                PublishedSlice {
                    target: TargetTriple::parse("aarch64-apple-darwin").expect("target"),
                    rustc_version: WireRustcVersion::parse("1.99.1").expect("rustc"),
                    base_generation: None,
                    generation: 1,
                    part: 0,
                    parts: 1,
                    added: vec![sample_published_row("anyhow", '4')],
                    retired: Vec::new(),
                },
            ],
        }
    }

    fn sample_node(crate_name: &str, rustc: &str, hex_char: char) -> SubmissionNode {
        SubmissionNode {
            task_id: format!("{crate_name}-task-{hex_char}"),
            crate_name: CrateName::parse(crate_name).expect("crate name"),
            version: CrateVersion::new(semver::Version::new(1, 0, 219)),
            features_json: FeaturesJson::from_sorted(vec!["default".to_owned()]).expect("features"),
            target: TargetTriple::parse("x86_64-unknown-linux-gnu").expect("target"),
            rustc_version: WireRustcVersion::parse(rustc).expect("rustc"),
            host_side: false,
            profile: NodeProfile::Dev,
            explicit_spelling: ExplicitSpelling::KeysAsNative,
            preserve_lockfile: false,
            dependency_identity: sample_digest(hex_char),
            deps: Vec::new(),
            downloads: 42,
        }
    }

    fn sample_trees() -> Vec<SubmissionTree> {
        vec![
            SubmissionTree {
                source: SubmissionSource::Operations { priority: 10 },
                roots: vec![0],
                nodes: vec![
                    sample_node("serde", "1.99.1", 'a'),
                    sample_node("serde_derive", "1.99.1", 'b'),
                ],
            },
            SubmissionTree {
                source: SubmissionSource::Preheat,
                roots: vec![0],
                nodes: vec![sample_node("anyhow", "1.99.1", 'c')],
            },
        ]
    }

    #[test]
    fn published_report_scan_matches_full_deserialization_counts() {
        let report = sample_published_report();
        let bytes = serde_json::to_vec(&report).expect("serialize report");
        let parsed: PublishedRunReport = serde_json::from_slice(&bytes).expect("full parse");
        let expected_slices = parsed.slices.len();
        let expected_rows: usize = parsed
            .slices
            .iter()
            .map(|slice| slice.added.len() + slice.retired.len())
            .sum();

        let scanned = scan_published_run_report(&bytes).expect("scan should succeed");
        assert_eq!(
            scanned,
            PublishedRunScan {
                slices: expected_slices,
                rows: expected_rows,
            }
        );
    }

    #[test]
    fn published_report_rejects_non_stable_rustc() {
        let mut report = sample_published_report();
        report.slices[1].rustc_version =
            WireRustcVersion::parse("1.101.0-nightly").expect("wire rustc");
        let bytes = serde_json::to_vec(&report).expect("serialize");

        let error = scan_published_run_report(&bytes).unwrap_err();
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        assert!(matches!(
            error,
            GetArtifactError::UnsupportedRustcVersion { ref rustc_version }
                if rustc_version == "1.101.0-nightly"
        ));
    }

    #[test]
    fn published_report_accepts_escaped_stable_and_rejects_escaped_non_stable() {
        let valid = br#"{"slices":[{"rustc_version":"\u0031.99.1","added":[{}]}]}"#;
        let scanned = scan_published_run_report(valid).expect("escaped stable rustc");
        assert_eq!(scanned, PublishedRunScan { slices: 1, rows: 1 });

        let nightly = br#"{"slices":[{"rustc_version":"\u0031.101.0-nightly","added":[]}]}"#;
        let error = scan_published_run_report(nightly).unwrap_err();
        assert!(matches!(
            error,
            GetArtifactError::UnsupportedRustcVersion { ref rustc_version }
                if rustc_version == "1.101.0-nightly"
        ));
    }

    #[test]
    fn published_report_rejects_malformed_json_and_invalid_rustc_wire_shape() {
        for payload in [
            b"{not json".as_slice(),
            b"{}".as_slice(),
            br#"{"slices":[{"added":[]}]}"#.as_slice(),
            br#"{"slices":[{"rustc_version":"1.99.1"}]}"#.as_slice(),
            br#"{"slices":[{"rustc_version":"bad/rustc","added":[]}]}"#.as_slice(),
            br#"{"slices":[]} trailing"#.as_slice(),
        ] {
            let error = scan_published_run_report(payload).unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST);
            assert!(
                matches!(error, GetArtifactError::BadRequestWithMessage(_)),
                "expected BadRequestWithMessage, got {error:?}"
            );
        }
    }

    #[test]
    fn submission_trees_scan_matches_full_deserialization_counts() {
        let trees = sample_trees();
        let bytes = serde_json::to_vec(&trees).expect("serialize trees");
        let parsed: Vec<SubmissionTree> = serde_json::from_slice(&bytes).expect("full parse");
        let expected_nodes: usize = parsed.iter().map(|tree| tree.nodes.len()).sum();

        let scanned = scan_submission_trees(&bytes).expect("scan should succeed");
        assert_eq!(
            scanned,
            SubmissionTreesScan {
                trees: parsed.len(),
                nodes: expected_nodes,
            }
        );

        let empty = scan_submission_trees(b"[]").expect("empty batch");
        assert_eq!(empty, SubmissionTreesScan { trees: 0, nodes: 0 });
    }

    #[test]
    fn submission_trees_rejects_non_stable_rustc_including_escaped() {
        let mut trees = sample_trees();
        trees[1].nodes[0].rustc_version =
            WireRustcVersion::parse("1.101.0-beta.1").expect("wire rustc");
        let bytes = serde_json::to_vec(&trees).expect("serialize");

        let error = scan_submission_trees(&bytes).unwrap_err();
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        assert!(matches!(
            error,
            GetArtifactError::UnsupportedRustcVersion { ref rustc_version }
                if rustc_version == "1.101.0-beta.1"
        ));

        let escaped = br#"[{"nodes":[{"rustc_version":"\u0031.101.0-nightly"}]}]"#;
        let error = scan_submission_trees(escaped).unwrap_err();
        assert!(matches!(
            error,
            GetArtifactError::UnsupportedRustcVersion { ref rustc_version }
                if rustc_version == "1.101.0-nightly"
        ));
    }

    #[test]
    fn submission_trees_rejects_malformed_json_and_trailing_garbage() {
        // Malformed JSON after a non-stable version still surfaces as malformed JSON,
        // matching full `Json<Vec<SubmissionTree>>` deserialization before rustc checks.
        for payload in [
            b"[".as_slice(),
            b"{}".as_slice(),
            br#"[{"nodes":[{"rustc_version":"1.101.0-nightly"}]}, {broken"#.as_slice(),
            br#"[{"nodes":[{}]}]"#.as_slice(),
            br#"[{"nodes":[{"rustc_version":""}]}]"#.as_slice(),
            b"[] garbage".as_slice(),
        ] {
            let error = scan_submission_trees(payload).unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST);
            assert!(
                matches!(error, GetArtifactError::BadRequestWithMessage(_)),
                "expected BadRequestWithMessage, got {error:?}"
            );
        }
    }

    #[test]
    fn request_outcome_scan_handles_resolved_failed_and_reordered_keys() {
        let resolved = RequestOutcomeReport {
            attempt: 1,
            outcome: RequestOutcome::Resolved {
                trees: sample_trees(),
                roots: vec![RequestRootOutcome {
                    target: TargetTriple::parse("x86_64-unknown-linux-gnu").expect("target"),
                    task_id: Some("serde-task-a".to_owned()),
                    cached: false,
                }],
            },
        };
        let resolved_bytes = serde_json::to_vec(&resolved).expect("serialize resolved");
        scan_request_outcome_report(&resolved_bytes).expect("resolved report valid");

        let failed = RequestOutcomeReport {
            attempt: 1,
            outcome: RequestOutcome::Failed {
                error: "could not resolve".to_owned(),
            },
        };
        let failed_bytes = serde_json::to_vec(&failed).expect("serialize failed");
        scan_request_outcome_report(&failed_bytes).expect("failed report valid");

        // `trees` before `kind` must still validate rustc versions when `kind == "resolved"`.
        let reordered_valid =
            br#"{"outcome":{"trees":[{"nodes":[{"rustc_version":"\u0031.99.1"}]}],"kind":"resolved","roots":[]},"attempt":2}"#;
        scan_request_outcome_report(reordered_valid).expect("reordered resolved valid");

        let reordered_nightly =
            br#"{"outcome":{"trees":[{"nodes":[{"rustc_version":"\u0031.101.0-nightly"}]}],"kind":"resolved","roots":[]},"attempt":2}"#;
        let error = scan_request_outcome_report(reordered_nightly).unwrap_err();
        assert!(matches!(
            error,
            GetArtifactError::UnsupportedRustcVersion { ref rustc_version }
                if rustc_version == "1.101.0-nightly"
        ));
    }

    #[test]
    fn request_outcome_rejects_malformed_json_and_unknown_kind() {
        for payload in [
            b"{not json".as_slice(),
            br#"{"outcome":{"kind":"failed","error":"x"}}"#.as_slice(),
            br#"{"attempt":1}"#.as_slice(),
            br#"{"attempt":1,"outcome":{"kind":"bogus"}}"#.as_slice(),
            br#"{"attempt":1,"outcome":{"kind":"resolved"}}"#.as_slice(),
            br#"{"attempt":1,"outcome":{"kind":"failed","error":"x"}} trailing"#.as_slice(),
        ] {
            let error = scan_request_outcome_report(payload).unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST);
            assert!(
                matches!(error, GetArtifactError::BadRequestWithMessage(_)),
                "expected BadRequestWithMessage, got {error:?}"
            );
        }
    }

    fn request_with_body(body: &'static [u8]) -> Request {
        let mut request = Request::new(Body::from_bytes(body.to_vec()));
        *request.method_mut() = Method::POST;
        *request.uri_mut() = "http://localhost/".parse().expect("valid uri");
        request
    }

    #[tokio::test]
    async fn raw_json_body_enforces_content_type_and_body_limit() {
        let mut missing_ct = request_with_body(br#"{"ok":true}"#);
        let error = RawJsonBody::extract(&mut missing_ct).await.unwrap_err();
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);

        let mut wrong_ct = request_with_body(br#"{"ok":true}"#);
        wrong_ct
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        let error = RawJsonBody::extract(&mut wrong_ct).await.unwrap_err();
        assert_eq!(error.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let mut oversized = request_with_body(br#"{"ok":true}"#);
        oversized
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        oversized
            .extensions_mut()
            .insert(skyzen_core::RequestBodyLimit::new(4));
        let error = RawJsonBody::extract(&mut oversized).await.unwrap_err();
        assert_eq!(error.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let mut valid = request_with_body(br#"{"ok":true}"#);
        valid.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        let RawJsonBody(bytes) = RawJsonBody::extract(&mut valid)
            .await
            .expect("valid json body");
        assert_eq!(&bytes[..], br#"{"ok":true}"#);
    }
}
