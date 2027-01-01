//! The signed per-`(target, rustc_version)` artifact index published to
//! GHCR (water-rs/stow#188).
//!
//! One index file covers one slice of the `artifacts` table: every servable
//! row (a pushed bundle) for one target triple and one stable rustc,
//! ordered by `c_metadata`. The CLI downloads the slice its build needs,
//! verifies the cosign signature against
//! [`crate::trusted_builder::TrustedWorkflow::INDEX`], and computes
//! hits, semver-compatible upgrades and misses locally — the dependency
//! graph never leaves the machine.
//!
//! On the wire the index is `zstd`-compressed JSON of [`ArtifactIndex`]
//! with [`encode`] / [`ArtifactIndex::decode`] the only entry points. The
//! header pins a `format_version` readers reject on mismatch and a
//! `row_count` checked against the decoded rows.

use serde::{Deserialize, Serialize};

use crate::artifact::{ArtifactKind, RustCrateType};
use crate::identity::{
    CMetadata, CrateName, CrateVersion, DependencyCMetadataJson, FeaturesJson, TargetTriple,
    WireRustcVersion,
};
use crate::platform::Profile;

/// The `format_version` this crate writes and the only one
/// [`ArtifactIndex::decode`] accepts.
///
/// v8 binds host scripts and missing compile keys to their publishing tasks.
pub const ARTIFACT_INDEX_FORMAT_VERSION: u32 = 8;

/// Media type of the index's single OCI layer — the zstd-compressed
/// [`ArtifactIndex`] JSON.
pub const STOW_INDEX_MEDIA_TYPE: &str = "application/vnd.stow.index.v1+zstd";

/// Media type of the OCI config the index artifact carries.
pub const STOW_INDEX_CONFIG_MEDIA_TYPE: &str = "application/vnd.stow.index.config.v1+json";

/// Manifest annotation carrying the index's [`content_sha256`].
///
/// The digest covers everything except the wall-clock `generated_at`.
/// Publishing compares it to decide whether the slice changed; the blob
/// digest can never signal that because `generated_at` makes every
/// export's bytes unique.
pub const STOW_INDEX_CONTENT_SHA256_ANNOTATION: &str = "dev.stow.index.content-sha256";

/// Manifest annotation linking the index manifest this one replaced.
///
/// It names the digest the slice's tag resolved to before the push, and
/// is absent on a slice's first push. The links walk a slice's published
/// history back from its live manifest, so a report the scheduler never
/// received is replayed against the generation it holds.
pub const STOW_INDEX_PREVIOUS_ANNOTATION: &str = "dev.stow.index.previous";

/// Media type of the folded set's single OCI layer — the JSON array of
/// records tags already folded into the sibling `index` slice.
pub const STOW_FOLDED_MEDIA_TYPE: &str = "application/vnd.stow.folded.v1+json";

/// Media type of the OCI config the folded artifact carries.
pub const STOW_FOLDED_CONFIG_MEDIA_TYPE: &str = "application/vnd.stow.folded.config.v1+json";

/// Format version of [`LookupIndex`], the slim per-target JSON published
/// to R2 for `stow.waterui.dev`'s cache lookup widget.
pub const LOOKUP_INDEX_FORMAT_VERSION: u32 = 1;

/// R2 object key (no leading slash) for `target`'s slim lookup JSON.
#[must_use]
pub fn lookup_object_key(target: &str) -> String {
    format!("v1/lookup/{target}.json")
}

/// Header of a [`LookupIndex`] document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupIndexHeader {
    /// Format version — [`LOOKUP_INDEX_FORMAT_VERSION`].
    pub format_version: u32,
    /// The slice's compilation target triple.
    pub target: TargetTriple,
    /// The stable rustc version the slice was built for.
    pub rustc_version: WireRustcVersion,
    /// RFC 3339 UTC timestamp from the source [`ArtifactIndexHeader`].
    pub generated_at: String,
    /// Publish generation from the source [`ArtifactIndexHeader`].
    pub generation: i64,
    /// Number of distinct crates in [`LookupIndex::crates`].
    pub crate_count: u64,
    /// Total servable rows in the source [`ArtifactIndex::rows`].
    pub row_count: u64,
}

/// Slim per-target lookup index published directly to R2 for
/// `stow.waterui.dev`'s "IS IT CACHED?" widget (stow#1688).
///
/// Deduplicates [`ArtifactIndex::rows`] to the exact projection the
/// browser renders: `crates[crate_name][version][features_label] =
/// bundle_size`, where `features_label` is the comma-separated feature
/// list (or `""` for `--no-default-features`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupIndex {
    /// Self-describing slice metadata.
    pub header: LookupIndexHeader,
    /// `crate_name -> version -> features_label -> bundle_size`.
    pub crates: std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, u64>>,
    >,
}

impl LookupIndex {
    /// Project a full [`ArtifactIndex`] down to the deduplicated map the
    /// site renders.
    #[must_use]
    pub fn from_artifact_index(index: &ArtifactIndex) -> Self {
        let mut crates: std::collections::BTreeMap<
            String,
            std::collections::BTreeMap<String, std::collections::BTreeMap<String, u64>>,
        > = std::collections::BTreeMap::new();
        for row in &index.rows {
            let label = row.features_json.features().join(", ");
            crates
                .entry(row.crate_name.as_str().to_owned())
                .or_default()
                .entry(row.version.to_string())
                .or_default()
                .insert(label, row.bundle_size);
        }
        let crate_count = crates.len() as u64;
        Self {
            header: LookupIndexHeader {
                format_version: LOOKUP_INDEX_FORMAT_VERSION,
                target: index.header.target.clone(),
                rustc_version: index.header.rustc_version.clone(),
                generated_at: index.header.generated_at.clone(),
                generation: index.header.generation,
                crate_count,
                row_count: index.header.row_count,
            },
            crates,
        }
    }
}

/// A signed output and the Cargo spelling needed to regenerate it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskOutput {
    /// Digest of the bundle this task last published for the key.
    pub bundle_digest: String,
    /// Whether the producer compiled with an explicit target.
    pub invocation: crate::public_cache::UnitInvocation,
}

/// Per publishing task, map each owed compile key to its last signed bundle.
/// A host script can be shared by tasks in several different target slices.
pub type TaskBundles =
    std::collections::BTreeMap<String, std::collections::BTreeMap<String, TaskOutput>>;

/// Signed inputs for a repair whose last library row may have disappeared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairInputs {
    /// Node at the original publishing target, side and profile.
    pub node: crate::task_graph::TaskNodeIdentity,
    /// Direct edges binding this node to its original dependency closure.
    pub dependency_task_ids: Vec<String>,
}

/// Script ownership and holes in this slice's task coverage. These never
/// expose a withdrawn bundle as a download candidate.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskOutputs {
    /// Verified local-only tasks, separate from servable rows and repair gaps.
    #[serde(flatten, with = "evidence_tables")]
    pub local_builds: std::collections::BTreeMap<String, crate::eligibility::GeneratedConflict>,
    /// The host script keys published by each task in this slice.
    pub scripts: TaskBundles,
    /// Withdrawn outputs still awaiting the same key from the same task.
    pub missing: TaskBundles,
    /// Keep the graph across a full fold, even when no older slice is readable.
    pub repairs: std::collections::BTreeMap<String, RepairInputs>,
}

// Keep pre-compilation facts in their own table. A reader that only
// understands file evidence must still be able to decode unrelated rows.
// All tables share one namespace everywhere else, including pruning.
mod evidence_tables {
    use crate::eligibility::{GeneratedConflict, Observation};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    #[derive(Serialize, Deserialize)]
    #[serde(bound(deserialize = "K: Deserialize<'de>, V: Deserialize<'de>"))]
    struct Tables<K: Ord, V> {
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        local_builds: BTreeMap<K, V>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        linked_outputs: BTreeMap<K, V>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        dependency_inputs: BTreeMap<K, V>,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Evidence {
        Files,
        Linked,
        Dependency,
    }

    impl Evidence {
        const fn of(proof: &GeneratedConflict) -> Self {
            match proof.observation {
                Observation::LinkedOutputs { .. } => Self::Linked,
                Observation::Dependency { .. } => Self::Dependency,
                _ => Self::Files,
            }
        }
    }

    pub(super) fn serialize<S: Serializer>(
        proofs: &BTreeMap<String, GeneratedConflict>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let mut tables = Tables {
            local_builds: BTreeMap::new(),
            linked_outputs: BTreeMap::new(),
            dependency_inputs: BTreeMap::new(),
        };
        for (id, proof) in proofs {
            let table = match Evidence::of(proof) {
                Evidence::Files => &mut tables.local_builds,
                Evidence::Linked => &mut tables.linked_outputs,
                Evidence::Dependency => &mut tables.dependency_inputs,
            };
            table.insert(id, proof);
        }
        tables.serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<BTreeMap<String, GeneratedConflict>, D::Error> {
        let tables = Tables::<String, GeneratedConflict>::deserialize(d)?;
        let mut proofs = BTreeMap::new();
        for (expected, table) in [
            (Evidence::Files, tables.local_builds),
            (Evidence::Linked, tables.linked_outputs),
            (Evidence::Dependency, tables.dependency_inputs),
        ] {
            for (id, proof) in table {
                if Evidence::of(&proof) != expected || proofs.insert(id, proof).is_some() {
                    return Err(serde::de::Error::custom(
                        "misplaced or duplicate local evidence",
                    ));
                }
            }
        }
        Ok(proofs)
    }
}

impl TaskOutputs {
    /// Incorporate a signed replacement, clearing only the key it supplies.
    pub fn restore(&mut self, task: &str, key: &str) {
        if let Some(keys) = self.missing.get_mut(task) {
            keys.remove(key);
            if keys.is_empty() {
                self.missing.remove(task);
                self.repairs.remove(task);
            }
        }
    }
}

/// The published artifact index: a versioned header plus the slice's rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactIndex {
    /// Signed obligations that cannot be inferred from the surviving rows.
    pub outputs: TaskOutputs,
    /// Versioned header; `row_count` must equal `rows.len()` on decode.
    pub header: ArtifactIndexHeader,
    /// Every servable row of the slice, ordered by `c_metadata`.
    pub rows: Vec<ArtifactIndexRow>,
    /// The build-script executables the slice serves, ordered by
    /// `c_metadata`. A build script is an output of its crate's node, not
    /// a node of its own, so it never joins `rows` — everything that
    /// derives nodes, edges and servable shapes from a slice reads `rows`
    /// alone, and only the exact `c_metadata` lookup of a build-script
    /// compile reads these.
    pub build_scripts: Vec<ArtifactIndexRow>,
    /// Completed proc macros compiled locally by each consumer.
    pub local_programs: Vec<crate::records::LocalProcMacro>,
}

/// The index's self-describing header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactIndexHeader {
    /// Format version — [`ARTIFACT_INDEX_FORMAT_VERSION`] in every file
    /// this crate encodes.
    pub format_version: u32,
    /// The slice's compilation target triple.
    pub target: TargetTriple,
    /// The slice's stable rustc version (e.g. `"1.91.1"`).
    pub rustc_version: WireRustcVersion,
    /// Full `rustc --version` string (including commit hash and date) of the
    /// compiler that built the slice's rows, when recorded (stow#282).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rustc_full_version: Option<String>,
    /// Whether this slice is provisional — built against a pre-release
    /// toolchain from `dev-static.rust-lang.org` and isolated under
    /// `provisional-index.*` until promoted against a matching shipped
    /// `static.rust-lang.org` release (stow#282). Consumer CLI readers refuse
    /// any provisional slice unconditionally.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub provisional: bool,
    /// RFC 3339 UTC timestamp of the export. Informational only — it
    /// makes every export's bytes unique, so publish-side change
    /// detection digests the rows, never the blob.
    pub generated_at: String,
    /// The index's generation in the publish sequence — `1` on a slice's
    /// first index, the previous index's `+ 1` after. The report path
    /// sends the previous generation as its delta base so the scheduler
    /// can optimistic-lock slice reports.
    pub generation: i64,
    /// Number of rows the body carries; [`decode`] rejects a mismatch.
    pub row_count: u64,
}

impl ArtifactIndexHeader {
    /// Whether this header targets the live or provisional tag namespace.
    #[must_use]
    pub const fn channel(&self) -> IndexChannel {
        if self.provisional {
            IndexChannel::Provisional
        } else {
            IndexChannel::Live
        }
    }
}

/// One servable artifact row of the slice — everything a client needs to
/// resolve `(crate, version, features, dependency identities)` to a
/// `bundle_digest` it can fetch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ArtifactIndexRow {
    /// Crate name as published on crates.io.
    pub crate_name: CrateName,
    /// Exact crate version.
    pub version: CrateVersion,
    /// Canonicalized features list (sorted, deduplicated).
    pub features_json: FeaturesJson,
    /// Sorted `(crate_name, c_metadata)` identities of the dependencies
    /// this artifact was built against — the transitive-closure chain.
    pub dependency_c_metadata_json: DependencyCMetadataJson,
    /// The node's direct child task ids — the sorted, deduplicated
    /// preimage [`Self::dependency_identity`] hashes (stow#919). They
    /// are the row's task-graph edges: build-dependency libs and shadow
    /// twins included, which `dependency_c_metadata_json`'s `--extern`
    /// list never names.
    pub dependency_task_ids: Vec<String>,
    /// Cargo's `-C metadata` value — the exact cache lookup key.
    pub c_metadata: CMetadata,
    /// Blake3 compile key of this artifact. A row is *canonical* — the
    /// identity semantic matching and closure walks may use — only when
    /// [`crate::public_cache::stable_c_metadata_for_compile_key`] maps it
    /// back to `c_metadata`; non-canonical rows remain servable by exact
    /// `c_metadata` lookup but must not participate in graph analysis.
    pub compile_key: String,
    /// Digest (`sha256:…`) of the `<tag>.bundle` blob the edge streams.
    /// Always non-empty: unbundled rows are not servable and never enter
    /// the index.
    pub bundle_digest: String,
    /// Byte length of that blob.
    pub bundle_size: u64,
    /// Wall-clock milliseconds the captured rustc invocation took (`0` when
    /// absent on an older index row). Used by the CLI to bound per-unit
    /// download waits against local compilation cost (stow#676).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub compile_millis: u64,
    /// Primary artifact kind (rlib / dylib / proc-macro).
    pub artifact_kind: ArtifactKind,
    /// Declared Rust crate types.
    pub crate_types: Vec<RustCrateType>,
    /// Compilation profile observed from the captured rustc invocation.
    pub profile: Profile,
    /// The named profile of the node that built the artifact.
    #[serde(
        default,
        skip_serializing_if = "crate::node_profile::NodeProfile::is_dev"
    )]
    pub node_profile: crate::node_profile::NodeProfile,
    /// Sorted, deduplicated `--emit` modes observed from the invocation.
    pub emit: Vec<String>,
    /// The unit shape the builder recorded for this artifact — which side
    /// of the host/target boundary it serves, the cargo invocation
    /// spelling that produced it, and whether it links. The index-publish
    /// report forwards it to the servable gate.
    pub unit_shape: crate::public_cache::UnitShape,
    /// Lowest glibc the artifact's ELF members can `dlopen` against — the
    /// highest `GLIBC_x.y` in their version-needed entries, measured at
    /// publish. `None` for non-ELF payloads and for artifacts with no glibc
    /// dependency. A client on a glibc below this must not serve the row;
    /// it compiles the unit locally instead. On musl and non-Linux hosts
    /// the field is not applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub min_glibc: Option<crate::glibc::GlibcVersion>,
    /// Digest of the verified output set signed by the binding-aware
    /// publisher. Missing only when reading a retired row for migration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_instance: Option<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

impl ArtifactIndexRow {
    /// Match a signed config to this exact index entry. The config identifies
    /// the produced bytes. The row also carries the Cargo invocation that
    /// determines which files those bytes must contain. Return the verified
    /// output instance for the dependency graph.
    ///
    /// # Errors
    /// Reject inconsistent compiler inputs, output bindings or file sets.
    pub fn verify_config(
        &self,
        config: &crate::bundle::ArtifactBlobConfig,
    ) -> crate::error::Result<String> {
        let instance = config.output_instance();
        if self.compile_key != config.compile_key
            || self.c_metadata != config.c_metadata
            || (&self.crate_name, &self.version) != (&config.crate_name, &config.crate_version)
            || self.features_json != config.features_json
            || self.dependency_c_metadata_json != config.dependency_c_metadata_json
            || self.dependency_identity()? != config.dependency_identity
            || self.artifact_kind != config.kind
            || self.crate_types != config.crate_types
            || self.profile != config.profile
            || self.emit != config.emit
            || self.output_instance.as_ref() != Some(&instance)
        {
            return Err(crate::stow_error!(
                "signed bundle identity differs from its index row for {}",
                self.crate_name
            ));
        }
        self.verify_outputs(config.target.as_str(), &config.outputs)?;
        Ok(instance)
    }

    /// Validate the full output set before using either downloaded files or
    /// an already installed bundle from an earlier client.
    ///
    /// # Errors
    /// Reject missing, surplus and misnamed files for this invocation.
    pub fn verify_outputs(
        &self,
        target: &str,
        outputs: &[crate::bundle::ArtifactBundleFile],
    ) -> crate::error::Result<()> {
        crate::bundle_schema::validate_library_outputs(&self.crate_types, &self.emit, outputs)
            .map_err(|error| crate::stow_error!("{error}"))?;
        crate::rustc::macro_files::MacroFiles::for_unit(
            &self.node_profile,
            self.unit_shape,
            false,
            target,
            &self.crate_types,
            outputs,
        )?;
        Ok(())
    }

    /// Tie-breaker for eligible rows after the caller has applied unit
    /// preferences and any required dependency instance. A host build
    /// can also pin its target twin. Prefer the output a target-only
    /// consumer can see, then a stable instance, so repackaging identical
    /// files cannot change which bytes a new parent binds.
    #[must_use]
    pub fn output_preference(&self) -> (bool, Option<&str>, &str) {
        (
            self.unit_shape.side == crate::public_cache::UnitSide::Target,
            self.output_instance.as_deref(),
            &self.bundle_digest,
        )
    }

    /// The Merkle dependency digest of the dependency subgraph the
    /// artifact was built under (stow#588) — the node's context key,
    /// derived from the carried child task ids so a row can never hold
    /// a digest disagreeing with its edges (stow#919).
    ///
    /// # Errors
    /// Mirrors [`crate::identity::DependencyIdentity::from_task_ids`].
    pub fn dependency_identity(&self) -> crate::error::Result<crate::identity::DependencyIdentity> {
        crate::identity::DependencyIdentity::from_task_ids(
            self.dependency_task_ids.iter().map(String::as_str),
        )
    }
}

impl ArtifactIndex {
    /// Project whole-task coverage for scheduling. Keep valid siblings
    /// available to exact artifact lookups in the original signed slice.
    ///
    /// # Errors
    /// Returns an error if a row has invalid dependency identities.
    pub fn retain_complete_tasks(&mut self) -> crate::error::Result<()> {
        if self.outputs.missing.is_empty() {
            return Ok(());
        }
        let mut rows = Vec::with_capacity(self.rows.len());
        for row in std::mem::take(&mut self.rows) {
            if !self.outputs.missing.contains_key(&self.row_task_id(&row)?) {
                rows.push(row);
            }
        }
        self.rows = rows;
        self.header.row_count = u64::try_from(self.rows.len())?;
        let mut programs = Vec::new();
        for program in std::mem::take(&mut self.local_programs) {
            if !self.outputs.missing.contains_key(&program.task_id()?) {
                programs.push(program);
            }
        }
        self.local_programs = programs;
        Ok(())
    }

    /// The task id of the node that published `row` into this slice — the
    /// id a dependent's pinned subtree carries for it.
    ///
    /// # Errors
    /// Mirrors [`ArtifactIndexRow::dependency_identity`].
    pub fn row_task_id(&self, row: &ArtifactIndexRow) -> crate::error::Result<String> {
        Ok(self.row_node(row).task_id(&row.dependency_identity()?))
    }

    /// The publishing identity before hashing the direct dependency IDs.
    #[must_use]
    pub fn row_node(&self, row: &ArtifactIndexRow) -> crate::task_graph::TaskNodeIdentity {
        crate::task_graph::TaskNodeIdentity::of_published_row(
            &row.crate_name,
            &row.version,
            &row.features_json,
            &self.header.target,
            &self.header.rustc_version,
            row.unit_shape.side,
            row.node_profile.clone(),
        )
    }
}

/// Which tag namespace an index/folded pair belongs to (stow#282).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum IndexChannel {
    /// Live slices served to consumers under `index.<target>.<rustc>` and
    /// `folded.<target>.<rustc>`.
    #[default]
    Live,
    /// Pre-release provisional slices isolated from consumers under
    /// `provisional-index.<target>.<rustc>` and
    /// `provisional-folded.<target>.<rustc>` until promoted against a matching
    /// shipped release.
    Provisional,
}

impl IndexChannel {
    /// Whether this channel is provisional.
    #[must_use]
    pub const fn is_provisional(self) -> bool {
        matches!(self, Self::Provisional)
    }

    /// The index OCI tag for `(target, rustc_version)` in this channel.
    #[must_use]
    pub fn index_tag(self, target: &str, rustc_version: &str) -> String {
        match self {
            Self::Live => index_tag(target, rustc_version),
            Self::Provisional => provisional_index_tag(target, rustc_version),
        }
    }

    /// The folded-set OCI tag for `(target, rustc_version)` in this channel.
    #[must_use]
    pub fn folded_tag(self, target: &str, rustc_version: &str) -> String {
        match self {
            Self::Live => folded_tag(target, rustc_version),
            Self::Provisional => provisional_folded_tag(target, rustc_version),
        }
    }

    /// Split an index tag belonging to this channel into `(target, rustc)`.
    #[must_use]
    pub fn index_tag_parts(self, tag: &str) -> Option<(&str, &str)> {
        match self {
            Self::Live => tag.strip_prefix("index.")?.split_once('.'),
            Self::Provisional => provisional_index_tag_parts(tag),
        }
    }

    /// Split a folded tag belonging to this channel into `(target, rustc)`.
    #[must_use]
    pub fn folded_tag_parts(self, tag: &str) -> Option<(&str, &str)> {
        match self {
            Self::Live => folded_tag_parts(tag),
            Self::Provisional => provisional_folded_tag_parts(tag),
        }
    }

    /// The tag prefix for folded artifacts in this channel.
    #[must_use]
    pub const fn folded_prefix(self) -> &'static str {
        match self {
            Self::Live => "folded.",
            Self::Provisional => "provisional-folded.",
        }
    }

    /// The tag prefix for index artifacts in this channel.
    #[must_use]
    pub const fn index_prefix(self) -> &'static str {
        match self {
            Self::Live => "index.",
            Self::Provisional => "provisional-index.",
        }
    }
}

/// The OCI tag of the index artifact for one slice:
/// `index.<target>.<rustc_short>` on `ghcr.io/water-rs/stow-cache-v2-<rustc>`.
///
/// `rustc_short` is the same short form artifact tags carry — the semver
/// rendering `RustcVersion::short` produces, which is exactly the wire
/// version string — passed through the registry's tag-component sanitizer
/// so a `+`-bearing build-metadata suffix folds the same way a crate
/// version does. The target stays verbatim: the `arch-os` short form
/// collapses `aarch64-apple-ios` and `aarch64-apple-ios-sim` onto one tag,
/// so only the full triple keeps the slices distinct.
#[must_use]
pub fn index_tag(target: &str, rustc_version: &str) -> String {
    format!(
        "index.{target}.{}",
        crate::registry::sanitize_oci_tag_component(rustc_version)
    )
}

/// The OCI tag of a provisional pre-release index slice:
/// `provisional-index.<target>.<rustc_short>` (stow#282).
///
/// Isolated from live `index.<target>.<rustc>` tags so consumer CLIs never
/// pull or serve provisional pre-release rows before release-day promotion.
#[must_use]
pub fn provisional_index_tag(target: &str, rustc_version: &str) -> String {
    format!(
        "provisional-index.{target}.{}",
        crate::registry::sanitize_oci_tag_component(rustc_version)
    )
}

/// The `(target, rustc_version)` a `provisional-index.*` tag names — the
/// inverse of [`provisional_index_tag`].
#[must_use]
pub fn provisional_index_tag_parts(tag: &str) -> Option<(&str, &str)> {
    tag.strip_prefix("provisional-index.")?.split_once('.')
}

/// The tag of the folded set companion to `index_tag`.
///
/// The folded artifact holds the sorted list of records tags already
/// folded into that slice, pushed and signed under the index workflow's
/// identity next to it. The CLI never reads it; `index export` uses it
/// to pull only new records.
#[must_use]
pub fn folded_tag(target: &str, rustc_version: &str) -> String {
    format!(
        "folded.{target}.{}",
        crate::registry::sanitize_oci_tag_component(rustc_version)
    )
}

/// The tag of the folded set companion to [`provisional_index_tag`]:
/// `provisional-folded.<target>.<rustc_short>` (stow#282).
#[must_use]
pub fn provisional_folded_tag(target: &str, rustc_version: &str) -> String {
    format!(
        "provisional-folded.{target}.{}",
        crate::registry::sanitize_oci_tag_component(rustc_version)
    )
}

/// The `(target, rustc_version)` a `provisional-folded.*` tag names — the
/// inverse of [`provisional_folded_tag`].
#[must_use]
pub fn provisional_folded_tag_parts(tag: &str) -> Option<(&str, &str)> {
    tag.strip_prefix("provisional-folded.")?.split_once('.')
}

/// The `(target, rustc_version)` a `folded.*` tag names — the inverse of
/// [`folded_tag`]. The first `.` after the prefix splits target from
/// rustc: targets carry no `.` while the sanitized rustc does.
#[must_use]
pub fn folded_tag_parts(tag: &str) -> Option<(&str, &str)> {
    tag.strip_prefix("folded.")?.split_once('.')
}

/// The publish-side content digest: `sha256` over the canonical JSON of
/// everything in the index except the wall-clock `generated_at`.
///
/// `generated_at` makes every export's blob bytes unique, so the blob
/// digest can never signal "unchanged"; this digest is what the
/// index-publish workflow compares (carried in a manifest annotation)
/// to decide whether the slice changed.
///
/// # Errors
///
/// Fails only if serde cannot serialize the fields, which cannot happen.
pub fn content_sha256(index: &ArtifactIndex) -> Result<String, serde_json::Error> {
    let canonical = serde_json::to_vec(&(
        index.header.format_version,
        &index.header.target,
        &index.header.rustc_version,
        &index.header.rustc_full_version,
        index.header.provisional,
        &index.rows,
        &index.build_scripts,
        &index.outputs,
        &index.local_programs,
    ))?;
    Ok(crate::registry::sha256_digest(&canonical))
}

/// Errors raised by [`encode`].
#[derive(Debug, thiserror::Error)]
#[cfg(not(target_arch = "wasm32"))]
pub enum IndexError {
    /// Serializing the index to JSON failed.
    #[error("serialize index to JSON: {0}")]
    Serialize(serde_json::Error),
    /// zstd compression failed.
    #[error("zstd compress index: {0}")]
    Compress(std::io::Error),
}

/// Errors raised by [`ArtifactIndex::decode`].
#[derive(Debug)]
#[cfg(not(target_arch = "wasm32"))]
pub enum IndexDecodeError {
    /// A proof is malformed or belongs to a different compiler or slice.
    Evidence(String),
    /// The payload is not a zstd frame or decompression failed.
    Decompress(std::io::Error),
    /// The decompressed payload is not index JSON.
    Deserialize(serde_json::Error),
    /// The header names a format other than
    /// [`ARTIFACT_INDEX_FORMAT_VERSION`] — the index body is not parsed.
    Format {
        /// The version the decoded header declared.
        found: u32,
        /// The version this reader understands.
        expected: u32,
    },
    /// The header's `row_count` does not match the decoded body.
    RowCountMismatch {
        /// `row_count` as written in the header.
        declared: u64,
        /// The body's actual row count.
        actual: u64,
    },
}

#[cfg(not(target_arch = "wasm32"))]
impl std::fmt::Display for IndexDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Evidence(error) => write!(f, "invalid build evidence: {error}"),
            Self::Decompress(error) => write!(f, "zstd decompress index: {error}"),
            Self::Deserialize(error) => write!(f, "parse index JSON: {error}"),
            Self::Format { found, expected } => {
                if found > expected {
                    write!(
                        f,
                        "index format {found} is newer than this stow reads ({expected}): \
                         upgrade stow"
                    )
                } else {
                    write!(
                        f,
                        "index format {found} is older than this stow reads ({expected}): \
                         the published index has not been regenerated for this release"
                    )
                }
            }
            Self::RowCountMismatch { declared, actual } => {
                write!(
                    f,
                    "index header declares {declared} rows but the body carries {actual}"
                )
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl std::error::Error for IndexDecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decompress(error) => Some(error),
            Self::Deserialize(error) => Some(error),
            Self::Evidence(_) | Self::Format { .. } | Self::RowCountMismatch { .. } => None,
        }
    }
}

/// Serialize `index` as JSON and compress it with `compress` — the bytes
/// the OCI layer carries.
///
/// The compressor is the caller's because the level lives in `stow-shim`,
/// which depends on this crate: producers pass
/// `stow_shim::compress`, through `stow_shim::encode_index`.
///
/// Not compiled for `wasm32`: the edge never encodes indexes — producers
/// (admin, CI) and the CLI consumer are all native.
///
/// # Errors
///
/// [`IndexError::Serialize`] or [`IndexError::Compress`].
#[cfg(not(target_arch = "wasm32"))]
pub fn encode(
    index: &ArtifactIndex,
    compress: impl FnOnce(&[u8]) -> std::io::Result<Vec<u8>>,
) -> Result<Vec<u8>, IndexError> {
    let json = serde_json::to_vec(index).map_err(IndexError::Serialize)?;
    compress(&json).map_err(IndexError::Compress)
}

/// Split folded rows into the node rows and the build-script rows.
///
/// Several nodes (other dependency contexts, other node profiles) publish
/// one build script under the same `c_metadata`; the key is host-only, so
/// one row per `c_metadata` is kept — the last in the input order —
/// sorted by `c_metadata`.
#[must_use]
pub fn partition_build_scripts(
    rows: Vec<ArtifactIndexRow>,
) -> (Vec<ArtifactIndexRow>, Vec<ArtifactIndexRow>) {
    let (scripts, rows): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .partition(|row| row.artifact_kind == ArtifactKind::BuildScript);
    let scripts = scripts
        .into_iter()
        .map(|row| (row.c_metadata.clone(), row))
        .collect::<std::collections::BTreeMap<_, _>>()
        .into_values()
        .collect();
    (rows, scripts)
}

/// Streams up to `limit` bytes from `inner`, recording the first
/// underlying I/O or bound-overflow error in `io_error` so a failure
/// inside `serde_json::from_reader` still surfaces as
/// [`IndexDecodeError::Decompress`] rather than a truncated JSON EOF.
#[cfg(not(target_arch = "wasm32"))]
struct BoundedIndexReader<'a, R> {
    inner: R,
    remaining: u64,
    limit: u64,
    io_error: &'a mut Option<std::io::Error>,
}

#[cfg(not(target_arch = "wasm32"))]
impl<R: std::io::Read> BoundedIndexReader<'_, R> {
    fn stash_error(&mut self, err: std::io::Error) -> std::io::Error {
        let copy = std::io::Error::new(err.kind(), err.to_string());
        *self.io_error = Some(err);
        copy
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<R: std::io::Read> std::io::Read for BoundedIndexReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe) {
                Ok(0) => Ok(0),
                Ok(_) => Err(self.stash_error(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "index inflates past the {}-byte decompression bound",
                        self.limit
                    ),
                ))),
                Err(err) => Err(self.stash_error(err)),
            };
        }
        let cap = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        match self.inner.read(&mut buf[..cap]) {
            Ok(n) => {
                self.remaining -= n as u64;
                Ok(n)
            }
            Err(err) => Err(self.stash_error(err)),
        }
    }
}

/// Probe `header.format_version` alone when deserializing the full
/// [`ArtifactIndex`] failed, so an older or newer schema reports its
/// version instead of whichever field differed.
#[cfg(not(target_arch = "wasm32"))]
fn probe_foreign_format_version(json: &[u8]) -> Option<u32> {
    #[derive(serde::Deserialize)]
    struct VersionProbe {
        header: HeaderVersion,
    }
    #[derive(serde::Deserialize)]
    struct HeaderVersion {
        format_version: u32,
    }

    let probe: VersionProbe = serde_json::from_slice(json).ok()?;
    (probe.header.format_version != ARTIFACT_INDEX_FORMAT_VERSION)
        .then_some(probe.header.format_version)
}

#[cfg(not(target_arch = "wasm32"))]
impl ArtifactIndex {
    /// Decompress and parse index bytes, then check the header: a
    /// `format_version` other than [`ARTIFACT_INDEX_FORMAT_VERSION`] or a
    /// `row_count` that does not match the body is rejected. Every reader
    /// of a published or cached slice goes through this.
    ///
    /// # Errors
    ///
    /// [`IndexDecodeError::Decompress`], [`IndexDecodeError::Deserialize`],
    /// [`IndexDecodeError::Format`], [`IndexDecodeError::Evidence`], or
    /// [`IndexDecodeError::RowCountMismatch`].
    pub fn decode(bytes: &[u8]) -> Result<Self, IndexDecodeError> {
        /// Decompressed JSON the decoder will read before giving up — a
        /// bound on how much a hostile or corrupt blob can inflate into
        /// memory. Production slices measure ~2,080 B per row (`128,539`
        /// rows at `254.9 MiB` in `x86_64-unknown-linux-gnu`), so `4 GiB`
        /// covers ~2 million rows per `(target, rustc)` slice while
        /// stopping a decompression bomb before host memory is exhausted.
        const MAX_INDEX_JSON_LEN: u64 = 4 * 1024 * 1024 * 1024;

        Self::decode_bounded(bytes, MAX_INDEX_JSON_LEN)
    }

    // A proof and positive coverage must never coexist, even if a caller
    // consults the exact-key table without constructing the full graph.
    // Scripts are separate host inputs, not library coverage.
    fn reject_contradictory_coverage(&self) -> Result<(), IndexDecodeError> {
        let proofs = &self.outputs.local_builds;
        if proofs.is_empty() && self.local_programs.is_empty() {
            return Ok(());
        }
        let mut names = proofs
            .values()
            .map(|proof| &proof.node.crate_name)
            .collect::<std::collections::BTreeSet<_>>();
        let invalid = |e: crate::error::Error| IndexDecodeError::Evidence(e.to_string());
        let mut programs = std::collections::BTreeSet::new();
        for program in &self.local_programs {
            let id = program.verified_task_id().map_err(invalid)?;
            if program.node.target != self.header.target
                || program.node.rustc_version != self.header.rustc_version
                || proofs.contains_key(&id)
            {
                return Err(IndexDecodeError::Evidence(id));
            }
            names.insert(&program.node.crate_name);
            programs.insert(id);
        }
        // A program can itself use a local macro declared later in the slice.
        let check = |id: &str| {
            if proofs.contains_key(id) || programs.contains(id) {
                return Err(IndexDecodeError::Evidence(id.to_owned()));
            }
            Ok(())
        };
        for program in &self.local_programs {
            for dep in &program.dependency_task_ids {
                check(dep)?;
            }
        }
        for row in &self.rows {
            for dep in &row.dependency_task_ids {
                check(dep)?;
            }
            if names.contains(&row.crate_name) {
                check(&self.row_task_id(row).map_err(invalid)?)?;
            }
        }
        Ok(())
    }

    fn decode_bounded(bytes: &[u8], max_json_len: u64) -> Result<Self, IndexDecodeError> {
        use std::io::Read as _;

        let decoder = zstd::stream::read::Decoder::new(std::io::Cursor::new(bytes))
            .map_err(IndexDecodeError::Decompress)?;
        let mut io_error = None;
        let mut reader = BoundedIndexReader {
            inner: decoder,
            remaining: max_json_len,
            limit: max_json_len,
            io_error: &mut io_error,
        };
        let mut json = Vec::new();
        if let Err(err) = reader.read_to_end(&mut json) {
            return Err(IndexDecodeError::Decompress(io_error.unwrap_or(err)));
        }
        let index: Self = match serde_json::from_slice(&json) {
            Ok(index) => index,
            Err(deserialize_error) => {
                if let Some(found) = probe_foreign_format_version(&json) {
                    return Err(IndexDecodeError::Format {
                        found,
                        expected: ARTIFACT_INDEX_FORMAT_VERSION,
                    });
                }
                return Err(IndexDecodeError::Deserialize(deserialize_error));
            }
        };
        if index.header.format_version != ARTIFACT_INDEX_FORMAT_VERSION {
            return Err(IndexDecodeError::Format {
                found: index.header.format_version,
                expected: ARTIFACT_INDEX_FORMAT_VERSION,
            });
        }
        for (task, proof) in &index.outputs.local_builds {
            proof
                .validate(task)
                .map_err(|e| IndexDecodeError::Evidence(e.to_string()))?;
            if proof.node.target != index.header.target
                || proof.node.rustc_version != index.header.rustc_version
                || index.header.rustc_full_version.as_ref() != Some(&proof.rustc_full_version)
            {
                return Err(IndexDecodeError::Evidence(task.clone()));
            }
        }
        index.reject_contradictory_coverage()?;
        let actual = index.rows.len() as u64;
        if index.header.row_count != actual {
            return Err(IndexDecodeError::RowCountMismatch {
                declared: index.header.row_count,
                actual,
            });
        }
        Ok(index)
    }
}

#[cfg(test)]
mod tests {
    use semver::Version;

    /// An index of an older format is rejected by its version, even when
    /// it lacks a field the current format requires.
    #[test]
    fn an_older_format_is_rejected_by_its_version() {
        let json = serde_json::json!({
            "header": {
                "format_version": 4,
                "target": "x86_64-unknown-linux-gnu",
                "rustc_version": "1.98.1",
                "generated_at": "2026-09-28T00:00:00Z",
                "row_count": 0,
            },
            "rows": [],
        });
        let bytes =
            zstd::encode_all(serde_json::to_vec(&json).expect("json").as_slice(), 3).expect("zstd");
        assert!(matches!(
            ArtifactIndex::decode(&bytes),
            Err(IndexDecodeError::Format {
                found: 4,
                expected: ARTIFACT_INDEX_FORMAT_VERSION
            })
        ));
    }

    use super::*;
    use crate::api::CI_TARGET_TRIPLES;
    use crate::platform::{PanicStrategy, StripLevel};
    use crate::registry::{cache_repository, oci_reference_tag};

    /// The compressor is the caller's; the round trip needs any zstd one.
    fn encode_for_test(index: &ArtifactIndex) -> Result<Vec<u8>, IndexError> {
        encode(index, |json| zstd::bulk::compress(json, 3))
    }

    fn index(rows: Vec<ArtifactIndexRow>) -> ArtifactIndex {
        ArtifactIndex {
            outputs: crate::index::TaskOutputs::default(),
            header: ArtifactIndexHeader {
                format_version: ARTIFACT_INDEX_FORMAT_VERSION,
                target: TargetTriple::parse("x86_64-unknown-linux-gnu").expect("target"),
                rustc_version: WireRustcVersion::parse("1.91.1").expect("rustc"),
                rustc_full_version: None,
                provisional: false,
                generated_at: "2026-09-20T12:00:00Z".to_owned(),
                generation: 1,
                row_count: rows.len() as u64,
            },
            rows,
            build_scripts: Vec::new(),
            local_programs: Vec::new(),
        }
    }

    fn row(c_metadata: &str) -> ArtifactIndexRow {
        ArtifactIndexRow {
            output_instance: None,
            crate_name: CrateName::parse("serde").expect("crate name"),
            version: CrateVersion::new(Version::new(1, 0, 219)),
            features_json: FeaturesJson::canonicalize(vec!["default".to_owned()])
                .expect("features"),
            dependency_c_metadata_json: DependencyCMetadataJson::default(),
            dependency_task_ids: Vec::new(),
            c_metadata: CMetadata::parse(c_metadata).expect("c_metadata"),
            compile_key: format!("{c_metadata}{c_metadata}"),
            bundle_digest: format!("sha256:{c_metadata:0>64}"),
            bundle_size: 1234,
            compile_millis: 0,
            artifact_kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Rlib],
            profile: Profile {
                opt_level: "3".to_owned(),
                debuginfo: 0,
                debug_assertions: false,
                overflow_checks: false,
                panic: PanicStrategy::Unwind,
                strip: StripLevel::None,
            },
            emit: vec!["link".to_owned(), "metadata".to_owned()],
            min_glibc: None,
            unit_shape: crate::public_cache::UnitShape {
                side: crate::public_cache::UnitSide::Target,
                invocation: crate::public_cache::UnitInvocation::Native,
                kind: crate::public_cache::UnitKind::Linked,
            },
            node_profile: crate::node_profile::NodeProfile::Dev,
        }
    }

    #[test]
    fn signed_macro_bindings_require_the_outputs_of_each_invocation() {
        use crate::bundle::{ArtifactBlobConfig, ArtifactBundleFile, STOW_PROC_MACRO_MEDIA_TYPE};
        use crate::node_profile::NodeProfile;
        use crate::public_cache::{UnitInvocation, UnitSide};
        use crate::rustc::ProcMacroDebug;
        for (target, image) in [
            ("aarch64-apple-darwin", "libderive-0123456789abcdef.dylib"),
            ("x86_64-pc-windows-msvc", "derive-0123456789abcdef.dll"),
        ] {
            let mut candidate = row("0123456789abcdef");
            candidate.crate_name = CrateName::parse("derive").unwrap();
            candidate.artifact_kind = ArtifactKind::ProcMacro;
            candidate.unit_shape.side = UnitSide::Host;
            candidate.crate_types = vec![RustCrateType::ProcMacro];
            candidate.emit = vec!["dep-info".into(), "link".into()];
            let mut settings = NodeProfile::Dev
                .library_settings(true, UnitInvocation::Native)
                .into_owned();
            // Both omitted debug and explicit limited debug store level one.
            settings.profile.debuginfo = 1;
            candidate.profile = settings.profile.clone();
            let mut config = ArtifactBlobConfig {
                compile_key: candidate.compile_key.clone(),
                crate_name: candidate.crate_name.clone(),
                crate_version: candidate.version.clone(),
                c_metadata: candidate.c_metadata.clone(),
                extra_filename: format!("-{}", candidate.c_metadata),
                target: TargetTriple::parse(target).unwrap(),
                rustc_version: WireRustcVersion::parse("1.100.1").unwrap(),
                features_json: candidate.features_json.clone(),
                dependency_c_metadata_json: candidate.dependency_c_metadata_json.clone(),
                dependency_identity: candidate.dependency_identity().unwrap(),
                dependency_compile_keys_json: "[]".into(),
                profile: candidate.profile.clone(),
                emit: candidate.emit.clone(),
                artifact_size: 1,
                compile_millis: 0,
                kind: ArtifactKind::ProcMacro,
                crate_types: candidate.crate_types.clone(),
                outputs: vec![ArtifactBundleFile {
                    file_name: image.into(),
                    media_type: STOW_PROC_MACRO_MEDIA_TYPE.into(),
                    sha256: "a".repeat(64),
                }],
                native: None,
                env_deps: Vec::new(),
                native_archive: None,
            };
            candidate.output_instance = Some(config.output_instance());
            candidate.verify_config(&config).unwrap();
            let native = candidate.clone();
            candidate.node_profile =
                NodeProfile::from_units(false, true, UnitInvocation::Native, settings, None)
                    .unwrap();
            assert!(
                candidate
                    .verify_config(&config)
                    .unwrap_err()
                    .to_string()
                    .contains("missing debug file")
            );
            let format = ProcMacroDebug::for_host(target).unwrap();
            config.outputs.push(ArtifactBundleFile {
                file_name: crate::rustc::macro_files::companion_name(format, image).unwrap(),
                media_type: format.media_type().into(),
                sha256: "b".repeat(64),
            });
            assert!(candidate.verify_config(&config).is_err());
            candidate.output_instance = Some(config.output_instance());
            candidate.verify_config(&config).unwrap();
            let mut unexpected = native;
            unexpected
                .output_instance
                .clone_from(&candidate.output_instance);
            assert!(unexpected.verify_config(&config).is_err());

            candidate.unit_shape.invocation = UnitInvocation::Target;
            candidate.node_profile = NodeProfile::Dev;
            candidate.profile.debuginfo = 2;
            assert!(candidate.verify_config(&config).is_err());
            config.profile.debuginfo = 2;
            candidate.verify_config(&config).unwrap();
            config.outputs.pop();
            candidate.output_instance = Some(config.output_instance());
            assert!(
                candidate
                    .verify_config(&config)
                    .unwrap_err()
                    .to_string()
                    .contains("missing debug file")
            );
            candidate
                .dependency_task_ids
                .push("another-input".to_owned());
            assert!(
                candidate
                    .verify_config(&config)
                    .unwrap_err()
                    .to_string()
                    .contains("identity differs")
            );
        }
    }

    #[test]
    fn build_scripts_round_trip_beside_the_rows_and_move_the_digest() {
        let mut script = row("cccc");
        script.artifact_kind = ArtifactKind::BuildScript;
        script.crate_types = vec![RustCrateType::Bin];
        let mut with = index(vec![row("aaaa")]);
        with.build_scripts = vec![script];
        let bytes = encode_for_test(&with).expect("encode");
        assert_eq!(ArtifactIndex::decode(&bytes).expect("decode"), with);
        let without = index(vec![row("aaaa")]);
        assert_ne!(
            content_sha256(&with).expect("digest"),
            content_sha256(&without).expect("digest")
        );
    }

    /// Several nodes publish one host-keyed script; one row per
    /// `c_metadata` survives and none stays among the node rows.
    #[test]
    fn partitioning_keeps_one_build_script_row_per_key() {
        let mut first = row("cccc");
        first.artifact_kind = ArtifactKind::BuildScript;
        first.bundle_size = 1;
        let mut second = first.clone();
        second.bundle_size = 2;
        let (rows, scripts) = partition_build_scripts(vec![row("aaaa"), first, second]);
        assert_eq!(rows.len(), 1);
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].bundle_size, 2);
    }

    #[test]
    fn local_program_excludes_its_download_and_consumers_but_not_sibling_tasks() {
        let mut old = row("aaaaaaaaaaaaaaaa");
        old.artifact_kind = ArtifactKind::ProcMacro;
        old.crate_types = vec![RustCrateType::ProcMacro];
        old.unit_shape.side = crate::public_cache::UnitSide::Host;
        old.compile_key = "a".repeat(64);
        let mut slice = index(vec![old.clone()]);
        let program = crate::records::LocalProcMacro {
            node: slice.row_node(&old),
            dependency_task_ids: old.dependency_task_ids,
            dependency_c_metadata_json: old.dependency_c_metadata_json,
            compile_key: old.compile_key,
            c_metadata: old.c_metadata,
            unit_shape: old.unit_shape,
        };
        let id = program.verified_task_id().unwrap();
        slice.local_programs.push(program);
        let decode =
            |slice: &ArtifactIndex| ArtifactIndex::decode(&encode_for_test(slice).unwrap());
        assert!(matches!(decode(&slice),Err(IndexDecodeError::Evidence(task)) if task==id));
        slice.rows[0].features_json = FeaturesJson::default();
        slice.rows[0].compile_key = "b".repeat(64);
        slice.rows[0].c_metadata = CMetadata::parse("b".repeat(16)).unwrap();
        let mut other_invocation = slice.local_programs[0].clone();
        other_invocation.unit_shape.invocation = crate::public_cache::UnitInvocation::Target;
        slice.local_programs.push(other_invocation);
        let mut script = row("cccc");
        script.artifact_kind = ArtifactKind::BuildScript;
        script.crate_types = vec![RustCrateType::Bin];
        slice.build_scripts.push(script);
        assert_eq!(decode(&slice).unwrap(), slice);

        slice.rows[0] = row("dddd");
        slice.rows[0].crate_name = CrateName::parse("consumer").unwrap();
        slice.rows[0].dependency_task_ids.push(id.clone());
        assert!(matches!(decode(&slice),Err(IndexDecodeError::Evidence(task)) if task==id));

        slice.rows.clear();
        slice.header.row_count = 0;
        let mut consumer = slice.local_programs[0].clone();
        consumer.node.crate_name = CrateName::parse("nested-macro").unwrap();
        consumer.compile_key = "d".repeat(64);
        consumer.c_metadata = CMetadata::parse("d".repeat(16)).unwrap();
        consumer.dependency_task_ids.push(id.clone());
        slice.local_programs.push(consumer);
        for _ in 0..2 {
            assert!(matches!(decode(&slice),Err(IndexDecodeError::Evidence(task)) if task==id));
            slice.local_programs.reverse();
        }
    }

    fn first_task(slice: &ArtifactIndex) -> crate::api::BuildTaskPayload {
        let owner = &slice.rows[0];
        let id = slice.row_task_id(owner).unwrap();
        crate::api::BuildTaskPayload {
            task_id: id,
            attempt: 1,
            crate_name: owner.crate_name.clone(),
            version: owner.version.clone(),
            features_json: owner.features_json.clone(),
            target: slice.header.target.clone(),
            rustc_version: slice.header.rustc_version.clone(),
            preserve_lockfile: false,
            host_side: false,
            profile: owner.node_profile.clone(),
            explicit_spelling: crate::public_cache::ExplicitSpelling::default(),
            dependency_subgraph: crate::api::TaskSubgraph::default(),
        }
    }

    #[test]
    fn linked_outputs_are_distinct_from_file_evidence_and_share_its_coverage_checks() {
        use crate::artifact::RustCrateType::{Cdylib, Rlib};
        use crate::eligibility::{GeneratedConflict, Observation};
        use crate::public_cache::UnitInvocation;

        let mut slice = index(vec![row("aaaa")]);
        let full = "rustc 1.91.1 (04b871bb4 2026-01-01)";
        slice.header.rustc_full_version = Some(full.into());
        slice.header.target = TargetTriple::parse("x86_64-pc-windows-msvc").unwrap();
        let task = first_task(&slice);
        let bind = |kinds, path| {
            GeneratedConflict::from_observation(
                &task,
                full,
                UnitInvocation::Native,
                std::collections::BTreeSet::new(),
                path,
                Observation::LinkedOutputs { crate_types: kinds },
            )
        };
        for kinds in [vec![], vec![Rlib], vec![Rlib, Cdylib], vec![Cdylib, Cdylib]] {
            assert!(bind(kinds, None).is_err());
        }
        assert!(bind(vec![Cdylib, Rlib], Some("c".repeat(64))).is_err());
        let proof = bind(vec![Cdylib, Rlib], None).unwrap();
        slice
            .outputs
            .local_builds
            .insert(task.task_id.clone(), proof);
        let decode =
            |slice: &ArtifactIndex| ArtifactIndex::decode(&encode_for_test(slice).unwrap());
        assert!(matches!(decode(&slice),Err(IndexDecodeError::Evidence(id)) if id==task.task_id));
        slice.rows[0].features_json = FeaturesJson::default();
        let empty = index(vec![]).outputs;
        let mut wire = serde_json::to_value(&slice.outputs).unwrap();
        assert!(wire.get("local_builds").is_none());
        assert_eq!(
            wire["linked_outputs"][&task.task_id]["node"]["crate_name"],
            task.crate_name.as_str()
        );
        assert_ne!(
            content_sha256(&slice).unwrap(),
            content_sha256(&ArtifactIndex {
                outputs: empty,
                ..slice.clone()
            })
            .unwrap()
        );
        assert_eq!(decode(&slice).unwrap(), slice);
        wire["local_builds"] = wire["linked_outputs"].clone();
        assert!(serde_json::from_value::<super::TaskOutputs>(wire).is_err());
        slice.rows[0].dependency_task_ids.push(task.task_id);
        assert!(matches!(decode(&slice), Err(IndexDecodeError::Evidence(_))));
    }

    #[test]
    fn decode_rejects_a_local_task_and_direct_consumers_but_keeps_scripts_and_siblings() {
        let mut slice = index(vec![row("aaaa")]);
        let full = "rustc 1.91.1 (04b871bb4 2026-01-01)";
        slice.header.rustc_full_version = Some(full.into());
        let task = first_task(&slice);
        let id = task.task_id.clone();
        let proof = crate::eligibility::GeneratedConflict::observed(
            &task,
            full,
            crate::public_cache::UnitInvocation::Native,
            std::collections::BTreeSet::new(),
            "a".repeat(64),
            ["b".repeat(64), "c".repeat(64)],
            ["1".repeat(64), "2".repeat(64)],
        )
        .unwrap();
        slice.outputs.local_builds.insert(id.clone(), proof);
        let decode =
            |slice: &ArtifactIndex| ArtifactIndex::decode(&encode_for_test(slice).unwrap());
        assert!(matches!(decode(&slice),Err(IndexDecodeError::Evidence(task)) if task==id));
        let mut script = row("bbbb");
        script.artifact_kind = ArtifactKind::BuildScript;
        script.crate_types = vec![RustCrateType::Bin];
        slice.build_scripts.push(script);
        slice.rows[0].features_json = FeaturesJson::default();
        assert_eq!(decode(&slice).unwrap(), slice);
        slice.rows[0].crate_name = CrateName::parse("consumer").unwrap();
        slice.rows[0].dependency_task_ids.push(id.clone());
        assert!(matches!(decode(&slice),Err(IndexDecodeError::Evidence(task)) if task==id));
    }

    #[test]
    fn encode_decode_round_trips() {
        let index = index(vec![row("aaaa"), row("bbbb")]);
        let bytes = encode_for_test(&index).expect("encode");
        assert_eq!(ArtifactIndex::decode(&bytes).expect("decode"), index);
    }

    #[test]
    fn decode_rejects_a_foreign_format_version() {
        let mut index = index(Vec::new());
        index.header.format_version = 99;
        let bytes = encode_for_test(&index).expect("encode");
        let error = ArtifactIndex::decode(&bytes).expect_err("foreign format_version must fail");
        assert!(matches!(
            error,
            IndexDecodeError::Format {
                found: 99,
                expected: ARTIFACT_INDEX_FORMAT_VERSION
            }
        ));
        assert!(
            error.to_string().contains("upgrade stow"),
            "a newer format tells the reader to upgrade: {error}"
        );
    }

    /// The error strings carry the actionable direction — a stale
    /// published index is regenerated, a stale reader upgrades.
    #[test]
    fn the_format_error_names_the_recovery() {
        let current = ARTIFACT_INDEX_FORMAT_VERSION;
        let mut index = index(Vec::new());
        index.header.format_version = current - 1;
        let bytes = encode_for_test(&index).expect("encode");
        let error = ArtifactIndex::decode(&bytes).expect_err("an older format fails");
        assert_eq!(
            error.to_string(),
            format!(
                "index format {} is older than this stow reads ({current}): \
                 the published index has not been regenerated for this release",
                current - 1
            )
        );
        index.header.format_version = current + 1;
        let bytes = encode_for_test(&index).expect("encode");
        let error = ArtifactIndex::decode(&bytes).expect_err("a newer format fails");
        assert_eq!(
            error.to_string(),
            format!(
                "index format {} is newer than this stow reads ({current}): upgrade stow",
                current + 1
            )
        );
    }

    #[test]
    fn decode_rejects_a_row_count_that_disagrees_with_the_body() {
        let mut index = index(vec![row("aaaa")]);
        index.header.row_count = 7;
        let bytes = encode_for_test(&index).expect("encode");
        let error = ArtifactIndex::decode(&bytes).expect_err("a lying row_count must fail");
        assert!(matches!(
            error,
            IndexDecodeError::RowCountMismatch {
                declared: 7,
                actual: 1
            }
        ));
    }

    #[test]
    fn decode_surfaces_decompression_bound_overflow_instead_of_json_eof() {
        let index = index(vec![row("aaaa"), row("bbbb")]);
        let uncompressed_len = serde_json::to_vec(&index).expect("json").len() as u64;
        let bytes = encode_for_test(&index).expect("encode");

        assert_eq!(
            ArtifactIndex::decode_bounded(&bytes, uncompressed_len).expect("exact bound fits"),
            index
        );

        let error = ArtifactIndex::decode_bounded(&bytes, uncompressed_len - 1)
            .expect_err("one byte over the bound must fail");
        assert!(
            matches!(error, IndexDecodeError::Decompress(_)),
            "expected Decompress error rather than truncated JSON EOF, got {error:?}"
        );
        assert!(
            error.to_string().contains("decompression bound"),
            "unexpected message: {error}"
        );
    }

    #[test]
    fn every_ci_target_produces_a_legal_index_tag() {
        for target in CI_TARGET_TRIPLES {
            let tag = index_tag(target, "1.91.1");
            let reference = cache_repository(&WireRustcVersion::parse("1.91.1").expect("rustc"))
                .reference(&tag);
            assert_eq!(
                oci_reference_tag(&reference),
                Some(tag.as_str()),
                "illegal tag for {target}: {tag}"
            );
        }
    }

    #[test]
    fn index_tag_format() {
        assert_eq!(
            index_tag("x86_64-unknown-linux-gnu", "1.91.1"),
            "index.x86_64-unknown-linux-gnu.1.91.1"
        );
        // Build metadata folds the same way artifact tags fold it.
        assert_eq!(
            index_tag("wasm32-unknown-unknown", "1.92.0+dist"),
            "index.wasm32-unknown-unknown.1.92.0_dist"
        );
    }

    #[test]
    fn lookup_index_deduplicates_rows_by_crate_version_and_features() {
        let mut first = row("aaaa");
        first.features_json =
            FeaturesJson::from_sorted(vec!["default".to_owned(), "std".to_owned()])
                .expect("features");
        first.bundle_size = 100;
        let mut duplicate = row("bbbb");
        duplicate.features_json =
            FeaturesJson::from_sorted(vec!["default".to_owned(), "std".to_owned()])
                .expect("features");
        duplicate.bundle_size = 200;
        let mut no_features = row("cccc");
        no_features.features_json = FeaturesJson::from_sorted(Vec::new()).expect("empty features");
        no_features.bundle_size = 50;

        let idx = index(vec![first, duplicate, no_features]);
        let lookup = LookupIndex::from_artifact_index(&idx);

        assert_eq!(lookup.header.format_version, LOOKUP_INDEX_FORMAT_VERSION);
        assert_eq!(lookup.header.crate_count, 1);
        assert_eq!(lookup.header.row_count, 3);
        let versions = lookup.crates.get("serde").expect("serde present");
        let features = versions.get("1.0.219").expect("version present");
        assert_eq!(features.len(), 2);
        assert_eq!(features.get("default, std"), Some(&200));
        assert_eq!(features.get(""), Some(&50));
        assert_eq!(
            lookup_object_key("x86_64-unknown-linux-gnu"),
            "v1/lookup/x86_64-unknown-linux-gnu.json"
        );
    }

    #[test]
    fn provisional_tags_are_legal_and_disjoint_from_live_tags() {
        for target in CI_TARGET_TRIPLES {
            let p_idx = provisional_index_tag(target, "1.99.0");
            let p_fld = provisional_folded_tag(target, "1.99.0");
            let l_idx = index_tag(target, "1.99.0");
            let l_fld = folded_tag(target, "1.99.0");
            assert_ne!(p_idx, l_idx);
            assert_ne!(p_fld, l_fld);
            assert_eq!(
                provisional_index_tag_parts(&p_idx),
                Some((*target, "1.99.0"))
            );
            assert_eq!(
                provisional_folded_tag_parts(&p_fld),
                Some((*target, "1.99.0"))
            );
            assert_eq!(folded_tag_parts(&p_fld), None);
            assert_eq!(provisional_folded_tag_parts(&l_fld), None);
            let repo = cache_repository(&WireRustcVersion::parse("1.99.0").expect("rustc"));
            assert_eq!(
                oci_reference_tag(&repo.reference(&p_idx)),
                Some(p_idx.as_str())
            );
            assert_eq!(
                oci_reference_tag(&repo.reference(&p_fld)),
                Some(p_fld.as_str())
            );
        }
    }

    #[test]
    fn provisional_and_rustc_full_version_round_trip_and_move_content_digest() {
        let mut provisional = index(vec![row("aaaa")]);
        provisional.header.provisional = true;
        provisional.header.rustc_full_version =
            Some("rustc 1.91.1 (a1b2c3d4e 2026-08-17)".to_owned());

        let encoded = encode_for_test(&provisional).expect("encode");
        let decoded = ArtifactIndex::decode(&encoded).expect("decode");
        assert_eq!(decoded, provisional);
        assert_eq!(decoded.header.channel(), IndexChannel::Provisional);

        let mut promoted = provisional.clone();
        promoted.header.provisional = false;
        assert_eq!(promoted.header.channel(), IndexChannel::Live);

        assert_ne!(
            content_sha256(&provisional).expect("digest"),
            content_sha256(&promoted).expect("digest"),
            "promoting a provisional slice must move content_sha256"
        );
        let mut respun = provisional.clone();
        respun.header.rustc_full_version = Some("rustc 1.91.1 (bbbbbbbbb 2026-08-19)".to_owned());
        assert_ne!(
            content_sha256(&provisional).expect("digest"),
            content_sha256(&respun).expect("digest"),
            "a different rustc_full_version must move content_sha256"
        );
    }
}
