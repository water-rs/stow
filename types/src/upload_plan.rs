//! Upload planning: the `PlannedArtifact` list CI produces after a build, and
//! the compile-key hash that binds a cached artifact to one exact rustc
//! invocation identity.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use blake3::Hasher;
use serde::{Deserialize, Serialize};

use crate::api::ArtifactRecord;
use crate::artifact::{ArtifactKind, NativeArtifacts, RustCrateType};
use crate::bundle::ArtifactBundleFile;
use crate::identity::{
    CMetadata, CrateName, CrateVersion, DependencyCMetadataJson, DependencyIdentity, FeaturesJson,
    TargetTriple, WireRustcVersion,
};
use crate::platform::Profile;
use crate::rustc::ParsedRustcArgs;

/// One artifact CI plans to upload after a build.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedArtifact {
    /// Stable hash of the rustc invocation identity.
    pub compile_key: String,
    /// Crate name.
    pub crate_name: CrateName,
    /// Crate version.
    pub crate_version: CrateVersion,
    /// Cargo `-C metadata` value.
    pub c_metadata: CMetadata,
    /// Cargo `-C extra-filename` suffix.
    pub extra_filename: String,
    /// Canonical features list.
    pub features_json: FeaturesJson,
    /// Sorted dependency identities driving the cache key.
    pub dependency_c_metadata_json: DependencyCMetadataJson,
    /// The task node's direct child task ids — the sorted, deduplicated
    /// preimage [`Self::dependency_identity`] hashes (stow#919).
    pub dependency_task_ids: Vec<String>,
    /// JSON-encoded compile keys of dependencies.
    pub dependency_compile_keys_json: String,
    /// Compilation target triple.
    pub target: TargetTriple,
    /// Stable rustc version.
    pub rustc_version: WireRustcVersion,
    /// Cargo profile.
    pub profile: Profile,
    /// The named profile of the task that builds the artifact.
    pub node_profile: crate::node_profile::NodeProfile,
    /// Sorted, deduplicated emit modes.
    pub emit: Vec<String>,
    /// OCI reference where this artifact will be pushed.
    pub oci_reference: String,
    /// Artifact kind (rlib / dylib / proc-macro).
    pub kind: ArtifactKind,
    /// Declared crate types.
    pub crate_types: Vec<RustCrateType>,
    /// Size in bytes.
    pub artifact_size: u64,
    /// Wall-clock milliseconds the captured rustc invocation took.
    pub compile_millis: u64,
    /// Files that will be packaged into the bundle.
    pub outputs: Vec<PlannedArtifactOutput>,
    /// The unit shape the builder recorded for this artifact — which side
    /// of the host/target boundary it serves, the cargo invocation
    /// spelling that produced it, and whether it links.
    pub unit_shape: crate::public_cache::UnitShape,
    /// Both Cargo invocations produced this same verified compiler artifact.
    pub shared_invocations: bool,
    /// Optional build-script directives recorded for semantic superset checks.
    pub native: Option<NativeArtifacts>,
    /// All `# env-dep:` environment-variable dependencies recorded in rustc's
    /// `.d` dep-info (excluding ephemeral `OUT_DIR`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_deps: Vec<crate::rustc::EnvDep>,
}

impl PlannedArtifact {
    /// The build-stage claim of the task's resolved dependency context —
    /// the Merkle digest of the carried child task ids, derived so the
    /// plan can never hold a digest disagreeing with its edges (stow#919).
    ///
    /// # Errors
    /// Mirrors [`DependencyIdentity::from_task_ids`].
    pub fn dependency_identity(&self) -> crate::error::Result<DependencyIdentity> {
        DependencyIdentity::from_task_ids(self.dependency_task_ids.iter().map(String::as_str))
    }
}

/// One output file from a planned artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedArtifactOutput {
    /// Filesystem path to the output.
    pub path: PathBuf,
    /// Bundle metadata for this file.
    pub bundle_file: ArtifactBundleFile,
}

/// Build `ArtifactRecord` rows for D1 registration from upload plans.
///
/// # Errors
/// Returns an error when a plan's `oci_reference` has no entry in
/// `digests_by_reference` — the OCI push produced no manifest digest for a
/// planned artifact.
/// A published artifact's registry coordinates: the OCI manifest digest of
/// the signed artifact and the digest and size of its `<tag>.bundle` layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedArtifact {
    /// OCI manifest digest (`sha256:…`) of the signed artifact.
    pub oci_digest: String,
    /// Digest (`sha256:…`) of the bundle tar layer.
    pub bundle_digest: String,
    /// Size in bytes of the bundle tar.
    pub bundle_size: u64,
}

/// Build the records a task's signed records artifact carries, one per plan.
///
/// Coordinates come from each plan's published entry;
/// `min_glibc_by_reference` carries the floor the publish stage measured
/// on each plan's outputs — `None` for an artifact with no glibc
/// requirement.
///
/// # Errors
/// Returns an error when a plan's `oci_reference` has no published entry
/// or no measured floor — a record must never be published unmeasured.
pub fn build_artifact_records(
    plans: &[PlannedArtifact],
    published_by_reference: &BTreeMap<String, PublishedArtifact>,
    min_glibc_by_reference: &BTreeMap<String, Option<crate::glibc::GlibcVersion>>,
) -> crate::error::Result<Vec<ArtifactRecord>> {
    let mut records = Vec::with_capacity(plans.len());

    for plan in plans {
        let Some(published) = published_by_reference.get(&plan.oci_reference) else {
            return Err(crate::stow_error!(
                "missing published coordinates for reference {}",
                plan.oci_reference
            ));
        };
        let Some(min_glibc) = min_glibc_by_reference.get(&plan.oci_reference) else {
            return Err(crate::stow_error!(
                "missing measured glibc floor for reference {}",
                plan.oci_reference
            ));
        };

        for unit_shape in plan.unit_shape.invocation_shapes(plan.shared_invocations) {
            records.push(ArtifactRecord {
                output_instance: Some(crate::bundle::outputs_instance_digest(
                    plan.outputs.iter().map(|o| o.bundle_file.sha256.as_str()),
                )),
                compile_key: plan.compile_key.clone(),
                c_metadata: plan.c_metadata.clone(),
                extra_filename: plan.extra_filename.clone(),
                target: plan.target.clone(),
                rustc_version: plan.rustc_version.clone(),
                profile: plan.profile.clone(),
                node_profile: plan.node_profile.clone(),
                emit: plan.emit.clone(),
                crate_name: plan.crate_name.clone(),
                version: plan.crate_version.clone(),
                features_json: plan.features_json.clone(),
                dependency_c_metadata_json: plan.dependency_c_metadata_json.clone(),
                dependency_task_ids: plan.dependency_task_ids.clone(),
                oci_reference: plan.oci_reference.clone(),
                oci_digest: published.oci_digest.clone(),
                has_native: plan.native.is_some(),
                artifact_kind: plan.kind.clone(),
                crate_types: plan.crate_types.clone(),
                artifact_size: plan.artifact_size,
                bundle_digest: published.bundle_digest.clone(),
                bundle_size: published.bundle_size,
                compile_millis: plan.compile_millis,
                unit_shape,
                min_glibc: *min_glibc,
            });
        }
    }

    Ok(records)
}

/// The identity inputs hashed into a compile key.
///
/// A compile key binds an artifact to one exact rustc invocation identity —
/// crate coordinates, toolchain, profile, emit set, and dependency
/// identities — so two invocations sharing a key produce interchangeable
/// artifacts.
#[derive(Debug)]
pub struct CompileKeyInputs<'a> {
    /// crates.io package name.
    pub crate_name: &'a str,
    /// Crate version string.
    pub crate_version: &'a str,
    /// Compilation target triple.
    pub target: &'a str,
    /// rustc version string.
    pub rustc_version: &'a str,
    /// Normalized compile profile.
    pub profile: &'a Profile,
    /// Declared crate types.
    pub crate_types: &'a [RustCrateType],
    /// Sorted, deduplicated `--emit` kinds.
    pub emit: &'a [String],
    /// Canonical JSON-encoded features list.
    pub features_json: &'a str,
    /// Canonical JSON-encoded dependency `c_metadata` identities.
    pub dependency_c_metadata_json: &'a str,
    /// Primary artifact kind.
    pub kind: &'a ArtifactKind,
    /// `-Z embed-metadata` value when the invocation carried the flag
    /// (nightly cargo emits it on every unit). `None` hashes to the same
    /// key invocations produced before the flag was modeled.
    pub embed_metadata: Option<bool>,
    /// Sorted, deduplicated `--cfg` values other than `feature="…"`
    /// (build-script `cargo:rustc-cfg` output). An empty list hashes to
    /// the same key invocations produced before cfgs were modeled.
    pub cfgs: &'a [String],
    /// Whether the object files carry LLVM bitcode (`-C embed-bitcode`
    /// absent or `yes`). `false` — the value cargo passes to every unit no
    /// LTO consumer needs bitcode from — hashes to the same key invocations
    /// produced before the flag was modeled.
    pub embed_bitcode: bool,
    /// Sorted link-steering `-C` options that reach a link step for this
    /// unit. Empty for every rlib, because rustc never runs a linker to
    /// produce one, and empty for a linked unit that chose no link options
    /// — so an empty list hashes to the same key invocations produced
    /// before the linker was modeled.
    pub link_options: &'a [String],
    /// Ordered native library declarations also recorded in rlib metadata.
    pub link_libs: &'a [String],
    /// The git source the unit's identity keys under, for a unit whose
    /// input lives in a cargo `git/checkouts/` slot. `None` for a crates.io
    /// unit — hashed only when present, so every published crates.io key
    /// is byte-identical to what it was before git sources were modeled.
    pub git_source: Option<GitSourceInputs<'a>>,
    /// The content-hashed source digest of a local path dependency or
    /// workspace member. `None` for crates.io and git units — hashed only
    /// when present, so every published crates.io and git key is unchanged.
    pub path_source: Option<&'a str>,
    /// The sorted, normalized `-C`/`-Z` options the registry identity does
    /// not model. Empty for a stock invocation — hashed only when
    /// non-empty, so every published crates.io key is byte-identical.
    pub extra_codegen: &'a [String],
    /// Platform environment shared with the build script.
    pub deployment: &'a crate::node_profile::DeploymentTargets,
}

/// The git-source identity inputs hashed into a compile key under the
/// `git-source` tag.
#[derive(Debug)]
pub struct GitSourceInputs<'a> {
    /// The full commit id the checkout is reset to.
    pub commit: &'a str,
    /// The manifest directory's path inside the repository.
    pub manifest_path_in_repo: &'a str,
}

/// Compute the BLAKE3 compile key over an invocation's identity inputs.
///
/// # Errors
/// Returns an error when `profile`, `crate_types`, or `emit` fail to
/// serialize for hashing.
pub fn compute_compile_key(inputs: &CompileKeyInputs<'_>) -> crate::error::Result<String> {
    let mut hasher = Hasher::new();
    hasher.update(b"stow-compile-key-v1");
    update_str(&mut hasher, inputs.crate_name);
    update_str(&mut hasher, inputs.crate_version);
    update_str(&mut hasher, inputs.target);
    update_str(&mut hasher, inputs.rustc_version);
    update_str(&mut hasher, inputs.features_json);
    update_str(&mut hasher, inputs.dependency_c_metadata_json);
    update_str(&mut hasher, inputs.kind.as_str());
    update_str(
        &mut hasher,
        &serde_json::to_string(inputs.profile).map_err(|error| {
            crate::stow_error!(
                "serialize compile profile for {} {}: {error}",
                inputs.crate_name,
                inputs.crate_version
            )
        })?,
    );
    update_str(
        &mut hasher,
        &serde_json::to_string(inputs.crate_types).map_err(|error| {
            crate::stow_error!(
                "serialize crate types for {} {}: {error}",
                inputs.crate_name,
                inputs.crate_version
            )
        })?,
    );
    update_str(
        &mut hasher,
        &serde_json::to_string(inputs.emit).map_err(|error| {
            crate::stow_error!(
                "serialize emit kinds for {} {}: {error}",
                inputs.crate_name,
                inputs.crate_version
            )
        })?,
    );
    if let Some(embed_metadata) = inputs.embed_metadata {
        update_str(&mut hasher, if embed_metadata { "yes" } else { "no" });
    }
    for (label, values) in [
        ("native-link-libs", inputs.link_libs),
        ("link-options", inputs.link_options),
    ] {
        if !values.is_empty() {
            update_str(&mut hasher, label);
            update_str(&mut hasher, &serde_json::to_string(values)?);
        }
    }
    if !inputs.cfgs.is_empty() {
        update_str(&mut hasher, "cfgs");
        update_str(
            &mut hasher,
            &serde_json::to_string(inputs.cfgs).map_err(|error| {
                crate::stow_error!(
                    "serialize cfgs for {} {}: {error}",
                    inputs.crate_name,
                    inputs.crate_version
                )
            })?,
        );
    }
    if inputs.embed_bitcode {
        update_str(&mut hasher, "embed-bitcode=yes");
    }
    // rustc's check defaults (debug assertions on only at opt-level 0) were
    // once mislabeled as cargo's debug values, so a profile that differs
    // from the dev profile is tagged: a local entry keyed before the
    // correction can never answer a request keyed after it. The dev
    // profile, which every published node has, hashes exactly as before.
    if inputs.profile.opt_level != "0" || !inputs.profile.debug_assertions {
        update_str(&mut hasher, "rustc-check-defaults");
    }
    if let Some(git_source) = &inputs.git_source {
        update_str(&mut hasher, "git-source");
        update_str(&mut hasher, git_source.commit);
        update_str(&mut hasher, git_source.manifest_path_in_repo);
    }
    if let Some(path_source) = inputs.path_source {
        update_str(&mut hasher, "path-source");
        update_str(&mut hasher, path_source);
    }
    if !inputs.deployment.is_empty() {
        update_str(&mut hasher, "deployment-targets");
        for (name, version) in inputs.deployment.iter() {
            update_str(&mut hasher, name);
            update_str(&mut hasher, version);
        }
    }
    if !inputs.extra_codegen.is_empty() {
        update_str(&mut hasher, "extra-codegen");
        update_str(
            &mut hasher,
            &serde_json::to_string(inputs.extra_codegen).map_err(|error| {
                crate::stow_error!(
                    "serialize extra codegen options for {} {}: {error}",
                    inputs.crate_name,
                    inputs.crate_version
                )
            })?,
        );
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// The compile inputs one build script's output contributes to an
/// invocation.
///
/// The `--cfg`, link arguments, and `rustc-env` values cargo adds
/// from its `cargo:rustc-cfg`, `cargo:rustc-link-arg`, `cargo:rustc-link-lib`,
/// and `cargo:rustc-env` directives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildScriptInputs {
    /// Feature cfgs added by the script. These affect rustc's key without
    /// changing the features Cargo resolved for the node.
    pub feature_cfgs: BTreeSet<String>,
    /// Non-feature `--cfg` values, in directive order.
    pub cfgs: Vec<String>,
    /// Link arguments, in `link-arg=…` spelling and directive order.
    pub link_args: Vec<String>,
    /// `cargo:rustc-link-lib=…` directives in directive order (stow#1668).
    pub link_libs: Vec<String>,
    /// `cargo:rustc-env=KEY=VAL` directives in directive order (stow#1857).
    pub rustc_envs: Vec<String>,
    /// Sorted generated inputs, compared even when the script emitted no directives.
    pub generated: Vec<crate::artifact::OutDirFile>,
    /// Archives rustc may include via source-level link attributes.
    pub archives: Vec<crate::artifact::NativeLib>,
}

impl BuildScriptInputs {
    /// Whether a published artifact's build-script outputs (`self`) match the
    /// consumer's local build script (`request`) on an exact compile-key serve:
    /// emitted features, link arguments, libraries, generated inputs and
    /// environment directives must match identically.
    #[must_use]
    pub fn exact_matches(&self, request: &Self) -> bool {
        self.exact_mismatch(request).is_none()
    }

    /// The first unequal input in exact serve order, by field and zero-based
    /// position. A missing element differs at the end of the shorter list.
    /// Never expose directive values, paths or environment contents to logs.
    #[must_use]
    pub fn exact_mismatch(&self, request: &Self) -> Option<(&'static str, usize)> {
        fn first<T: Eq>(
            field: &'static str,
            left: impl ExactSizeIterator<Item = T>,
            right: impl ExactSizeIterator<Item = T>,
        ) -> Option<(&'static str, usize)> {
            let (a, b) = (left.len(), right.len());
            left.zip(right)
                .position(|(a, b)| a != b)
                .or_else(|| (a != b).then_some(a.min(b)))
                .map(|index| (field, index))
        }

        first("link_args", self.link_args.iter(), request.link_args.iter())
            .or_else(|| first("link_libs", self.link_libs.iter(), request.link_libs.iter()))
            .or_else(|| {
                first(
                    "rustc_envs",
                    self.rustc_envs.iter(),
                    request.rustc_envs.iter(),
                )
            })
            .or_else(|| first("generated", self.generated.iter(), request.generated.iter()))
            .or_else(|| first("archives", self.archives.iter(), request.archives.iter()))
            .or_else(|| {
                first(
                    "feature_cfgs",
                    self.feature_cfgs.iter(),
                    request.feature_cfgs.iter(),
                )
            })
    }

    /// Whether a feature-superset candidate's build-script outputs (`self`)
    /// preserve everything the consumer's local build script (`request`)
    /// required. Only additional non-feature predicates can be additive.
    /// The superset's script must preserve every entry in
    /// `request.cfgs` (`stow#881`, `stow#1668`, `stow#1857`).
    #[must_use]
    pub fn superset_honours(&self, request: &Self) -> bool {
        self.exact_matches(request) && without_each(&request.cfgs, &self.cfgs).is_empty()
    }

    /// Read the inputs from a build script's captured `cargo:` lines.
    /// `cfg` values go through the argv parser's own reading, so a cfg is
    /// sorted into feature or other exactly as it is on a command line.
    #[must_use]
    pub fn from_directives(directives: &[String]) -> Self {
        let mut inputs = Self::default();
        for directive in directives {
            let Some(body) = directive
                .strip_prefix("cargo::")
                .or_else(|| directive.strip_prefix("cargo:"))
            else {
                continue;
            };
            match body.split_once('=') {
                Some(("rustc-cfg", cfg)) => {
                    if let Some(feature) = crate::rustc::parse_feature_cfg(cfg) {
                        inputs.feature_cfgs.insert(feature);
                    } else {
                        inputs.cfgs.push(cfg.to_owned());
                    }
                }
                Some(("rustc-link-arg", arg)) => inputs.link_args.push(format!("link-arg={arg}")),
                Some(("rustc-link-lib", lib)) => inputs.link_libs.push(lib.to_owned()),
                Some(("rustc-env", env)) => inputs.rustc_envs.push(env.to_owned()),
                _ => {}
            }
        }
        inputs
    }

    /// The inputs of the build script that owns `out_dir`, read from the
    /// `output` file beside it; none for a crate without a build script.
    ///
    /// # Errors
    /// Fails when `out_dir` is set and its build script output cannot be
    /// read (see [`crate::native_capture::read_build_script_directives`]).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn of_out_dir(
        crate_name: &str,
        out_dir: Option<&std::path::Path>,
    ) -> crate::error::Result<Self> {
        let Some(out_dir) = out_dir else {
            return Ok(Self::default());
        };
        Ok(Self::of(
            crate::native_capture::compiler_inputs(crate_name, Some(out_dir), &[], None)?.as_ref(),
        ))
    }

    /// The inputs of a published artifact's captured build-script output;
    /// none for a crate without a build script.
    #[must_use]
    pub fn of(native: Option<&NativeArtifacts>) -> Self {
        native.map_or_else(Self::default, |native| Self {
            generated: native.out_dir_files.clone(),
            archives: native.static_libs.clone(),
            ..Self::from_directives(&native.cargo_directives)
        })
    }
}

/// The compile inputs a consumer's own invocation carries, apart from its
/// build script's output (stow#1047).
///
/// A semantic match stands a published
/// artifact in for a request and must prove it was compiled with the same
/// ones: [`candidate_compile_key`] recomputes the candidate's key under
/// these inputs and the match holds only when it is the key the candidate
/// carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerInputs {
    /// `-Z embed-metadata`, when the invocation carried the flag.
    pub embed_metadata: Option<bool>,
    /// Whether the object files carry LLVM bitcode.
    pub embed_bitcode: bool,
    /// The `-C`/`-Z` options the registry identity does not model, in
    /// argv order.
    pub extra_codegen: Vec<String>,
    /// Exact deployment targets in the compiler environment.
    #[serde(
        default,
        skip_serializing_if = "crate::node_profile::DeploymentTargets::is_empty"
    )]
    pub deployment: crate::node_profile::DeploymentTargets,
    /// Non-feature `--cfg` values in argv order, build-script output
    /// removed.
    pub cfgs: Vec<String>,
    /// Link-steering `-C` options in argv order, build-script output
    /// removed.
    pub link_options: Vec<String>,
    /// Native declarations provided outside the build script.
    pub link_libs: Vec<String>,
}

impl ConsumerInputs {
    /// The consumer's inputs: the invocation's, minus what `own` — the
    /// output of the invocation's own build script — contributed.
    ///
    /// Cargo emits one argument per directive, so the subtraction counts:
    /// a cfg set by both `RUSTFLAGS` and the build script appears twice
    /// on argv and once after removing the build script's.
    #[must_use]
    pub fn of(parsed: &ParsedRustcArgs, own: &BuildScriptInputs, target: &str) -> Self {
        Self {
            embed_metadata: parsed.embed_metadata,
            embed_bitcode: parsed.embed_bitcode,
            extra_codegen: parsed.extra_codegen_for(target),
            deployment: parsed.deployment.clone(),
            cfgs: without_each(&parsed.cfg_args, &own.cfgs),
            link_libs: without_each(&parsed.link_libs, &own.link_libs),
            link_options: without_each(&parsed.link_options, &own.link_args),
        }
    }

    /// The inputs of a stock invocation: nothing of the consumer's own
    /// beyond the bitcode every default compile embeds.
    #[must_use]
    pub const fn stock() -> Self {
        Self {
            embed_metadata: None,
            embed_bitcode: true,
            extra_codegen: Vec::new(),
            deployment: crate::node_profile::DeploymentTargets::EMPTY,
            cfgs: Vec::new(),
            link_libs: Vec::new(),
            link_options: Vec::new(),
        }
    }

    /// Whether this node could have produced the consumer's cfgs and
    /// compiler options. The signed compile key still has to match after
    /// applying the candidate's own script directives.
    #[must_use]
    pub fn matches_node(
        &self,
        profile: &crate::node_profile::NodeProfile,
        link: bool,
        script: bool,
    ) -> bool {
        profile.effective().map_or_else(
            || self.is_publishable_shape(),
            |profile| {
                profile.unit(script).is_some_and(|unit| {
                    self.embed_metadata.is_none()
                        && self.deployment == unit.deployment
                        && self.cfgs.iter().map(String::as_str).eq(unit.cfgs())
                        && self.extra_codegen == unit.extra_codegen(link, script)
                })
            },
        )
    }

    /// Whether the inputs have a default profile's shape: no cfg
    /// of the consumer's own, no extra codegen, no `embed-metadata` flag.
    /// A request that does not can only be answered by a local build.
    #[must_use]
    pub const fn is_publishable_shape(&self) -> bool {
        self.deployment.is_empty()
            && self.cfgs.is_empty()
            && self.extra_codegen.is_empty()
            && self.embed_metadata.is_none()
    }
}

/// `all` with one occurrence of each of `removed` taken out.
fn without_each(all: &[String], removed: &[String]) -> Vec<String> {
    let mut remaining = all.to_vec();
    for value in removed {
        if let Some(position) = remaining.iter().position(|candidate| candidate == value) {
            remaining.remove(position);
        }
    }
    remaining
}

/// The recorded identity of an artifact a semantic match proposes to
/// serve.
#[derive(Debug)]
pub struct CandidateIdentity<'a> {
    /// crates.io package name.
    pub crate_name: &'a str,
    /// Crate version string.
    pub crate_version: &'a str,
    /// Compilation target triple.
    pub target: &'a str,
    /// rustc version string.
    pub rustc_version: &'a str,
    /// Cargo's resolved features before adding the build script's cfgs.
    pub features_json: &'a str,
    /// Canonical JSON-encoded dependency `c_metadata` identities.
    pub dependency_c_metadata_json: &'a str,
    /// Primary artifact kind.
    pub kind: &'a ArtifactKind,
    /// Normalized compile profile.
    pub profile: &'a Profile,
    /// Declared crate types.
    pub crate_types: &'a [RustCrateType],
    /// Sorted, deduplicated `--emit` kinds.
    pub emit: &'a [String],
}

impl CandidateIdentity<'_> {
    /// Whether this unit runs the linker, including a build-script binary.
    #[must_use]
    pub fn links_image(&self) -> bool {
        self.crate_types
            .iter()
            .any(|kind| crate::rustc::linked_image(kind.as_str()))
    }
}

/// The compile key `candidate` would carry had it been compiled with the
/// consumer's inputs and `build_script`'s output.
///
/// Every input the key hashes is either the candidate's own recorded
/// identity or one of the two arguments, so equality with the key the
/// candidate carries proves the candidate was compiled with exactly them.
/// Cfgs are the consumer's and the build script's together; link options
/// count only for a crate type that reaches the linker.
///
/// # Errors
/// Returns an error when the identity fails to serialize for hashing.
pub fn candidate_compile_key(
    candidate: &CandidateIdentity<'_>,
    consumer: &ConsumerInputs,
    build_script: &BuildScriptInputs,
) -> crate::error::Result<String> {
    let mut cfgs = consumer.cfgs.clone();
    cfgs.extend(build_script.cfgs.iter().cloned());
    cfgs.sort();
    cfgs.dedup();
    let link_options = if candidate.links_image() {
        let mut raw = consumer.link_options.clone();
        raw.extend(build_script.link_args.iter().cloned());
        crate::rustc::canonical_link_options(&raw)
    } else {
        Vec::new()
    };
    let mut link_libs = build_script.link_libs.clone();
    link_libs.extend_from_slice(&consumer.link_libs);
    // The row names Cargo's features. The builder hashed the entire
    // --cfg feature set it passed to rustc, including the script's.
    let augmented;
    let features_json = if build_script.feature_cfgs.is_empty() {
        candidate.features_json
    } else {
        let mut features: BTreeSet<String> = serde_json::from_str(candidate.features_json)?;
        features.extend(build_script.feature_cfgs.iter().cloned());
        augmented = crate::unit_graph::serialize_feature_set(&features)?;
        &augmented
    };
    compute_compile_key(&CompileKeyInputs {
        link_libs: &link_libs,
        crate_name: candidate.crate_name,
        crate_version: candidate.crate_version,
        target: candidate.target,
        rustc_version: candidate.rustc_version,
        profile: candidate.profile,
        crate_types: candidate.crate_types,
        emit: candidate.emit,
        features_json,
        dependency_c_metadata_json: candidate.dependency_c_metadata_json,
        kind: candidate.kind,
        embed_metadata: consumer.embed_metadata,
        cfgs: &cfgs,
        embed_bitcode: consumer.embed_bitcode,
        link_options: &link_options,
        git_source: None,
        path_source: None,
        extra_codegen: &consumer.extra_codegen,
        deployment: &consumer.deployment,
    })
}

fn update_str(hasher: &mut Hasher, value: &str) {
    let len = u32::try_from(value.len()).expect("hash input string length exceeds u32 range");
    hasher.update(&len.to_le_bytes());
    hasher.update(value.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::BuildScriptInputs;

    #[test]
    fn exact_mismatch_reports_only_the_first_field_and_position() {
        use crate::artifact::{NativeLib, OutDirFile};

        let expected = BuildScriptInputs {
            link_args: vec!["-first".into(), "-second".into()],
            link_libs: vec!["static=crypto".into()],
            rustc_envs: vec!["MODE=dev".into(), "TOKEN=private".into()],
            generated: vec![OutDirFile {
                relative_path: "generated.rs".into(),
                sha256: "a".repeat(64),
            }],
            archives: vec![NativeLib {
                name: "crypto.lib".into(),
                bytes_sha256: "b".repeat(64),
            }],
            ..Default::default()
        };
        let mut actual = expected.clone();
        actual.cfgs.push("extra".into());
        assert!(expected.exact_matches(&actual));
        assert!(!expected.superset_honours(&actual));
        actual.archives[0].bytes_sha256 = "c".repeat(64);
        assert_eq!(expected.exact_mismatch(&actual), Some(("archives", 0)));
        actual.generated[0].sha256 = "d".repeat(64);
        assert_eq!(expected.exact_mismatch(&actual), Some(("generated", 0)));
        actual.rustc_envs[1] = "TOKEN=changed".into();
        assert_eq!(expected.exact_mismatch(&actual), Some(("rustc_envs", 1)));
        actual.link_libs.push("static=other".into());
        assert_eq!(expected.exact_mismatch(&actual), Some(("link_libs", 1)));
        assert_eq!(actual.exact_mismatch(&expected), Some(("link_libs", 1)));
        actual.link_args.reverse();
        assert_eq!(expected.exact_mismatch(&actual), Some(("link_args", 0)));
        assert!(!expected.exact_matches(&actual));
    }

    #[test]
    fn build_script_inputs_parses_and_checks_rustc_env_directives() {
        let a = BuildScriptInputs::from_directives(&[
            "cargo:rustc-env=STOW_PORT=11111".to_owned(),
            "cargo::rustc-env=STOW_MODE=dev".to_owned(),
        ]);
        let b = BuildScriptInputs::from_directives(&[
            "cargo:rustc-env=STOW_PORT=22222".to_owned(),
            "cargo::rustc-env=STOW_MODE=dev".to_owned(),
        ]);
        assert_eq!(a.rustc_envs, vec!["STOW_PORT=11111", "STOW_MODE=dev"]);
        assert!(a.superset_honours(&a));
        assert!(!a.superset_honours(&b));
        assert!(!BuildScriptInputs::default().superset_honours(&a));
    }
}
