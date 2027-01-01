//! Evidence from a verified build. A failure status or a package name
//! cannot represent a decision here.

use crate::identity::{DependencyIdentity, TargetTriple};
use crate::public_cache::{ExplicitSpelling, UnitInvocation};
use crate::task_graph::TaskNodeIdentity;
use crate::{error::Result, stow_error};
use serde::{Deserialize, Serialize};

/// Signed facts which prevent a task from providing a public dependency.
/// A locally rebuilt program has no published output instance to bind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LocalEvidence {
    /// Two independently verified inputs differ.
    Conflict(GeneratedConflict),
    /// A nonrelocatable proc macro must run from the consumer's checkout.
    Program(crate::records::LocalProcMacro),
}

/// The exact bytes supplied by a signed dependency, including host inputs.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(deny_unknown_fields)]
pub struct InputInstance {
    /// Slice supplying this input.
    pub target: TargetTriple,
    /// Compiler identity of the input.
    pub compile_key: String,
    /// Digest of the output files, independent of registry packaging.
    pub output_instance: String,
}

/// What the publisher verified from Cargo or from the files it received.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Observation {
    /// A dispatched library itself requires outputs that cannot all be
    /// restored. Verified before compilation from the publisher's Cargo graph.
    LinkedOutputs {
        /// The complete, sorted crate-type list for this Cargo unit.
        crate_types: Vec<crate::artifact::RustCrateType>,
    },
    /// The same generated input changed across captures.
    Divergent {
        /// File digests in check, link order or sorted for a repeated key.
        file_sha256: [String; 2],
        /// Compile keys in the same order.
        compile_keys: [String; 2],
    },
    /// A dependency's generated input differed from the signed input in
    /// two independent captures of the dispatched consumer.
    Dependency {
        /// Bundle containing the original input declaration.
        bundle_digest: String,
        /// Signed and independently reproduced file digests, respectively.
        file_sha256: [String; 2],
    },
    /// A repeated invocation produced different Rust metadata.
    Metadata {
        /// Digests of both files in ascending order.
        file_sha256: [String; 2],
        /// The single invocation shared by both captures.
        compile_key: String,
    },
    /// A compiled output contains its own Cargo build directory.
    Embedded {
        /// Digest of the output containing the directory.
        output_sha256: String,
        /// The invocation that wrote the output.
        compile_key: String,
    },
}

/// A verified conflict between the requested reuse and a generated file
/// or compiled output. No producer path is published.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GeneratedConflict {
    /// Revision of the proof rules, independent of the release number.
    verifier: u32,
    /// Exact compiler build, including the commit of a release candidate.
    pub rustc_full_version: String,
    /// Identity and exact graph of the affected unit.
    pub node: TaskNodeIdentity,
    /// The sorted preimage of the root dependency digest.
    pub dependency_task_ids: Vec<String>,
    /// Both invocations must be covered when Cargo keys them separately.
    pub spelling: ExplicitSpelling,
    /// The invocation shared by the contradictory captures.
    pub invocation: UnitInvocation,
    /// Content bindings of all verified inputs consumed by the task.
    pub inputs: Vec<InputInstance>,
    /// SHA-256 of a generated path or domain-separated archive name.
    /// Absent when Cargo's declared outputs alone prove the conflict.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_sha256: Option<String>,
    /// The files that establish the conflict.
    pub observation: Observation,
}

impl GeneratedConflict {
    const BASE_VERIFIER: u32 = 1;

    // A proof records a path digest, not the file kind. Before revision 2,
    // the linker could write macro debug files into Cargo's hashed output
    // directory, indistinguishable from a reference to a script's OUT_DIR.
    // Re-observe just the units whose link can produce those debug files.
    fn verifier_for(
        node: &TaskNodeIdentity,
        invocation: UnitInvocation,
        observation: &Observation,
    ) -> u32 {
        if matches!(observation, Observation::Embedded { .. })
            && node.host_side
            && node
                .profile
                .library_settings(true, invocation)
                .proc_macro_debug(
                    node.target.as_str(),
                    &[crate::artifact::RustCrateType::ProcMacro],
                )
                .is_some()
        {
            2
        } else {
            Self::BASE_VERIFIER
        }
    }

    /// Record a comparison after the publisher has checked the files and
    /// resolved the task against its own index.
    ///
    /// # Errors
    /// Reject an inconsistent graph, invocation or incomplete observation.
    pub fn observed(
        task: &crate::api::BuildTaskPayload,
        rustc_full_version: &str,
        invocation: UnitInvocation,
        inputs: std::collections::BTreeSet<InputInstance>,
        path_sha256: String,
        file_sha256: [String; 2],
        compile_keys: [String; 2],
    ) -> Result<Self> {
        Self::from_observation(
            task,
            rustc_full_version,
            invocation,
            inputs,
            Some(path_sha256),
            Observation::Divergent {
                file_sha256,
                compile_keys,
            },
        )
    }

    /// Bind a publisher-verified observation to the dispatched graph.
    ///
    /// # Errors
    /// Reject a malformed graph, digest or invocation.
    pub fn from_observation(
        task: &crate::api::BuildTaskPayload,
        rustc_full_version: &str,
        invocation: UnitInvocation,
        inputs: std::collections::BTreeSet<InputInstance>,
        path_sha256: Option<String>,
        observation: Observation,
    ) -> Result<Self> {
        let graph = task.verified_dependency_graph()?;
        let node = task.task_node_identity();
        let evidence = Self {
            verifier: Self::verifier_for(&node, invocation, &observation),
            rustc_full_version: rustc_full_version.to_owned(),
            node,
            dependency_task_ids: graph
                .dependency_task_ids(0)
                .ok_or_else(|| stow_error!("missing root"))?,
            spelling: task.explicit_spelling,
            invocation,
            inputs: inputs.into_iter().collect(),
            path_sha256,
            observation,
        };
        evidence.validate(&task.task_id)?;
        if !evidence.is_current() {
            return Err(stow_error!("no current evidence for {}", task.task_id));
        }
        Ok(evidence)
    }

    /// All compiler keys observed for this task.
    #[must_use]
    pub const fn compile_keys(&self) -> &[String] {
        match &self.observation {
            Observation::LinkedOutputs { .. } | Observation::Dependency { .. } => &[],
            Observation::Divergent { compile_keys, .. } => compile_keys,
            Observation::Embedded { compile_key, .. }
            | Observation::Metadata { compile_key, .. } => std::slice::from_ref(compile_key),
        }
    }

    /// Digests of the witnessed files, in observation order.
    #[must_use]
    pub const fn file_sha256(&self) -> &[String] {
        match &self.observation {
            Observation::LinkedOutputs { .. } => &[],
            Observation::Divergent { file_sha256, .. }
            | Observation::Dependency { file_sha256, .. }
            | Observation::Metadata { file_sha256, .. } => file_sha256,
            Observation::Embedded { output_sha256, .. } => std::slice::from_ref(output_sha256),
        }
    }

    /// The owner of the proof, recomputed from its signed edges.
    ///
    /// # Errors
    /// Reject invalid dependency identities.
    pub fn task_id(&self) -> Result<String> {
        Ok(self.node.task_id(&DependencyIdentity::from_task_ids(
            self.dependency_task_ids.iter().map(String::as_str),
        )?))
    }

    /// Check the signed claim against the task named by the envelope.
    ///
    /// # Errors
    /// Reject inconsistent, duplicated, or out-of-scope evidence.
    pub fn validate(&self, task_id: &str) -> Result<()> {
        let host = crate::api::runner_family(self.node.target.as_str())
            .ok_or_else(|| stow_error!("unknown target in build evidence"))?
            .host_triple();
        let native = UnitInvocation::for_task(self.node.target.as_str(), host);
        let hash = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        };
        if let Observation::Metadata { file_sha256, .. } = &self.observation
            && file_sha256[0] >= file_sha256[1]
        {
            return Err(stow_error!("invalid metadata evidence for {task_id}"));
        }
        if let Observation::Divergent {
            file_sha256,
            compile_keys,
        } = &self.observation
            && ((self.node.host_side && compile_keys[0] != compile_keys[1])
                || file_sha256[0] == file_sha256[1]
                || (compile_keys[0] == compile_keys[1] && file_sha256[0] > file_sha256[1]))
        {
            return Err(stow_error!(
                "invalid generated-input evidence for {task_id}"
            ));
        }
        if self.task_id()? != task_id
            || crate::identity::parse_rustc_full_version(&self.rustc_full_version)?.0
                != self.node.rustc_version
            || !self.dependency_task_ids.windows(2).all(|w| w[0] < w[1])
            || !self
                .node
                .profile
                .required_shapes(self.node.host_side, native, self.spelling)
                .iter()
                .any(|s| s.invocation == self.invocation)
            || self.verifier == 0
            || !match &self.observation {
                Observation::LinkedOutputs { crate_types } => {
                    self.path_sha256.is_none()
                        && self.inputs.is_empty()
                        && self.invocation
                            == self
                                .node
                                .profile
                                .effective()
                                .map_or(native, super::node_profile::EffectiveProfile::invocation)
                        && !crate_types.is_empty()
                        && crate_types.windows(2).all(|p| p[0] < p[1])
                        && !crate_types.iter().any(|k| {
                            matches!(
                                k,
                                crate::artifact::RustCrateType::Bin
                                    | crate::artifact::RustCrateType::ProcMacro
                            )
                        })
                }
                Observation::Dependency {
                    bundle_digest,
                    file_sha256,
                } => {
                    self.inputs.len() == 1
                        && !self.dependency_task_ids.is_empty()
                        && crate::registry::is_sha256_digest(bundle_digest)
                        && file_sha256[0] != file_sha256[1]
                        && self.path_sha256.as_deref().is_some_and(hash)
                }
                _ => self.path_sha256.as_deref().is_some_and(hash),
            }
            || !self
                .file_sha256()
                .iter()
                .chain(self.compile_keys())
                .all(|s| hash(s))
            || !self
                .inputs
                .windows(2)
                .all(|w| (&w[0].target, &w[0].compile_key) < (&w[1].target, &w[1].compile_key))
            || self.inputs.iter().any(|input| {
                !(input.target == self.node.target || input.target.as_str() == host)
                    || !hash(&input.compile_key)
                    || !hash(&input.output_instance)
                    || self.compile_keys().contains(&input.compile_key)
            })
        {
            return Err(stow_error!(
                "invalid generated-input evidence for {task_id}"
            ));
        }
        Ok(())
    }

    /// A changed verifier requires another independent observation.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.verifier == Self::verifier_for(&self.node, self.invocation, &self.observation)
            && match &self.observation {
                Observation::LinkedOutputs { crate_types } => {
                    !crate::unit_graph::restorable_library_outputs(
                        crate_types,
                        self.node.target.as_str(),
                        &self.node.profile,
                    )
                }
                _ => true,
            }
    }

    /// The exact signed configuration required by this proof, when
    /// matching the dependency's output bytes alone would be insufficient.
    #[must_use]
    pub fn input_bundle(&self) -> Option<&str> {
        match &self.observation {
            Observation::Dependency { bundle_digest, .. } => Some(bundle_digest),
            _ => None,
        }
    }

    /// Only a current proof whose dependencies are still published can
    /// suppress the exact task. The lookup must come from verified slices.
    ///
    /// # Errors
    /// Reject a malformed signed record before consulting input bindings.
    pub fn applies(
        &self,
        task_id: &str,
        current: impl Fn(&InputInstance, Option<&str>) -> bool,
    ) -> Result<bool> {
        self.validate(task_id)?;
        Ok(self.is_current()
            && self
                .inputs
                .iter()
                .all(|input| current(input, self.input_bundle())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{CrateName, CrateVersion, FeaturesJson, WireRustcVersion};
    use crate::node_profile::NodeProfile;

    #[test]
    fn evidence_expires_on_a_changed_instance_graph_or_verifier() {
        let target = TargetTriple::parse("x86_64-unknown-linux-gnu").unwrap();
        let node = TaskNodeIdentity {
            crate_name: CrateName::parse("demo").unwrap(),
            version: CrateVersion::new(semver::Version::new(1, 0, 0)),
            features_json: FeaturesJson::default(),
            rustc_version: WireRustcVersion::parse("1.91.1").unwrap(),
            host_side: false,
            profile: NodeProfile::Dev,
            target: target.clone(),
        };
        let dependency = TaskNodeIdentity {
            crate_name: CrateName::parse("dep").unwrap(),
            ..node.clone()
        }
        .task_id(&DependencyIdentity::leaf().unwrap());
        let id = node.task_id(&DependencyIdentity::from_task_ids([dependency.as_str()]).unwrap());
        let input = InputInstance {
            target,
            compile_key: "a".repeat(64),
            output_instance: "b".repeat(64),
        };
        let mut record = GeneratedConflict {
            verifier: GeneratedConflict::BASE_VERIFIER,
            rustc_full_version: "rustc 1.91.1 (04b871bb4 2026-01-01)".into(),
            node,
            dependency_task_ids: vec![dependency],
            spelling: ExplicitSpelling::KeysAsNative,
            invocation: UnitInvocation::Native,
            inputs: vec![input.clone()],
            path_sha256: Some("c".repeat(64)),
            observation: Observation::Divergent {
                file_sha256: ["d".repeat(64), "e".repeat(64)],
                compile_keys: ["1".repeat(64), "2".repeat(64)],
            },
        };
        assert!(
            record
                .applies(&id, |i, b| i == &input && b.is_none())
                .unwrap()
        );
        let mut consumed = record.clone();
        let digest = crate::registry::sha256_digest(b"dependency");
        consumed.observation = Observation::Dependency {
            bundle_digest: digest.clone(),
            file_sha256: ["f".repeat(64), "1".repeat(64)],
        };
        assert!(
            consumed
                .applies(&id, |i, b| i == &input && b == Some(digest.as_str()))
                .unwrap()
        );
        assert!(
            !consumed
                .applies(&id, |i, b| i == &input && b.is_none())
                .unwrap()
        );
        consumed.inputs.clear();
        assert!(consumed.validate(&id).is_err());
        let replaced = InputInstance {
            output_instance: "3".repeat(64),
            ..input
        };
        assert!(!record.applies(&id, |i, _| i == &replaced).unwrap());
        record.verifier += 1;
        assert!(!record.applies(&id, |_, _| true).unwrap());
        record.verifier -= 1;
        record.dependency_task_ids.clear();
        assert!(record.applies(&id, |_, _| true).is_err());
        let leaf = record.node.task_id(&DependencyIdentity::leaf().unwrap());
        let Observation::Divergent { file_sha256, .. } = &mut record.observation else {
            unreachable!()
        };
        file_sha256[1] = file_sha256[0].clone();
        assert!(record.validate(&leaf).is_err());
    }
}
