//! Cargo inputs shared by build, publication and runner migration.
mod profile;
use crate::api::BuildTaskPayload;
use crate::identity::{CrateName, CrateVersion};
pub use profile::task_rustflags;
use std::collections::{BTreeMap, BTreeSet};

/// The package name of the generated wrapper. `CARGO_PRIMARY_PACKAGE`
/// disambiguates its units from any same-named registry dependency at
/// capture time, so the name itself only needs to be legible.
pub const WRAPPER_PACKAGE_NAME: &str = "stow-ci-wrapper";

/// The crates.io registry `source` lockfile entries and dependency
/// references share.
pub const REGISTRY_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// `Cargo.toml` shape of the generated wrapper package: a real library
/// target cargo compiles (an empty `src/lib.rs`) plus one pinned
/// dependency. A host-side task declares it as a build-dependency
/// instead — the way a consumer's build reaches the crate as a
/// proc-macro or build-script dep — so cargo compiles it as a host
/// unit under the build-override profile, the shape host lookups key
/// on.
#[derive(serde::Serialize)]
struct WrapperManifest {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    profile: BTreeMap<&'static str, profile::Overrides>,
    package: Package,
    dependencies: BTreeMap<String, Dependency>,
    #[serde(
        rename = "build-dependencies",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    build_dependencies: BTreeMap<String, Dependency>,
}

#[derive(serde::Serialize)]
struct Package {
    name: &'static str,
    version: &'static str,
    edition: &'static str,
    publish: bool,
}

#[derive(PartialEq, Eq, serde::Serialize)]
struct Dependency {
    version: String,
    /// The real package name when the table key is an alias: dep pins key
    /// on `<name>-v<version>` so two versions of one crate survive in one
    /// section.
    #[serde(skip_serializing_if = "Option::is_none")]
    package: Option<String>,
    #[serde(rename = "default-features", skip_serializing_if = "Option::is_none")]
    default_features: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    features: Vec<String>,
}

/// Generate the pinned wrapper manifest.
///
/// The dependency declaration carries
/// the same meaning the task's feature flags would on a cargo command
/// line: a `"default"` entry means default features on (the key is
/// omitted), anything else means `default-features = false`, and the
/// remaining names are the explicit feature list.
///
/// # Errors
/// Conflicting package aliases or an unserializable manifest.
pub fn wrapper_manifest(task: &BuildTaskPayload) -> crate::error::Result<String> {
    let TaskFeatureSelection {
        no_default_features,
        features,
    } = TaskFeatureSelection::from_task(task);
    let dependency = Dependency {
        version: format!("={}", task.version),
        package: None,
        default_features: no_default_features.then_some(false),
        features,
    };
    let (mut dependencies, mut build_dependencies) = if task.host_side {
        // The build-dependency declaration is what makes cargo compile
        // the crate as a host unit: the same unit kind a consumer's
        // build computes for a proc-macro's deps, at the same `-C
        // metadata` — so the build produces the artifacts consumers
        // look up (stow#349).
        let mut build_dependencies = BTreeMap::new();
        build_dependencies.insert(task.crate_name.as_str().to_owned(), dependency);
        (BTreeMap::new(), build_dependencies)
    } else {
        let mut dependencies = BTreeMap::new();
        dependencies.insert(task.crate_name.as_str().to_owned(), dependency);
        (dependencies, BTreeMap::new())
    };
    // Every node of the dispatched dependency subgraph becomes an exact
    // pin on the wrapper: `=<version>` with the node's published feature
    // set, in the section matching the side its consumers compile it on
    // (stow#588). The whole transitive closure has to be pinned, not
    // just the task's direct deps: cargo's unification can only widen a
    // declared set, so an unpinned grandchild another consumer widened
    // resolves narrower here and the dep task's key no longer matches
    // the published context. Without the pins the wrapper's own
    // resolution can land on a narrower feature set than the dep task
    // published — cargo compiles the dep under a key nobody published
    // and dep_scan fails the build (stow#431).
    //
    // The table key cannot be the crate name: a closure that carries two
    // semver-incompatible versions of one crate (`syn` 1 and 2 is common)
    // — or a node that shares the task crate's name at another version —
    // would keep only the last insert. Each pin keys on a unique
    // `<name>-v<version>` alias and names the package in `package`.
    // Distinct nodes can require the same declaration: profiles,
    // dependency context and invocation requirements are not fields in
    // Cargo's dependency table. Reuse only an identical declaration;
    // incompatible feature sets must never be unioned or overwritten.
    // The dispatched subgraph stays intact for actual-graph validation.
    //
    // Both sides of the root must leave Cargo's library name intact.
    // Even a package field equal to the table key counts as a rename
    // when the library name differs from the package (rust-ini exports ini).
    for node in &task.dependency_subgraph.nodes {
        let name = node.crate_name.as_str();
        let (alias, package) = if node.crate_name == task.crate_name && node.version == task.version
        {
            if node.host_side == task.host_side {
                return Err(crate::stow_error!(
                    "wrapper root {name} {} is also pinned on its own side",
                    node.version
                ));
            }
            (name.to_owned(), None)
        } else {
            (
                pin_alias(name, &node.version.to_string()),
                Some(name.to_owned()),
            )
        };
        let selection = TaskFeatureSelection::from_features_json(&node.features_json);
        let pinned = Dependency {
            version: format!("={}", node.version),
            package,
            default_features: selection.no_default_features.then_some(false),
            features: selection.features,
        };
        let section = if node.host_side {
            &mut build_dependencies
        } else {
            &mut dependencies
        };
        match section.entry(alias) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(pinned);
            }
            std::collections::btree_map::Entry::Occupied(entry) => {
                if entry.get() != &pinned {
                    return Err(crate::stow_error!(
                        "dep pin alias {} has conflicting declarations in the wrapper manifest",
                        entry.key()
                    ));
                }
            }
        }
    }
    toml::to_string(&WrapperManifest {
        profile: profile::manifest(task)?,
        package: Package {
            name: WRAPPER_PACKAGE_NAME,
            version: "0.0.0",
            edition: "2021",
            publish: false,
        },
        dependencies,
        build_dependencies,
    })
    .map_err(|error| crate::stow_error!("serialize generated wrapper manifest: {error}"))
}

/// The wrapper manifest's table key for a pin of `crate_name` at
/// `version`: `<name>-v<version>`, spelled in the characters cargo
/// accepts in a dependency name. A semver version holds letters, digits
/// and `-`, which pass through, plus `.` between identifiers and one `+`
/// before build metadata (`toml_datetime 1.1.2+spec-1.1.0`), which do
/// not. `.` becomes `_` and `+` becomes `__`: no identifier is empty, so
/// a doubled underscore can only be the `+`, and two versions of one
/// crate never share an alias.
fn pin_alias(crate_name: &str, version: &str) -> String {
    format!(
        "{crate_name}-v{}",
        version.replace('+', "__").replace('.', "_")
    )
}

/// The task's feature selection split the way the wrapper manifest needs
/// it: whether default features stay on, and the explicit feature names
/// minus the `"default"` marker.
struct TaskFeatureSelection {
    pub no_default_features: bool,
    pub features: Vec<String>,
}

impl TaskFeatureSelection {
    pub fn from_task(task: &BuildTaskPayload) -> Self {
        Self::from_features_json(&task.features_json)
    }

    pub fn from_features_json(features_json: &crate::identity::FeaturesJson) -> Self {
        // `FeaturesJson` is already validated (sorted + deduplicated + valid
        // feature names) at deserialize time, so we can read the canonical
        // list directly instead of re-parsing.
        let mut features: Vec<String> = features_json.features().to_vec();
        let no_default_features = !features.iter().any(|feature| feature == "default");
        features.retain(|feature| feature != "default");
        Self {
            no_default_features,
            features,
        }
    }
}

type LockKey = (String, semver::Version);

#[derive(serde::Serialize)]
struct PinnedLock<'a> {
    version: u32,
    package: Vec<LockedPackage<'a>>,
}

#[derive(serde::Serialize)]
struct LockedPackage<'a> {
    name: &'a str,
    version: String,
    source: Option<&'static str>,
    checksum: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dependencies: Vec<String>,
}

/// Generate a lockfile for the wrapper and its whole task graph.
///
/// Cargo keeps a lockfile's resolution wherever the lock still
/// satisfies the manifests, so a requirement wider than one semver series
/// (`<0.8.40`, `>=0.7, <0.9`, `*`) stays on the series the task's
/// consumer resolved it to instead of moving to the newest match, which
/// the exact `=version` pins in the manifest can only add beside, never
/// steer.
///
/// A node reached on both sides, or at several feature sets, is one
/// package: the lock knows name and version, not identity. Dependencies
/// are spelled as cargo spells them — `name` while the lock holds one
/// version of it, `name version` once it holds several — and every
/// package sits in cargo's order, so a fetch leaves the file as written.
/// The builder supplies the downloaded crate checksum. Re-resolution
/// takes every checksum directly from the registry.
///
/// # Errors
/// A dependency index is invalid or the lockfile cannot be serialized.
pub fn pinned_lockfile(
    task: &BuildTaskPayload,
    crate_checksum: Option<&str>,
) -> crate::error::Result<String> {
    let subgraph = &task.dependency_subgraph;
    let key = |name: &crate::identity::CrateName,
               version: &crate::identity::CrateVersion|
     -> LockKey { (name.as_str().to_owned(), version.as_semver().clone()) };
    let task_key = key(&task.crate_name, &task.version);
    let mut edges: BTreeMap<LockKey, BTreeSet<LockKey>> = BTreeMap::new();
    let mut add = |owner, deps: &[u32]| -> crate::error::Result<()> {
        let children = edges.entry(owner).or_default();
        for &index in deps {
            let node = subgraph.nodes.get(index as usize).ok_or_else(|| {
                crate::stow_error!(
                    "wrapper dependency {index} out of range for {}",
                    task.task_id
                )
            })?;
            children.insert(key(&node.crate_name, &node.version));
        }
        Ok(())
    };
    add(task_key.clone(), &subgraph.root_deps)?;
    for node in &subgraph.nodes {
        add(key(&node.crate_name, &node.version), &node.deps)?;
    }
    let mut versions_of_name: BTreeMap<&str, usize> = BTreeMap::new();
    for (name, _) in edges.keys() {
        *versions_of_name.entry(name.as_str()).or_default() += 1;
    }
    let spell = |(name, version): &LockKey| {
        if versions_of_name.get(name.as_str()) == Some(&1) {
            name.clone()
        } else {
            format!("{name} {version}")
        }
    };
    // The graph map is already in Cargo's name and semver order.
    let mut package = edges
        .iter()
        .map(|(id, deps)| LockedPackage {
            name: &id.0,
            version: id.1.to_string(),
            source: Some(REGISTRY_SOURCE),
            checksum: crate_checksum.filter(|_| *id == task_key),
            dependencies: deps.iter().map(spell).collect(),
        })
        .collect::<Vec<_>>();
    let at = package.partition_point(|p| p.name < WRAPPER_PACKAGE_NAME);
    package.insert(
        at,
        LockedPackage {
            name: WRAPPER_PACKAGE_NAME,
            version: "0.0.0".to_owned(),
            source: None,
            checksum: None,
            dependencies: edges.keys().map(spell).collect(),
        },
    );
    Ok(toml::to_string(&PinnedLock {
        version: 4,
        package,
    })?)
}

fn active_packages(
    task: &BuildTaskPayload,
) -> impl Iterator<Item = (&CrateName, &CrateVersion)> + Clone {
    std::iter::once((&task.crate_name, &task.version)).chain(
        task.dependency_subgraph
            .nodes
            .iter()
            .map(|node| (&node.crate_name, &node.version)),
    )
}

/// Cargo has to resolve exact dependencies of inactive platforms too.
/// Only the resolver knows which of these are required by this graph.
/// Accept its exact yanked-version diagnostic from a pinned package,
/// never a range, an active dependency or an unrelated resolver error.
fn resolution_pin(task: &BuildTaskPayload, stderr: &str) -> Option<LockKey> {
    let mut lines = stderr.lines();
    let first = lines.next()?;
    let message = if first.starts_with("failed to select") {
        first
    } else {
        std::iter::once(first)
            .chain(&mut lines)
            .find_map(|line| line.strip_prefix("error: "))?
    };
    let requirement = message
        .strip_prefix("failed to select a version for the requirement `")?
        .strip_suffix("\"`")?;
    let (name, version) = requirement.split_once(" = \"=")?;
    let version = semver::Version::parse(version).ok()?;
    let yanked = lines
        .next()?
        .trim()
        .strip_prefix("version ")?
        .strip_suffix(" is yanked")?;
    if semver::Version::parse(yanked).ok()? != version {
        return None;
    }
    let owner = lines
        .find_map(|line| line.strip_prefix("required by package `"))?
        .strip_suffix('`')?;
    let (parent, parent_version) = owner.split_once(" v")?;
    let mut active = active_packages(task);
    if active.clone().any(|(package, _)| package.as_str() == name)
        || !active.any(|(package, v)| package.as_str() == parent && v.to_string() == parent_version)
    {
        return None;
    }
    Some((name.to_owned(), version))
}

/// Cargo's crates.io sparse registry.
pub const INDEX_BASE: &str = "https://index.crates.io";

/// Sparse index files use the metadata request timeout.
pub const INDEX_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The crate's index file URL — the same sharding cargo applies: `1/`
/// and `2/` for the short names, `3/<first>` for three letters,
/// `<first-two>/<chars3-4>` beyond.
#[must_use]
pub fn index_url_at(index_base: &str, crate_name: &CrateName) -> String {
    let name = crate_name.as_str().to_ascii_lowercase();
    let path = match name.len() {
        1 => format!("1/{name}"),
        2 => format!("2/{name}"),
        3 => format!("3/{}/{name}", &name[0..1]),
        _ => format!("{}/{}/{name}", &name[0..2], &name[2..4]),
    };
    format!("{index_base}/{path}")
}

struct Conflict<'a> {
    parent: CrateName,
    requirement: semver::VersionReq,
    child: &'a str,
    pinned: semver::Version,
}

/// A package and the dependency requirement Cargo says it satisfies.
struct Requirement<'a> {
    owner: &'a str,
    version: semver::Version,
    range: semver::VersionReq,
    locked_exact: bool,
}

impl<'a> Requirement<'a> {
    fn parse(line: &'a str, name: &str, selected: &semver::Version) -> Option<Self> {
        let (dependency, owner) = line
            .strip_prefix("... which satisfies dependency `")?
            .split_once(" of package `")?;
        let (dependency, suffix) = dependency.split_once('`')?;
        let locked = if suffix.is_empty() {
            false
        } else {
            let version = suffix.strip_prefix(" (locked to ")?.strip_suffix(')')?;
            if &semver::Version::parse(version).ok()? != selected {
                return None;
            }
            true
        };
        let (dependency, req) = dependency.split_once(" = ")?;
        if dependency != name {
            return None;
        }
        let req = req.strip_prefix('"')?.strip_suffix('"')?;
        let range = semver::VersionReq::parse(req).ok()?;
        if !range.matches(selected) {
            return None;
        }
        let (owner, version) = owner.strip_suffix('`')?.split_once(" v")?;
        Some(Self {
            owner,
            version: semver::Version::parse(version).ok()?,
            range,
            locked_exact: locked
                && req
                    .strip_prefix('=')
                    .and_then(|v| semver::Version::parse(v.trim()).ok())
                    .as_ref()
                    == Some(selected),
        })
    }
}

impl<'a> Conflict<'a> {
    // Cargo shows a rejected parent and a selected child. A target-only
    // chain can put both outside the active graph. Follow Cargo's edges
    // to an active package before consulting the registry for the parent.
    fn parse(task: &BuildTaskPayload, diagnostic: &'a str) -> Option<Self> {
        let mut lines = diagnostic.lines().map(str::trim);
        let child = lines.find_map(|l| {
            l.strip_prefix("error: ")
                .unwrap_or(l)
                .strip_prefix("failed to select a version for `")?
                .strip_suffix("`.")
        })?;
        let (parent, rejected) = lines
            .next()?
            .strip_prefix("... required by package `")?
            .strip_suffix('`')?
            .split_once(" v")?;
        let active = |name: &str, version: &semver::Version| {
            active_packages(task).any(|(n, v)| n.as_str() == name && v.as_semver() == version)
        };
        let named = |name: &str| active_packages(task).any(|(n, _)| n.as_str() == name);
        if named(parent) {
            return None;
        }
        let mut edge = Requirement::parse(
            lines.next()?,
            parent,
            &semver::Version::parse(rejected).ok()?,
        )?;
        let requirement = edge.range.clone();
        while !active(edge.owner, &edge.version) {
            if named(edge.owner) {
                return None;
            }
            edge = Requirement::parse(lines.next()?, edge.owner, &edge.version)?;
        }
        let (selected, version) = lines
            .find_map(|l| l.strip_prefix("previously selected package `"))?
            .strip_suffix('`')?
            .split_once(" v")?;
        if selected != child {
            return None;
        }
        let pinned = semver::Version::parse(version).ok()?;
        let (child, pinned) = if active(child, &pinned) {
            (child, pinned)
        } else {
            // Cargo reports the inactive child's exact requirement from
            // its active owner. The replacement must pin that owner.
            let owner = Requirement::parse(lines.next()?, child, &pinned)?;
            if named(child) || !owner.locked_exact || !active(owner.owner, &owner.version) {
                return None;
            }
            (owner.owner, owner.version)
        };
        Some(Self {
            parent: CrateName::parse(parent).ok()?,
            requirement,
            child,
            pinned,
        })
    }

    fn pin(&self, body: &str) -> crate::error::Result<Option<LockKey>> {
        #[derive(serde::Deserialize)]
        struct Release {
            name: String,
            vers: semver::Version,
            yanked: bool,
            deps: Vec<Edge>,
        }
        #[derive(serde::Deserialize)]
        struct Edge {
            name: String,
            package: Option<String>,
            req: String,
            kind: Option<String>,
            registry: Option<String>,
            optional: bool,
        }
        let mut found = None;
        for line in body.lines().filter(|l| !l.is_empty()) {
            let release: Release = serde_json::from_str(line)?;
            if release.name != self.parent.as_str()
                || !release.yanked
                || !self.requirement.matches(&release.vers)
            {
                continue;
            }
            if release.deps.iter().any(|dep| {
                !dep.optional
                    && dep.registry.is_none()
                    && matches!(dep.kind.as_deref(), None | Some("normal" | "build"))
                    && dep.package.as_deref().unwrap_or(&dep.name) == self.child
                    && dep
                        .req
                        .strip_prefix('=')
                        .and_then(|v| semver::Version::parse(v.trim()).ok())
                        .as_ref()
                        == Some(&self.pinned)
            }) {
                if found.is_some() {
                    return Ok(None);
                }
                found = Some((release.name, release.vers));
            }
        }
        Ok(found)
    }
}

/// Pin one inactive yanked package in a generated lock.
///
/// An exact requirement identifies the package directly. A conflict on an
/// active child needs the sparse index to prove that only one yanked parent
/// in the requested range requires precisely the selected child version.
///
/// Cargo CLI and in-process Cargo report the same diagnostic with
/// different prefixes. Unknown errors and repeated pins return None
/// so both callers can surface the original error.
///
/// # Errors
/// The sparse index cannot be read or the generated lock cannot be updated.
pub async fn extend_resolution_lock(
    task: &BuildTaskPayload,
    diagnostic: &str,
    text: &str,
    index: impl AsyncFnOnce(&CrateName) -> crate::error::Result<String>,
) -> crate::error::Result<Option<String>> {
    if task.preserve_lockfile {
        return Ok(None);
    }
    let pin = if let Some(conflict) = Conflict::parse(task, diagnostic) {
        conflict.pin(&index(&conflict.parent).await?)?
    } else {
        resolution_pin(task, diagnostic)
    };
    let Some((name, version)) = pin else {
        return Ok(None);
    };
    let mut lock: toml::Table = toml::from_str(text)?;
    let packages = lock
        .get_mut("package")
        .and_then(toml::Value::as_array_mut)
        .ok_or_else(|| crate::stow_error!("generated Cargo.lock lacks [[package]]"))?;
    let version = version.to_string();
    if packages.iter().any(|p| {
        p.get("name").and_then(toml::Value::as_str) == Some(&name)
            && p.get("version").and_then(toml::Value::as_str) == Some(&version)
    }) {
        return Ok(None);
    }
    tracing::info!(package = %name, %version, "locking exact yanked resolution dependency");
    packages.push(toml::Value::try_from(LockedPackage {
        name: &name,
        version,
        source: Some(REGISTRY_SOURCE),
        checksum: None,
        dependencies: Vec::new(),
    })?);
    Ok(Some(toml::to_string(&lock)?))
}

#[cfg(test)]
mod tests {
    use super::pin_alias;

    /// Versions that differ only in where the pre-release ends and the
    /// build metadata begins keep distinct aliases.
    #[test]
    fn pin_aliases_of_distinct_versions_differ() {
        assert_ne!(pin_alias("a", "1.0.0-x.y"), pin_alias("a", "1.0.0-x+y"),);
        assert_eq!(pin_alias("syn", "2.0.106"), "syn-v2_0_106");
    }
}
