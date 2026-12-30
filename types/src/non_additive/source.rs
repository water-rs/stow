//! Source evidence is only needed where package directories are available.
use super::{FeatureEvidence, Restrictions};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(not(target_arch = "wasm32"))]
mod files;
mod resolution;
mod syntax;
/// Inputs to feature selection in a Cargo package.
struct ManifestFeatures {
    /// Declared feature name -> intra-package features it directly activates.
    declared: BTreeMap<String, Vec<String>>,
    /// Names visible to Rust, including Cargo dependency renames.
    dependencies: BTreeSet<String>,
    /// A dependency can change behavior without a cfg in this package.
    dependency_switches: BTreeSet<String>,
    /// A helper can emit directives or generate files outside the script source.
    has_build_dependencies: bool,
    #[cfg(not(target_arch = "wasm32"))]
    library: std::path::PathBuf,
    /// Explicit `package.build` path, if not disabled (`build = false`).
    #[cfg(not(target_arch = "wasm32"))]
    build_script_rel: Option<String>,
    #[cfg(not(target_arch = "wasm32"))]
    implicit_build_script: bool,
}

/// Compute the set of non-additive features of a crate from its manifest text,
/// build-script sources, and library/target Rust sources.
#[must_use]
pub fn non_additive_features_in_sources(
    manifest_toml: &str,
    build_script_sources: &[&str],
    rust_sources: &[&str],
) -> FeatureEvidence {
    let Some(manifest) = parse_manifest_features(manifest_toml) else {
        return FeatureEvidence::default();
    };
    scan_sources(&manifest, |evidence| {
        for source in build_script_sources {
            evidence.script(source)?;
        }
        for source in rust_sources {
            evidence.walk(source.parse().ok()?)?;
        }
        Some(())
    })
}

fn scan_sources(
    manifest: &ManifestFeatures,
    scan: impl FnOnce(&mut syntax::Evidence<'_>) -> Option<()>,
) -> FeatureEvidence {
    if manifest.declared.is_empty() {
        return BTreeSet::new().into();
    }
    let mut evidence = syntax::Evidence::new(manifest);
    if scan(&mut evidence).is_none() {
        return FeatureEvidence::default();
    }
    let mut rules = evidence.finish();
    rules
        .always
        .extend(manifest.dependency_switches.iter().cloned());
    rules
        .when_active
        .retain(|feature, guards| !guards.is_empty() && !rules.always.contains(feature));
    let mut activated_by = BTreeMap::<&String, Vec<&String>>::new();
    for (parent, children) in &manifest.declared {
        for child in children {
            activated_by.entry(child).or_default().push(parent);
        }
    }
    // Walk only the aliases of each restriction. A package can have
    // thousands of unrelated features, including activation cycles.
    let aliases = |feature: &String| {
        let mut seen = BTreeSet::new();
        let mut pending = activated_by.get(feature).cloned().unwrap_or_default();
        while let Some(parent) = pending.pop() {
            if seen.insert(parent)
                && let Some(next) = activated_by.get(parent)
            {
                pending.extend(next);
            }
        }
        seen
    };
    for guards in rules.when_active.values_mut() {
        let inherited: BTreeSet<_> = guards.iter().flat_map(aliases).cloned().collect();
        guards.extend(inherited);
    }
    for cause in rules.always.iter().chain(rules.when_active.keys()) {
        for trigger in aliases(cause) {
            if trigger != cause && !rules.always.contains(trigger) {
                rules
                    .implies
                    .entry(trigger.clone())
                    .or_default()
                    .insert(cause.clone());
            }
        }
    }
    FeatureEvidence(Some(rules))
}

fn parse_manifest_features(manifest_toml: &str) -> Option<ManifestFeatures> {
    let value: toml::Value = toml::from_str(manifest_toml).ok()?;
    let table = value.as_table()?;
    let mut raw_features: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut explicit_dep_triggers = BTreeSet::new();
    let mut dependency_switches = BTreeSet::new();
    if let Some(features) = table.get("features").and_then(toml::Value::as_table) {
        for (name, list) in features {
            let mut items = Vec::new();
            {
                for value in list.as_array()? {
                    let entry = value.as_str()?;
                    if let Some(dep_name) = entry.strip_prefix("dep:") {
                        explicit_dep_triggers.insert(dep_name.to_owned());
                        dependency_switches.insert(name.clone());
                    } else if entry.contains('/') {
                        // Both dep/feature and dep?/feature can switch an
                        // existing dependency. A complete published chain
                        // only proves availability, not equivalence.
                        dependency_switches.insert(name.clone());
                    } else {
                        items.push(entry.to_owned());
                    }
                }
            }
            raw_features.insert(name.clone(), items);
        }
    }
    let mut dependencies = BTreeSet::new();
    let mut has_build_dependencies = false;
    collect_dep_tables(table, &mut |section, dep_key, dep_val| {
        dependencies.insert(dep_key.replace('-', "_"));
        has_build_dependencies |= section == "build-dependencies";
        let optional = dep_val
            .as_table()
            .and_then(|t| t.get("optional"))
            .and_then(toml::Value::as_bool)
            .unwrap_or(false);
        if optional && !explicit_dep_triggers.contains(dep_key) {
            dependency_switches.insert(dep_key.to_owned());
            raw_features.entry(dep_key.to_owned()).or_default();
        }
    });
    let known: BTreeSet<String> = raw_features.keys().cloned().collect();
    let declared = raw_features
        .into_iter()
        .map(|(k, vals)| (k, vals.into_iter().filter(|v| known.contains(v)).collect()))
        .collect();
    #[cfg(not(target_arch = "wasm32"))]
    let build_script_rel = match table.get("package").and_then(|p| p.get("build")) {
        Some(toml::Value::Boolean(false)) => None,
        Some(toml::Value::String(path)) => Some(path.clone()),
        _ => Some("build.rs".to_owned()),
    };
    Some(ManifestFeatures {
        declared,
        dependencies,
        dependency_switches,
        has_build_dependencies,
        #[cfg(not(target_arch = "wasm32"))]
        library: match table.get("lib").and_then(|lib| lib.get("path")) {
            Some(path) => path.as_str()?.into(),
            None => "src/lib.rs".into(),
        },
        #[cfg(not(target_arch = "wasm32"))]
        build_script_rel,
        #[cfg(not(target_arch = "wasm32"))]
        implicit_build_script: table
            .get("package")
            .and_then(|pkg| pkg.get("build"))
            .is_none(),
    })
}

fn collect_dep_tables(
    root: &toml::map::Map<String, toml::Value>,
    visit: &mut impl FnMut(&str, &str, &toml::Value),
) {
    let targets = root
        .get("target")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(|table| table.values().filter_map(toml::Value::as_table));
    for scope in std::iter::once(root).chain(targets) {
        for section in ["dependencies", "build-dependencies"] {
            if let Some(deps) = scope.get(section).and_then(toml::Value::as_table) {
                for (k, v) in deps {
                    visit(section, k, v);
                }
            }
        }
    }
}

/// Inspect an unpacked Cargo package directory on disk and return its
/// substitution evidence. Missing or unreadable inputs require an exact match.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn non_additive_features_in_package_dir(package_dir: &std::path::Path) -> FeatureEvidence {
    let Some(manifest) = std::fs::read_to_string(package_dir.join("Cargo.toml"))
        .ok()
        .and_then(|text| parse_manifest_features(&text))
    else {
        return FeatureEvidence::default();
    };
    scan_sources(&manifest, |evidence| {
        files::scan(package_dir, &manifest, evidence)
    })
}

/// Resolve unpacked `<cargo_home>/registry/src/*/<name>-<version>` directories
/// for `packages`. Require exact matches when a release is missing or ambiguous.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn non_additive_features_in_cargo_home(
    cargo_home: &std::path::Path,
    packages: &BTreeSet<(crate::identity::CrateName, crate::identity::CrateVersion)>,
) -> BTreeMap<(crate::identity::CrateName, crate::identity::CrateVersion), FeatureEvidence> {
    let mut out: BTreeMap<_, _> = packages
        .iter()
        .cloned()
        .map(|key| (key, FeatureEvidence::default()))
        .collect();
    let Ok(registries) = std::fs::read_dir(cargo_home.join("registry/src")) else {
        return out;
    };
    let Ok(registry_dirs) = registries
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()
    else {
        return out;
    };
    for ((name, version), evidence) in &mut out {
        let dir_name = format!("{name}-{version}");
        let mut candidates = registry_dirs
            .iter()
            .map(|dir| dir.join(&dir_name))
            .filter(|path| path.is_dir());
        if let Some(path) = candidates.next()
            && candidates.next().is_none()
        {
            *evidence = non_additive_features_in_package_dir(&path);
        }
    }
    out
}

/// Find the source package. An extracted registry package may contain
/// another manifest between its library root and the registry slot.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn enclosing_package_dir(source_file: &std::path::Path) -> Option<std::path::PathBuf> {
    let start = if source_file.is_dir() {
        source_file
    } else {
        source_file.parent()?
    };
    let mut slots = start
        .ancestors()
        .filter(|dir| crate::public_cache::is_registry_package_slot(dir));
    if let Some(slot) = slots.next() {
        return (slots.next().is_none() && slot.join("Cargo.toml").is_file())
            .then(|| slot.to_owned());
    }
    start
        .ancestors()
        .find(|dir| dir.join("Cargo.toml").is_file())
        .map(std::path::Path::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn non_additive_features_in_sources(
        manifest: &str,
        scripts: &[&str],
        rust: &[&str],
    ) -> BTreeSet<String> {
        let proof = super::non_additive_features_in_sources(manifest, scripts, rust);
        assert!(proof.0.is_some());
        parse_manifest_features(manifest)
            .unwrap()
            .declared
            .into_keys()
            .filter(|key| proof.rejects(key, &[]))
            .collect()
    }

    #[test]
    fn activation_cycles_do_not_hide_or_duplicate_restrictions() {
        let proof = super::non_additive_features_in_sources(
            "[features]\nfirst=['second']\nsecond=['first','third']\nthird=[]\nother=[]",
            &[],
            &[r#"pub const FLAG:bool=cfg!(feature="third");"#],
        );
        for key in ["first", "second", "third"] {
            assert!(proof.rejects(key, &[]));
        }
        assert!(!proof.rejects("first", &["third".into()]));
        assert!(!proof.rejects("other", &[]));
    }

    #[test]
    fn forwarding_to_a_dependency_can_change_an_unchanged_parent() {
        use crate::feature_sets::contains_additively;
        let manifest = r#"
[dependencies]
inner = {version="1", optional=true}
renamed = {package="other", version="1", optional=true}
[features]
strong = ["inner/behavior"]
weak = ["inner?/behavior"]
indirect = ["strong"]
explicit = ["dep:renamed"]
independent = []
"#;
        let proof = super::non_additive_features_in_sources(manifest, &[], &["pub fn f() {}"]);
        for extra in ["inner", "explicit", "strong", "indirect", "weak"] {
            let request = [extra.to_owned()];
            assert!(!contains_additively(&request, &[], &proof), "{extra}");
            assert!(contains_additively(&request, &request, &proof), "{extra}");
        }
        assert!(!contains_additively(
            &["inner".into(), "weak".into()],
            &["inner".into()],
            &proof
        ));
        assert!(contains_additively(
            &["independent".into(), "inner".into()],
            &["inner".into()],
            &proof
        ));
    }

    #[test]
    fn an_indirect_restriction_only_matters_if_the_cause_is_new() {
        use crate::feature_sets::contains_additively;
        let manifest = "[features]\nbase=[]\nextra=['base']\nfull=['extra']\nseparate=[]";
        let proof = super::non_additive_features_in_sources(
            manifest,
            &[],
            &[r#"pub fn enabled() -> bool { cfg!(feature="base") }"#],
        );
        let mut merged = FeatureEvidence::from(BTreeSet::from(["separate".into()]));
        merged.merge(serde_json::from_slice(&serde_json::to_vec(&proof).unwrap()).unwrap());
        let base = ["base".to_owned()];
        for feature in ["extra", "full"] {
            let larger = ["base".to_owned(), feature.to_owned()];
            assert!(!contains_additively(&[feature.to_owned()], &[], &merged));
            assert!(contains_additively(&larger, &base, &merged));
            assert!(!contains_additively(&larger, &[], &merged));
        }
        assert!(!contains_additively(
            &["base".into(), "separate".into()],
            &base,
            &merged
        ));
        merged.merge(BTreeSet::from(["full".into()]).into());
        assert!(!contains_additively(
            &["base".into(), "full".into()],
            &base,
            &merged
        ));
    }

    #[test]
    fn macro_arguments_can_supply_the_feature_predicate_itself() {
        let manifest = "[features]\nmode=[]";
        for source in [
            r#"macro_rules! choose { ($k:ident) => { cfg!($k = "mode") } } pub fn f() -> bool { choose!(feature) }"#,
            r#"macro_rules! choose { ($k:ident) => { #[cfg(not($k = "mode"))] pub fn f() {} } } choose!(feature);"#,
            r#"macro_rules! choose { ($k:ident) => { #[cfg_attr($k = "mode", path = "other.rs")] mod alt; } } choose!(feature);"#,
        ] {
            assert_eq!(
                super::non_additive_features_in_sources(manifest, &[], &[source]),
                FeatureEvidence::default()
            );
        }
    }

    #[test]
    fn missing_scan_only_serves_exact_sets_and_survives_merges() {
        let mut evidence = super::non_additive_features_in_sources("[bad", &[], &[]);
        let enabled = vec!["default".to_owned()];
        for _ in 0..2 {
            assert!(!crate::feature_sets::contains_additively(
                &enabled,
                &[],
                &evidence
            ));
            assert!(crate::feature_sets::contains_additively(
                &enabled, &enabled, &evidence
            ));
            evidence.merge(BTreeSet::new().into());
        }
        let mut known = FeatureEvidence::from(BTreeSet::new());
        known.merge(evidence);
        assert_eq!(known, FeatureEvidence::default());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn missing_scripts_and_unreadable_sources_are_not_additive() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let scan = || non_additive_features_in_package_dir(root);
        assert_eq!(scan(), FeatureEvidence::default());
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nbuild='gen.rs'\n[lib]\npath='lib.rs'\n[features]\nextra=[]",
        )
        .unwrap();
        std::fs::write(root.join("lib.rs"), "pub fn run() {}").unwrap();
        assert_eq!(scan(), FeatureEvidence::default());
        std::fs::write(root.join("gen.rs"), "fn main() {}").unwrap();
        assert_eq!(scan(), BTreeSet::new().into());
        std::fs::write(root.join("lib.rs"), [0xff]).unwrap();
        assert_eq!(scan(), FeatureEvidence::default());
    }

    #[test]
    fn nested_switches_and_literal_spellings_are_part_of_the_observed_program() {
        let manifest = "[features]\nmode=[]\nfull=['mode']\nextra=[]";
        let expected = BTreeSet::from(["full".to_owned(), "mode".to_owned()]);
        for source in [
            r#"mod private {
                #[cfg(not(feature="mode"))] fn value() -> i32 { 0 }
                #[cfg(feature="mode")] fn value() -> i32 { 1 }
                pub fn exported()->i32{value()}
            }
            pub use private::exported;"#,
            r#"#[cfg_attr(feature="mode", repr(C))] pub struct S(u32, u8);"#,
            r#"#[cfg_attr(feature="mode", doc="text", repr(C))] pub struct S(u8,u32);"#,
            r##"#[cfg(not(feature=r#"mode"#))] pub fn api(){}"##,
            r#"const CHAR: char = '"'; #[cfg(not(feature="mo\x64e"))] pub type Api=String;"#,
            r#"pub struct S { #[cfg(feature="mode")] pub field:u8 }"#,
            r#"fn f(){ let _ = cfg!{feature="mo\u{64}e"}; }"#,
            r#"mod private {#[cfg(not(feature="mode"))]pub fn f()->bool{false}} pub use private::f;"#,
        ] {
            assert_eq!(
                non_additive_features_in_sources(manifest, &[], &[source]),
                expected,
                "{source}"
            );
        }
        for source in [
            r##"const A:&str=r#"#[cfg(not(feature="mode"))] pub type Api=u8;"#;"##,
            r#"/* outer /* inner */ #[cfg(not(feature="mode"))] pub type Disabled=u32; */"#,
            r#"pub fn api(){} #[cfg(feature="extra")]pub fn additional(){}"#,
        ] {
            assert!(non_additive_features_in_sources(manifest, &[], &[source]).is_empty());
        }
        assert_eq!(
            super::non_additive_features_in_sources(manifest, &[], &["fn f(){"]),
            FeatureEvidence::default()
        );
    }

    #[test]
    fn member_gates_can_change_the_contract_or_the_implementation() {
        use crate::feature_sets::contains_additively;
        let manifest = "[features]\nmode=[]\nfull=['mode']\nextra=[]";
        for source in [
            r#"pub trait Api { #[cfg(not(feature="mode"))] fn existing(&self); }"#,
            r#"pub unsafe trait Api { #[cfg(feature="mode")] type Output; }"#,
            r#"trait Api { #[cfg(feature="mode")] const REQUIRED: usize; }"#,
            r#"pub trait Api { #[cfg(feature="mode")] fn added(&self); }"#,
            r#"impl Api for T { #[cfg(feature="mode")] fn value(&self) -> u8 { 1 } }"#,
            r#"#[cfg(feature="mode")] unsafe impl Api for T {}"#,
            r#"#[cfg(feature="mode")] default unsafe impl Api for T {}"#,
            r#"impl T { #[cfg(not(feature="mode"))] pub fn existing(&self) {} }"#,
            r#"pub struct S; #[allow(dead_code)] impl S { #[cfg(feature="mode")] pub fn added(&self){} }"#,
            r#"pub trait Api: Bound<{1}> { #[cfg(feature="mode")] type Item; }"#,
            r#"pub struct S<const N:usize={2}> { #[cfg(feature="mode")] pub field:u8 }"#,
            r#"pub fn f() -> [u8; {1}] { #[cfg(feature="mode")] return [1]; [0] }"#,
            r#"pub const VALUE:u8 = { #[cfg(feature="mode")] let x=1; 0 };"#,
            r#"#![cfg(not(feature="mode"))] fn private() {} pub fn api() {}"#,
            r#"mod inner { #![cfg(feature="mode")] }"#,
        ] {
            let proof = super::non_additive_features_in_sources(manifest, &[], &[source]);
            for key in ["mode", "full"] {
                let selected = [key.to_owned()];
                assert!(!contains_additively(&selected, &[], &proof), "{source}");
                assert!(
                    contains_additively(&selected, &selected, &proof),
                    "{source}"
                );
            }
            assert!(
                contains_additively(&["extra".into()], &[], &proof),
                "{source}"
            );
        }
    }

    #[test]
    fn gated_bindings_and_implementations_can_change_existing_calls() {
        use crate::feature_sets::contains_additively;
        let manifest = "[features]\nmode=[]\nextra=[]\nfull=['mode']";
        for source in [
            r#"use base::*; #[cfg(feature="mode")] use opt::pick; fn f(){pick()}"#,
            r#"use base::*; #[cfg(feature="mode")] pub use opt::pick; fn f(){pick()}"#,
            r#"use base::*; #[cfg(feature="mode")] pub(crate) use other::f as pick; fn f(){pick()}"#,
            r#"#[cfg(feature="mode")] use opt::{pick}; fn f(){pick()}"#,
            r#"#[cfg(feature="mode")] use opt::*; fn f(){drop(())}"#,
            r#"#[cfg(feature="mode")] use opt::Trait; fn f(s:S){s.method()}"#,
            r#"#[cfg(not(feature="mode"))] use opt::Trait as Other; fn f(){S::method()}"#,
            r#"#[cfg(feature="mode")] use opt::Trait as _; fn f(s:S){s.method()}"#,
            r#"#[cfg(feature="mode")] pub use std::io::Read;"#,
            r#"#[cfg(feature="mode")] pub use std::io::Read as Alias;"#,
            r#"mod inner { pub use std::io::Read as Inner; } #[cfg(feature="mode")] pub use inner::Inner as Export;"#,
            r#"mod inner { pub trait Pick {} } #[cfg(feature="mode")] pub use inner::Pick as Export;"#,
            r#"use base::*; #[cfg(feature="mode")] fn r#pick(){} fn f(){pick()}"#,
            r#"use base::*; #[cfg(feature="mode")] pub const unsafe extern "C" fn pick(){} fn f(){unsafe {pick()}}"#,
            r#"use base::*; #[cfg(feature="mode")] mod chosen {} fn f(){chosen::pick()}"#,
            r#"#[cfg(feature="mode")] mod String {pub fn new(){}} fn f(){String::new()}"#,
            r#"#[cfg(feature="mode")] mod std {pub mod mem {pub fn size_of<T>()->usize {1}}} pub use std::mem::size_of;"#,
            r#"#[cfg(feature="mode")] pub fn r#drop(_:())->u8 {1}"#,
            r#"#[cfg(feature="mode")] pub use crate::helpers::choose as size_of_val;"#,
            r#"#[cfg(feature="mode")] pub struct Option;"#,
            r#"#[cfg(feature="mode")] pub type u8 = u16;"#,
            r#"#[cfg(feature="mode")] pub trait IntoFuture {}"#,
            r#"#[cfg(feature="mode")] pub(crate) mod m { impl super::Api for super::S{} }"#,
            r#"#[cfg(feature="mode")] mod m { use super::S as T; impl super::Api for T {} }"#,
            r#"#[cfg(feature="mode")] mod m { mod bump { impl crate::Api for crate::S {} } }"#,
            r#"#[cfg(feature="mode")] mod m { struct T; impl<T> super::Api for T {} }"#,
            r#"#[cfg(feature="mode")] mod m { struct T; impl super::Api for super::T {} }"#,
            r#"#[cfg(feature="mode")] mod m { impl super::S { pub fn get(&self){} } }"#,
            r#"#[cfg(feature="mode")] mod m { fn f(){impl super::Api for super::S{}} }"#,
            r#"#[cfg(feature="mode")] mod m { include_items!(); }"#,
            r#"#[cfg(feature="mode")] const _:() = { impl Api for S{} };"#,
            r#"#[cfg(feature="mode")] const NEW:() = { impl Api for S{} };"#,
            r#"#[cfg(feature="mode")] fn f(){impl Api for S{}}"#,
            r#"#[cfg(feature="mode")] #[global_allocator] static HEAP: Alloc = Alloc;"#,
            r#"#[cfg(feature="mode")] #[link(name="native")] unsafe extern "C" {}"#,
            r#"#[cfg(feature="mode")] #[custom] pub struct New;"#,
            r#"#[cfg(feature="mode")] invoke!();"#,
            r#"macro_rules! f {()=>{impl Api for S {}}} #[cfg(feature="mode")] fn extra(){ f!(); }"#,
            r#"#[cfg(feature="mode")] mod m { fn extra(){ f!{} } } macro_rules! f {()=>{impl Api for S {}}}"#,
            r#"#[cfg(feature="mode")] mod external;"#,
        ] {
            let proof = super::non_additive_features_in_sources(manifest, &[], &[source]);
            for key in ["mode", "full"] {
                let selected = [key.to_owned()];
                assert!(!contains_additively(&selected, &[], &proof), "{source}");
                assert!(
                    contains_additively(&selected, &selected, &proof),
                    "{source}"
                );
            }
            assert!(
                contains_additively(&["extra".into()], &[], &proof),
                "{source}"
            );
        }
    }

    #[test]
    fn method_additions_depend_on_whether_the_type_already_exists() {
        use crate::feature_sets::contains_additively;
        let manifest = "[features]\na=[]\nb=[]\nmore=['a']\nbase=['b']\nextra=[]";
        let source = r#"#[cfg(any(feature="a",feature="b"))] pub mod api {
            pub struct Value;
            impl Value {
                #[cfg(feature="a")] pub fn added(&self) {}
            }
        }"#;
        let proof = super::non_additive_features_in_sources(manifest, &[], &[source]);
        for new in ["a", "more"] {
            assert!(contains_additively(&[new.into()], &[], &proof));
            for prior in ["b", "base"] {
                let mut selected = [new.to_owned(), prior.to_owned()];
                selected.sort();
                assert!(!contains_additively(&selected, &[prior.into()], &proof));
                assert!(contains_additively(&selected, &selected, &proof));
            }
        }
        for unguarded in [
            r#"#[cfg(feature="a")] mod first {} mod second {pub struct S; impl S {#[cfg(feature="a")] pub fn added(){}}}"#,
            r#"#[cfg(any(unix,feature="a"))] mod api {pub struct S; impl S {#[cfg(feature="a")] pub fn added(&self){}}}"#,
        ] {
            let proof = super::non_additive_features_in_sources(manifest, &[], &[unguarded]);
            assert!(!contains_additively(&["a".into()], &[], &proof));
        }
    }

    #[test]
    fn independent_exports_still_allow_additive_features() {
        for source in [
            r#"pub mod outer { mod inner { #[cfg(feature="mode")] pub fn added(){} } }"#,
            r#"pub mod new { pub fn f() {} } #[cfg(feature="mode")] pub use new::f;"#,
            r#"#[cfg(feature="mode")] pub mod new { pub struct S; impl S { #[cfg(feature="mode")] pub fn added(&self){} } }"#,
            r#"pub trait Api { fn f(&self); } #[cfg(feature="mode")] pub trait Extra {}"#,
            r#"#![cfg_attr(not(feature="mode"), no_std)] pub fn f(){}"#,
        ] {
            assert!(
                non_additive_features_in_sources("[features]\nmode=[]", &[], &[source]).is_empty(),
                "{source}"
            );
        }
    }

    #[test]
    fn macro_switches_follow_the_invocation_and_dependency_alias() {
        let manifest = r#"
[features]
dynamic = []
extra = []
full = ["dynamic"]
[target.'cfg(unix)'.dependencies]
dyn-loader = { package = "loader", version = "1" }
"#;
        let expected = BTreeSet::from(["dynamic".into(), "full".into()]);
        let scan = |source| non_additive_features_in_sources(manifest, &[], &[source]);
        for source in [
            r#"dyn_loader::interface!(feature="dynamic", Api);"#,
            r#"dyn_loader::interface!(Api, feature="dynamic");"#,
            r#"custom! { Api, feature = "dynamic" }"#,
            r#"use dyn_loader::interface as bindings; bindings! { feature = "dynamic", Api }"#,
            r#"#[cfg(not(feature = "dynamic"))] pub fn call() { }"#,
        ] {
            assert_eq!(scan(source), expected, "{source}");
        }
        for source in [
            r#"dyn_loader::interface!(Api, "lib");"#,
            r"dyn_loader :: nested :: interface ! { Api }",
            r"use dyn_loader::interface as bindings; bindings!(Api);",
            r"use ffi::load as binding; use dyn_loader::{nested as ffi}; binding!(Api);",
            r"extern crate dyn_loader as ffi; ffi::bind!(Api);",
            r#"extern "C" fn handle() {} use dyn_loader::*; binding!(Api);"#,
            r"#[macro_use] extern crate dyn_loader; binding!(Api);",
            r"use dyn_loader::{nested::{self as lib}}; lib::binding!(Api);",
        ] {
            assert_eq!(
                scan(source),
                BTreeSet::from(["dynamic".into(), "extra".into(), "full".into()]),
                "{source}"
            );
        }
        assert!(scan(r#"#[cfg(feature="extra")] pub fn extra() {}"#).is_empty());
        assert!(scan(r"// dyn_loader::interface!(Api);").is_empty());
        assert!(scan(r"use dyn_loader::sync::AtomicBool; use std::{sync::atomic::AtomicBool,panic::{RefUnwindSafe,UnwindSafe}}; panic!();").is_empty());
        assert!(scan(r"use {dyn_loader::helper,core::panic}; panic!();").is_empty());
        assert!(scan(r#"const DOC: &str = "dyn_loader::interface!(Api);";"#).is_empty());
        assert!(scan(r##"const DOC: &str = r#"use dyn_loader::interface; cfg!(feature="extra")"#; interface!(Api);"##).is_empty());
        let gates = scan("dyn_loader::interface!(Api);").into();
        let feature = vec!["dynamic".to_owned()];
        assert!(!crate::feature_sets::contains_additively(
            &feature,
            &[],
            &gates
        ));
        assert!(crate::feature_sets::contains_additively(
            &feature, &feature, &gates
        ));
    }

    #[test]
    fn build_helpers_and_generated_files_preserve_feature_switches() {
        let manifest = r#"
[features]
native-backend = []
native_backend = []
default = ["native-backend"]
docs = []
"#;
        let with_helper = format!(
            "{manifest}\n[target.'cfg(unix)'.build-dependencies]\ntool = {{ package = \"builder\", version = \"1\" }}"
        );
        let scan = |manifest, source| non_additive_features_in_sources(manifest, &[source], &[]);
        let backend = BTreeSet::from(["native-backend".into(), "default".into()]);
        assert_eq!(
            scan(
                &with_helper,
                r#"fn main() { if cfg!(feature="native-backend") { tool::link(); } }"#
            ),
            backend
        );
        assert_eq!(
            scan(
                manifest,
                r#"fn main() { if cfg!(feature="native-backend") { write_to(env!("OUT_DIR")); } }"#
            ),
            backend
        );
        assert_eq!(
            scan(
                manifest,
                r#"fn main() { if std::env::var_os("CARGO_FEATURE_NATIVE_BACKEND").is_some() { println!("cargo::rustc-env=MODE=x"); } }"#
            ),
            BTreeSet::from([
                "native-backend".into(),
                "native_backend".into(),
                "default".into()
            ])
        );
    }

    #[test]
    fn private_bindings_used_by_an_export_restrict_substitution() {
        for source in [
            r#"#[cfg(not(feature="mode"))] mod backend; pub fn get(){ backend::get() }"#,
            r#"pub fn get(){ read() } #[cfg(not(feature="mode"))] use fallback::get as read;"#,
            r#"#[cfg(not(feature="mode"))] use fallback::{get,read}; pub fn f(){ get() }"#,
            r#"#[cfg(not(feature="mode"))] use fallback::*; pub fn f(){ get() }"#,
            r#"#[cfg(not(feature="mode"))] async fn get(){} pub async fn f(){get().await}"#,
            r#"#[cfg_attr(feature="mode", path="other.rs")] mod code; pub use code::f;"#,
            r#"#[cfg(any(feature="backend",not(feature="mode")))] mod imp; pub use imp::f;"#,
        ] {
            let blocked =
                non_additive_features_in_sources("[features]\nmode=[]\nbackend=[]", &[], &[source]);
            assert!(blocked.contains("mode"), "{source}");
        }
    }

    #[test]
    fn disabling_a_conditional_implementation_matters_only_when_active() {
        use crate::feature_sets::contains_additively;
        let source = r#"#[cfg(all(feature="fallback", not(feature="mode")))] mod backend { pub fn api() {} }
            #[cfg(feature="mode")] mod backend { pub fn api() {} }
            #[cfg(any(feature="mode", feature="fallback"))] pub use backend::api;"#;
        let manifest = "[features]\nmode=[]\nfallback=[]\nextra=[]\ndefault=['mode']";
        let evidence = super::non_additive_features_in_sources(manifest, &[], &[source]);
        let encoded = serde_json::to_vec(&evidence).unwrap();
        let mut merged = FeatureEvidence::from(BTreeSet::new());
        merged.merge(serde_json::from_slice(&encoded).unwrap());
        let wanted = vec!["fallback".to_owned()];
        for proof in [evidence, merged] {
            for added in ["mode", "default"] {
                let mut union = vec![added.to_owned(), "fallback".to_owned()];
                union.sort();
                assert!(!contains_additively(&union, &wanted, &proof));
                assert!(contains_additively(&[added.to_owned()], &[], &proof));
            }
            assert!(contains_additively(
                &["extra".into(), "fallback".into()],
                &wanted,
                &proof
            ));
            assert!(contains_additively(&wanted, &wanted, &proof));
        }
    }

    #[test]
    fn scripts_cannot_hide_feature_reads_or_changed_library_cfgs() {
        let manifest = "[features]\nmode=[]\nextra=[]";
        for source in [
            r"fn main(){for (key, _) in std::env::vars_os() { set_mode(key); }}",
            r#"fn main(){ let key = format!("CARGO_FEATURE_{}", flag()); set_mode(std::env::var(key)); }"#,
            r"use std::env::var_os as read; fn main() { set_mode(read(key())); }",
            r"mod build_helpers; fn main(){ build_helpers::run(); }",
        ] {
            assert_eq!(
                non_additive_features_in_sources(manifest, &[source], &[]).len(),
                2,
                "{source}"
            );
        }
        let script =
            r#"fn main(){ if cfg!(feature="mode") { println!("cargo::rustc-cfg=other"); }}"#;
        for library in [
            r"pub fn f()->bool { cfg!(other) }",
            r"#[cfg(not(other))] pub fn f(){}",
        ] {
            assert_eq!(
                non_additive_features_in_sources(manifest, &[script], &[library]),
                BTreeSet::from(["mode".to_owned()])
            );
        }
    }

    #[test]
    fn same_name_does_not_prove_that_two_definitions_are_interchangeable() {
        for (enabled, disabled) in [
            ("pub fn value()->u32{1}", "pub fn value()->u32{2}"),
            ("pub const VALUE:u32=1;", "pub const VALUE:u32=2;"),
            ("pub use a::Value;", "pub use b::Value;"),
            ("pub type Value=u32;", "pub type Value=u64;"),
            ("pub struct Value(u8);", "pub struct Value(u16);"),
            (
                "#[macro_export] macro_rules! val { () => {1} }",
                "#[macro_export] macro_rules! val { () => {0} }",
            ),
        ] {
            let source = format!(
                r#"#[cfg(feature="switch")] {enabled}
                #[cfg(not(feature="switch"))] {disabled}"#
            );
            assert_eq!(
                non_additive_features_in_sources(
                    "[features]\nswitch=[]\nextra=[]",
                    &[],
                    &[&source]
                ),
                BTreeSet::from(["switch".to_owned()]),
                "{source}"
            );
        }
    }

    #[test]
    fn features_switching_existing_functions_are_not_additive() {
        let features = non_additive_features_in_sources(
            "[features]\nunicode-perl=[]\nmode=[]\nextra=[]",
            &[],
            &[r#"pub fn parse() -> bool {
                #[cfg(not(feature="unicode-perl"))] fn imp()->bool { false }
                #[cfg(feature="unicode-perl")] fn imp()->bool { true }
                imp() || cfg!(feature="mode")
            }
            #[cfg(feature="extra")] pub fn added() {}"#],
        );
        assert_eq!(
            features,
            BTreeSet::from(["mode".into(), "unicode-perl".into()])
        );
    }

    #[test]
    fn detects_yeslogic_fontconfig_sys_dlopen_pattern() {
        let cargo_toml = r#"
[package]
name = "yeslogic-fontconfig-sys"
version = "6.0.1"

[features]
dlopen = []

[dependencies.dlib]
version = "0.5.0"
"#;
        let build_rs = r#"
fn main() {
    let dlopen = std::env::var_os("RUST_FONTCONFIG_DLOPEN").is_some();
    if !(dlopen || cfg!(feature = "dlopen")) {
        println!("cargo:rustc-link-lib=fontconfig");
    }
}
"#;
        let lib_rs = r#"
dlib::external_library!(Fc, "fontconfig",
    functions:
        fn FcFontSetDestroy(*mut ()) -> ()
);
"#;
        assert_eq!(
            non_additive_features_in_sources(cargo_toml, &[build_rs], &[lib_rs]),
            BTreeSet::from(["dlopen".to_owned()])
        );
    }

    #[test]
    fn detects_negated_cfg_compile_error_and_transitive_default() {
        let cargo_toml = r#"
[package]
name = "sample"
version = "1.0.0"

[features]
default = ["dlopen"]
dlopen = []
pure_add = []
backend_a = []
backend_b = []
"#;
        let lib_rs = r##"
// #[cfg(not(feature = "pure_add"))] in a comment is ignored
const DOC: &str = "#[cfg(not(feature = \"pure_add\"))]";

#[cfg(not(feature = "dlopen"))]
pub fn linked_only() {}

#[cfg(all(feature = "backend_a", feature = "backend_b"))]
compile_error!("cannot enable both backends");

#[cfg(feature = "pure_add")]
pub fn extra_helper() {}
"##;
        assert_eq!(
            non_additive_features_in_sources(cargo_toml, &[], &[lib_rs]),
            BTreeSet::from([
                "backend_a".to_owned(),
                "backend_b".to_owned(),
                "default".to_owned(),
                "dlopen".to_owned(),
            ])
        );
    }

    #[test]
    fn keeps_private_no_std_fallbacks_and_cfg_only_build_scripts_additive() {
        let once_cell_toml = r#"
[package]
name = "once_cell"
version = "1.21.4"

[features]
default = ["std"]
std = ["alloc"]
alloc = ["race"]
race = []
critical-section = []
parking_lot = []
portable-atomic = []
"#;
        let once_cell_lib = r#"
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(all(feature = "critical-section", not(feature = "std")))]
#[path = "imp_cs.rs"]
mod imp {}

#[cfg(all(feature = "std", not(feature = "parking_lot")))]
#[path = "imp_std.rs"]
mod imp {}

#[cfg(not(feature = "portable-atomic"))]
use core::sync::atomic;

#[cfg(not(feature = "std"))]
pub(crate) fn internal_helper() {}
"#;
        assert!(
            non_additive_features_in_sources(once_cell_toml, &[], &[once_cell_lib]).is_empty(),
            "once_cell's no_std and private-module fallbacks are additive"
        );

        let proc_macro2_toml = r#"
[package]
name = "proc-macro2"
version = "1.0.107"

[features]
default = ["proc-macro"]
proc-macro = []
span-locations = []
"#;
        let proc_macro2_build = r#"
fn main() {
    if cfg!(feature = "span-locations") {
        println!("cargo:rustc-cfg=span_locations");
    }
    if !cfg!(feature = "proc-macro") {
        println!("cargo:rerun-if-changed=build.rs");
        return;
    }
    println!("cargo:rustc-cfg=wrap_proc_macro");
}
"#;
        assert!(
            non_additive_features_in_sources(proc_macro2_toml, &[proc_macro2_build], &[""])
                .is_empty(),
            "cfg-only build scripts without native link directives remain additive"
        );

        let paired_pub_lib = r#"
#[cfg(feature = "std")]
pub struct IndexMap<K, V, S = ()>(core::marker::PhantomData<(K, V, S)>);
#[cfg(not(feature = "std"))]
pub struct IndexMap<K, V, S>(core::marker::PhantomData<(K, V, S)>);

#[cfg(feature = "std")]
#[macro_export]
macro_rules! helper_macro { () => { 1 }; }
#[cfg(not(feature = "std"))]
#[macro_export]
macro_rules! helper_macro { () => { 0 }; }
"#;
        assert_eq!(
            non_additive_features_in_sources(once_cell_toml, &[], &[paired_pub_lib]),
            BTreeSet::from(["std".into(), "default".into()])
        );

        let utf8_edge_lib = r#"
const UNITS: &str = "m⁻²";
mod inner {}

#[cfg(feature = "std")]
fn helper() -> &'static str { "⁻" }

#[cfg(all(feature = "std", not(feature = "parking_lot")))]
pub extern "C\"⁻" fn escaped_abi() {}
"#;
        assert_eq!(
            non_additive_features_in_sources(once_cell_toml, &[], &[utf8_edge_lib]),
            BTreeSet::from(["parking_lot".to_owned()])
        );
    }
}
