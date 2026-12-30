//! Follow the library's module declarations. A path attribute can select
//! any source file in the package, regardless of its directory or suffix.
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use cap_std::{ambient_authority, fs::Dir};
use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::ManifestFeatures;
use super::syntax::{Evidence, ident, name, punct, string, symbol};

pub(super) fn scan(
    root: &Path,
    manifest: &ManifestFeatures,
    evidence: &mut Evidence<'_>,
) -> Option<()> {
    let package = Dir::open_ambient_dir(root, ambient_authority()).ok()?;
    if let Some(path) = &manifest.build_script_rel {
        match package.read_to_string(path) {
            Ok(source) => evidence.script(&source)?,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && manifest.implicit_build_script => {}
            Err(_) => return None,
        }
    }
    let mut seen = BTreeSet::new();
    let mut pending = vec![(Source::root(&package, &manifest.library)?, BTreeSet::new())];
    while let Some((source, gates)) = pending.pop() {
        let first = seen.insert(source.clone());
        if !first && gates.is_empty() {
            continue;
        }
        let text = package.read_to_string(&source.file).ok()?;
        let tokens = text.parse::<TokenStream>().ok()?;
        // The same source may also be selected through a different gate.
        // Inspect each selection but count its bindings only once.
        evidence.module(&gates, &tokens);
        if !first {
            continue;
        }
        if text.contains("mod") {
            modules(&package, tokens.clone(), &source, &mut pending)?;
        }
        evidence.walk_file(tokens)?;
    }
    Some(())
}

// In foo.rs, an explicit path is relative to the containing directory,
// but an ordinary child lives in foo/. A crate root, a mod.rs file and
// an explicit file own their directory (Rust Reference, Modules).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Source {
    file: PathBuf,
    children: PathBuf,
}

impl Source {
    fn root(package: &Dir, file: &Path) -> Option<Self> {
        // rustc resolves submodules beside the path it opened, even when
        // the final component is a symlink to a file in another directory.
        let parent = file.parent()?;
        let children = package
            .canonicalize(if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            })
            .ok()?;
        Some(Self {
            file: children.join(file.file_name()?),
            children,
        })
    }

    fn ordinary(package: &Dir, directory: &Path, module: &str) -> Option<Self> {
        let children = directory.join(module);
        let flat = children.with_extension("rs");
        let nested = children.join("mod.rs");
        match (
            package.try_exists(&flat).ok()?,
            package.try_exists(&nested).ok()?,
        ) {
            (true, false) => {
                let mut result = Self::root(package, &flat)?;
                result.children.push(module);
                Some(result)
            }
            (false, true) => Self::root(package, &nested),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Selectors {
    paths: Vec<String>,
    unconditional: bool,
    gates: BTreeSet<String>,
}

impl Selectors {
    fn enqueue(
        self,
        package: &Dir,
        dir: &Directory,
        module: Option<String>,
        pending: &mut Vec<(Source, BTreeSet<String>)>,
    ) -> Option<()> {
        if !self.unconditional {
            pending.push((
                Source::ordinary(package, &dir.ordinary, &module?)?,
                self.gates.clone(),
            ));
        }
        for path in self.paths {
            pending.push((
                Source::root(package, &dir.explicit.join(path))?,
                self.gates.clone(),
            ));
        }
        Some(())
    }

    fn record(&mut self, attr: TokenStream) -> Option<()> {
        let mut pending = vec![(attr, false)];
        while let Some((stream, conditional)) = pending.pop() {
            let tokens: Vec<_> = stream.into_iter().collect();
            if symbol(tokens.first(), "cfg") {
                let [_, TokenTree::Group(condition)] = tokens.as_slice() else {
                    return None;
                };
                self.gates
                    .extend(super::syntax::features(condition.stream())?);
            } else if symbol(tokens.first(), "path") {
                let [_, eq, path] = tokens.as_slice() else {
                    return None;
                };
                if !punct(Some(eq), '=') {
                    return None;
                }
                self.paths.push(string(path)?);
                self.unconditional |= !conditional;
            } else if symbol(tokens.first(), "cfg_attr") {
                let [_, TokenTree::Group(group)] = tokens.as_slice() else {
                    return None;
                };
                let items: Vec<_> = group.stream().into_iter().collect();
                for item in items.split(|token| punct(Some(token), ',')).skip(1) {
                    pending.push((item.iter().cloned().collect(), true));
                }
            }
        }
        Some(())
    }
}

struct Directory {
    ordinary: PathBuf,
    explicit: PathBuf,
}

fn modules(
    package: &Dir,
    tokens: TokenStream,
    source: &Source,
    pending: &mut Vec<(Source, BTreeSet<String>)>,
) -> Option<()> {
    let root = Directory {
        ordinary: source.children.clone(),
        explicit: source.file.parent()?.to_owned(),
    };
    let mut stack = vec![(tokens, Some(Rc::new(root)))];
    while let Some((stream, directory)) = stack.pop() {
        let mut tokens = stream.into_iter().peekable();
        let mut selectors = Selectors::default();
        while let Some(token) = tokens.next() {
            if punct(Some(&token), '#')
                && matches!(tokens.peek(), Some(TokenTree::Group(attr)) if attr.delimiter() == Delimiter::Bracket)
            {
                let Some(TokenTree::Group(attr)) = tokens.next() else {
                    return None;
                };
                selectors.record(attr.stream())?;
                continue;
            }
            if !ident(Some(&token), "pub") && !ident(Some(&token), "mod") {
                selectors.gates.clear();
            }
            if punct(tokens.peek(), '!') && symbol(Some(&token), "macro_rules") {
                tokens.next();
                name(&tokens.next()?)?;
                let TokenTree::Group(body) = tokens.next()? else {
                    return None;
                };
                // A macro can expand in a different module. Its definition
                // directory is not evidence for the caller's file inputs.
                stack.push((body.stream(), None));
            } else if punct(Some(&token), '!') && matches!(tokens.peek(), Some(TokenTree::Group(_)))
            {
                let Some(TokenTree::Group(body)) = tokens.next() else {
                    return None;
                };
                stack.push((body.stream(), None));
            } else if punct(Some(&token), '$') && matches!(tokens.peek(), Some(TokenTree::Ident(_)))
            {
                // A macro parameter such as `$mod:ident` is not a declaration.
                tokens.next();
            } else if ident(Some(&token), "mod") {
                let name_token = tokens.next()?;
                let module = if punct(Some(&name_token), '$') {
                    // Inline macro bodies can still be inspected. A file
                    // under an unknown directory cannot be resolved.
                    name(&tokens.next()?)?;
                    None
                } else {
                    Some(name(&name_token)?)
                };
                let end = tokens.next()?;
                if punct(Some(&end), ';') {
                    selectors.enqueue(package, directory.as_ref()?, module, pending)?;
                } else if let TokenTree::Group(body) = end
                    && body.delimiter() == Delimiter::Brace
                {
                    let mut inline = |path: Option<PathBuf>| {
                        let dir = path.map(|path| {
                            Rc::new(Directory {
                                ordinary: path.clone(),
                                explicit: path,
                            })
                        });
                        stack.push((body.stream(), dir));
                    };
                    if !selectors.unconditional {
                        inline(
                            directory
                                .as_ref()
                                .zip(module)
                                .map(|(dir, name)| dir.ordinary.join(name)),
                        );
                    }
                    for path in selectors.paths {
                        inline(directory.as_ref().map(|dir| dir.explicit.join(path)));
                    }
                } else {
                    return None;
                }
                selectors = Selectors::default();
            } else if ident(Some(&token), "pub") {
                if matches!(tokens.peek(), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
                {
                    tokens.next();
                }
            } else if !selectors.paths.is_empty() {
                return None;
            } else if let TokenTree::Group(group) = token {
                stack.push((group.stream(), directory.clone()));
            }
        }
        if !selectors.paths.is_empty() {
            return None;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use crate::feature_sets::contains_additively;
    use crate::non_additive::{FeatureEvidence, non_additive_features_in_package_dir};

    fn inspect(manifest: &str, sources: &[(&str, &str)]) -> FeatureEvidence {
        let dir = tempfile::tempdir().unwrap();
        let package = dir.path().join("package");
        fs::create_dir(&package).unwrap();
        fs::write(package.join("Cargo.toml"), manifest).unwrap();
        for (path, text) in sources {
            let file = package.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, text).unwrap();
        }
        non_additive_features_in_package_dir(&package)
    }

    const MANIFEST: &str = "[features]\nmode=[]\nextra=[]\nfull=['mode']";
    const SWITCH: &str = r#"pub fn value() -> bool { cfg!(feature = "mode") }"#;

    fn restricted(proof: &FeatureEvidence) {
        for feature in ["mode", "full"] {
            let request = [feature.to_owned()];
            assert!(!contains_additively(&request, &[], proof));
            assert!(contains_additively(&request, &request, proof));
        }
        assert!(contains_additively(&["extra".into()], &[], proof));
    }

    #[test]
    fn an_unreferenced_module_can_install_an_implementation() {
        let ambient = "impl crate::Api for crate::S {}";
        for declaration in [
            r#"#[cfg(feature="mode")] mod branch;"#,
            r#"#[cfg(feature="mode")] #[path="branch.rs"] pub(crate) mod implementation;"#,
            r#"#[cfg(feature="mode")] #[path="branch.rs"] pub(in crate) mod external;
                #[path="branch.rs"] mod common;"#,
            r#"#[path="branch.rs"] mod common;
                #[cfg(feature="mode")] #[path="branch.rs"] mod external;"#,
            r#"#[cfg(feature="mode")] #[path="branch.rs"] mod first;
                #[cfg(feature="mode")] #[path="branch.rs"] mod second;"#,
        ] {
            restricted(&inspect(
                MANIFEST,
                &[("src/lib.rs", declaration), ("src/branch.rs", ambient)],
            ));
        }
        restricted(&inspect(
            MANIFEST,
            &[
                (
                    "src/lib.rs",
                    r#"pub mod outer { #[cfg(feature="mode")] mod branch; }"#,
                ),
                ("src/outer/branch.rs", ambient),
            ],
        ));
        let allowed = inspect(
            MANIFEST,
            &[
                (
                    "src/lib.rs",
                    r#"#[cfg(feature="mode")] #[path="src.in"] mod branch;"#,
                ),
                ("src/src.in", "pub struct New; impl crate::Api for New {}"),
            ],
        );
        assert!(contains_additively(&["mode".into()], &[], &allowed));
    }

    #[test]
    fn cargo_library_path_and_explicit_modules_can_select_any_source_file() {
        let custom = "[lib]\npath='examples/api.in'\n[features]\nmode=[]\nextra=[]\nfull=['mode']";
        restricted(&inspect(custom, &[("examples/api.in", SWITCH)]));
        restricted(&inspect(
            custom,
            &[
                (
                    "examples/api.in",
                    r#"#[r#path = "../tests/implementation.txt"] pub mod code;"#,
                ),
                (
                    "tests/implementation.txt",
                    r#"#[r#cfg(r#not(r#feature="mode"))] pub fn value() {}"#,
                ),
                (
                    "tests/unrelated.rs",
                    r#"pub fn v() -> bool { cfg!(feature="extra") }"#,
                ),
            ],
        ));
        restricted(&inspect(
            MANIFEST,
            &[
                ("src/lib.rs", "pub mod tests;"),
                ("src/tests/mod.rs", SWITCH),
            ],
        ));
    }

    #[test]
    fn conditional_paths_scan_every_possible_source() {
        for (default, alternative) in [(SWITCH, ""), ("", SWITCH)] {
            restricted(&inspect(
                MANIFEST,
                &[
                    (
                        "src/lib.rs",
                        r#"#[r#cfg_attr(unix, cfg_attr(target_os="linux", path="other.inc"))] pub mod implementation;"#,
                    ),
                    ("src/other.inc", alternative),
                    ("src/implementation.rs", default),
                ],
            ));
        }
    }

    #[test]
    fn relative_paths_follow_the_declaring_module() {
        for (outer, file) in [
            ("pub mod inner;", "src/outer/inner.rs"),
            (r#"#[path="other.inc"] pub mod inner;"#, "src/other.inc"),
            (
                r#"pub mod inline { #[path="other.inc"] pub mod inner; }"#,
                "src/outer/inline/other.inc",
            ),
            (
                r#"#[path="directory"] pub mod inline { #[path="other.inc"] pub mod inner; }"#,
                "src/directory/other.inc",
            ),
        ] {
            restricted(&inspect(
                MANIFEST,
                &[
                    ("src/lib.rs", "pub mod outer;"),
                    ("src/outer.rs", outer),
                    (file, SWITCH),
                ],
            ));
        }
        restricted(&inspect(
            MANIFEST,
            &[
                ("src/lib.rs", r#"#[path="other/entry.in"] pub mod outer;"#),
                ("src/other/entry.in", "pub mod inner;"),
                ("src/other/inner.rs", SWITCH),
            ],
        ));
    }

    #[test]
    fn registry_manifest_owns_a_library_under_a_nested_package() {
        let dir = tempfile::tempdir().unwrap();
        let package = dir
            .path()
            .join("registry/src/index.crates.io-test/example-1.0.0");
        let nested = package.join("examples/demo");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("Cargo.toml"), "[features]\nmode=[]").unwrap();
        let source = nested.join("lib.rs");
        fs::write(&source, SWITCH).unwrap();
        let enclosing = || crate::non_additive::enclosing_package_dir(&source);
        assert_eq!(enclosing(), None);
        fs::write(
            package.join("Cargo.toml"),
            "[lib]\npath='examples/demo/lib.rs'\n[features]\nmode=[]\nextra=[]\nfull=['mode']",
        )
        .unwrap();
        assert_eq!(enclosing().as_deref(), Some(package.as_path()));
        restricted(&non_additive_features_in_package_dir(&enclosing().unwrap()));
    }

    #[test]
    fn macro_parameters_are_not_module_declarations() {
        for source in [
            r#"macro_rules! name { ($mod:ident) => { $mod::run() } } pub fn f() -> bool { cfg!(feature="mode") }"#,
            r#"macro_rules! items { ($name:ident) => { mod $name { pub fn f() -> bool { cfg!(feature="mode") } } } }"#,
        ] {
            restricted(&inspect(MANIFEST, &[("src/lib.rs", source)]));
        }
        for source in [
            r"macro_rules! load { ($name:ident) => { mod $name; } }",
            r"macro_rules! load { ($name:ident) => { mod $name { mod implementation; } } }",
        ] {
            assert_eq!(
                inspect(MANIFEST, &[("src/lib.rs", source)]),
                FeatureEvidence::default()
            );
        }
    }

    #[test]
    fn a_macro_expansion_can_select_the_callers_module_directory() {
        for source in [
            r"macro_rules! load { () => { pub mod picked; } } mod outer { load!(); }",
            r#"macro_rules! load { () => { #[path="picked.rs"] mod picked; } } mod outer { load!(); }"#,
            r"macro_rules! load { ($item:item) => { mod outer { $item } } } load!(pub mod picked;);",
        ] {
            assert_eq!(
                inspect(
                    MANIFEST,
                    &[
                        ("src/lib.rs", source),
                        ("src/picked.rs", ""),
                        ("src/outer/picked.rs", SWITCH)
                    ]
                ),
                FeatureEvidence::default()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_does_not_change_where_rustc_looks_for_child_modules() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src/other")).unwrap();
        fs::write(root.join("Cargo.toml"), MANIFEST).unwrap();
        fs::write(root.join("src/lib.rs"), r#"#[path="link.rs"] mod outer;"#).unwrap();
        std::os::unix::fs::symlink("other/body.rs", root.join("src/link.rs")).unwrap();
        fs::write(root.join("src/other/body.rs"), "pub mod inner;").unwrap();
        fs::write(root.join("src/other/inner.rs"), "").unwrap();
        fs::write(root.join("src/inner.rs"), SWITCH).unwrap();
        restricted(&non_additive_features_in_package_dir(root));
    }

    #[test]
    fn incomplete_or_ambiguous_sources_require_exact_features() {
        for files in [
            vec![("src/ignored.rs", "")],
            vec![("src/lib.rs", "pub mod absent;")],
            vec![("src/lib.rs", r#"#[path="missing.in"] mod dep;"#)],
            vec![
                ("src/lib.rs", r#"#[path="../../outside.rs"] mod dep;"#),
                ("../outside.rs", ""),
            ],
            vec![
                ("src/lib.rs", "pub mod dual;"),
                ("src/dual.rs", ""),
                ("src/dual/mod.rs", ""),
            ],
            vec![
                (
                    "src/lib.rs",
                    r#"#[cfg_attr(windows,path="missing.in")] mod alt;"#,
                ),
                ("src/alt.rs", ""),
            ],
        ] {
            let proof = inspect(MANIFEST, &files);
            assert_eq!(proof, FeatureEvidence::default());
            let requested = ["mode".to_owned()];
            assert!(!contains_additively(&requested, &[], &proof));
            assert!(contains_additively(&requested, &requested, &proof));
        }
    }
}
