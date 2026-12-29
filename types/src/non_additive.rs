//! Source-level detection of non-additive Cargo features (stow#1668).
//!
//! A feature superset must preserve the requested definitions and build
//! inputs. Check the package's declared features and dependencies against
//! its sources before considering a substitution in CI or in the CLI.

use std::collections::{BTreeMap, BTreeSet};

/// Evidence from the package being served. An incomplete scan only
/// permits the exact set. A complete scan can rule out individual additions.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(transparent)]
pub struct FeatureEvidence(Option<BTreeSet<String>>);

impl FeatureEvidence {
    pub(crate) fn rejects(&self, feature: &str) -> bool {
        self.0.as_ref().is_none_or(|set| set.contains(feature))
    }

    /// Combine independent observations of the same registry release.
    /// A later source must never undo an earlier restriction.
    pub fn merge(&mut self, other: Self) {
        if let (Some(ours), Some(theirs)) = (&mut self.0, other.0) {
            ours.extend(theirs);
        } else {
            self.0 = None;
        }
    }
}

impl From<BTreeSet<String>> for FeatureEvidence {
    fn from(non_additive: BTreeSet<String>) -> Self {
        Self(Some(non_additive))
    }
}

/// Inputs to feature selection in a Cargo package.
struct ManifestFeatures {
    /// Declared feature name -> intra-package features it directly activates.
    declared: BTreeMap<String, Vec<String>>,
    /// Names visible to Rust, including Cargo dependency renames.
    dependencies: BTreeSet<String>,
    /// A helper can emit directives or generate files outside the script source.
    has_build_dependencies: bool,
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
    scan_sources(&manifest, build_script_sources, rust_sources).into()
}

fn scan_sources(
    manifest: &ManifestFeatures,
    build_script_sources: &[&str],
    rust_sources: &[&str],
) -> BTreeSet<String> {
    if manifest.declared.is_empty() {
        return BTreeSet::new();
    }
    let mut direct = BTreeSet::new();
    for source in build_script_sources {
        let stripped = strip_rust_comments(source);
        scan_rust_source(&stripped, manifest, &mut direct);
        if manifest.has_build_dependencies || script_can_change_inputs(&stripped) {
            scan_build_script_features(&stripped, &manifest.declared, &mut direct);
        }
    }
    for source in rust_sources {
        let stripped = strip_rust_comments(source);
        scan_cfg_macros_in(&stripped, &manifest.declared, &mut direct);
        // A conditional statement or nested helper changes an existing
        // function even if both branches export exactly the same API.
        scan_function_bodies(&stripped, &manifest.declared, &mut direct);
        scan_rust_source(&stripped, manifest, &mut direct);
    }
    transitive_activating_closure(&manifest.declared, direct)
}

fn parse_manifest_features(manifest_toml: &str) -> Option<ManifestFeatures> {
    let value: toml::Value = toml::from_str(manifest_toml).ok()?;
    let table = value.as_table()?;
    let mut raw_features: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut explicit_dep_triggers = BTreeSet::new();
    if let Some(features) = table.get("features").and_then(toml::Value::as_table) {
        for (name, list) in features {
            let mut items = Vec::new();
            if let Some(arr) = list.as_array() {
                for entry in arr.iter().filter_map(toml::Value::as_str) {
                    if let Some(dep_name) = entry.strip_prefix("dep:") {
                        explicit_dep_triggers.insert(dep_name.to_owned());
                    } else if !entry.contains('/') {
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
        has_build_dependencies,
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

fn transitive_activating_closure(
    declared: &BTreeMap<String, Vec<String>>,
    mut marked: BTreeSet<String>,
) -> BTreeSet<String> {
    let mut changed = !marked.is_empty();
    while changed {
        changed = false;
        for (feature, activates) in declared {
            if !marked.contains(feature) && activates.iter().any(|dep| marked.contains(dep)) {
                marked.insert(feature.clone());
                changed = true;
            }
        }
    }
    marked
}

/// Replace line comments and nested block comments with spaces while keeping
/// normal and raw string literals intact.
fn strip_rust_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        if bytes[i] == b'r'
            && let Some((end, raw)) = consume_raw_string(&source[i..])
        {
            out.push_str(raw);
            i += end;
            continue;
        }
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1 + source[i + 1..].chars().next().map_or(0, char::len_utf8);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push_str(&source[start..i]);
            continue;
        }
        let ch = source[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn consume_raw_string(rest: &str) -> Option<(usize, &str)> {
    let after_r = rest.strip_prefix('r')?;
    let hashes = after_r.bytes().take_while(|&b| b == b'#').count();
    let after_hashes = &after_r[hashes..];
    if !after_hashes.starts_with('"') {
        return None;
    }
    let mut close = String::with_capacity(1 + hashes);
    close.push('"');
    for _ in 0..hashes {
        close.push('#');
    }
    let body_end = after_hashes[1..].find(&close)?;
    let total = 1 + hashes + 1 + body_end + close.len();
    Some((total, &rest[..total]))
}

fn script_can_change_inputs(source: &str) -> bool {
    [
        "rustc-link-",
        "rustc-env",
        "OUT_DIR",
        "cargo:metadata",
        "cargo::metadata",
    ]
    .iter()
    .any(|directive| source.contains(directive))
}

fn scan_build_script_features(
    stripped: &str,
    declared: &BTreeMap<String, Vec<String>>,
    out: &mut BTreeSet<String>,
) {
    collect_feature_literals(stripped, declared, out);
    for feature in declared.keys() {
        // Cargo folds case and maps hyphens to underscores. More than one
        // declared feature can control the same environment variable.
        let key = format!(
            "CARGO_FEATURE_{}",
            feature.to_ascii_uppercase().replace('-', "_")
        );
        if stripped.contains(&key) {
            out.insert(feature.clone());
        }
    }
}

/// Walk Rust source without interpreting the contents of literals as code.
fn code_positions(source: &str) -> impl Iterator<Item = usize> + '_ {
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < source.len() {
            let rest = &source[i..];
            if let Some((len, _)) = consume_raw_string(rest) {
                i += len;
            } else if let Some((_, len)) = parse_string_literal_with_len(rest) {
                i += len;
            } else {
                let start = i;
                i += rest.chars().next()?.len_utf8();
                return Some(start);
            }
        }
        None
    })
}

fn scan_function_bodies(
    source: &str,
    declared: &BTreeMap<String, Vec<String>>,
    out: &mut BTreeSet<String>,
) {
    let mut through = 0;
    for pos in code_positions(source) {
        if pos >= through
            && starts_ident_at(source, pos, "fn")
            && let Some(offset) = source[pos..].find(['{', ';'])
            && let Some((body, end)) = balanced_slice(source, pos + offset, b'{', b'}')
        {
            for index in code_positions(body).filter(|&i| body[i..].starts_with("#[")) {
                let (predicates, _, _) = consume_outer_attrs(body, index);
                for predicate in predicates {
                    collect_feature_literals(&predicate, declared, out);
                }
            }
            through = end;
        }
    }
}

fn scan_rust_source(stripped: &str, manifest: &ManifestFeatures, out: &mut BTreeSet<String>) {
    let declared = &manifest.declared;
    let bytes = stripped.as_bytes();
    let imported = dependency_imports(stripped, &manifest.dependencies);
    let mut i = 0;
    while i < bytes.len() {
        if let Some((len, _)) = consume_raw_string(&stripped[i..]) {
            i += len;
            continue;
        }
        if bytes[i] == b'"'
            && let Some((_, len)) = parse_string_literal_with_len(&stripped[i..])
        {
            i += len;
            continue;
        }
        // Skip private `mod foo { ... }` bodies: `pub use` inside a private
        // facade module (e.g. `serde`'s `mod lib`) is not public crate API.
        if starts_ident_at(stripped, i, "mod") && !preceded_by_pub(stripped, i) {
            let after_mod = skip_ws(stripped, i + 3);
            let ident_end = consume_ident(stripped, after_mod);
            if ident_end > after_mod {
                let brace = skip_ws(stripped, ident_end);
                if let Some((_, after_body)) = balanced_slice(stripped, brace, b'{', b'}') {
                    i = after_body;
                    continue;
                }
            }
        }
        if bytes[i] == b'!'
            && let Some((args, _)) = macro_group_after(stripped, i)
        {
            scan_macro(&stripped[..i], args, manifest, &imported, out);
        }
        if stripped[i..].starts_with("#[") {
            let (cfg_preds, saw_macro_export, after_attrs) = consume_outer_attrs(stripped, i);
            if !cfg_preds.is_empty() {
                if starts_compile_error_at(stripped, after_attrs) {
                    for pred in &cfg_preds {
                        if cfg_is_pure_feature_formula(pred) {
                            collect_positive_features_in_cfg(pred, declared, out);
                        }
                    }
                } else if public_definition_at(stripped, after_attrs, saw_macro_export) {
                    // A sibling with the same name may change the implementation,
                    // layout, signature, alias target or exported macro expansion.
                    for pred in &cfg_preds {
                        collect_negated_features_in_cfg(pred, declared, out);
                    }
                }
                i = after_attrs.max(i + 2);
                continue;
            }
        }
        i += stripped[i..].chars().next().map_or(1, char::len_utf8);
    }
}

fn consume_outer_attrs(source: &str, mut pos: usize) -> (Vec<String>, bool, usize) {
    let mut cfg_preds = Vec::new();
    let mut saw_macro_export = false;
    loop {
        let cur = skip_ws(source, pos);
        if source[cur..].starts_with("#[")
            && let Some((inner, next)) = bracket_group_after(source, cur + 1)
        {
            let trimmed = inner.trim_start();
            if starts_ident_at(trimmed, 0, "cfg")
                && let Some((pred, _)) = paren_group_after(trimmed, 3)
            {
                cfg_preds.push(pred.to_owned());
            } else if starts_ident_at(trimmed, 0, "macro_export") {
                saw_macro_export = true;
            }
            pos = next;
            continue;
        }
        return (cfg_preds, saw_macro_export, cur);
    }
}

fn starts_compile_error_at(source: &str, pos: usize) -> bool {
    if !starts_ident_at(source, pos, "compile_error") {
        return false;
    }
    let after = skip_ws(source, pos + "compile_error".len());
    source.as_bytes().get(after) == Some(&b'!')
}

fn cfg_is_pure_feature_formula(pred: &str) -> bool {
    let mut i = 0;
    while i < pred.len() {
        let b = pred.as_bytes()[i];
        if b.is_ascii_whitespace() || matches!(b, b'(' | b')' | b',') {
            i += 1;
            continue;
        }
        if starts_ident_at(pred, i, "all")
            || starts_ident_at(pred, i, "any")
            || starts_ident_at(pred, i, "not")
        {
            i = consume_ident(pred, i);
            continue;
        }
        if starts_ident_at(pred, i, "feature") {
            let eq = skip_ws(pred, i + "feature".len());
            if pred.as_bytes().get(eq) == Some(&b'=') {
                let lit = skip_ws(pred, eq + 1);
                if let Some((_, raw_len)) = pred.get(lit..).and_then(parse_string_literal_with_len)
                {
                    i = lit + raw_len;
                    continue;
                }
            }
        }
        return false;
    }
    true
}

fn collect_positive_features_in_cfg(
    cfg_pred: &str,
    declared: &BTreeMap<String, Vec<String>>,
    out: &mut BTreeSet<String>,
) {
    let mut i = 0;
    while i < cfg_pred.len() {
        if starts_ident_at(cfg_pred, i, "not")
            && let Some((_, end)) = paren_group_after(cfg_pred, i + 3)
        {
            i = end;
            continue;
        }
        if starts_ident_at(cfg_pred, i, "feature") {
            let eq = skip_ws(cfg_pred, i + "feature".len());
            if cfg_pred.as_bytes().get(eq) == Some(&b'=') {
                let lit = skip_ws(cfg_pred, eq + 1);
                if let Some(name) = parse_string_literal(&cfg_pred[lit..])
                    && declared.contains_key(&name)
                {
                    out.insert(name);
                }
            }
        }
        i += cfg_pred[i..].chars().next().map_or(1, char::len_utf8);
    }
}

fn collect_negated_features_in_cfg(
    cfg_attr: &str,
    declared: &BTreeMap<String, Vec<String>>,
    out: &mut BTreeSet<String>,
) {
    let mut i = 0;
    while i < cfg_attr.len() {
        if starts_ident_at(cfg_attr, i, "not")
            && let Some((inner, _)) = paren_group_after(cfg_attr, i + 3)
        {
            collect_feature_literals(inner, declared, out);
        }
        i += cfg_attr[i..].chars().next().map_or(1, char::len_utf8);
    }
}

fn preceded_by_pub(source: &str, mod_pos: usize) -> bool {
    let Some(before) = source.get(..mod_pos).map(str::trim_end) else {
        return false;
    };
    before
        .strip_suffix("pub")
        .is_some_and(|prefix| prefix.as_bytes().last().is_none_or(|&b| !is_ident_byte(b)))
}

const fn consume_ident(source: &str, mut pos: usize) -> usize {
    let bytes = source.as_bytes();
    while pos < bytes.len() && is_ident_byte(bytes[pos]) {
        pos += 1;
    }
    pos
}

fn public_definition_at(source: &str, pos: usize, saw_macro_export: bool) -> bool {
    (saw_macro_export && starts_ident_at(source, pos, "macro_rules"))
        || (starts_ident_at(source, pos, "pub")
            && source.as_bytes().get(skip_ws(source, pos + 3)) != Some(&b'('))
}

// A use tree may introduce a renamed macro or an entire namespace.
// Keep all names from a dependency import. Overlap with a local macro
// requires an exact feature set because the expansion is ambiguous.
fn dependency_imports<'a>(source: &'a str, dependencies: &BTreeSet<String>) -> BTreeSet<&'a str> {
    let mut imports = BTreeSet::new();
    if dependencies.is_empty() || !source.contains('!') {
        return imports;
    }
    for i in code_positions(source) {
        if !starts_ident_at(source, i, "use") {
            continue;
        }
        let Some((tree, _)) = source[i + 3..].split_once(';') else {
            continue;
        };
        let names = tree
            .split(|c| !unicode_ident::is_xid_continue(c))
            .filter(|name| !name.is_empty());
        if names.clone().any(|name| dependencies.contains(name)) {
            imports.extend(names);
            if tree.contains('*') {
                imports.insert("*");
            }
        }
    }
    imports
}

fn scan_macro(
    prefix: &str,
    args: &str,
    manifest: &ManifestFeatures,
    imported: &BTreeSet<&str>,
    out: &mut BTreeSet<String>,
) {
    let mut prefix = prefix.trim_end();
    let mut qualified = false;
    let root = loop {
        let before = prefix.trim_end_matches(unicode_ident::is_xid_continue);
        let name = &prefix[before.len()..];
        if name.is_empty() {
            return;
        }
        let Some(parent) = before.trim_end().strip_suffix("::") else {
            break name;
        };
        prefix = parent.trim_end();
        if !prefix.ends_with(unicode_ident::is_xid_continue) {
            break name;
        }
        qualified = true;
    };
    // Language predicates and compile errors have their own checks. A
    // script that only emits cfgs doesn't select a different native input.
    if !qualified && matches!(root, "cfg" | "compile_error") {
        return;
    }
    // A selector belongs to the caller, regardless of macro spelling.
    let explicit = code_positions(args).any(|i| {
        starts_ident_at(args, i, "feature")
            && args.as_bytes().get(skip_ws(args, i + "feature".len())) == Some(&b'=')
    });
    if explicit {
        collect_feature_literals(args, &manifest.declared, out);
    } else if imported.contains(root)
        || (qualified && manifest.dependencies.contains(root))
        || (!qualified && imported.contains("*"))
    {
        // An implicit selector lives in the dependency's expansion. The
        // caller alone cannot establish which of its features the macro tests.
        out.extend(manifest.declared.keys().cloned());
    }
}

fn scan_cfg_macros_in(
    segment: &str,
    declared: &BTreeMap<String, Vec<String>>,
    out: &mut BTreeSet<String>,
) {
    for i in code_positions(segment) {
        if starts_ident_at(segment, i, "cfg")
            && let Some((inner, _)) = macro_group_after(segment, i + 3)
        {
            collect_feature_literals(inner, declared, out);
        }
    }
}

fn collect_feature_literals(
    segment: &str,
    declared: &BTreeMap<String, Vec<String>>,
    out: &mut BTreeSet<String>,
) {
    for i in code_positions(segment) {
        if starts_ident_at(segment, i, "feature") {
            let eq = skip_ws(segment, i + "feature".len());
            if segment.as_bytes().get(eq) == Some(&b'=') {
                let lit = skip_ws(segment, eq + 1);
                if let Some(name) = parse_string_literal(&segment[lit..])
                    && declared.contains_key(&name)
                {
                    out.insert(name);
                }
            }
        }
    }
}

fn parse_string_literal(rest: &str) -> Option<String> {
    parse_string_literal_with_len(rest).map(|(value, _)| value)
}

fn parse_string_literal_with_len(rest: &str) -> Option<(String, usize)> {
    let body = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = body.char_indices();
    while let Some((_, ch)) = chars.next() {
        if ch == '\\' {
            out.push(chars.next()?.1);
        } else if ch == '"' {
            let consumed = 1 + chars.next().map_or(body.len(), |(next_idx, _)| next_idx);
            return Some((out, consumed));
        } else {
            out.push(ch);
        }
    }
    None
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn preceded_by_ident(bytes: &[u8], pos: usize) -> bool {
    pos > 0 && is_ident_byte(bytes[pos - 1])
}

fn starts_ident_at(s: &str, pos: usize, ident: &str) -> bool {
    let bytes = s.as_bytes();
    if !s.is_char_boundary(pos) || preceded_by_ident(bytes, pos) || !s[pos..].starts_with(ident) {
        return false;
    }
    bytes
        .get(pos + ident.len())
        .is_none_or(|&b| !is_ident_byte(b))
}

const fn skip_ws(s: &str, mut pos: usize) -> usize {
    let bytes = s.as_bytes();
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    pos
}

fn macro_group_after(s: &str, pos: usize) -> Option<(&str, usize)> {
    let bang = skip_ws(s, pos);
    if s.as_bytes().get(bang) != Some(&b'!') {
        return None;
    }
    let open = skip_ws(s, bang + 1);
    match s.as_bytes().get(open)? {
        b'(' => balanced_slice(s, open, b'(', b')'),
        b'{' => balanced_slice(s, open, b'{', b'}'),
        b'[' => balanced_slice(s, open, b'[', b']'),
        _ => None,
    }
}

fn paren_group_after(s: &str, pos: usize) -> Option<(&str, usize)> {
    let open = skip_ws(s, pos);
    balanced_slice(s, open, b'(', b')')
}

fn bracket_group_after(s: &str, pos: usize) -> Option<(&str, usize)> {
    let open = skip_ws(s, pos);
    balanced_slice(s, open, b'[', b']')
}

fn balanced_slice(s: &str, open_pos: usize, open: u8, close: u8) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(open_pos) != Some(&open) {
        return None;
    }
    let mut depth = 1usize;
    let mut i = open_pos + 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1 + s
                        .get(i + 1..)
                        .and_then(|rest| rest.chars().next())
                        .map_or(0, char::len_utf8);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth -= 1;
            if depth == 0 {
                return Some((&s[open_pos + 1..i], i + 1));
            }
        }
        i += 1;
    }
    None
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
    if manifest.declared.is_empty() {
        return BTreeSet::new().into();
    }
    let build_path = manifest
        .build_script_rel
        .as_ref()
        .map(|rel| package_dir.join(rel));
    let mut build_sources = Vec::new();
    if let Some(path) = &build_path {
        match std::fs::read_to_string(path) {
            Ok(text) => build_sources.push(text),
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound && manifest.implicit_build_script => {}
            Err(_) => return FeatureEvidence::default(),
        }
    }
    let mut rust_sources = Vec::new();
    if collect_rs_files(package_dir, build_path.as_deref(), &mut rust_sources).is_err()
        || rust_sources.is_empty()
    {
        return FeatureEvidence::default();
    }
    let build_refs: Vec<&str> = build_sources.iter().map(String::as_str).collect();
    let rust_refs: Vec<&str> = rust_sources.iter().map(String::as_str).collect();
    scan_sources(&manifest, &build_refs, &rust_refs).into()
}

#[cfg(not(target_arch = "wasm32"))]
fn collect_rs_files(
    dir: &std::path::Path,
    skip_file: Option<&std::path::Path>,
    out: &mut Vec<String>,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            let name = entry.file_name();
            if matches!(
                name.to_str(),
                Some("target" | ".git" | "tests" | "benches" | "examples")
            ) {
                continue;
            }
            collect_rs_files(&path, skip_file, out)?;
        } else if file_type.is_file()
            && path.extension().is_some_and(|ext| ext == "rs")
            && skip_file != Some(path.as_path())
        {
            out.push(std::fs::read_to_string(&path)?);
        }
    }
    Ok(())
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

/// Find the enclosing Cargo package root of `source_file` by walking upward to
/// the nearest `Cargo.toml`.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn enclosing_package_dir(source_file: &std::path::Path) -> Option<std::path::PathBuf> {
    let start = if source_file.is_dir() {
        source_file
    } else {
        source_file.parent()?
    };
    for ancestor in start.ancestors() {
        if ancestor.join("Cargo.toml").is_file() {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn non_additive_features_in_sources(
        manifest: &str,
        scripts: &[&str],
        rust: &[&str],
    ) -> BTreeSet<String> {
        super::non_additive_features_in_sources(manifest, scripts, rust)
            .0
            .unwrap()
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
            "[package]\nbuild='gen.rs'\n[features]\nextra=[]",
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
        ] {
            assert_eq!(
                scan(source),
                BTreeSet::from(["dynamic".into(), "extra".into(), "full".into()]),
                "{source}"
            );
        }
        assert!(scan(r#"#[cfg(feature="extra")] pub fn extra() {}"#).is_empty());
        assert!(scan(r"// dyn_loader::interface!(Api);").is_empty());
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
mod imp;

#[cfg(all(feature = "std", not(feature = "parking_lot")))]
#[path = "imp_std.rs"]
mod imp;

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
