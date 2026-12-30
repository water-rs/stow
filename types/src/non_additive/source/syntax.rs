//! Visit Rust token groups. Literals and comments must not add, hide or
//! terminate a feature predicate. Unreadable syntax is not evidence.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::resolution::{self, Nested};
use super::{ManifestFeatures, Restrictions};

type Names = BTreeSet<String>;

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn features(condition: TokenStream) -> Option<Names> {
    Some(Predicates::read(condition)?.features)
}

pub(super) fn name(token: &TokenTree) -> Option<String> {
    let TokenTree::Ident(ident) = token else {
        return None;
    };
    Some(spelling(ident))
}

pub(super) fn spelling(ident: &proc_macro2::Ident) -> String {
    let mut text = ident.to_string();
    if text.starts_with("r#") {
        text.drain(..2);
    }
    text
}

pub(super) fn ident(token: Option<&TokenTree>, word: &str) -> bool {
    matches!(token, Some(TokenTree::Ident(i)) if i == word)
}

// Rust keywords retain their spelling. Attribute names, predicates and
// macros can also be written with a raw identifier.
pub(super) fn symbol(token: Option<&TokenTree>, word: &str) -> bool {
    token.and_then(name).as_deref() == Some(word)
}

pub(super) fn punct(token: Option<&TokenTree>, mark: char) -> bool {
    matches!(token,Some(TokenTree::Punct(p)) if p.as_char()==mark)
}

pub(super) fn string(token: &TokenTree) -> Option<String> {
    let TokenTree::Literal(literal) = token else {
        return None;
    };
    litrs::StringLit::parse(literal.to_string())
        .ok()
        .map(|s| s.value().to_owned())
}

// Cargo resolves a feature's name after Rust decodes a literal. Traversal
// is iterative because a macro body can contain arbitrarily deep groups.
#[derive(Default)]
struct Predicates {
    features: Names,
    negative: Names,
    parameterized: bool,
}

impl Predicates {
    fn read(tokens: TokenStream) -> Option<Self> {
        let mut predicates = Self::default();
        let mut todo = vec![(tokens, false)];
        while let Some((stream, negative)) = todo.pop() {
            let tokens: Vec<_> = stream.into_iter().collect();
            for (index, token) in tokens.iter().enumerate() {
                predicates.parameterized |= punct(Some(token), '$');
                if let TokenTree::Group(group) = token {
                    let negate = index > 0 && symbol(tokens.get(index - 1), "not");
                    todo.push((group.stream(), negative ^ negate));
                }
                if punct(tokens.get(index + 1), '=') && symbol(Some(token), "feature") {
                    let feature = string(tokens.get(index + 2)?)?;
                    if negative {
                        predicates.negative.insert(feature.clone());
                    }
                    predicates.features.insert(feature);
                }
            }
        }
        Some(predicates)
    }
}

// Resolve imports after scanning all files. A macro may be used before
// its import or via a second alias. Only an imported binding joins the
// graph, never an intermediate path component or an adjacent use tree.
#[derive(Default)]
struct Imports {
    aliases: BTreeMap<String, Names>,
    traits: Names,
    exports: BTreeMap<String, Names>,
    globs: Names,
    calls: Names,
    qualified: Names,
    macro_use: bool,
    local_macros: bool,
    gated_invocations: Names,
}

impl Imports {
    // A local expansion can introduce an impl in expression position.
    // Resolve this after walking all files, including macro definitions
    // that were visited after the invocation.
    fn record_expansion(&mut self, effects: &Nested, gates: &Names) {
        if effects.invokes_macro {
            self.gated_invocations.extend(gates.iter().cloned());
        }
    }

    fn derives(&mut self, attr: TokenStream) -> Option<()> {
        let mut tokens = attr.into_iter();
        if symbol(tokens.next().as_ref(), "derive") {
            let TokenTree::Group(group) = tokens.next()? else {
                return None;
            };
            let args: Vec<_> = group.stream().into_iter().collect();
            for path in args.split(|token| punct(Some(token), ',')) {
                self.invocation(path);
            }
        }
        Some(())
    }

    fn declaration(&mut self, tokens: &[TokenTree]) -> Option<()> {
        let is_use = ident(tokens.first(), "use");
        let is_extern_crate = ident(tokens.first(), "extern") && ident(tokens.get(1), "crate");
        if !(is_use || is_extern_crate) {
            return Some(());
        }
        let end = tokens.iter().position(|token| punct(Some(token), ';'))?;
        let item = tokens[..=end].iter().cloned().collect();
        if is_use {
            let item = syn::parse2::<syn::ItemUse>(item).ok()?;
            self.tree(&item.tree, None, None);
        } else {
            let item = syn::parse2::<syn::ItemExternCrate>(item).ok()?;
            if let Some((_, alias)) = item.rename {
                self.aliases
                    .entry(spelling(&item.ident))
                    .or_default()
                    .insert(spelling(&alias));
            }
        }
        Some(())
    }

    fn tree(&mut self, tree: &syn::UseTree, root: Option<&str>, parent: Option<&str>) {
        match tree {
            syn::UseTree::Path(path) => {
                let next = spelling(&path.ident);
                self.tree(&path.tree, root.or(Some(&next)), Some(&next));
            }
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    self.tree(item, root, parent);
                }
            }
            syn::UseTree::Name(item) => {
                if let Some(root) = root {
                    let binding = if item.ident == "self" {
                        parent.expect("a use path has a parent").to_owned()
                    } else {
                        spelling(&item.ident)
                    };
                    self.aliases
                        .entry(root.to_owned())
                        .or_default()
                        .insert(binding);
                }
            }
            syn::UseTree::Rename(item) => {
                let key = if item.ident == "self" {
                    parent.unwrap_or("self").to_owned()
                } else {
                    spelling(&item.ident)
                };
                let alias = spelling(&item.rename);
                // A re-export through a local module can rename the
                // terminal binding again, without naming the original crate.
                if let Some(root) = root {
                    self.aliases
                        .entry(root.to_owned())
                        .or_default()
                        .insert(alias.clone());
                }
                self.aliases.entry(key).or_default().insert(alias);
            }
            syn::UseTree::Glob(_) => {
                if let Some(root) = root {
                    self.globs.insert(root.to_owned());
                }
            }
        }
    }

    fn invocation(&mut self, prefix: &[TokenTree]) {
        let Some((last, mut rest)) = prefix.split_last() else {
            return;
        };
        let Some(mut root) = name(last) else { return };
        let mut qualified = false;
        while let [
            parent @ TokenTree::Ident(_),
            TokenTree::Punct(a),
            TokenTree::Punct(b),
        ] = &rest[rest.len().saturating_sub(3)..]
        {
            if a.as_char() != ':' || b.as_char() != ':' {
                break;
            }
            root = name(parent).expect("identifier");
            qualified = true;
            rest = &rest[..rest.len() - 3];
        }
        if qualified {
            self.qualified.insert(root);
        } else {
            self.calls.insert(root);
        }
    }

    fn reachable<'a>(
        &'a self,
        roots: impl Iterator<Item = &'a String>,
        mut visit: impl FnMut(&str, Option<&Names>),
    ) {
        let mut seen = BTreeSet::new();
        let mut todo: Vec<_> = roots.collect();
        while let Some(root) = todo.pop() {
            if seen.insert(root) {
                let names = self.aliases.get(root);
                visit(root, names);
                todo.extend(names.into_iter().flatten());
            }
        }
    }

    fn restrict(&self, manifest: &ManifestFeatures, blocked: &mut Names) {
        let mut external = self.macro_use && !self.calls.is_empty();
        self.reachable(manifest.dependencies.iter(), |root, names| {
            external |= self.qualified.contains(root)
                || (!self.calls.is_empty() && self.globs.contains(root))
                || names.is_some_and(|bindings| !self.calls.is_disjoint(bindings));
        });
        if external {
            blocked.extend(manifest.declared.keys().cloned());
        } else if !self.exports.is_empty() {
            // A consumer importing this crate with a glob picks up trait
            // methods even if the library makes no calls itself. Treat an
            // imported external binding as a possible trait.
            let roots = self.traits.iter().chain(&manifest.dependencies).chain(
                self.aliases
                    .keys()
                    .filter(|name| resolution::implicit(name)),
            );
            self.reachable(roots, |name, _| {
                if let Some(gates) = self.exports.get(name) {
                    blocked.extend(gates.iter().cloned());
                }
            });
        }
    }
}

#[derive(Default)]
struct Attributes {
    gated: Predicates,
    required: Option<String>,
    alternatives: Option<Rc<Names>>,
    macro_use: bool,
    unknown: bool,
}

// A positive conjunct is required whenever this item exists. Never
// infer that about a child of any(), not(), or an unknown predicate.
fn single(part: &[TokenTree]) -> Option<String> {
    if let [key, eq, value] = part
        && symbol(Some(key), "feature")
        && punct(Some(eq), '=')
    {
        return string(value);
    }
    None
}

fn required_feature(tokens: &[TokenTree]) -> Option<String> {
    if let [op, TokenTree::Group(group)] = tokens
        && symbol(Some(op), "all")
    {
        let args: Vec<_> = group.stream().into_iter().collect();
        return args.split(|t| punct(Some(t), ',')).find_map(single);
    }
    single(tokens)
}

// For a module gated by any(a, b), a method added under a can only
// displace a trait method if the requested build already enabled b.
fn alternatives(tokens: &[TokenTree]) -> Option<Names> {
    if let [op, TokenTree::Group(group)] = tokens
        && symbol(Some(op), "any")
    {
        let args: Vec<_> = group.stream().into_iter().collect();
        return args
            .split(|t| punct(Some(t), ','))
            .filter(|a| !a.is_empty())
            .map(single)
            .collect();
    }
    Some(Names::from([required_feature(tokens)?]))
}

fn item(tail: &[TokenTree]) -> &[TokenTree] {
    if !ident(tail.first(), "pub") {
        return tail;
    }
    if matches!(tail.get(1),Some(TokenTree::Group(g)) if g.delimiter()==Delimiter::Parenthesis) {
        &tail[2..]
    } else {
        &tail[1..]
    }
}

impl Attributes {
    fn read(&mut self, group: &proc_macro2::Group, inner: bool, blocked: &mut Names) -> Option<()> {
        let mut tokens = group.stream().into_iter();
        let head = name(&tokens.next()?);
        let head = head.as_deref();
        self.macro_use |= head == Some("macro_use");
        self.unknown |= !resolution::inert(head) && head != Some("cfg_attr");
        if matches!(head, Some("cfg" | "cfg_attr")) {
            let TokenTree::Group(condition) = tokens.next()? else {
                return None;
            };
            let gates = Predicates::read(condition.stream())?;
            // A metavariable can supply the predicate name or its polarity,
            // leaving no literal feature predicate in the declaration.
            if gates.parameterized {
                return None;
            }
            if head == Some("cfg_attr") {
                // A crate-level no_std fallback and documentation attributes
                // do not modify the declarations themselves.
                let tokens: Vec<_> = condition.stream().into_iter().collect();
                let mut args = tokens.split(|t| punct(Some(t), ',')).skip(1);
                if args.any(|arg| {
                    let inert = arg.is_empty()
                        || symbol(arg.first(), "doc")
                        || (arg.len() == 1 && symbol(arg.first(), "no_std"));
                    !inert
                }) {
                    blocked.extend(gates.features);
                }
            } else if inner {
                // An inner cfg controls its owner, even when the next item
                // is private or there is no next item.
                blocked.extend(gates.features);
            } else {
                let tokens: Vec<_> = condition.stream().into_iter().collect();
                if self.required.is_none() {
                    self.required = required_feature(&tokens);
                }
                if self.alternatives.is_none() {
                    self.alternatives = alternatives(&tokens).map(Rc::new);
                }
                self.gated.features.extend(gates.features);
                self.gated.negative.extend(gates.negative);
            }
        }
        Some(())
    }

    fn apply(&self, tail: &[TokenTree], scope: &Scope, evidence: &mut Evidence<'_>) {
        evidence.imports.macro_use |= self.macro_use && ident(tail.first(), "extern");
        if self.gated.features.is_empty() {
            return;
        }
        if self.unknown {
            evidence.blocked.extend(self.gated.features.iter().cloned());
            return;
        }
        let public = ident(tail.first(), "pub")
            && !matches!(tail.get(1),Some(TokenTree::Group(g)) if g.delimiter()==Delimiter::Parenthesis);
        if scope.implementation
            && public
            && let Some(guards) = &scope.owner
        {
            for feature in &self.gated.features {
                evidence
                    .conditional
                    .entry(feature.clone())
                    .or_default()
                    .extend(guards.iter().filter(|key| *key != feature).cloned());
            }
            return;
        }
        if scope.is_body || symbol(tail.first(), "compile_error") || implementation(tail) {
            evidence.blocked.extend(self.gated.features.iter().cloned());
            return;
        }
        let item = item(tail);
        let mut effects = Nested::default();
        let key = effects.binding(item);
        evidence
            .imports
            .record_expansion(&effects, &self.gated.features);
        if ident(item.first(), "use") {
            // A trait can change method dispatch without any occurrence
            // of the imported name, including when imported as an alias.
            evidence.traits.extend(self.gated.features.iter().cloned());
            if public && let Some(name) = &key {
                evidence
                    .imports
                    .exports
                    .entry(name.clone())
                    .or_default()
                    .extend(self.gated.features.iter().cloned());
            }
        }
        if ident(item.first(), "mod") {
            if let Some(TokenTree::Group(body)) = item.get(2) {
                evidence.module(&self.gated.features, &body.stream());
            } else if !evidence.resolving_files {
                // A list of source strings has no filenames to associate
                // with an out-of-line declaration.
                evidence.blocked.extend(self.gated.features.iter().cloned());
            }
        }
        let added = self
            .gated
            .features
            .difference(&self.gated.negative)
            .cloned();
        if let Some(name) = &key {
            if (public || ident(item.first(), "mod")) && resolution::implicit(name) {
                evidence.blocked.extend(added);
                return;
            }
            let entries = if ident(item.first(), "mod") {
                &mut evidence.modules
            } else {
                &mut evidence.shadow
            };
            entries.entry(name.clone()).or_default().extend(added);
        } else {
            evidence.blocked.extend(added);
        }
        if public {
            evidence.blocked.extend(self.gated.negative.iter().cloned());
        } else if !self.gated.negative.is_empty() {
            // A private item can still implement a public function. Save its
            // switch until the rest of the package has been examined.
            // A private module or import can be the only route to a
            // public implementation. Keep the condition even if a second
            // module, path override or alias supplies an identically named item.
            let mut danger = Restrictions::default();
            if let Some(guard) = &self.required {
                for feature in &self.gated.negative {
                    danger
                        .when_active
                        .entry(feature.clone())
                        .or_default()
                        .insert(guard.clone());
                }
            } else {
                danger.always.clone_from(&self.gated.negative);
            }
            evidence.private.push((key, danger));
        }
    }
}

#[derive(Default)]
struct Scope {
    is_body: bool,
    implementation: bool,
    owner: Option<Rc<Names>>,
    import: bool,
}

fn implementation(mut tokens: &[TokenTree]) -> bool {
    for modifier in ["default", "unsafe"] {
        if ident(tokens.first(), modifier) {
            tokens = &tokens[1..];
        }
    }
    ident(tokens.first(), "impl")
}

impl Scope {
    fn nested(
        &self,
        head: &[TokenTree],
        delimiter: Delimiter,
        module_gate: Option<Rc<Names>>,
    ) -> Self {
        // Only an inline module introduces another list of independent
        // items. A brace in a const argument must not consume the scope of
        // the following body. Trait members have implicit visibility.
        let body = !self.is_body && delimiter == Delimiter::Brace;
        let module = body
            && matches!(head, [.., keyword, TokenTree::Ident(_)] if ident(Some(keyword), "mod"));
        Self {
            is_body: !module,
            // Only inherent impls permit explicit public members.
            implementation: body && implementation(head),
            import: self.import || ident(item(head).first(), "use"),
            owner: if module {
                module_gate
            } else {
                self.owner.clone()
            },
        }
    }
}

#[derive(Default)]
struct Occurrences {
    repeated: bool,
    referenced: bool,
}

pub(super) struct Evidence<'a> {
    manifest: &'a ManifestFeatures,
    imports: Imports,
    blocked: Names,
    script_cfgs: BTreeMap<String, Names>,
    private: Vec<(Option<String>, Restrictions)>,
    occurrences: HashMap<String, Occurrences>,
    shadow: BTreeMap<String, Names>,
    modules: BTreeMap<String, Names>,
    paths: Names,
    traits: Names,
    dispatch: bool,
    resolving_files: bool,
    conditional: BTreeMap<String, Names>,
}

impl<'a> Evidence<'a> {
    pub(super) fn new(manifest: &'a ManifestFeatures) -> Self {
        Self {
            manifest,
            imports: Imports::default(),
            blocked: Names::new(),
            script_cfgs: BTreeMap::new(),
            private: Vec::new(),
            occurrences: HashMap::new(),
            shadow: BTreeMap::new(),
            modules: BTreeMap::new(),
            paths: Names::new(),
            traits: Names::new(),
            dispatch: false,
            resolving_files: false,
            conditional: BTreeMap::new(),
        }
    }

    pub(super) fn finish(mut self) -> Restrictions {
        if self.imports.local_macros {
            self.blocked.append(&mut self.imports.gated_invocations);
        }
        if self.dispatch {
            self.blocked.extend(self.traits);
        }
        let wildcard = !self.imports.globs.is_empty();
        for (name, gates) in self.modules {
            // A path can previously have resolved via a wildcard, the
            // prelude, or an extern crate. Qualified segments inside a
            // different import don't reference this module.
            if self.paths.contains(&name) || self.manifest.dependencies.contains(&name) || wildcard
            {
                self.blocked.extend(gates);
            }
        }
        self.imports.restrict(self.manifest, &mut self.blocked);
        for (name, gates) in self.shadow {
            if wildcard
                || self
                    .occurrences
                    .get(&name)
                    .is_some_and(|seen| seen.repeated && seen.referenced)
            {
                self.blocked.extend(gates);
            }
        }
        let mut rules = Restrictions {
            when_active: self.conditional,
            ..Restrictions::default()
        };
        for (key, danger) in self.private {
            if key.as_ref().is_some_and(|name| {
                self.occurrences
                    .get(name)
                    .is_some_and(|seen| !seen.repeated)
            }) {
                continue;
            }
            self.blocked.extend(danger.always);
            for (feature, guards) in danger.when_active {
                if self.manifest.declared.contains_key(&feature) {
                    rules.when_active.entry(feature).or_default().extend(guards);
                }
            }
        }
        self.blocked
            .retain(|key| self.manifest.declared.contains_key(key));
        rules.always = self.blocked;
        rules
    }

    pub(super) fn script(&mut self, source: &str) -> Option<()> {
        let stream = source.parse::<TokenStream>().ok()?;
        let mut strings = Vec::new();
        let mut dynamic_env = false;
        let mut todo = vec![stream.clone()];
        while let Some(tokens) = todo.pop() {
            let mut tokens = tokens.into_iter().peekable();
            while let Some(token) = tokens.next() {
                if let TokenTree::Group(group) = token {
                    todo.push(group.stream());
                } else if let Some(value) = string(&token) {
                    strings.push(value);
                } else if let TokenTree::Ident(key) = token {
                    // An alias, variable key, helper module or full environment
                    // scan can observe features without a CARGO_FEATURE_* literal.
                    dynamic_env |= match spelling(&key).as_str() {
                        "vars" | "vars_os" | "mod" | "include" => true,
                        "var" | "var_os" => !matches!(tokens.peek(), Some(TokenTree::Group(args))
                            if args.delimiter() == Delimiter::Parenthesis
                                && args.stream().into_iter().next().as_ref().and_then(string).is_some()),
                        _ => false,
                    };
                }
            }
        }
        if dynamic_env {
            self.blocked.extend(self.manifest.declared.keys().cloned());
            return Some(());
        }
        for feature in self.manifest.declared.keys() {
            let key = format!(
                "CARGO_FEATURE_{}",
                feature.to_ascii_uppercase().replace('-', "_")
            );
            if strings.iter().any(|value| value.contains(&key)) {
                self.blocked.insert(feature.clone());
            }
        }
        // The script's branches can change emitted cfgs, link options,
        // metadata and generated files, including through dependencies.
        // A literal cfg-only directive need not restrict substitutions if
        // no library source observes its output.
        let mut inert_cfgs = Vec::new();
        let mut effects = self.manifest.has_build_dependencies;
        for value in &strings {
            let Some(directive) = value
                .strip_prefix("cargo:")
                .map(|s| s.trim_start_matches(':'))
            else {
                effects |= value.contains("OUT_DIR") || value.contains("rustc-");
                continue;
            };
            if let Some(cfg) = directive.strip_prefix("rustc-cfg=")
                && !cfg.is_empty()
                && !cfg.contains('{')
            {
                inert_cfgs.push(cfg.split('=').next()?.trim());
            } else if !directive.starts_with("rerun-if-")
                && !directive.starts_with("rustc-check-cfg=")
            {
                effects = true;
            }
        }
        if effects {
            self.blocked
                .extend(Predicates::read(stream.clone())?.features);
            self.walk(stream)?;
        } else if !inert_cfgs.is_empty() {
            let switches = Predicates::read(stream)?.features;
            for flag in inert_cfgs {
                self.script_cfgs
                    .entry(flag.to_owned())
                    .or_default()
                    .extend(switches.iter().cloned());
            }
        }
        Some(())
    }

    fn invocation(&mut self, prefix: &[TokenTree], group: &proc_macro2::Group) -> Option<()> {
        let macro_name = prefix.last();
        if symbol(macro_name, "include") {
            self.blocked.extend(self.manifest.declared.keys().cloned());
            return Some(());
        }
        if !self.script_cfgs.is_empty() {
            self.observe_cfgs(group.stream());
        }
        let selected = Predicates::read(group.stream())?;
        if selected.parameterized && symbol(macro_name, "cfg") {
            return None;
        }
        if selected.features.is_empty() {
            self.imports.invocation(prefix);
        } else {
            self.blocked.extend(selected.features);
        }
        Some(())
    }

    fn observe_cfgs(&mut self, source: TokenStream) {
        let mut todo = vec![source];
        while let Some(stream) = todo.pop() {
            for token in stream {
                if let TokenTree::Group(group) = token {
                    todo.push(group.stream());
                } else if let Some(id) = name(&token)
                    && let Some(features) = self.script_cfgs.remove(&id)
                {
                    self.blocked.extend(features);
                }
            }
        }
    }

    pub(super) fn module(&mut self, gates: &Names, body: &TokenStream) {
        if gates.is_empty() {
            return;
        }
        let mut effects = Nested::default();
        if !effects.independent(body.clone()) {
            self.blocked.extend(gates.iter().cloned());
        }
        self.imports.record_expansion(&effects, gates);
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn walk_file(&mut self, source: TokenStream) -> Option<()> {
        self.resolving_files = true;
        self.walk(source)
    }

    fn reference(
        &mut self,
        id: &proc_macro2::Ident,
        head: &[TokenTree],
        tail: &[TokenTree],
        scope: &Scope,
    ) -> Option<()> {
        self.imports.declaration(tail)?;
        if ident(head.last(), "trait") {
            self.imports.traits.insert(spelling(id));
        }
        self.imports.local_macros |= symbol(tail.first(), "macro_rules") && punct(tail.get(1), '!');
        let in_use = scope.import || ident(item(head).first(), "use");
        if !in_use && punct(tail.get(1), ':') && punct(tail.get(2), ':') {
            self.dispatch = true;
            if !matches!(head, [.., a,b] if punct(Some(a), ':') && punct(Some(b), ':')) {
                self.paths.insert(spelling(id));
            }
        }
        let entry = self
            .occurrences
            .entry(spelling(id))
            .and_modify(|seen| seen.repeated = true)
            .or_default();
        if !entry.referenced && !in_use {
            entry.referenced = !resolution::definition(head.last());
        }
        Some(())
    }

    pub(super) fn walk(&mut self, source: TokenStream) -> Option<()> {
        let mut stack = vec![(source, Scope::default())];
        while let Some((tree, scope)) = stack.pop() {
            let tokens: Vec<_> = tree.into_iter().collect();
            let mut head = 0;
            let mut i = 0;
            let mut module_gate = None;
            while i < tokens.len() {
                let mut conditions = Attributes::default();
                let start = i;
                while punct(tokens.get(i), '#') {
                    let inner = punct(tokens.get(i + 1), '!');
                    let next = i + 1 + usize::from(inner);
                    let Some(TokenTree::Group(attr)) = tokens.get(next) else {
                        break;
                    };
                    if attr.delimiter() != Delimiter::Bracket {
                        break;
                    }
                    if !self.script_cfgs.is_empty() {
                        self.observe_cfgs(attr.stream());
                    }
                    self.imports.derives(attr.stream())?;
                    conditions.read(attr, inner, &mut self.blocked)?;
                    i = next + 1;
                }
                if i != start {
                    if head == start {
                        head = i;
                    }
                    conditions.apply(&tokens[i..], &scope, self);
                    let declaration = item(&tokens[i..]);
                    if ident(declaration.first(), "mod") {
                        let body = tokens.len() - declaration.len() + 2;
                        module_gate = conditions.alternatives.map(|gate| (body, gate));
                    }
                    if i == tokens.len() {
                        break;
                    }
                }
                match &tokens[i] {
                    TokenTree::Ident(id) => {
                        self.reference(id, &tokens[head..i], &tokens[i..], &scope)?;
                    }
                    TokenTree::Punct(p) if p.as_char() == ';' => {
                        module_gate = None;
                        head = i + 1;
                    }
                    TokenTree::Punct(p)
                        if p.as_char() == '.'
                            && matches!(tokens.get(i + 1), Some(TokenTree::Ident(_))) =>
                    {
                        self.dispatch = true;
                    }
                    TokenTree::Group(group) => {
                        if i >= 2
                            && punct(tokens.get(i - 1), '!')
                            && matches!(tokens[i - 2], TokenTree::Ident(_))
                        {
                            self.invocation(&tokens[..i - 1], group)?;
                        }
                        stack.push((
                            group.stream(),
                            scope.nested(
                                &tokens[head..i],
                                group.delimiter(),
                                module_gate
                                    .as_ref()
                                    .filter(|(at, _)| *at == i)
                                    .map(|(_, gate)| gate.clone()),
                            ),
                        ));
                        if group.delimiter() == Delimiter::Brace {
                            module_gate = None;
                            head = i + 1;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
        }
        Some(())
    }
}
