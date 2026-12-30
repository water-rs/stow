//! Visit Rust token groups. Literals and comments must not add, hide or
//! terminate a feature predicate. Unreadable syntax is not evidence.
use std::collections::{BTreeMap, BTreeSet, HashMap};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::{ManifestFeatures, Restrictions};

type Names = BTreeSet<String>;

pub(super) fn name(token: &TokenTree) -> Option<String> {
    let TokenTree::Ident(ident) = token else {
        return None;
    };
    Some(spelling(ident))
}

fn spelling(ident: &proc_macro2::Ident) -> String {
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
    globs: Names,
    calls: Names,
    qualified: Names,
    macro_use: bool,
}

impl Imports {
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
                let key = root.map_or_else(|| spelling(&item.ident), str::to_owned);
                self.aliases
                    .entry(key)
                    .or_default()
                    .insert(spelling(&item.rename));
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

    fn external(mut self, manifest: &ManifestFeatures) -> bool {
        if self.macro_use && !self.calls.is_empty() {
            return true;
        }
        let mut todo: Vec<_> = manifest.dependencies.iter().cloned().collect();
        while let Some(root) = todo.pop() {
            if self.qualified.contains(&root)
                || (!self.calls.is_empty() && self.globs.contains(&root))
            {
                return true;
            }
            if let Some(names) = self.aliases.remove(&root) {
                if !self.calls.is_disjoint(&names) {
                    return true;
                }
                todo.extend(names);
            }
        }
        false
    }
}

#[derive(Default)]
struct Attributes {
    gated: Predicates,
    required: Option<String>,
    exported: bool,
    macro_use: bool,
}

// A positive conjunct is required whenever this item exists. Never
// infer that about a child of any(), not(), or an unknown predicate.
fn required_feature(condition: TokenStream) -> Option<String> {
    let tokens: Vec<_> = condition.into_iter().collect();
    let single = |part: &[TokenTree]| {
        if let [key, eq, value] = part
            && symbol(Some(key), "feature")
            && punct(Some(eq), '=')
        {
            return string(value);
        }
        None
    };
    if let [op, TokenTree::Group(group)] = tokens.as_slice()
        && symbol(Some(op), "all")
    {
        let args: Vec<_> = group.stream().into_iter().collect();
        return args.split(|t| punct(Some(t), ',')).find_map(single);
    }
    single(&tokens)
}

impl Attributes {
    fn read(&mut self, group: &proc_macro2::Group, inner: bool, blocked: &mut Names) -> Option<()> {
        let mut tokens = group.stream().into_iter();
        let head = name(&tokens.next()?);
        let head = head.as_deref();
        self.macro_use |= head == Some("macro_use");
        self.exported |= head == Some("macro_export");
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
                if self.required.is_none() {
                    self.required = required_feature(condition.stream());
                }
                self.gated.features.extend(gates.features);
                self.gated.negative.extend(gates.negative);
            }
        }
        Some(())
    }

    fn apply(&self, tail: &[TokenTree], scope: Scope, evidence: &mut Evidence<'_>) {
        evidence.imports.macro_use |= self.macro_use && ident(tail.first(), "extern");
        let public = ident(tail.first(), "pub")
            && !matches!(tail.get(1),Some(TokenTree::Group(g)) if g.delimiter()==Delimiter::Parenthesis);
        if (scope.is_body && !(scope.implementation && public))
            || symbol(tail.first(), "compile_error")
            || implementation(tail)
        {
            evidence.blocked.extend(self.gated.features.iter().cloned());
        } else if public || self.exported {
            evidence.blocked.extend(self.gated.negative.iter().cloned());
        } else if !self.gated.negative.is_empty() {
            // A private item can still implement a public function. Save its
            // switch until the rest of the package has been examined.
            let mut item = tail;
            if ident(item.first(), "pub") && item.len() >= 2 {
                item = &item[2..];
            }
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
            let key = match item {
                [head, TokenTree::Ident(binding), ..]
                    if [
                        "fn", "const", "type", "static", "struct", "enum", "trait", "union", "mod",
                    ]
                    .iter()
                    .any(|n| ident(Some(head), n)) =>
                {
                    Some(spelling(binding))
                }
                [head, rest @ ..] if ident(Some(head), "use") => rest
                    .iter()
                    .take_while(|t| !punct(Some(t), ';'))
                    .last()
                    .and_then(name),
                _ => None,
            };
            evidence.private.push((key, danger));
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Scope {
    is_body: bool,
    implementation: bool,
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
    fn nested(self, head: &[TokenTree], delimiter: Delimiter) -> Self {
        // Only an inline module introduces another list of independent
        // items. A brace in a const argument must not consume the scope of
        // the following body. Trait members have implicit visibility.
        let item = !self.is_body && delimiter == Delimiter::Brace;
        let module = item
            && matches!(head, [.., keyword, TokenTree::Ident(_)] if ident(Some(keyword), "mod"));
        Self {
            is_body: !module,
            // Only inherent impls permit explicit public members.
            implementation: item && implementation(head),
        }
    }
}

pub(super) struct Evidence<'a> {
    manifest: &'a ManifestFeatures,
    imports: Imports,
    blocked: Names,
    script_cfgs: BTreeMap<String, Names>,
    private: Vec<(Option<String>, Restrictions)>,
    repeated: HashMap<String, bool>,
}

impl<'a> Evidence<'a> {
    pub(super) fn new(manifest: &'a ManifestFeatures) -> Self {
        Self {
            manifest,
            imports: Imports::default(),
            blocked: Names::new(),
            script_cfgs: BTreeMap::new(),
            private: Vec::new(),
            repeated: HashMap::new(),
        }
    }

    pub(super) fn finish(mut self) -> Restrictions {
        if self.imports.external(self.manifest) {
            self.blocked.extend(self.manifest.declared.keys().cloned());
        }
        let mut rules = Restrictions::default();
        for (key, danger) in self.private {
            if key
                .as_ref()
                .is_some_and(|name| self.repeated.get(name) == Some(&false))
            {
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

    pub(super) fn walk(&mut self, source: TokenStream) -> Option<()> {
        let mut stack = vec![(source, Scope::default())];
        while let Some((tree, scope)) = stack.pop() {
            let tokens: Vec<_> = tree.into_iter().collect();
            let mut head = 0;
            let mut i = 0;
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
                    conditions.read(attr, inner, &mut self.blocked)?;
                    i = next + 1;
                }
                if i != start {
                    if head == start {
                        head = i;
                    }
                    conditions.apply(&tokens[i..], scope, self);
                    if i == tokens.len() {
                        break;
                    }
                }
                match &tokens[i] {
                    TokenTree::Ident(id) => {
                        self.imports.declaration(&tokens[i..])?;
                        self.repeated
                            .entry(spelling(id))
                            .and_modify(|seen| *seen = true)
                            .or_insert(false);
                    }
                    TokenTree::Punct(p) if p.as_char() == ';' => head = i + 1,
                    TokenTree::Group(group) => {
                        if i >= 2
                            && punct(tokens.get(i - 1), '!')
                            && matches!(tokens[i - 2], TokenTree::Ident(_))
                        {
                            self.invocation(&tokens[..i - 1], group)?;
                        }
                        stack.push((
                            group.stream(),
                            scope.nested(&tokens[head..i], group.delimiter()),
                        ));
                        if group.delimiter() == Delimiter::Brace {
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
