//! A module can contribute implementations even if no code ever names
//! the module. Only an implementation on a type the module itself defines
//! is confined to the new API.
use std::collections::BTreeSet;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{Attribute, Item, ItemImpl, Type};

use super::syntax::{ident, punct, spelling};

fn local_type<'a>(implementation: &'a ItemImpl, types: &BTreeSet<&'a syn::Ident>) -> bool {
    let Type::Path(receiver) = &*implementation.self_ty else {
        return false;
    };
    let path = &receiver.path;
    if receiver.qself.is_some() || path.leading_colon.is_some() || path.segments.len() != 1 {
        return false;
    }
    let name = &path.segments[0].ident;
    types.contains(name)
        && !implementation
            .generics
            .type_params()
            .any(|param| param.ident == *name)
}

fn tests_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<syn::Ident>()
                .is_ok_and(|word| word == "test")
    })
}

// Rust implementations are visible outside the block in which they
// appear. A named function, constant or even a discriminant can hide
// one. Only the module's direct items may use its local type proof.
#[derive(Default)]
pub(super) struct Nested {
    ambient: bool,
    pub invokes_macro: bool,
}

impl<'ast> Visit<'ast> for Nested {
    fn visit_macro(&mut self, _: &'ast syn::Macro) {
        self.invokes_macro = true;
    }

    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Impl(_)
            | Item::Macro(_)
            | Item::Mod(_)
            | Item::ForeignMod(_)
            | Item::Verbatim(_) => {
                self.ambient = true;
            }
            _ => visit::visit_item(self, item),
        }
    }

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if !inert(attr.path().get_ident().map(spelling).as_deref()) {
            self.ambient = true;
        }
    }
}

// Restrict unknown attributes, including procedural macros. These
// built-in Rust attributes do not introduce unrelated definitions.
pub(super) fn inert(attribute: Option<&str>) -> bool {
    matches!(
        attribute,
        Some(
            "allow"
                | "warn"
                | "deny"
                | "forbid"
                | "expect"
                | "doc"
                | "must_use"
                | "deprecated"
                | "cold"
                | "inline"
                | "repr"
                | "track_caller"
                | "non_exhaustive"
                | "path"
                | "cfg"
                | "test"
                | "derive"
        )
    )
}

// Declaring a name in two modules does not itself select either
// definition. A reference or a wildcard can make the choice observable.
pub(super) fn definition(token: Option<&TokenTree>) -> bool {
    [
        "fn", "struct", "enum", "union", "mod", "trait", "type", "const", "static",
    ]
    .iter()
    .any(|keyword| ident(token, keyword))
}

// The Rust Reference, "Preludes". An import from a downstream glob
// wins over these implicit bindings even if the library itself has no
// references to the name. Consider every consumer edition, independently
// of the edition and no_std setting of the library being built.
pub(super) fn implicit(name: &str) -> bool {
    // Rust's extern prelude, including Cargo's injection for proc macros.
    matches!(name, "core" | "std" | "proc_macro")
        // The language prelude's primitive types.
        || matches!(name,
            "bool" | "char" | "str" | "f32" | "f64"
            | "u8" | "u16" | "u32" | "u64" | "u128" | "usize"
            | "i8" | "i16" | "i32" | "i64" | "i128" | "isize")
        // Type and value bindings from std::prelude::v1.
        || matches!(name,
            "Copy" | "Send" | "Sized" | "Sync" | "Unpin"
            | "Fn" | "FnMut" | "FnOnce" | "AsyncFn" | "AsyncFnMut" | "AsyncFnOnce"
            | "Drop" | "drop" | "size_of" | "size_of_val" | "align_of" | "align_of_val"
            | "Box" | "ToOwned" | "Clone" | "PartialEq" | "PartialOrd" | "Eq" | "Ord"
            | "AsRef" | "AsMut" | "Into" | "From" | "Default"
            | "Iterator" | "Extend" | "IntoIterator" | "DoubleEndedIterator" | "ExactSizeIterator"
            | "Option" | "Some" | "None" | "Result" | "Ok" | "Err"
            | "String" | "ToString" | "Vec")
        // std::prelude::rust_2021 and std::prelude::rust_2024 additions.
        || matches!(name, "TryFrom" | "TryInto" | "FromIterator" | "Future" | "IntoFuture")
}

impl Nested {
    pub(super) fn independent(&mut self, source: TokenStream) -> bool {
        let Ok(file) = syn::parse2::<syn::File>(source) else {
            return false;
        };
        for attr in &file.attrs {
            self.visit_attribute(attr);
        }
        let mut pending = vec![file.items.as_slice()];
        while let Some(items) = pending.pop() {
            let types = items
                .iter()
                .filter_map(|item| {
                    let (name, attrs) = match item {
                        Item::Struct(s) => (&s.ident, &s.attrs),
                        Item::Enum(e) => (&e.ident, &e.attrs),
                        Item::Union(u) => (&u.ident, &u.attrs),
                        _ => return None,
                    };
                    // A conditional type might instead resolve to a name from a glob.
                    (!attrs
                        .iter()
                        .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr")))
                    .then_some(name)
                })
                .collect();
            for item in items {
                match item {
                    Item::Impl(i) if local_type(i, &types) => self.visit_item_impl(i),
                    Item::Mod(m) => {
                        if tests_only(&m.attrs) {
                            continue;
                        }
                        for attr in &m.attrs {
                            self.visit_attribute(attr);
                        }
                        let Some((_, children)) = &m.content else {
                            return false;
                        };
                        pending.push(children);
                    }
                    _ => self.visit_item(item),
                }
                if self.ambient {
                    return false;
                }
            }
        }
        !self.ambient
    }

    /// Find the name of an item with no effects beyond its binding. Do
    /// not parse the remaining file for every conditional declaration.
    pub(super) fn binding(&mut self, item: &[TokenTree]) -> Option<String> {
        if ident(item.first(), "mod") {
            return item.get(1).and_then(super::syntax::name);
        }
        let end = item.iter().position(|token| {
            punct(Some(token), ';')
                || matches!(token, TokenTree::Group(g) if g.delimiter()==Delimiter::Brace)
        })?;
        let declaration = syn::parse2::<Item>(item[..=end].iter().cloned().collect()).ok()?;
        self.visit_item(&declaration);
        if self.ambient {
            return None;
        }
        let ident = match &declaration {
            Item::Const(c) => &c.ident,
            Item::Enum(e) => &e.ident,
            Item::ExternCrate(e) => e.rename.as_ref().map_or(&e.ident, |(_, name)| name),
            Item::Fn(f) => &f.sig.ident,
            Item::Static(s) => &s.ident,
            Item::Struct(s) => &s.ident,
            Item::Trait(t) => &t.ident,
            Item::Type(t) => &t.ident,
            Item::Union(u) => &u.ident,
            Item::Use(u) => {
                let mut tree = &u.tree;
                while let syn::UseTree::Path(path) = tree {
                    tree = &path.tree;
                }
                match tree {
                    syn::UseTree::Name(n) => &n.ident,
                    syn::UseTree::Rename(r) => &r.rename,
                    _ => return None,
                }
            }
            _ => return None,
        };
        (ident != "_").then(|| spelling(ident))
    }
}
