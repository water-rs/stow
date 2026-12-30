//! Source-level detection of non-additive Cargo features (stow#1668).
//!
//! A feature superset must preserve the requested definitions and build
//! inputs. Check the package's declared features and dependencies against
//! its sources before considering a substitution in CI or in the CLI.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
struct Restrictions {
    always: BTreeSet<String>,
    // Removing an implementation guarded by all(feature = "a", not(feature = "b"))
    // matters to consumers already using a. Adding b alone removes no such item.
    when_active: BTreeMap<String, BTreeSet<String>>,
    // Record the cause of a transitive restriction. A feature the
    // caller already requested cannot be added a second time.
    implies: BTreeMap<String, BTreeSet<String>>,
}

impl Restrictions {
    fn rejects_directly(&self, feature: &str, requested: &[String]) -> bool {
        self.always.contains(feature)
            || self
                .when_active
                .get(feature)
                .is_some_and(|guards| requested.iter().any(|item| guards.contains(item)))
    }
}

/// Evidence from the package being served. An incomplete scan only
/// permits the exact set. A complete scan can rule out individual additions.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(transparent)]
pub struct FeatureEvidence(Option<Restrictions>);

impl FeatureEvidence {
    /// Retain all observations for a release, including an incomplete
    /// first scan. An absent entry has no observations yet.
    pub fn record<K: Ord>(self, entry: std::collections::btree_map::Entry<'_, K, Self>) {
        use std::collections::btree_map::Entry;
        match entry {
            Entry::Vacant(slot) => {
                slot.insert(self);
            }
            Entry::Occupied(mut slot) => slot.get_mut().merge(self),
        }
    }

    pub(crate) fn rejects(&self, feature: &str, requested: &[String]) -> bool {
        self.0.as_ref().is_none_or(|rules| {
            rules.rejects_directly(feature, requested)
                || rules.implies.get(feature).is_some_and(|causes| {
                    causes.iter().any(|cause| {
                        requested.binary_search(cause).is_err()
                            && rules.rejects_directly(cause, requested)
                    })
                })
        })
    }

    /// Combine independent observations of the same registry release.
    /// A later source must never undo an earlier restriction.
    pub fn merge(&mut self, other: Self) {
        if let (Some(ours), Some(theirs)) = (&mut self.0, other.0) {
            ours.always.extend(theirs.always);
            for (feature, guards) in theirs.when_active {
                ours.when_active.entry(feature).or_default().extend(guards);
            }
            for (feature, causes) in theirs.implies {
                ours.implies.entry(feature).or_default().extend(causes);
            }
        } else {
            self.0 = None;
        }
    }
}

impl From<BTreeSet<String>> for FeatureEvidence {
    fn from(non_additive: BTreeSet<String>) -> Self {
        Self(Some(Restrictions {
            always: non_additive,
            ..Restrictions::default()
        }))
    }
}

#[cfg(any(feature = "source-analysis", test))]
mod source;

#[cfg(any(feature = "source-analysis", test))]
pub use source::non_additive_features_in_sources;
#[cfg(all(any(feature = "source-analysis", test), not(target_arch = "wasm32")))]
pub use source::{
    enclosing_package_dir, non_additive_features_in_cargo_home,
    non_additive_features_in_package_dir,
};
