//! Cargo passes deployment targets to the compiler and to build scripts
//! on both sides of a build, even when the selected target is not Apple.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// A validated set of Apple deployment target variables. Keep the exact
/// spelling because a build script may inspect the original string.
#[derive(
    Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
#[serde(try_from = "BTreeMap<Box<str>, Box<str>>")]
pub struct DeploymentTargets(BTreeMap<Box<str>, Box<str>>);

impl DeploymentTargets {
    /// Names understood by rustc's Apple target specification.
    pub const NAMES: [&'static str; 5] = [
        "MACOSX_DEPLOYMENT_TARGET",
        "IPHONEOS_DEPLOYMENT_TARGET",
        "TVOS_DEPLOYMENT_TARGET",
        "WATCHOS_DEPLOYMENT_TARGET",
        "XROS_DEPLOYMENT_TARGET",
    ];

    /// The usual build inherits no explicit deployment target.
    pub const EMPTY: Self = Self(BTreeMap::new());

    /// Collect the effective environment, distinguishing absent variables
    /// from present values that could not be represented as text.
    ///
    /// # Errors
    /// Returns an error for a non-Unicode value or invalid OS version.
    pub fn read(mut get: impl FnMut(&str) -> Option<Option<String>>) -> crate::error::Result<Self> {
        let mut targets = BTreeMap::new();
        for key in Self::NAMES {
            if let Some(value) = get(key) {
                let value = value.ok_or_else(|| crate::stow_error!("non-Unicode {key}"))?;
                targets.insert(Box::from(key), value.into_boxed_str());
            }
        }
        targets.try_into()
    }

    /// Whether this unit has the stock deployment environment.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Environment for one complete Cargo invocation, in canonical order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_ref(), v.as_ref()))
    }
}

impl TryFrom<BTreeMap<Box<str>, Box<str>>> for DeploymentTargets {
    type Error = crate::error::Error;

    fn try_from(raw: BTreeMap<Box<str>, Box<str>>) -> Result<Self, Self::Error> {
        for (key, value) in &raw {
            // Mach-O versions pack the major, minor and patch components
            // into 16, 8 and 8 bits. rustc accepts omitted trailing parts.
            let mut fields = value.split('.');
            if !Self::NAMES.contains(&key.as_ref())
                || !value.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                || fields
                    .next()
                    .is_none_or(|major| major.parse::<u16>().is_err())
                || fields
                    .next()
                    .is_some_and(|minor| minor.parse::<u8>().is_err())
                || fields
                    .next()
                    .is_some_and(|patch| patch.parse::<u8>().is_err())
                || fields.next().is_some()
            {
                return Err(crate::stow_error!(
                    "invalid deployment target {key}={value:?}"
                ));
            }
        }
        Ok(Self(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deployment_targets_only_carry_os_versions() {
        for key in DeploymentTargets::NAMES {
            for version in ["12", "12.0", "13.2.1"] {
                let targets =
                    DeploymentTargets::read(|k| (k == key).then(|| Some(version.to_owned())))
                        .unwrap();
                assert_eq!(targets.iter().collect::<Vec<_>>(), [(key, version)]);
                assert_eq!(
                    serde_json::from_slice::<DeploymentTargets>(
                        &serde_json::to_vec(&targets).unwrap()
                    )
                    .unwrap(),
                    targets
                );
            }
            for version in [
                "",
                "+12",
                "1.",
                ".0",
                "1..3",
                "1.2.3.4",
                "65536",
                "12.256",
                "12.0.256",
                "12\nRUSTFLAGS=bad",
            ] {
                let raw = BTreeMap::from([(key, version)]);
                assert!(
                    serde_json::from_slice::<DeploymentTargets>(&serde_json::to_vec(&raw).unwrap())
                        .is_err()
                );
            }
        }
        assert!(DeploymentTargets::read(|_| Some(None)).is_err());
        assert!(serde_json::from_str::<DeploymentTargets>(r#"{"SDKROOT":"12"}"#).is_err());
        assert_eq!(
            DeploymentTargets::read(|_| None).unwrap(),
            DeploymentTargets::EMPTY
        );
    }
}
