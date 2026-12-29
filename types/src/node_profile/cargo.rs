//! Decode the effective compiler profile from Cargo's unit graph.
//! The resolver uses Cargo's own serialization of the same profile.

use super::{CompilerFlag, SplitDebuginfo, UnitSettings};
use serde::Deserialize;

/// The effective profile Cargo records for a compilation unit.
#[derive(Debug, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // Independent flags in Cargo's unit-graph schema.
pub struct CargoUnitProfile<'a> {
    /// Cargo's selected base profile name.
    #[serde(borrow, default)]
    pub name: Option<&'a str>,
    #[serde(default)]
    codegen_units: Option<std::num::NonZeroU32>,
    #[serde(default)]
    split_debuginfo: Option<SplitDebuginfo>,
    #[serde(borrow, default)]
    lto: Option<&'a str>,
    #[serde(default)]
    rpath: bool,
    #[serde(default)]
    incremental: bool,
    #[serde(borrow, default)]
    codegen_backend: Option<&'a str>,
    #[serde(borrow, default)]
    trim_paths: Option<&'a str>,
    #[serde(default)]
    rustflags: Vec<serde::de::IgnoredAny>,
    #[serde(default)]
    hint_mostly_unused: Option<bool>,
    /// `opt_level` spells exactly like rustc's `-C opt-level`
    /// (`"0"`–`"3"`, `"s"`, `"z"`).
    #[serde(borrow)]
    opt_level: &'a str,
    /// `debuginfo` is cargo's resolved `TomlDebugInfo` level — `0`, `1`,
    /// `2`, `"line-directives-only"`, or `"line-tables-only"` (plus the
    /// named aliases `"none"`, `"limited"`, `"full"`).
    debuginfo: CargoDebugInfo,
    debug_assertions: bool,
    overflow_checks: bool,
    /// `panic` spells like `-C panic` — `"unwind"` or `"abort"`.
    #[serde(borrow)]
    panic: &'a str,
    strip: CargoStrip<'a>,
}

/// `unit.profile.debuginfo` — cargo's resolved debuginfo setting.
///
/// Cargo serializes `None`/`Limited`/`Full` as `0`/`1`/`2` and the two
/// line-only variants as `"line-directives-only"` / `"line-tables-only"`.
/// Named aliases (`"none"`, `"limited"`, `"full"`) are accepted too; any
/// unknown string, out-of-range integer, or other JSON type fails fast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CargoDebugInfo {
    None,
    LineDirectivesOnly,
    LineTablesOnly,
    Limited,
    Full,
}

impl CargoDebugInfo {
    /// Normalized numeric level matching `crate::rustc::parse_debuginfo_level`
    /// so `UnitNodeTable` local-only profiles match `ParsedRustcArgs::profile()`.
    const fn normalized_level(self) -> u32 {
        match self {
            Self::None => 0,
            Self::LineDirectivesOnly | Self::LineTablesOnly | Self::Limited => 1,
            Self::Full => 2,
        }
    }

    /// Whether this spelling carries a distinct `-C debuginfo=<name>`
    /// extra-codegen entry (`crate::rustc::ParsedRustcArgs::extra_codegen_for`)
    /// and therefore never belongs to a named public profile.
    const fn is_line_only(self) -> bool {
        matches!(self, Self::LineDirectivesOnly | Self::LineTablesOnly)
    }
}

impl<'de> Deserialize<'de> for CargoDebugInfo {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = CargoDebugInfo;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(
                    "debuginfo level 0, 1, 2, \"none\", \"line-directives-only\", \
                     \"line-tables-only\", \"limited\", or \"full\"",
                )
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                match value {
                    0 => Ok(CargoDebugInfo::None),
                    1 => Ok(CargoDebugInfo::Limited),
                    2 => Ok(CargoDebugInfo::Full),
                    other => Err(E::invalid_value(
                        serde::de::Unexpected::Unsigned(other),
                        &self,
                    )),
                }
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                match value {
                    0 => Ok(CargoDebugInfo::None),
                    1 => Ok(CargoDebugInfo::Limited),
                    2 => Ok(CargoDebugInfo::Full),
                    other => Err(E::invalid_value(
                        serde::de::Unexpected::Signed(other),
                        &self,
                    )),
                }
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                match value {
                    "none" => Ok(CargoDebugInfo::None),
                    "line-directives-only" => Ok(CargoDebugInfo::LineDirectivesOnly),
                    "line-tables-only" => Ok(CargoDebugInfo::LineTablesOnly),
                    "limited" => Ok(CargoDebugInfo::Limited),
                    "full" => Ok(CargoDebugInfo::Full),
                    other => Err(E::invalid_value(serde::de::Unexpected::Str(other), &self)),
                }
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// `unit.profile.strip` — cargo's `{"resolved"|"deferred": <inner>}`.
/// Deferred and resolved differ only in whether cargo may still adjust
/// the value; the unit graph reports the final one either way.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum CargoStrip<'a> {
    Resolved(#[serde(borrow)] CargoStripInner<'a>),
    Deferred(#[serde(borrow)] CargoStripInner<'a>),
}

/// The strip setting's value — `"None"` or `{"Named": "<level>"}`.
#[derive(Debug, Deserialize)]
enum CargoStripInner<'a> {
    None,
    #[serde(borrow)]
    Named(&'a str),
}

impl CargoUnitProfile<'_> {
    /// Return only settings reproducible in an isolated public build.
    ///
    /// # Errors
    /// Fails for malformed settings or an unknown Cargo spelling.
    pub fn settings(
        &self,
        pkg_id: &str,
        platform: &str,
        flags: Option<&[CompilerFlag]>,
        deployment: &super::DeploymentTargets,
    ) -> crate::error::Result<Option<UnitSettings>> {
        let profile = self.normalized(pkg_id)?;
        let Some(flags) = flags else { return Ok(None) };
        if self.debuginfo.is_line_only()
            || !self.rustflags.is_empty()
            || self.hint_mostly_unused.is_some()
            || self.rpath
            || self.incremental
            || self.codegen_backend.is_some()
            || self.lto.is_some_and(|lto| lto != "false")
            || self.trim_paths.is_some_and(|trim| trim != "none")
        {
            return Ok(None);
        }
        Ok(Some(UnitSettings {
            profile,
            codegen_units: self.codegen_units,
            split_debuginfo: self.split_debuginfo.filter(|split| {
                split.as_str() != crate::rustc::cargo_default_split_debuginfo(platform)
            }),
            rustflags: flags.to_vec(),
            deployment: deployment.clone(),
        }))
    }

    /// The unit's profile as the typed [`crate::platform::Profile`]
    /// the invocation's parsed profile compares against.
    ///
    /// # Errors
    /// Fails for an unknown panic or strip setting.
    pub fn normalized(&self, pkg_id: &str) -> crate::error::Result<crate::platform::Profile> {
        use crate::platform::{PanicStrategy, Profile, StripLevel};
        let bad = |field: &str, value: &str| {
            crate::stow_error!(
                "cargo --unit-graph unit `{pkg_id}` profile {field} `{value}` is not understood"
            )
        };
        let inner = match &self.strip {
            CargoStrip::Resolved(inner) | CargoStrip::Deferred(inner) => inner,
        };
        Ok(Profile {
            opt_level: self.opt_level.to_owned(),
            debuginfo: self.debuginfo.normalized_level(),
            debug_assertions: self.debug_assertions,
            overflow_checks: self.overflow_checks,
            panic: match self.panic {
                "unwind" => PanicStrategy::Unwind,
                "abort" => PanicStrategy::Abort,
                other => return Err(bad("panic", other)),
            },
            strip: match inner {
                CargoStripInner::None => StripLevel::None,
                CargoStripInner::Named("debuginfo") => StripLevel::Debuginfo,
                CargoStripInner::Named("symbols") => StripLevel::Symbols,
                CargoStripInner::Named(other) => return Err(bad("strip", other)),
            },
        })
    }
}
