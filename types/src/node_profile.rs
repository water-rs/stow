//! Effective Cargo inputs shared by node identity, dispatch, build and lookup.
//!
//! Named defaults retain their original encoding. Configured nodes bind
//! their actual host/target invocation and compiler settings.

mod cargo;
mod deployment;
pub use cargo::CargoUnitProfile;
pub use deployment::DeploymentTargets;

use std::fmt;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::platform::{PanicStrategy, Profile};
use crate::public_cache::{ExplicitSpelling, UnitInvocation, UnitShape};

/// A default profile retains its original wire spelling and task identity.
/// Non-default units record their effective compilation and build-script
/// inputs rather than a workspace-local profile name.
#[derive(
    Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum NodeProfile {
    /// Cargo’s default dev profile.
    #[default]
    Dev,
    /// Cargo’s default release profile.
    Release,
    /// Effective settings for a non-default unit.
    Configured(std::sync::Arc<EffectiveProfile>),
}

/// A bare cfg predicate that can be passed as one argument to rustc.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(try_from = "String")]
pub struct CfgName(Box<str>);

impl TryFrom<String> for CfgName {
    type Error = crate::error::Error;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        let mut chars = name.chars();
        if chars
            .next()
            .is_none_or(|c| c != '_' && !unicode_ident::is_xid_start(c))
            || !chars.all(unicode_ident::is_xid_continue)
            || name == "_"
            || name.starts_with("target_")
            || matches!(
                name.as_str(),
                "feature"
                    | "test"
                    | "debug_assertions"
                    | "proc_macro"
                    | "panic"
                    | "unix"
                    | "windows"
            )
        {
            return Err(crate::stow_error!("not a reproducible cfg name: {name:?}"));
        }
        Ok(Self(name.into_boxed_str()))
    }
}

impl CfgName {
    /// The identifier as it appears in a cfg argument.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Only options with a precise reconstruction and a matching publication
/// check are representable. Argument order is visible to build scripts.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CompilerFlag {
    /// A project-defined conditional compilation predicate.
    Cfg(CfgName),
    /// Rust’s v0 symbol mangling scheme.
    SymbolManglingV0,
}

impl CompilerFlag {
    /// Recognize a complete vector of Cargo rustflags. Never discard
    /// unrecognized flags while constructing a public identity.
    #[must_use]
    pub fn parse(args: &[String]) -> Option<Vec<Self>> {
        let mut flags = Vec::new();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            flags.push(match arg.as_str() {
                "--cfg" => Self::Cfg(args.next()?.clone().try_into().ok()?),
                "-C" if args.next()? == "symbol-mangling-version=v0" => Self::SymbolManglingV0,
                _ => return None,
            });
        }
        Some(flags)
    }

    /// The exact two arguments supplied to Cargo.
    #[must_use]
    pub fn args(&self) -> [&str; 2] {
        match self {
            Self::Cfg(name) => ["--cfg", name.as_str()],
            Self::SymbolManglingV0 => ["-C", "symbol-mangling-version=v0"],
        }
    }
}

/// Cargo's supported object debug information layouts.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum SplitDebuginfo {
    /// Keep debug information in the object.
    Off,
    /// Package debug information alongside the linked output.
    Packed,
    /// Emit separate per-unit debug information.
    Unpacked,
}

impl SplitDebuginfo {
    /// The spelling Cargo and rustc use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Packed => "packed",
            Self::Unpacked => "unpacked",
        }
    }
}

/// A unit's effective Cargo profile, before normalization for artifact
/// lookup. An omitted codegen unit count delegates selection to rustc.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UnitSettings {
    /// The compiler settings for this unit.
    pub profile: Profile,
    /// The explicit subdivision count, if any.
    #[schema(value_type = Option<u32>, minimum = 1)]
    pub codegen_units: Option<std::num::NonZeroU32>,
    /// Explicit overrides of the native split setting.
    pub split_debuginfo: Option<SplitDebuginfo>,
    /// Additional compiler arguments, in input order.
    pub rustflags: Vec<CompilerFlag>,
    /// Deployment targets inherited across the entire Cargo command.
    #[serde(default, skip_serializing_if = "DeploymentTargets::is_empty")]
    pub deployment: DeploymentTargets,
}

impl UnitSettings {
    fn checked_settings(&self) -> Option<ProfileSettings> {
        let p = &self.profile;
        let opt_level = ["0", "1", "2", "3", "s", "z"]
            .into_iter()
            .find(|&level| level == p.opt_level)?;
        if p.debuginfo > 2 {
            return None;
        }
        Some(ProfileSettings {
            opt_level,
            debuginfo: p.debuginfo,
            debug_assertions: p.debug_assertions,
            overflow_checks: p.overflow_checks,
            panic: p.panic,
        })
    }

    /// The compiler options that survive compile-key normalization, in
    /// Cargo's argument order. Cargo emits split debug info only with
    /// debuginfo enabled and appends project rustflags after the profile.
    #[must_use]
    pub fn extra_codegen(&self, link: bool, script: bool) -> Vec<String> {
        let mut extra = Vec::new();
        if let Some(units) = self.codegen_units {
            extra.push(format!("-C codegen-units={units}"));
        }
        if self.profile.debuginfo != 0
            && let Some(split) = self.split_debuginfo
        {
            extra.push(format!("-C split-debuginfo={}", split.as_str()));
        }
        for flag in &self.rustflags {
            if matches!(flag, CompilerFlag::SymbolManglingV0) {
                let [argument, value] = flag.args();
                extra.push(format!("{argument} {value}"));
            }
        }
        if link && !script && self.profile.debuginfo == 1 {
            extra.push("-C debuginfo=1".to_owned());
        }
        extra
    }

    /// Bare predicates supplied by the workspace, preserving repetitions.
    pub fn cfgs(&self) -> impl Iterator<Item = &str> {
        self.rustflags.iter().filter_map(|flag| match flag {
            CompilerFlag::Cfg(name) => Some(name.as_str()),
            CompilerFlag::SymbolManglingV0 => None,
        })
    }

    /// Whether the unit has the default inputs for its side.
    #[must_use]
    fn matches_defaults(
        &self,
        defaults: ProfileSettings,
        strip: crate::platform::StripLevel,
    ) -> bool {
        defaults.matches(&self.profile)
            && self.profile.strip == strip
            && self.codegen_units.is_none()
            && self.split_debuginfo.is_none()
            && self.rustflags.is_empty()
            && self.deployment.is_empty()
    }
}

/// The settings for the library and its optional build-script executable.
/// Cargo runs the latter on the host even for a target library.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(try_from = "ProfileInputs")]
pub struct EffectiveProfile(ProfileInputs);

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct ProfileInputs {
    release: bool,
    invocation: UnitInvocation,
    library: UnitSettings,
    build_script: Option<UnitSettings>,
}

impl TryFrom<ProfileInputs> for EffectiveProfile {
    type Error = crate::error::Error;
    fn try_from(mut inputs: ProfileInputs) -> Result<Self, Self::Error> {
        for settings in std::iter::once(&mut inputs.library).chain(&mut inputs.build_script) {
            // The scheduler retains these settings across snapshot reloads.
            // Keep the same allocation for parsed and constructed profiles.
            settings.rustflags.shrink_to_fit();
            settings.profile.opt_level.shrink_to_fit();
            if settings.checked_settings().is_none() {
                return Err(crate::stow_error!(
                    "unsupported unit profile {:?}",
                    settings.profile
                ));
            }
        }
        if inputs
            .build_script
            .as_ref()
            .is_some_and(|s| s.deployment != inputs.library.deployment)
        {
            return Err(crate::stow_error!(
                "library and build script have different deployment environments"
            ));
        }
        Ok(Self(inputs))
    }
}

impl EffectiveProfile {
    /// Cargo applies project rustflags to host units only in native builds.
    #[must_use]
    pub const fn invocation(&self) -> UnitInvocation {
        self.0.invocation
    }

    /// Settings for a compilation owned by this library. A configured
    /// library without a build script cannot authorize a script compile.
    #[must_use]
    pub const fn unit(&self, script: bool) -> Option<&UnitSettings> {
        if script {
            self.build_script()
        } else {
            Some(self.library())
        }
    }

    /// Settings of the library compile.
    #[must_use]
    pub const fn library(&self) -> &UnitSettings {
        &self.0.library
    }
    /// Settings of its build-script compile, if present.
    #[must_use]
    pub const fn build_script(&self) -> Option<&UnitSettings> {
        self.0.build_script.as_ref()
    }
}

impl NodeProfile {
    /// Cargo automatically strips debug information in an unmodified
    /// release graph where the whole dependency tree has debug disabled.
    #[must_use]
    pub fn default_strip(&self) -> crate::platform::StripLevel {
        if self.is_release() {
            crate::platform::StripLevel::Debuginfo
        } else {
            crate::platform::StripLevel::None
        }
    }

    /// A configured node covers the exact Cargo spelling that selected
    /// its flags. Only named defaults can require both spellings at once.
    #[must_use]
    pub fn required_shapes(
        &self,
        host: bool,
        invocation: UnitInvocation,
        spelling: ExplicitSpelling,
    ) -> Vec<UnitShape> {
        let Some(effective) = self.effective() else {
            return crate::public_cache::required_unit_shapes(host, invocation, spelling);
        };
        crate::public_cache::required_unit_shapes(
            host,
            effective.invocation(),
            ExplicitSpelling::KeysAsNative,
        )
        .into_iter()
        .filter(|shape| shape.invocation == effective.invocation())
        .collect()
    }

    /// The exact environment inherited by the entire compilation.
    #[must_use]
    pub fn deployment(&self) -> DeploymentTargets {
        self.effective()
            .map_or(DeploymentTargets::EMPTY, |p| p.library().deployment.clone())
    }

    /// The named profiles generated when no workspace inputs are supplied.
    pub const ALL: [Self; 2] = [Self::Dev, Self::Release];

    /// Use a default identity only when the effective unit and its script
    /// both match the corresponding defaults for their side.
    ///
    /// # Errors
    /// Rejects values outside Cargo's reproducible profile settings.
    pub fn from_units(
        release: bool,
        host: bool,
        invocation: UnitInvocation,
        library: UnitSettings,
        build_script: Option<UnitSettings>,
    ) -> crate::error::Result<Self> {
        let base = if release { Self::Release } else { Self::Dev };
        let defaults = base.unit_defaults(host, invocation);
        if library.matches_defaults(defaults, base.default_strip())
            && build_script.as_ref().is_none_or(|script| {
                script.matches_defaults(base.unit_defaults(true, invocation), base.default_strip())
            })
        {
            return Ok(base);
        }
        let inputs = ProfileInputs {
            release,
            invocation,
            library,
            build_script,
        };
        Ok(Self::Configured(std::sync::Arc::new(inputs.try_into()?)))
    }

    /// Resolve the compiler settings for a library as Cargo will compile it.
    /// Native and explicit task spellings can give the host different defaults.
    #[must_use]
    pub fn library_settings(
        &self,
        host: bool,
        invocation: UnitInvocation,
    ) -> std::borrow::Cow<'_, UnitSettings> {
        if let Some(profile) = self.effective() {
            return std::borrow::Cow::Borrowed(profile.library());
        }
        let p = self.unit_defaults(host, invocation);
        std::borrow::Cow::Owned(UnitSettings {
            profile: Profile {
                opt_level: p.opt_level.into(),
                debuginfo: p.debuginfo,
                debug_assertions: p.debug_assertions,
                overflow_checks: p.overflow_checks,
                panic: p.panic,
                strip: self.default_strip(),
            },
            codegen_units: None,
            split_debuginfo: None,
            rustflags: Vec::new(),
            deployment: DeploymentTargets::EMPTY,
        })
    }

    /// Explicit unit settings when the defaults do not apply.
    #[must_use]
    pub fn effective(&self) -> Option<&EffectiveProfile> {
        match self {
            Self::Configured(value) => Some(value),
            Self::Dev | Self::Release => None,
        }
    }

    /// Whether this unit inherits release settings.
    #[must_use]
    pub fn is_release(&self) -> bool {
        match self {
            Self::Configured(value) => value.0.release,
            Self::Dev => false,
            Self::Release => true,
        }
    }

    /// The named profile that supplies Cargo's defaults and the dispatch weight.
    #[must_use]
    pub fn base(&self) -> Self {
        if self.is_release() {
            Self::Release
        } else {
            Self::Dev
        }
    }

    /// The base profile name understood by Cargo.
    #[must_use]
    pub fn name(&self) -> &'static str {
        if self.is_release() { "release" } else { "dev" }
    }

    /// Compact ordinal for the scheduler. Configured identities also
    /// record the effective inputs.
    #[must_use]
    pub fn ordinal(&self) -> u8 {
        u8::from(self.is_release()) | (u8::from(self.effective().is_some()) << 1)
    }

    /// Decode a default profile from a scheduler flag.
    #[must_use]
    pub const fn from_ordinal(ordinal: u8) -> Option<Self> {
        match ordinal {
            0 => Some(Self::Dev),
            1 => Some(Self::Release),
            _ => None,
        }
    }

    /// The profile named `name`.
    ///
    /// # Errors
    /// Fails for a name no profile is defined for.
    pub fn parse(name: &str) -> crate::error::Result<Self> {
        Self::ALL
            .into_iter()
            .find(|profile| profile.name() == name)
            .ok_or_else(|| {
                crate::stow_error!(
                    "profile `{name}` is not one stow defines (known: {})",
                    Self::ALL.each_ref().map(Self::name).join(", ")
                )
            })
    }

    /// Whether this is [`Self::Dev`] — the profile whose task ids carry
    /// no profile segment.
    #[must_use]
    pub const fn is_dev(&self) -> bool {
        matches!(self, Self::Dev)
    }

    /// The task-id segment this profile appends, `None` for [`Self::Dev`]
    /// so every dev id keeps the shape it had before profiles were part
    /// of the identity.
    #[must_use]
    pub const fn id_segment(&self) -> Option<&'static str> {
        match self {
            Self::Dev => None,
            Self::Release => Some("release"),
            Self::Configured(_) => Some("p"),
        }
    }

    /// Cargo arguments selecting the base profile.
    #[must_use]
    pub fn cargo_args(&self) -> &'static [&'static str] {
        self.definition().cargo_args
    }

    /// The declared settings for a target unit.
    #[must_use]
    pub fn target_settings(&self) -> ProfileSettings {
        self.effective()
            .and_then(|effective| effective.library().checked_settings())
            .unwrap_or_else(|| self.definition().target)
    }

    /// Cargo weakens the host default only when canonicalizing a native
    /// graph. An explicit target keeps the host's deferred debug level
    /// even if the triple happens to name the build machine.
    #[must_use]
    pub(crate) fn unit_defaults(&self, host: bool, invocation: UnitInvocation) -> ProfileSettings {
        let target = self.target_settings();
        if !host {
            return target;
        }
        let mut settings = self.host_settings();
        if invocation == UnitInvocation::Target {
            settings.debuginfo = target.debuginfo;
        }
        settings
    }

    /// The declared settings for a host unit.
    #[must_use]
    pub fn host_settings(&self) -> ProfileSettings {
        self.effective()
            .and_then(|effective| effective.library().checked_settings())
            .unwrap_or_else(|| self.definition().host)
    }

    /// Cargo can promote deferred default host debuginfo when merging
    /// units. Explicit profile options and compiler flags must agree.
    #[must_use]
    pub fn host_can_share_target(&self, other: &Self) -> bool {
        if self.effective().is_some() || other.effective().is_some() {
            return self == other;
        }
        let target = other.target_settings();
        ProfileSettings {
            debuginfo: target.debuginfo,
            ..self.host_settings()
        } == target
    }

    /// Recognize a named default from its host or target settings.
    /// Use `from_units` when Cargo supplies full configuration data.
    #[must_use]
    pub fn of(profile: &Profile) -> Option<Self> {
        Self::ALL.into_iter().find(|candidate| {
            candidate.target_settings().matches(profile)
                || candidate.host_settings().matches(profile)
        })
    }

    /// The one definition of this profile: the builder's cargo arguments
    /// and the settings those arguments make cargo state for its units.
    fn definition(&self) -> &'static Definition {
        if self.is_release() { &RELEASE } else { &DEV }
    }
}

/// The compile settings that tell one named profile's units from another's.
///
/// `strip` is not among them: it acts at link time only, and the cache
/// pins it to none for libraries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileSettings {
    /// `-C opt-level`.
    pub opt_level: &'static str,
    /// Debug info level: 0 none, 1 line tables, 2 full.
    pub debuginfo: u32,
    /// `-C debug-assertions`.
    pub debug_assertions: bool,
    /// `-C overflow-checks`.
    pub overflow_checks: bool,
    /// `-C panic`.
    pub panic: PanicStrategy,
}

impl ProfileSettings {
    /// Whether `profile` states exactly these settings.
    #[must_use]
    pub fn matches(&self, profile: &Profile) -> bool {
        profile.opt_level == self.opt_level
            && profile.debuginfo == self.debuginfo
            && profile.debug_assertions == self.debug_assertions
            && profile.overflow_checks == self.overflow_checks
            && profile.panic == self.panic
    }
}

/// One profile's definition. Values are cargo's documented defaults
/// (<https://doc.rust-lang.org/cargo/reference/profiles.html>): `dev` is
/// opt-level 0, full debuginfo, debug assertions and overflow checks on;
/// `release` is opt-level 3, no debuginfo, both checks off; `panic` is
/// unwind in both. A profile's default `build-override` is opt-level 0
/// with no debuginfo and inherits the profile's two checks.
struct Definition {
    cargo_args: &'static [&'static str],
    target: ProfileSettings,
    host: ProfileSettings,
}

const DEV: Definition = Definition {
    cargo_args: &[],
    target: ProfileSettings {
        opt_level: "0",
        debuginfo: 2,
        debug_assertions: true,
        overflow_checks: true,
        panic: PanicStrategy::Unwind,
    },
    host: ProfileSettings {
        opt_level: "0",
        debuginfo: 0,
        debug_assertions: true,
        overflow_checks: true,
        panic: PanicStrategy::Unwind,
    },
};

const RELEASE: Definition = Definition {
    cargo_args: &["--release"],
    target: ProfileSettings {
        opt_level: "3",
        debuginfo: 0,
        debug_assertions: false,
        overflow_checks: false,
        panic: PanicStrategy::Unwind,
    },
    host: ProfileSettings {
        opt_level: "0",
        debuginfo: 0,
        debug_assertions: false,
        overflow_checks: false,
        panic: PanicStrategy::Unwind,
    },
};

impl fmt::Display for NodeProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(settings) = self.effective() {
            let encoded = serde_json::to_vec(settings).map_err(|_| fmt::Error)?;
            return write!(f, "{}-{}", self.name(), blake3::hash(&encoded).to_hex());
        }
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::NodeProfile;

    /// Every defined profile round-trips through its name and carries a
    /// distinct id segment.
    #[test]
    fn every_profile_round_trips_and_keys_apart() {
        let mut segments = std::collections::BTreeSet::new();
        for profile in NodeProfile::ALL {
            assert_eq!(NodeProfile::parse(profile.name()).unwrap(), profile);
            assert_eq!(
                serde_json::to_string(&profile).unwrap(),
                format!("\"{}\"", profile.name())
            );
            assert!(segments.insert(profile.id_segment()), "{profile}");
            assert_eq!(NodeProfile::from_ordinal(profile.ordinal()), Some(profile));
        }
        assert_eq!(NodeProfile::default(), NodeProfile::Dev);
        assert!(NodeProfile::Dev.id_segment().is_none());
        assert!(NodeProfile::parse("bench").is_err());
    }

    fn profile(settings: super::ProfileSettings) -> crate::platform::Profile {
        crate::platform::Profile {
            opt_level: settings.opt_level.to_owned(),
            debuginfo: settings.debuginfo,
            debug_assertions: settings.debug_assertions,
            overflow_checks: settings.overflow_checks,
            panic: settings.panic,
            strip: crate::platform::StripLevel::None,
        }
    }

    /// Each profile's target and host settings classify as that profile,
    /// and any other settings have no named profile.
    #[test]
    fn units_classify_by_their_settings() {
        for named in NodeProfile::ALL {
            assert_eq!(
                NodeProfile::of(&profile(named.target_settings())),
                Some(named.clone())
            );
            assert_eq!(
                NodeProfile::of(&profile(named.host_settings())),
                Some(named)
            );
        }
        let mut tuned = profile(NodeProfile::Dev.target_settings());
        tuned.opt_level = "1".to_owned();
        assert_eq!(NodeProfile::of(&tuned), None);
        let mut abort = profile(NodeProfile::Release.target_settings());
        abort.panic = crate::platform::PanicStrategy::Abort;
        assert_eq!(NodeProfile::of(&abort), None);
    }
}
