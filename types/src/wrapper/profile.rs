//! Reconstruct the Cargo profile from the units a consumer compiled.
//! Cargo applies the base, host build override and versioned package
//! override in that order (cargo/core/profiles.rs, `ProfileMaker`).

use std::collections::BTreeMap;

use crate::api::BuildTaskPayload;
use crate::error::Result;
use crate::node_profile::{CompilerFlag, NodeProfile, UnitSettings};
use crate::platform::{PanicStrategy, Profile};
use crate::public_cache::UnitInvocation;

#[derive(Default, serde::Serialize)]
pub(super) struct Overrides {
    #[serde(flatten)]
    base: toml::Table,
    #[serde(
        rename = "build-override",
        skip_serializing_if = "toml::Table::is_empty"
    )]
    build: toml::Table,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    package: BTreeMap<String, toml::Table>,
}

/// Cargo accepts integer optimization levels and the string levels s/z.
#[derive(serde::Serialize)]
#[serde(untagged)]
enum Optimization<'a> {
    Numeric(u8),
    Size(&'a str),
}

#[derive(serde::Serialize)]
#[serde(rename_all = "kebab-case")]
struct CargoSettings<'a> {
    opt_level: Optimization<'a>,
    debug: u32,
    debug_assertions: bool,
    overflow_checks: bool,
    codegen_units: Option<std::num::NonZeroU32>,
    split_debuginfo: Option<crate::node_profile::SplitDebuginfo>,
    strip: &'a str,
}

fn options(unit: &UnitSettings) -> Result<toml::Table> {
    let p = &unit.profile;
    let value = CargoSettings {
        opt_level: p
            .opt_level
            .parse::<u8>()
            .map_or(Optimization::Size(&p.opt_level), Optimization::Numeric),
        debug: p.debuginfo,
        debug_assertions: p.debug_assertions,
        overflow_checks: p.overflow_checks,
        codegen_units: unit.codegen_units,
        split_debuginfo: unit.split_debuginfo,
        strip: p.strip.as_str(),
    };
    toml::Table::try_from(value)
        .map_err(|e| crate::stow_error!("serialize Cargo profile settings: {e}"))
}

fn default_unit(profile: &NodeProfile, host: bool, invocation: UnitInvocation) -> UnitSettings {
    let p = profile.unit_defaults(host, invocation);
    UnitSettings {
        profile: Profile {
            opt_level: p.opt_level.into(),
            debuginfo: p.debuginfo,
            debug_assertions: p.debug_assertions,
            overflow_checks: p.overflow_checks,
            panic: p.panic,
            strip: profile.default_strip(),
        },
        codegen_units: None,
        split_debuginfo: None,
        rustflags: Vec::new(),
        deployment: crate::node_profile::DeploymentTargets::EMPTY,
    }
}

#[derive(Default)]
struct Package {
    target: Option<toml::Table>,
    host: Option<toml::Table>,
}

#[derive(Default)]
struct Projection {
    packages: BTreeMap<String, Package>,
    panic: Option<PanicStrategy>,
}

impl Projection {
    fn insert(
        &mut self,
        spec: &str,
        host: bool,
        unit: &UnitSettings,
        expected_flags: &[CompilerFlag],
    ) -> Result<()> {
        if unit.rustflags != expected_flags {
            return Err(crate::stow_error!(
                "incompatible Cargo rustflags for {spec}"
            ));
        }
        if host {
            if unit.profile.panic != PanicStrategy::Unwind {
                return Err(crate::stow_error!("host profile for {spec} must unwind"));
            }
        } else if self
            .panic
            .replace(unit.profile.panic)
            .is_some_and(|previous| previous != unit.profile.panic)
        {
            return Err(crate::stow_error!(
                "Cargo cannot override panic per package for {spec}"
            ));
        }
        let pair = self.packages.entry(spec.to_owned()).or_default();
        let slot = if host {
            &mut pair.host
        } else {
            &mut pair.target
        };
        let table = options(unit)?;
        if slot.as_ref().is_some_and(|current| current != &table) {
            return Err(crate::stow_error!(
                "incompatible Cargo settings on the same side of {spec}"
            ));
        }
        *slot = Some(table);
        Ok(())
    }

    fn render(&self, base: &NodeProfile, invocation: UnitInvocation) -> Result<Overrides> {
        let mut out = Overrides::default();
        if let Some(panic) = self.panic
            && panic != base.target_settings().panic
        {
            out.base.insert("panic".into(), panic.as_str().into());
        }
        let target_default = options(&default_unit(base, false, invocation))?;
        let host_default = options(&default_unit(base, true, invocation))?;
        let fields = self
            .packages
            .values()
            .flat_map(|pair| pair.target.iter().chain(&pair.host))
            .flat_map(toml::Table::keys)
            .collect::<std::collections::BTreeSet<_>>();
        for field in fields {
            // A package override applies to BOTH sides. When they differ,
            // the two values must come from the profile and build-override.
            let mut forced = None;
            for (spec, pair) in &self.packages {
                if let (Some(target), Some(host)) = (&pair.target, &pair.host) {
                    let values = (target.get(field), host.get(field));
                    if values.0 != values.1
                        && forced.replace(values).is_some_and(|other| other != values)
                    {
                        return Err(crate::stow_error!(
                            "incompatible host and target {field} for {spec}"
                        ));
                    }
                }
            }
            let common = |host: bool, default| {
                let mut values = self
                    .packages
                    .values()
                    .filter_map(|pair| {
                        if host {
                            pair.host.as_ref()
                        } else {
                            pair.target.as_ref()
                        }
                    })
                    .map(|table| table.get(field));
                let first = values.next()?;
                if values.all(|v| v == first) {
                    first
                } else {
                    default
                }
            };
            let (target, host) = forced.unwrap_or_else(|| {
                (
                    common(false, target_default.get(field)),
                    common(true, host_default.get(field)),
                )
            });
            let target = target.or_else(|| target_default.get(field));
            let host = host.or_else(|| host_default.get(field));
            if let Some(value) = target
                && Some(value) != target_default.get(field)
            {
                out.base.insert(field.clone(), value.clone());
            }
            // Cargo clears host opt-level and codegen-units, and defers
            // debuginfo. Other fields inherit the base setting.
            let inherited = match field.as_str() {
                "debug" if invocation == UnitInvocation::Target => target,
                "opt-level" | "debug" | "codegen-units" => host_default.get(field),
                _ => target,
            };
            if let Some(value) = host
                && Some(value) != inherited
            {
                out.build.insert(field.clone(), value.clone());
            }
            for (spec, pair) in &self.packages {
                let mut requested = None;
                for (table, default) in [(&pair.target, target), (&pair.host, host.or(inherited))] {
                    if let Some(table) = table
                        && table.get(field) != default
                    {
                        let value = table.get(field).ok_or_else(|| {
                            crate::stow_error!("cannot restore an implicit {field} for {spec}")
                        })?;
                        requested = Some(value);
                    }
                }
                if let Some(value) = requested {
                    out.package
                        .entry(spec.clone())
                        .or_default()
                        .insert(field.clone(), value.clone());
                }
            }
        }
        Ok(out)
    }
}

pub(super) fn manifest(task: &BuildTaskPayload) -> Result<BTreeMap<&'static str, Overrides>> {
    let nodes = std::iter::once((
        &task.crate_name,
        &task.version,
        task.host_side,
        &task.profile,
    ))
    .chain(task.dependency_subgraph.nodes.iter().map(|node| {
        (
            &node.crate_name,
            &node.version,
            node.host_side,
            &node.profile,
        )
    }));
    if nodes
        .clone()
        .all(|(_, _, _, profile)| profile.effective().is_none())
    {
        return Ok(BTreeMap::new());
    }
    let base = task.profile.base();
    let flags = task_flags(task);
    let deployment = task.profile.deployment();
    let invocation = task
        .profile
        .effective()
        .map(crate::node_profile::EffectiveProfile::invocation);
    let host_flags = if invocation == Some(UnitInvocation::Target) {
        &[][..]
    } else {
        flags
    };
    let mut projection = Projection::default();
    for (name, version, host, profile) in nodes {
        let spec = format!("{name}@{version}");
        let settings = profile.effective();
        if profile.is_release() != base.is_release()
            || settings.is_some_and(|s| invocation.is_some_and(|kind| s.invocation() != kind))
        {
            return Err(crate::stow_error!(
                "conflicting Cargo profile or invocation in {spec}"
            ));
        }
        let unit = settings.map_or_else(
            || {
                std::borrow::Cow::Owned(default_unit(
                    profile,
                    host,
                    invocation.unwrap_or(UnitInvocation::Native),
                ))
            },
            |settings| std::borrow::Cow::Borrowed(settings.library()),
        );
        if unit.deployment != deployment {
            return Err(crate::stow_error!(
                "conflicting deployment settings in {spec}"
            ));
        }
        projection.insert(&spec, host, &unit, if host { host_flags } else { flags })?;
        if let Some(script) = settings.and_then(crate::node_profile::EffectiveProfile::build_script)
        {
            projection.insert(&spec, true, script, host_flags)?;
        }
    }
    Ok(BTreeMap::from([(
        base.name(),
        projection.render(&base, invocation.unwrap_or(UnitInvocation::Native))?,
    )]))
}

fn task_flags(task: &BuildTaskPayload) -> &[CompilerFlag] {
    task.profile
        .effective()
        .map_or(&[], |profile| profile.library().rustflags.as_slice())
}

/// The arguments Cargo must pass to rustc in the same order as the consumer.
/// Every argument is a typed spelling that contains no argument separator.
#[must_use]
pub fn task_rustflags(task: &BuildTaskPayload) -> String {
    task_flags(task)
        .iter()
        .flat_map(CompilerFlag::args)
        .collect::<Vec<_>>()
        .join(" ")
}
