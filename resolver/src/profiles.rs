//! Project settings applied to Cargo's per-target version and feature
//! selection. No flag from a checkout is passed to a compiler probe.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Context as _;
use cargo::CargoResult;
use cargo::core::compiler::CompileKind;
use cargo::core::profiles::{DebugInfo, Profiles, Strip, StripInner, UnitFor};
use cargo::core::{PackageId, PackageSet, Workspace};
use cargo_platform::{Cfg, CfgExpr};
use cargo_util_schemas::manifest::TomlDebugInfo;
use stow_types::api::{EnqueueRequest, EnqueueSource};
use stow_types::identity::WireRustcVersion;
use stow_types::node_profile::{
    CargoUnitProfile, CompilerFlag, DeploymentTargets, NodeProfile, UnitSettings,
};
use stow_types::public_cache::UnitInvocation;
use stow_types::unit_graph::{TaskUnit, resolved_task_graph};

use crate::enqueue::{enqueue_requests_inner, lean_unit};
use crate::units::{StowSide, StowUnit, StowUnitKind};

pub struct ProjectTarget<'a, 'gctx> {
    pub workspace: &'a Workspace<'gctx>,
    pub packages: &'a PackageSet<'gctx>,
    pub target: &'a str,
    pub host: &'a str,
    pub kind: CompileKind,
    pub cfg: &'a [Cfg],
}

impl ProjectTarget<'_, '_> {
    // Cargo's target triple and every matching target cfg are cumulative.
    // build.rustflags applies only in the absence of target flags. The
    // resolver's own environment must never select a project's identity.
    fn flags(&self) -> CargoResult<Option<Vec<CompilerFlag>>> {
        let context = self.workspace.gctx();
        let target = context.target_cfg_triple(self.target)?;
        let mut args = target
            .rustflags
            .map_or_else(Vec::new, |flags| flags.val.as_slice().to_vec());
        for (key, config) in context.target_cfgs()? {
            if let Some(flags) = &config.rustflags
                && CfgExpr::matches_key(key, self.cfg)
            {
                args.extend_from_slice(flags.val.as_slice());
            }
        }
        if args.is_empty()
            && let Some(flags) = &context.build_config()?.rustflags
        {
            args.extend_from_slice(flags.as_slice());
        }
        Ok(CompilerFlag::parse(&args))
    }

    pub(crate) fn requests(
        &self,
        units: &[StowUnit],
        rustc: &WireRustcVersion,
        downloads: u64,
    ) -> CargoResult<Vec<EnqueueRequest>> {
        let invocation =
            if self.host == self.target && self.workspace.gctx().build_config()?.target.is_none() {
                UnitInvocation::Native
            } else {
                UnitInvocation::Target
            };
        let flags = self.flags()?;
        let env = self.workspace.gctx().env_config()?;
        let deployment = DeploymentTargets::read(|key| {
            env.get(key)
                .map(std::ffi::OsString::as_os_str)
                .or_else(|| self.workspace.gctx().get_env_os(key))
                .map(|value| value.to_str().map(str::to_owned))
        });
        let Ok(deployment) = deployment else {
            return Ok(Vec::new());
        };
        let ids: BTreeMap<_, _> = self
            .packages
            .package_ids()
            .map(|id| (id.to_spec(), id))
            .collect();
        let twins: BTreeSet<_> = units
            .iter()
            .filter(|unit| unit.key.side == StowSide::Target && unit.key.kind == StowUnitKind::Lib)
            .map(|unit| (&unit.key.pkg, &unit.features))
            .collect();
        let mut result = Vec::new();
        for base in NodeProfile::ALL {
            let projection = Projection {
                profiles: Profiles::new(self.workspace, base.name().into())?,
                invocation,
                root: self.kind,
                host: self.host,
                flags: flags.as_deref(),
                deployment: &deployment,
                base,
            };
            let scripts: BTreeMap<_, _> = units
                .iter()
                .filter(|unit| unit.unit_kind == StowUnitKind::BuildScript)
                .map(|unit| ((&unit.key.pkg, &unit.features), unit))
                .collect();
            let raw = units
                .iter()
                .map(|unit| {
                    let id = *ids
                        .get(&unit.key.pkg)
                        .context("unit not in Cargo package set")?;
                    let twin = unit.unit_kind != StowUnitKind::BuildScript
                        && twins.contains(&(&unit.key.pkg, &unit.features));
                    Ok((
                        id,
                        projection.raw(id, unit.key.side == StowSide::Host, twin),
                    ))
                })
                .collect::<CargoResult<Vec<_>>>()?;
            // A run-custom-build carries its owner's profile. A build.rs
            // compile has its own host dependencies and profile.
            let debug: BTreeSet<_> = units
                .iter()
                .zip(&raw)
                .filter_map(|(unit, (_, profile))| {
                    (profile.debug_info() != TomlDebugInfo::None).then_some(&unit.key)
                })
                .collect();
            let deps_debug = |unit: &StowUnit| unit.deps.iter().any(|dep| debug.contains(&dep.key));
            let tasks = units
                .iter()
                .zip(raw)
                .map(|(unit, (id, raw))| {
                    let script_deps_debug = if unit.unit_kind == StowUnitKind::Lib
                        && unit
                            .deps
                            .iter()
                            .any(|dep| dep.key.kind == StowUnitKind::RunBuildScript)
                    {
                        let script = scripts
                            .get(&(&unit.key.pkg, &unit.features))
                            .context("no matching Cargo build-script compilation")?;
                        Some(deps_debug(script))
                    } else {
                        None
                    };
                    projection.task(unit, id, raw, deps_debug(unit), script_deps_debug)
                })
                .collect::<CargoResult<Vec<_>>>()?;
            let graph = resolved_task_graph(&tasks, rustc).map_err(|e| anyhow::anyhow!("{e}"))?;
            result.extend(
                enqueue_requests_inner(
                    &graph,
                    &BTreeSet::new(),
                    EnqueueSource::CrateUpdate,
                    downloads,
                )?
                .0,
            );
        }
        Ok(result)
    }
}

struct Projection<'a> {
    profiles: Profiles,
    invocation: UnitInvocation,
    root: CompileKind,
    host: &'a str,
    flags: Option<&'a [CompilerFlag]>,
    deployment: &'a DeploymentTargets,
    base: NodeProfile,
}

struct RawProfile {
    profile: cargo::core::profiles::Profile,
    host_only: bool,
    weaken: bool,
}

impl RawProfile {
    fn debug_info(&self) -> TomlDebugInfo {
        match self.profile.debuginfo {
            DebugInfo::Deferred(_) if self.weaken => TomlDebugInfo::None,
            info => info.into_inner(),
        }
    }
}

impl Projection<'_> {
    fn raw(&self, id: PackageId, host: bool, twin: bool) -> RawProfile {
        let target = || {
            self.profiles
                .get_profile(id, false, false, UnitFor::new_normal(self.root), self.root)
        };
        let profile = if host {
            self.profiles.get_profile(
                id,
                false,
                false,
                UnitFor::new_host(true, self.root),
                CompileKind::Host,
            )
        } else {
            target()
        };
        let native = self.invocation == UnitInvocation::Native;
        let shared = host && native && twin && profile == target();
        RawProfile {
            profile,
            host_only: host && !shared,
            weaken: host && native && !shared,
        }
    }

    fn task(
        &self,
        unit: &StowUnit,
        id: PackageId,
        raw: RawProfile,
        debug_deps: bool,
        script_debug_deps: Option<bool>,
    ) -> CargoResult<TaskUnit> {
        let mut task = lean_unit(unit, self.base.clone());
        if !unit.is_crates_io || unit.unit_kind != StowUnitKind::Lib {
            return Ok(task);
        }
        let host_only = raw.host_only;
        let Some(library) = self.settings(raw, id, debug_deps, &unit.key.platform)? else {
            task.is_crates_io = false;
            return Ok(task);
        };
        let script = if let Some(deps) = script_debug_deps {
            let Some(script) = self.settings(self.raw(id, true, false), id, deps, self.host)?
            else {
                task.is_crates_io = false;
                return Ok(task);
            };
            Some(script)
        } else {
            None
        };
        task.profile = NodeProfile::from_units(
            self.base.is_release(),
            host_only,
            self.invocation,
            library,
            script,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(task)
    }

    fn settings(
        &self,
        raw: RawProfile,
        id: PackageId,
        debug_deps: bool,
        platform: &str,
    ) -> CargoResult<Option<UnitSettings>> {
        let debug = raw.debug_info();
        let mut profile = raw.profile;
        // cargo_compile::traverse_and_share sees finalized direct children
        // but the parent's original debug setting when resolving auto-strip.
        if matches!(profile.strip, Strip::Deferred(_))
            && profile.debuginfo.into_inner() == TomlDebugInfo::None
            && !debug_deps
        {
            profile.strip = Strip::Resolved(StripInner::Named("debuginfo".into()));
        }
        profile.debuginfo = DebugInfo::Resolved(debug);
        let flags = if raw.host_only && self.invocation != UnitInvocation::Native {
            Some([].as_slice())
        } else {
            self.flags
        };
        let bytes = serde_json::to_vec(&profile)?;
        let effective: CargoUnitProfile<'_> = serde_json::from_slice(&bytes)?;
        effective
            .settings(id.name().as_str(), platform, flags, self.deployment)
            .map_err(|e| anyhow::anyhow!("{e}"))
    }
}
