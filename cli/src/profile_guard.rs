//! Workspace-level guard for profile settings the public cache can never
//! serve.
//!
//! Every profile knob rustc sees (`opt-level`, `debuginfo`, debug
//! assertions, overflow checks, `panic`, `strip`) is part of the compile
//! identity (`stow_types::platform::Profile`), so a workspace that tunes
//! `[profile.dev]` — or every dependency through
//! `[profile.dev.package."*"]` — is not disqualified: its lookups carry the
//! tuned profile and hit whenever the pool holds artifacts built under it,
//! which is what project-source seeding produces. Codegen units and split
//! debuginfo belong to the individual node. Only workspace-wide LTO
//! disqualifies every dependency before Cargo resolves those nodes.

use std::ffi::OsString;

use stow_types::error::Context;

/// Why a workspace's dev profile can never be served, for operator-facing
/// logging.
#[derive(Debug)]
pub struct ProfileDivergence {
    /// Human-readable location, e.g. `profile.dev` or `profile.dev.package."*"`.
    pub section: String,
    /// The offending key.
    pub key: String,
}

impl std::fmt::Display for ProfileDivergence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] sets `{}`", self.section, self.key)
    }
}

// The manifest shortcut only applies to the default dev profile and
// an unmodified test profile. Leave custom profiles and config overrides
// to Cargo's resolved unit graph and the per-invocation compiler keys.
fn uses_default_dev(action: &str, args: &[OsString]) -> bool {
    if action == "bench" {
        return false;
    }
    let mut iter = args
        .iter()
        .take_while(|arg| arg.as_encoded_bytes() != b"--");
    while let Some(arg) = iter.next() {
        let bytes = arg.as_encoded_bytes();
        let name = bytes.split(|&b| b == b'=').next().unwrap_or_default();
        if matches!(name, b"--release" | b"--profile" | b"--config") {
            return false;
        }
        if let Some(short) = bytes.strip_prefix(b"-")
            && !short.starts_with(b"-")
            && short
                .iter()
                .take_while(|&&b| matches!(b, b'v' | b'q' | b'r'))
                .any(|&b| b == b'r')
        {
            return false;
        }
        if crate::workspace_deps::CARGO_VALUED_OPTIONS.contains(&bytes) {
            iter.next();
        }
    }
    true
}

/// Inspect the workspace root manifest's `[profile.dev]` (including the
/// wildcard package override) and report the first setting that makes
/// every dependency unit ineligible, or `None` when the cache can apply.
pub async fn dev_profile_divergence(
    project: &crate::cargo_cmd::ProjectFacts,
) -> stow_types::error::Result<Option<ProfileDivergence>> {
    let translated;
    let args = if project.action == "nextest" {
        translated = crate::workspace_deps::unit_graph_args(&project.action, &project.cargo_args);
        translated.as_slice()
    } else {
        project.cargo_args.as_slice()
    };
    if !uses_default_dev(&project.action, args) {
        return Ok(None);
    }
    let manifest_path = project.workspace_root.join("Cargo.toml");
    let contents = async_fs::read_to_string(&manifest_path)
        .await
        .wrap_err_with(|| format!("read workspace manifest {}", manifest_path.display()))?;
    let manifest: toml::Value = toml::from_str(&contents)
        .wrap_err_with(|| format!("parse workspace manifest {}", manifest_path.display()))?;

    if matches!(project.action.as_str(), "test" | "nextest")
        && manifest
            .get("profile")
            .and_then(|p| p.get("test"))
            .is_some()
    {
        return Ok(None);
    }
    let Some(dev) = manifest
        .get("profile")
        .and_then(|profile| profile.get("dev"))
        .and_then(toml::Value::as_table)
    else {
        return Ok(None);
    };

    if let Some(divergence) = table_divergence(dev, "profile.dev") {
        return Ok(Some(divergence));
    }
    // Only the wildcard override reaches every dependency. A named-package
    // override (`[profile.dev.package.insta]`) affects just that package —
    // its artifacts miss individually while the rest of the workspace still
    // hits, so it must not disqualify the whole build.
    if let Some(wildcard) = dev
        .get("package")
        .and_then(toml::Value::as_table)
        .and_then(|packages| packages.get("*"))
        .and_then(toml::Value::as_table)
        && let Some(divergence) = table_divergence(wildcard, "profile.dev.package.\"*\"")
    {
        return Ok(Some(divergence));
    }
    Ok(None)
}

/// Only reject settings that require linker-plugin LTO across all units.
fn table_divergence(
    table: &toml::map::Map<String, toml::Value>,
    section: &str,
) -> Option<ProfileDivergence> {
    let diverges = |key: &str| ProfileDivergence {
        section: section.to_owned(),
        key: key.to_owned(),
    };
    if let Some(lto) = table.get("lto")
        && !(lto.as_bool() == Some(false) || lto.as_str() == Some("off"))
    {
        return Some(diverges("lto"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::table_divergence;

    #[test]
    fn only_the_selected_cargo_profile_can_disable_public_lookups() {
        let applies = |action: &str, args: &[&str]| {
            let args: Vec<_> = args.iter().map(std::ffi::OsString::from).collect();
            super::uses_default_dev(
                action,
                &crate::workspace_deps::unit_graph_args(action, &args),
            )
        };
        for args in [
            &["--release"][..],
            &["-r"],
            &["-vr"],
            &["--profile", "ci"],
            &["--profile=release"],
            &["--config", "profile.dev.lto=false"],
        ] {
            assert!(!applies("build", args), "{args:?}");
        }
        assert!(!applies("bench", &[]));
        assert!(!applies("nextest", &["run", "--cargo-profile=release"]));
        assert!(applies("nextest", &["run", "--profile=ci"]));
        assert!(applies("test", &["--", "--profile", "release"]));
        assert!(applies("run", &["--", "--release"]));
        assert!(applies("build", &["-Fserde", "-p", "printer"]));
    }

    fn table(source: &str) -> toml::map::Map<String, toml::Value> {
        toml::from_str::<toml::Value>(source)
            .unwrap()
            .as_table()
            .unwrap()
            .clone()
    }

    #[test]
    fn identity_expressible_knobs_do_not_diverge() {
        let dev = table(
            r#"
            opt-level = 2
            debug = "line-tables-only"
            strip = "debuginfo"
            debug-assertions = false
            overflow-checks = false
            panic = "abort"
            incremental = false
            lto = false
            "#,
        );
        assert!(table_divergence(&dev, "profile.dev").is_none());
        let dev = table(r#"lto = "off""#);
        assert!(table_divergence(&dev, "profile.dev").is_none());
    }

    #[test]
    fn lto_diverges() {
        for source in ["lto = true", r#"lto = "fat""#, r#"lto = "thin""#] {
            let dev = table(source);
            let divergence = table_divergence(&dev, "profile.dev").expect("divergent");
            assert_eq!(divergence.key, "lto");
        }
    }

    #[test]
    fn per_unit_codegen_inputs_reach_the_graph() {
        for source in [
            "codegen-units=16",
            "split-debuginfo='off'",
            "split-debuginfo='packed'",
            "split-debuginfo='unpacked'",
        ] {
            assert!(table_divergence(&table(source), "profile.dev").is_none());
        }
    }

    #[test]
    fn named_package_overrides_do_not_disqualify_the_workspace() {
        let manifest: toml::Value = toml::from_str(
            r"
            [profile.dev.package.insta]
            lto = true
            ",
        )
        .unwrap();
        let dev = manifest["profile"]["dev"].as_table().unwrap();
        assert!(table_divergence(dev, "profile.dev").is_none());
        let wildcard = dev
            .get("package")
            .and_then(toml::Value::as_table)
            .and_then(|packages| packages.get("*"));
        assert!(wildcard.is_none());
    }
}
