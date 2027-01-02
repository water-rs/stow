//! A build script may run Cargo metadata from the packaged source. This is
//! a different root from the wrapper, with its own dependency versions.
//! Fetch only its locked crates.io inputs, never a manifest or URL from
//! the failed command. The sandbox remains offline for the entire retry.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use stow_types::api::BuildTaskPayload;
use stow_types::error::{Context as _, Result};
use stow_types::stow_error;

use super::{BuildWorkspace, REGISTRY_SOURCE, lockfile_packages, run_toolchain, sandbox_tempdir};

/// Cargo normalizes dependencies into tables before uploading a package.
/// Only registry version requirements can reach the host's Cargo. In
/// particular path, git, workspace and alternate registry sources fail.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Dependency {
    version: String,
    package: Option<String>,
    features: Option<Vec<String>>,
    optional: Option<bool>,
    default_features: Option<bool>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
struct DependencyTables {
    dependencies: Option<BTreeMap<String, Dependency>>,
    build_dependencies: Option<BTreeMap<String, Dependency>>,
    dev_dependencies: Option<BTreeMap<String, Dependency>>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
struct Package {
    name: String,
    version: String,
    edition: Option<String>,
    rust_version: Option<String>,
    resolver: Option<String>,
}

/// Project only resolution inputs. No targets, scripts, configuration,
/// patches or workspace members from the archive are used on the host.
#[derive(Deserialize, Serialize)]
struct Manifest {
    package: Package,
    #[serde(flatten)]
    dependencies: DependencyTables,
    target: Option<BTreeMap<String, DependencyTables>>,
    features: Option<BTreeMap<String, Vec<String>>>,
}

struct Plan {
    manifest: String,
    lock: String,
}

impl Plan {
    fn from_package(task: &BuildTaskPayload, manifest: &str, lock: String) -> Result<Self> {
        let description: Manifest = toml::from_str(manifest)
            .wrap_err("read packaged crates.io dependencies for nested Cargo metadata")?;
        let name = task.crate_name.as_str();
        let version = task.version.to_string();
        let mut roots = 0;
        for package in lockfile_packages(&lock, task, "nested")? {
            match (package.source.as_deref(), package.checksum.as_deref()) {
                (None, None) if package.name == name && package.version == version => roots += 1,
                (Some(REGISTRY_SOURCE), Some(sum))
                    if hex::decode_to_slice(sum, &mut [0; 32]).is_ok() => {}
                _ => {
                    return Err(stow_error!(
                        "unverified dependency {} {} in packaged Cargo.lock",
                        package.name,
                        package.version
                    ));
                }
            }
        }
        if roots != 1 || description.package.name != name || description.package.version != version
        {
            return Err(stow_error!(
                "nested Cargo inputs do not identify {name} {version}"
            ));
        }
        Ok(Self {
            manifest: toml::to_string(&description)
                .wrap_err("serialize registry fetch manifest")?,
            lock,
        })
    }

    fn from_archive(task: &BuildTaskPayload, archive: &[u8]) -> Result<Self> {
        let root = format!("{}-{}", task.crate_name, task.version);
        let mut files = BTreeMap::new();
        let mut package = tar::Archive::new(flate2::read::GzDecoder::new(archive));
        for file in package.entries()? {
            let mut file = file?;
            let Some(path) = file.path()?.strip_prefix(&root).ok().map(Path::to_owned) else {
                continue;
            };
            if path != Path::new("Cargo.toml") && path != Path::new("Cargo.lock") {
                continue;
            }
            if !file.header().entry_type().is_file() || files.contains_key(&path) {
                return Err(stow_error!("ambiguous packaged {}", path.display()));
            }
            let mut text = String::new();
            file.read_to_string(&mut text)?;
            files.insert(path, text);
        }
        let manifest = files
            .remove(Path::new("Cargo.toml"))
            .ok_or_else(|| stow_error!("archive lacks Cargo.toml"))?;
        let lock = files
            .remove(Path::new("Cargo.lock"))
            .ok_or_else(|| stow_error!("archive lacks a locked nested Cargo resolution"))?;
        Self::from_package(task, &manifest, lock)
    }

    fn read(task: &BuildTaskPayload, home: &Path, outer_lock: &str) -> Result<Self> {
        let version = task.version.to_string();
        let packages = lockfile_packages(outer_lock, task, "wrapper")?;
        let mut roots = packages.iter().filter(|row| {
            row.name == task.crate_name.as_str()
                && row.version == version
                && row.source.as_deref() == Some(REGISTRY_SOURCE)
        });
        let checksum = roots
            .next()
            .and_then(|row| row.checksum.as_ref())
            .filter(|_| roots.next().is_none())
            .ok_or_else(|| {
                stow_error!(
                    "wrapper lacks a unique registry checksum for {}",
                    task.task_id
                )
            })?;
        let archive_name = format!("{}-{version}.crate", task.crate_name);
        // Cargo can retain caches for more than one registry. Only the
        // archive matching the exact checksum Cargo resolved can supply data.
        for source in std::fs::read_dir(home.join("registry/cache"))? {
            let path = source?.path().join(&archive_name);
            if !path.try_exists()? {
                continue;
            }
            let bytes = std::fs::read(path)?;
            if hex::encode(Sha256::digest(&bytes)) == *checksum {
                return Self::from_archive(task, &bytes);
            }
        }
        Err(stow_error!(
            "no verified {archive_name} in Cargo's registry cache"
        ))
    }

    async fn fetch(self, task: &BuildTaskPayload, home: &Path) -> Result<()> {
        let dir = sandbox_tempdir().await?;
        let root = dir.path();
        async_fs::create_dir(root.join("src")).await?;
        let lock = root.join("Cargo.lock");
        // Cargo discovers these targets to include build dependencies.
        // Fetch never compiles them or runs package code.
        tokio::try_join!(
            async_fs::write(root.join("Cargo.toml"), self.manifest),
            async_fs::write(&lock, &self.lock),
            async_fs::write(root.join("src/lib.rs"), []),
            async_fs::write(root.join("build.rs"), []),
        )?;
        let output = async_process::Command::new("cargo")
            .current_dir(root)
            .args(["fetch", "--locked", "--color", "never"])
            .env("RUSTUP_TOOLCHAIN", run_toolchain(task))
            .env("CARGO_HOME", home)
            .output()
            .await?;
        if !output.status.success() {
            return Err(stow_error!(
                "fetch nested Cargo metadata for {}: {}",
                task.task_id,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        if async_fs::read_to_string(lock).await? != self.lock {
            return Err(stow_error!("fetch changed the packaged Cargo.lock"));
        }
        Ok(())
    }
}

pub(super) async fn prepare(
    task: &BuildTaskPayload,
    home: &Path,
    workspace: &BuildWorkspace,
) -> Result<()> {
    let original = super::PhaseFiles::read(workspace).await?;
    let plan = smol::unblock({
        let task = task.clone();
        let home = home.to_owned();
        let lock = original.lockfile.clone();
        move || Plan::read(&task, &home, &lock)
    })
    .await?;
    plan.fetch(task, home).await?;
    let verified = super::PhaseFiles::read(workspace).await?;
    if original.manifest != verified.manifest || original.lockfile != verified.lockfile {
        return Err(stow_error!("nested fetch changed wrapper inputs"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{build_archive, task_with_features};
    use super::*;

    fn manifest() -> toml::Table {
        toml::toml! {
            [package]
            name = "itoa"
            version = "1.0.15"
            edition = "2021"
            build = "other.rs"
            [lib]
            path = "other.rs"
            [features]
            default = ["serde/std"]
            [dependencies.serde]
            version = "1"
            default-features = false
            [build-dependencies.serde]
            version = "1"
            features = ["derive"]
            [target."cfg(unix)".dev-dependencies.serde]
            version = "1"
            features = ["alloc"]
        }
    }

    fn lock() -> toml::Table {
        toml::toml! {
           version = 4
           [[package]]
           name = "itoa"
           version = "1.0.15"
           dependencies = ["serde"]
           [[package]]
           name = "serde"
           version = "1.0.228"
           source = REGISTRY_SOURCE
           checksum = ("0".repeat(64))
        }
    }

    #[test]
    fn only_the_owners_failed_registry_lookup_can_request_a_fetch() {
        let task = task_with_features(&[]);
        for failure in [
            "nested: Updating crates.io index",
            "error: failed to download `dev-input v1.0.0`\n\n  Caused by:\n    attempting to make an HTTP request, but --offline was specified",
            "nested: unable to get packages from source\n\n  Caused by:\n    failed to download replaced source registry `crates-io`",
            "CargoMetadata(\"error: failed to download `dev-input v1.0.0`\\n\\nCaused by:\\n  offline\")",
        ] {
            let error = format!(
                "error: failed to run custom build command for `itoa v1.0.15`\n\nCaused by:\n  --- stderr\n  {failure}"
            );
            assert!(crate::failure::missing_script_metadata(
                error.as_bytes(),
                &task
            ));
        }
        for other in [
            "error: failed to run custom build command for `itoa v1.0.14`\n  Updating crates.io index",
            "error: failed to run custom build command for `itoa v1.0.15`\n  an arbitrary network request failed",
            "error: failed to run custom build command for `itoa v1.0.15`\n  error: failed to download https://example.com/input",
            "error: failed to run custom build command for `itoa v1.0.14`\n  error: failed to download `dev-input v1.0.0`",
            "error: failed to run custom build command for `itoa v1.0.15`\nerror: other\n  Updating crates.io index",
            "error: failed to run custom build command for `itoa v1.0.15`\nUpdating crates.io index",
        ] {
            assert!(!crate::failure::missing_script_metadata(
                other.as_bytes(),
                &task
            ));
        }
    }

    #[test]
    fn projection_keeps_nested_edges_without_running_packaged_targets() {
        let task = task_with_features(&[]);
        let lock = toml::to_string(&lock()).unwrap();
        let mut manifest = manifest();
        let plan =
            Plan::from_package(&task, &toml::to_string(&manifest).unwrap(), lock.clone()).unwrap();
        assert_eq!(plan.lock, lock);
        manifest.remove("lib");
        manifest
            .get_mut("package")
            .unwrap()
            .as_table_mut()
            .unwrap()
            .remove("build");
        assert_eq!(
            toml::from_str::<toml::Table>(&plan.manifest).unwrap(),
            manifest
        );
    }

    #[test]
    fn foreign_sources_and_incomplete_proofs_are_rejected_before_fetch() {
        let task = task_with_features(&[]);
        let compile = |manifest: &toml::Table, lock: &toml::Table| {
            Plan::from_package(
                &task,
                &toml::to_string(manifest).unwrap(),
                toml::to_string(lock).unwrap(),
            )
        };
        for key in ["git", "registry", "path", "registry-index", "workspace"] {
            let mut m = manifest();
            m.get_mut("dependencies").unwrap()["serde"]
                .as_table_mut()
                .unwrap()
                .insert(key.to_owned(), "foreign".into());
            assert!(compile(&m, &lock()).is_err(), "{key}");
        }
        for field in ["source", "checksum"] {
            let mut l = lock();
            let row = l.get_mut("package").unwrap()[1].as_table_mut().unwrap();
            row.insert(field.to_owned(), "foreign".into());
            assert!(compile(&manifest(), &l).is_err());
            l.get_mut("package").unwrap()[1]
                .as_table_mut()
                .unwrap()
                .remove(field);
            assert!(compile(&manifest(), &l).is_err());
        }
        let mut other = lock();
        other.get_mut("package").unwrap()[0]["version"] = "1.0.14".into();
        assert!(compile(&manifest(), &other).is_err());
        let mut m = manifest();
        m.get_mut("package").unwrap()["name"] = "other".into();
        assert!(compile(&m, &lock()).is_err());
    }

    #[test]
    fn nested_metadata_restarts_both_modes_without_reusing_output() {
        use super::super::{
            CachedCompilation, CargoSubcommand, CleanCompilation, MsvcToolchain, PhaseFiles,
            PhaseSetup, capture_phases, phase_unit_graphs,
        };

        let _events = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_test_writer()
                .with_ansi(false)
                .finish(),
        );
        let (runtime, capture) = crate::context_tests::build_binaries();
        let tools = tempfile::tempdir().unwrap();
        let wrappers =
            stow_shim::materialize_wrapper_shims(tools.path(), &runtime, &capture).unwrap();
        smol::block_on(async {
            for cached in [true, false] {
                let (home, _root, workspace, task) = crate::context_tests::nested_workspace().await;
                let flags = stow_types::wrapper::task_rustflags(&task);
                let setup = PhaseSetup {
                    workspace: &workspace,
                    cargo_home: home.path(),
                    wrappers: &wrappers,
                    runtime_wrapper: &runtime,
                    capture_wrapper: &capture,
                    rustflags: &flags,
                    target: task.target.as_str(),
                    consume_store: None,
                };
                let msvc = MsvcToolchain::resolve(task.target.as_str()).unwrap();
                let graphs =
                    phase_unit_graphs(home.path(), &task, &workspace, CargoSubcommand::Check)
                        .await
                        .unwrap();
                let original = PhaseFiles::read(&workspace).await.unwrap();
                assert!(!original.lockfile.contains("dev-input"));
                let stale = workspace.capture_dir().join("discarded");
                std::fs::write(&stale, "first attempt").unwrap();
                let captured = if cached {
                    capture_phases(
                        &task,
                        &CachedCompilation(&crate::consume::Prefetch::default()),
                        &setup,
                        &msvc,
                        &graphs,
                    )
                    .await
                } else {
                    let mode = CleanCompilation {
                        lockfile: &original.lockfile,
                    };
                    capture_phases(&task, &mode, &setup, &msvc, &graphs).await
                }
                .unwrap()
                .unwrap();
                assert!(!stale.exists());
                assert_eq!(captured.records.is_empty(), !cached);
                assert!(
                    captured
                        .records
                        .iter()
                        .all(|r| r.target_dir.starts_with(captured.run_dir.path()))
                );
                let after = PhaseFiles::read(&workspace).await.unwrap();
                assert_eq!(original.lockfile, after.lockfile);
                assert_eq!(original.manifest, after.manifest);
            }
        });
    }

    #[test]
    fn archive_digest_and_package_root_bind_both_nested_files() {
        let task = task_with_features(&[]);
        let home = tempfile::tempdir().unwrap();
        let cache = home.path().join("registry/cache/index");
        std::fs::create_dir_all(&cache).unwrap();
        let manifest = toml::to_string(&manifest()).unwrap();
        let lock = toml::to_string(&lock()).unwrap();
        let archive = |path| {
            build_archive(
                "itoa-1.0.15/Cargo.toml",
                manifest.as_bytes(),
                path,
                lock.as_bytes(),
            )
        };
        let bytes = archive("itoa-1.0.15/Cargo.lock");
        let file = cache.join("itoa-1.0.15.crate");
        std::fs::write(&file, &bytes).unwrap();
        let outer =
            super::super::wrapper_lockfile(&task, &hex::encode(Sha256::digest(&bytes)), None)
                .unwrap();
        let plan = Plan::read(&task, home.path(), &outer).unwrap();
        assert_eq!(lock, plan.lock);
        std::fs::write(&file, b"tampered").unwrap();
        assert!(Plan::read(&task, home.path(), &outer).is_err());
        for path in ["itoa-1.0.15/Cargo.toml", "other-1.0.15/Cargo.lock"] {
            assert!(Plan::from_archive(&task, &archive(path)).is_err());
        }
    }
}
