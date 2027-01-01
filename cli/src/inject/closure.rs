//! On a plain filesystem each per-unit alias would otherwise copy the
//! entire library again. Keep the alias in exactly the directory rustc
//! searches, but point it at an independent copy in this build profile.
//! Neither cargo's own outputs nor evictable L1 files are link targets.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stow_types::error::{Context as _, Result};
use tokio::sync::Mutex;

use crate::toolchain::FileStatKey;

use super::debug_files::{Dependency, Projection};

#[derive(Debug)]
struct CopyProof {
    stamp: Option<FileStatKey>,
    projection: Option<Projection>,
    sidecars: Option<Vec<FileStatKey>>,
}

type CopySlot = Arc<Mutex<Option<CopyProof>>>;

fn current(path: &Path) -> Result<Option<FileStatKey>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.nlink() == 1 => {
            Ok(FileStatKey::settled_from_path(path)?)
        }
        Ok(_) => Err(stow_types::stow_error!(
            "invalid closure file {}",
            path.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn debug_stamps(projection: Option<&Projection>) -> Result<Option<Vec<FileStatKey>>> {
    projection
        .into_iter()
        .flat_map(|p| &p.sidecars)
        .map(|path| current(path))
        .collect()
}

/// Per-profile aliases share a copy. Remember a verification only if the
/// copy already had a settled change stamp before its bytes were read.
#[derive(Debug, Default)]
pub struct ClosureCopies {
    slots: Mutex<HashMap<PathBuf, CopySlot>>,
}

impl ClosureCopies {
    pub(super) async fn materialize(
        &self,
        profile: &Path,
        source: &Path,
        alias: &Path,
        compile_key: &str,
        expected: &str,
        debug: Option<Dependency>,
    ) -> Result<String> {
        let name = alias.file_name().expect("closure output file name");
        let mut hash = blake3::Hasher::new_derive_key("stow.closure-copy.v1");
        hash.update(compile_key.as_bytes());
        hash.update(expected.as_bytes());
        let store = profile.join(".stow-closure");
        let dir = store.join(hash.finalize().to_hex().as_str());
        let copy = dir.join(name);
        let slot = self
            .slots
            .lock()
            .await
            .entry(copy.clone())
            .or_default()
            .clone();
        let mut proof = slot.lock_owned().await;
        let source = source.to_owned();
        let alias = alias.to_owned();
        let expected = expected.to_owned();
        smol::unblock(move || {
            let out = alias.parent().expect("closure output parent");
            fs::create_dir_all(out)?;
            let profile = store.parent().expect("profile");
            let relative = out.strip_prefix(profile).expect("unit under profile");
            if out.canonicalize()? != profile.canonicalize()?.join(relative) {
                return Err(stow_types::stow_error!(
                    "redirected unit directory {}",
                    out.display()
                ));
            }
            for directory in [&store, &dir] {
                match fs::create_dir(directory) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        if !fs::symlink_metadata(directory)?.is_dir() {
                            return Err(stow_types::stow_error!(
                                "invalid closure directory {}",
                                directory.display()
                            ));
                        }
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            let existing = current(&copy)?;
            let sidecars =
                debug_stamps(proof.as_ref().and_then(|entry| entry.projection.as_ref()))?;
            let verified = proof.as_ref().is_some_and(|entry| {
                existing.is_some()
                    && existing == entry.stamp
                    && sidecars.is_some()
                    && sidecars == entry.sidecars
            });
            if !verified {
                let projection = match debug {
                    Some(debug) => debug.restore(&source, &copy, &expected)?,
                    None => None,
                };
                if projection.is_none() {
                    super::serve_output(
                        &copy,
                        |found| Ok(super::sha256_open_file(found, &copy)? == expected),
                        || {
                            let staged = super::stage_clone(&source, &copy)?;
                            if super::sha256_file(staged.path())? != expected {
                                return Err(stow_types::stow_error!(
                                    "closure digest mismatch for {}",
                                    source.display()
                                ));
                            }
                            Ok(staged)
                        },
                    )?;
                }
                // Only a stamp observed before verification can be trusted.
                // A changed file will miss on the next lookup.
                *proof = Some(CopyProof {
                    stamp: existing,
                    projection,
                    sidecars,
                });
            }
            let target = pathdiff::diff_paths(&copy, out).expect("same profile");
            if fs::read_link(&alias).as_ref().ok() != Some(&target) {
                let staged = tempfile::Builder::new()
                    .prefix(".stow-link-")
                    .make_in(out, |path| symlink(&target, path))?;
                staged
                    .persist(&alias)
                    .map_err(|e| e.error)
                    .wrap_err_with(|| format!("place closure alias {}", alias.display()))?;
            }
            Ok(proof
                .as_ref()
                .and_then(|entry| entry.projection.as_ref())
                .map_or(expected, |projected| projected.digest.clone()))
        })
        .await
    }
}
