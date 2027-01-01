//! Serve the same loose files as an unpacked rustc compilation. Only a
//! link requesting this library owns its debug outputs. A closure alias
//! is a search path for rustc, not another request to build that crate.

mod dwarf;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use stow_types::bundle::ArtifactBundleFile;
use stow_types::error::{Context, Result};
use stow_types::rustc::ParsedRustcArgs;
use stow_types::stow_error;

use super::{CachedArtifactBundle, Served, serve_output, stamp_materialized_mtime};
use crate::artifact_cache::ArtifactProvenance;

fn read_verified(path: &Path, digest: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    stow_types::native_capture::open_regular_nofollow(path)?
        .read_to_end(&mut bytes)
        .wrap_err_with(|| format!("read {}", path.display()))?;
    if hex::encode(Sha256::digest(&bytes)) != digest {
        return Err(stow_error!(
            "digest mismatch before serving debug files from {}",
            path.display()
        ));
    }
    Ok(bytes)
}

pub(super) async fn restore_macro(
    parsed: &ParsedRustcArgs,
    bundle: &CachedArtifactBundle,
    files: stow_types::rustc::macro_files::MacroFiles,
    host: &str,
) -> Result<()> {
    let image = bundle.output_source_path(&files.image);
    let debug = bundle.output_source_path(&files.debug);
    let destination = super::expected_output_path(
        parsed,
        parsed
            .out_dir
            .as_deref()
            .ok_or_else(|| stow_error!("missing macro output directory"))?,
        &files.image,
        host,
    )?;
    let target = parsed.target.as_deref().unwrap_or(host).to_owned();
    let stable = super::parsed_with_stable_identity(
        parsed,
        &bundle.c_metadata,
        &format!("-{}", bundle.c_metadata),
    );
    let expected = stable
        .output_dynamic_library_path(host)
        .map_err(stow_types::error::Error::msg)?
        .ok_or_else(|| stow_error!("missing macro output path"))?;
    if expected.file_name() != Some(std::ffi::OsStr::new(&files.image.file_name)) {
        return Err(stow_error!(
            "unexpected macro image {}",
            files.image.file_name
        ));
    }
    smol::unblock(move || {
        let image = read_verified(&image, &files.image.sha256)?;
        let debug = read_verified(&debug, &files.debug.sha256)?;
        let mut outputs = files.verify(&target, &image, &debug)?;
        let out = destination
            .parent()
            .ok_or_else(|| stow_error!("missing debug output directory"))?;
        if files.debug.media_type == stow_types::bundle::STOW_PROC_MACRO_PDB_MEDIA_TYPE {
            // CodeView refers to the stable name. Cargo expects its own alias.
            let pdb = destination.with_extension("pdb");
            let alias = pdb
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| stow_error!("invalid Cargo PDB name"))?;
            outputs.insert(alias.to_owned(), &debug);
        }
        write_files(out, outputs, true)
    })
    .await
}

pub(super) async fn restore(
    parsed: &ParsedRustcArgs,
    bundle: &CachedArtifactBundle,
    file: &ArtifactBundleFile,
    destinations: &[PathBuf],
    consumer: bool,
) -> Result<Option<String>> {
    let destination = &destinations[0];
    // Local entries store a stable alias for the original Cargo output.
    // Public archives were compiled under the signed stable filename.
    let filename = match bundle.provenance {
        ArtifactProvenance::Local => destination
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| stow_error!("invalid rlib destination"))?
            .to_owned(),
        ArtifactProvenance::Remote => file.file_name.clone(),
    };
    let provenance = bundle.provenance;
    let source = bundle.output_source_path(file);
    let out = destination
        .parent()
        .ok_or_else(|| stow_error!("missing debug output directory"))?
        .to_owned();
    let target = bundle.target.clone();
    let sha256 = file.sha256.clone();
    let crate_name = parsed.crate_name.clone();
    let destinations = destinations.to_owned();
    smol::unblock(move || {
        let bytes = read_verified(&source, &sha256)?;
        if !filename.starts_with(&format!("lib{crate_name}-")) {
            return Err(stow_error!(
                "rlib name {filename} disagrees with crate {crate_name}"
            ));
        }
        if consumer && target.contains("-linux-") {
            let files = sidecars(&filename, &bytes, &target, provenance)?;
            return project(&out, &bytes, files, &destinations, true).map(Some);
        }
        materialize(&out, &filename, &bytes, &target, provenance)?;
        Ok(None)
    })
    .await
}

fn sidecars<'a>(
    filename: &str,
    bytes: &'a [u8],
    target: &str,
    provenance: ArtifactProvenance,
) -> Result<std::collections::BTreeMap<&'a str, &'a [u8]>> {
    use stow_types::rustc::debug_files;
    match provenance {
        ArtifactProvenance::Remote => debug_files::unpacked(filename, bytes, target),
        ArtifactProvenance::Local => debug_files::unpacked_local(filename, bytes, target),
    }
}

fn materialize(
    out: &Path,
    filename: &str,
    bytes: &[u8],
    target: &str,
    provenance: ArtifactProvenance,
) -> Result<()> {
    write_files(out, sidecars(filename, bytes, target, provenance)?, true)
}

fn project(
    out: &Path,
    bytes: &[u8],
    files: std::collections::BTreeMap<&str, &[u8]>,
    destinations: &[PathBuf],
    cargo_output: bool,
) -> Result<String> {
    let relocated = dwarf::rebase(bytes, &files, out)?;
    let digest = hex::encode(Sha256::digest(&relocated));
    write_files(out, files, cargo_output)?;
    for path in destinations {
        place(path, &relocated, cargo_output)?;
    }
    Ok(digest)
}

/// A dependency has no rustc invocation here. Inspect the archive index
/// for its own split units before reading any of the member payloads.
pub(super) struct Dependency {
    filename: String,
    owner: String,
    target: String,
    provenance: ArtifactProvenance,
}

impl Dependency {
    pub(super) fn candidate(
        bundle: &CachedArtifactBundle,
        file: &ArtifactBundleFile,
    ) -> Option<Self> {
        (file.media_type == stow_types::bundle::STOW_RLIB_MEDIA_TYPE
            && bundle.target.contains("-linux-")
            && bundle.profile.debuginfo > 0)
            .then(|| Self {
                filename: file.file_name.clone(),
                owner: format!("{}-", bundle.crate_name),
                target: bundle.target.clone(),
                provenance: bundle.provenance,
            })
    }

    pub(super) fn restore(
        &self,
        source: &Path,
        destination: &Path,
        digest: &str,
    ) -> Result<Option<Projection>> {
        let reader = object::read::ReadCache::new(
            stow_types::native_capture::open_regular_nofollow(source)?,
        );
        let archive = object::read::archive::ArchiveFile::parse(&reader)?;
        for member in archive.members() {
            let name = member?.name();
            if !name.starts_with(self.owner.as_bytes()) || !name.ends_with(b".rcgu.dwo") {
                continue;
            }
            let bytes = read_verified(source, digest)?;
            let out = destination
                .parent()
                .ok_or_else(|| stow_error!("missing closure directory"))?;
            let files = sidecars(&self.filename, &bytes, &self.target, self.provenance)?;
            #[cfg(unix)]
            let sidecars = files.keys().map(|name| out.join(name)).collect();
            let digest = project(
                out,
                &bytes,
                files,
                std::slice::from_ref(&destination.to_owned()),
                false,
            )?;
            return Ok(Some(Projection {
                digest,
                #[cfg(unix)]
                sidecars,
            }));
        }
        Ok(None)
    }
}

#[derive(Debug)]
pub(super) struct Projection {
    pub digest: String,
    #[cfg(unix)]
    pub sidecars: Vec<PathBuf>,
}

fn write_files<'a>(
    out: &Path,
    files: impl IntoIterator<Item = (impl AsRef<Path>, &'a [u8])>,
    cargo_output: bool,
) -> Result<()> {
    for (name, contents) in files {
        place(&out.join(name), contents, cargo_output)?;
    }
    Ok(())
}

fn place(path: &Path, contents: &[u8], cargo_output: bool) -> Result<()> {
    let out = path
        .parent()
        .ok_or_else(|| stow_error!("missing debug output directory"))?;
    let served = serve_output(
        path,
        |mut file| {
            if file.metadata()?.len() != contents.len() as u64 {
                return Ok(false);
            }
            let mut same_len = vec![0; contents.len()];
            file.read_exact(&mut same_len)?;
            Ok(same_len == contents)
        },
        || {
            let mut staged = tempfile::NamedTempFile::new_in(out)?;
            staged.write_all(contents)?;
            stamp_materialized_mtime(staged.as_file(), path)?;
            Ok(staged)
        },
    )?;
    if cargo_output && let Served::Kept(file) = served {
        stamp_materialized_mtime(&file, path)?;
    }
    Ok(())
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::process::Command;

    use super::*;

    fn files(root: &Path) -> BTreeMap<String, Vec<u8>> {
        fs::read_dir(root)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.file_name().into_string().unwrap(),
                    fs::read(entry.path()).unwrap(),
                )
            })
            .collect()
    }

    pub(super) fn host() -> String {
        let host = Command::new("rustc")
            .args(["--print", "host-tuple"])
            .output()
            .unwrap();
        assert!(host.status.success());
        let host = String::from_utf8(host.stdout).unwrap();
        host.trim().to_owned()
    }

    pub(super) fn compile(out: &Path, units: usize, flags: &[String]) {
        compile_source(
            out,
            units,
            flags,
            "pub fn add(value:usize)->usize{ value + 1 }",
        );
    }

    pub(super) fn compile_source(out: &Path, units: usize, flags: &[String], source: &str) {
        let src = out.parent().unwrap().join("unpacked.rs");
        fs::write(&src, source).unwrap();
        fs::create_dir(out).unwrap();
        assert!(
            Command::new("rustc")
                .arg(&src)
                .args([
                    "--crate-type=rlib",
                    "-Cextra-filename=-0d8f40d8d8f7201c",
                    "-Cmetadata=0d8f40d8d8f7201c",
                    "-Cdebuginfo=1",
                    "-Csplit-debuginfo=unpacked",
                    "-Cembed-bitcode=no"
                ])
                .arg(format!("-Ccodegen-units={units}"))
                .arg("--out-dir")
                .arg(out)
                .args(flags)
                .status()
                .unwrap()
                .success()
        );
    }

    #[test]
    fn unpacked_debug_outputs_match_native_rustc_and_reject_forged_members() {
        let temp = tempfile::tempdir().unwrap();
        let host = host();
        let target = host.as_str();
        for units in [1, 16] {
            let out = temp.path().join(units.to_string());
            let restored = out.join("served");
            compile(&out, units, &[]);
            let remote = |filename, bytes: &[u8]| {
                materialize(
                    &restored,
                    filename,
                    bytes,
                    target,
                    ArtifactProvenance::Remote,
                )
            };
            let mut expected = files(&out);
            let filename = "libunpacked-0d8f40d8d8f7201c.rlib";
            let bytes = expected.remove(filename).unwrap();
            assert!(!expected.is_empty());
            fs::create_dir(&restored).unwrap();
            remote(filename, &bytes).unwrap();
            assert_eq!(files(&restored), expected);
            let (name, data) = expected.first_key_value().unwrap();
            fs::write(restored.join(name), vec![0; data.len()]).unwrap();
            remote(filename, &bytes).unwrap();
            assert_eq!(files(&restored), expected);
            let alias = "libunpacked-0123456789abcdef.rlib";
            assert!(remote(alias, &bytes).is_err());
            fs::remove_file(restored.join(name)).unwrap();
            materialize(&restored, alias, &bytes, target, ArtifactProvenance::Local).unwrap();
            assert_eq!(files(&restored), expected);
            let mut invalid = bytes.clone();
            // rustc also lists object names in lib.rmeta-link. Change
            // both that copy and the archive's actual member name.
            for (index, _) in bytes
                .windows(name.len())
                .enumerate()
                .filter(|(_, s)| *s == name.as_bytes())
            {
                invalid[index..index + 3].copy_from_slice(b"../");
            }
            assert!(remote(filename, &invalid).is_err());
            assert!(
                materialize(
                    &restored,
                    alias,
                    &invalid,
                    target,
                    ArtifactProvenance::Local
                )
                .is_err()
            );
            assert!(!out.join(&name[3..]).exists());
            assert!(remote("libother-0d8f40d8d8f7201c.rlib", &bytes).is_err());
            assert!(remote(filename, &bytes[..bytes.len() / 2]).is_err());
            assert_eq!(files(&restored), expected);
        }
    }
}
