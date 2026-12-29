//! Collect only the debug files named by the linked program. Compiler
//! output directories may also contain other concurrent links.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use stow_types::capture::{CapturedRustcOutput, CapturedRustcOutputKind};
use stow_types::error::{Context, Result};
use stow_types::native_capture::open_regular_nofollow;
use stow_types::rustc::{ParsedRustcArgs, ProcMacroDebug, macro_files};
use stow_types::stow_error;

pub(super) async fn collect(
    parsed: &ParsedRustcArgs,
    host: &str,
    mut outputs: Vec<CapturedRustcOutput>,
) -> Result<Vec<CapturedRustcOutput>> {
    let Some(format) = parsed.proc_macro_debug(host) else {
        return Ok(outputs);
    };
    let image = parsed
        .output_dynamic_library_path(host)
        .map_err(stow_types::error::Error::msg)?
        .ok_or_else(|| stow_error!("missing proc-macro image path"))?;
    let expected = outputs
        .iter()
        .find(|o| o.kind == CapturedRustcOutputKind::DynamicLibrary && o.path == image)
        .ok_or_else(|| stow_error!("missing linked macro {}", image.display()))?
        .sha256
        .clone();
    smol::unblock(move || {
        let path = match format {
            ProcMacroDebug::MsvcPdb => image.with_extension(format.extension()),
            ProcMacroDebug::AppleObjects => archive_objects(&image, &expected)?,
        };
        outputs.push(super::capture_output(
            path,
            CapturedRustcOutputKind::ProcMacroDebug(format),
        )?);
        Ok(outputs)
    })
    .await
}

fn archive_objects(image: &Path, expected: &str) -> Result<PathBuf> {
    let mut bytes = Vec::new();
    stow_types::native_capture::open_verified_nofollow(image, expected)?.read_to_end(&mut bytes)?;
    let dir = image
        .parent()
        .ok_or_else(|| stow_error!("missing macro directory"))?;
    let name = image
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| stow_error!("invalid macro image name"))?;
    let objects = macro_files::apple_objects(name, &bytes)?;
    let mut members = Vec::with_capacity(objects.len());
    for object in objects {
        let mut unit = Vec::new();
        open_regular_nofollow(&dir.join(object))?.read_to_end(&mut unit)?;
        members.push((object, unit));
    }
    let members: Vec<_> = members
        .iter()
        .map(|(n, bytes)| (*n, bytes.as_slice()))
        .collect();
    let payload = crate::object_arch::archive(&members, false)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(&payload)?;
    let path = dir.join(macro_files::companion_name(
        ProcMacroDebug::AppleObjects,
        name,
    )?);
    file.persist(&path).wrap_err("save macro debug objects")?;
    Ok(path)
}
