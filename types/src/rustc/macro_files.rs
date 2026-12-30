//! Debug files of a linked host procedural macro. The loader needs the
//! image. The debugger finds the other files by names inside that image.

use crate::bundle::{ArtifactBundleFile, STOW_PROC_MACRO_MEDIA_TYPE};
use crate::error::{Context, Result};
use crate::public_cache::{UnitKind, UnitShape, UnitSide};
use crate::rustc::ProcMacroDebug;
use crate::stow_error;

#[cfg(all(feature = "proc-macro-debug", not(target_arch = "wasm32")))]
mod verify;
#[cfg(all(feature = "proc-macro-debug", not(target_arch = "wasm32")))]
pub use verify::apple_objects;

/// A linked macro and the single signed file that carries its debug outputs.
#[derive(Debug)]
pub struct MacroFiles {
    /// The loadable DLL or dylib.
    pub image: ArtifactBundleFile,
    /// The PDB or archive of codegen objects.
    pub debug: ArtifactBundleFile,
    format: ProcMacroDebug,
}

impl MacroFiles {
    /// Check one published unit, including every invocation that shares it.
    /// The normalized bundle profile alone cannot distinguish Cargo's
    /// omitted host debug flag from an explicit level of one.
    ///
    /// # Errors
    /// Reject incompatible invocation shapes and missing or foreign files.
    pub fn for_unit<'a>(
        profile: &crate::node_profile::NodeProfile,
        shape: UnitShape,
        shared: bool,
        target: &str,
        kinds: &[crate::artifact::RustCrateType],
        files: impl IntoIterator<Item = &'a ArtifactBundleFile>,
    ) -> Result<Option<Self>> {
        let expected = |unit: UnitShape| -> Result<_> {
            if unit.kind != UnitKind::Linked || kinds != [crate::artifact::RustCrateType::ProcMacro]
            {
                return Ok(None);
            }
            let settings = profile.library_settings(unit.side == UnitSide::Host, unit.invocation);
            if let Some(reason) = settings.missing_sidecar(target, kinds) {
                return Err(stow_error!(
                    "unsupported proc-macro debug outputs: {reason:?}"
                ));
            }
            Ok(settings.proc_macro_debug(target, kinds))
        };
        let required = expected(shape)?;
        for other in shape.invocation_shapes(shared).skip(1) {
            if expected(other)? != required {
                return Err(stow_error!(
                    "shared proc-macro invocations have different debug outputs"
                ));
            }
        }
        Self::required(required, files)
    }

    /// Pair the debug companion with its image using the actual compiler
    /// settings, before any part of the bundle is served.
    ///
    /// # Errors
    /// Reject a missing, unexpected, duplicated or misnamed debug output.
    pub fn required<'a>(
        expected: Option<ProcMacroDebug>,
        files: impl IntoIterator<Item = &'a ArtifactBundleFile>,
    ) -> Result<Option<Self>> {
        let mut image = None;
        let mut debug = None;
        for file in files {
            if file.media_type == STOW_PROC_MACRO_MEDIA_TYPE {
                if image.replace(file).is_some() {
                    return Err(stow_error!("duplicate proc-macro image"));
                }
            } else if let Some(format) = ProcMacroDebug::from_media_type(&file.media_type)
                && (Some(format) != expected || debug.replace(file).is_some())
            {
                return Err(stow_error!("unexpected debug file {}", file.file_name));
            }
        }
        let Some(format) = expected else {
            return Ok(None);
        };
        let image = image.ok_or_else(|| stow_error!("missing proc-macro image"))?;
        let debug =
            debug.ok_or_else(|| stow_error!("missing debug file for {}", image.file_name))?;
        let matched = Self {
            image: image.clone(),
            debug: debug.clone(),
            format,
        };
        if debug.file_name != companion_name(matched.format, &image.file_name)? {
            return Err(stow_error!(
                "{} is not the debug file for {}",
                debug.file_name,
                image.file_name
            ));
        }
        Ok(Some(matched))
    }
}

/// Stable bundle name for the macro's companion.
///
/// # Errors
/// The image must use the stable metadata suffix and platform naming.
pub fn companion_name(format: ProcMacroDebug, image_name: &str) -> Result<String> {
    let stem = image_stem(format, image_name)?;
    Ok(format!("{stem}.{}", format.extension()))
}

fn image_stem(format: ProcMacroDebug, name: &str) -> Result<&str> {
    let stem = match format {
        ProcMacroDebug::AppleObjects => name
            .strip_prefix("lib")
            .and_then(|s| s.strip_suffix(".dylib")),
        ProcMacroDebug::MsvcPdb => name.strip_suffix(".dll"),
    }
    .ok_or_else(|| stow_error!("invalid proc-macro image name {name}"))?;
    crate::bundle_schema::artifact_stem(stem, name).wrap_err("invalid proc-macro filename")?;
    Ok(stem)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn companions_must_match_the_program_and_invocation() {
        let make = |name: &str, media: &str| ArtifactBundleFile {
            file_name: name.to_owned(),
            media_type: media.to_owned(),
            sha256: String::new(),
        };
        for (format, image) in [
            (
                ProcMacroDebug::AppleObjects,
                "libderive-0123456789abcdef.dylib",
            ),
            (ProcMacroDebug::MsvcPdb, "derive-0123456789abcdef.dll"),
        ] {
            let image = make(image, STOW_PROC_MACRO_MEDIA_TYPE);
            let side = make(
                &format!("derive-0123456789abcdef.{}", format.extension()),
                format.media_type(),
            );
            assert!(MacroFiles::required(None, [&image]).unwrap().is_none());
            assert!(MacroFiles::required(None, [&image, &side]).is_err());
            let expected = Some(format);
            for files in [
                vec![&image],
                vec![&side],
                vec![&image, &side, &side],
                vec![&image, &image, &side],
            ] {
                assert!(MacroFiles::required(expected, files).is_err());
            }
            let matched = MacroFiles::required(expected, [&side, &image])
                .unwrap()
                .unwrap();
            assert_eq!(matched.format, format);
            #[cfg(all(feature = "proc-macro-debug", not(target_arch = "wasm32")))]
            {
                assert!(matched.verify("aarch64-apple-darwin", b"", b"").is_err());
                assert!(matched.verify("x86_64-pc-windows-msvc", b"", b"").is_err());
            }
            for owner in [
                "../derive-0123456789abcdef",
                "other-0123456789abcdef",
                "derive-ff00112233445566",
            ] {
                let other = make(
                    &format!("{owner}.{}", format.extension()),
                    format.media_type(),
                );
                assert!(MacroFiles::required(expected, [&image, &other]).is_err());
            }
        }
    }
}
