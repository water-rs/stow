//! Validate the Apple platform independently of the CPU architecture.
//! The same ARM64 code can target a device, simulator or host.

use object::macho;
use object::read::macho::{LoadCommandVariant, MachHeader, MachOFile};

use crate::error::Result;
use crate::stow_error;

fn platform_name(tag: macho::Platform) -> std::borrow::Cow<'static, str> {
    match tag {
        macho::PLATFORM_MACOS => "macOS".into(),
        macho::PLATFORM_IOS => "iOS".into(),
        macho::PLATFORM_IOSSIMULATOR => "iOS simulator".into(),
        other => format!("Mach-O platform {:#x}", other.0).into(),
    }
}

/// Check every platform command, returning whether the file declared its
/// platform. Bare assembler objects may omit it.
///
/// # Errors
/// A malformed command, unsupported version command or conflicting platform.
pub fn verify_platform<M: MachHeader>(
    file: &MachOFile<'_, M>,
    what: &str,
    expected: macho::Platform,
) -> Result<bool> {
    let endian = file.endian();
    let invalid = |error| stow_error!("read Mach-O load commands for {what}: {error}");
    let mut commands = file.macho_load_commands().map_err(invalid)?;
    let mut found = false;
    while let Some(command) = commands.next().map_err(invalid)? {
        let platform = match command.variant().map_err(invalid)? {
            LoadCommandVariant::BuildVersion(version, _) => version.platform.get(endian),
            LoadCommandVariant::VersionMin(version) => match version.cmd.get(endian) {
                macho::LC_VERSION_MIN_MACOSX => macho::PLATFORM_MACOS,
                macho::LC_VERSION_MIN_IPHONEOS => macho::PLATFORM_IOS,
                other => return Err(stow_error!("unknown platform command {other:?} for {what}")),
            },
            _ => continue,
        };
        if platform != expected {
            return Err(stow_error!(
                "{what} is built for {}, but this unit's Mach-O objects must be for {}",
                platform_name(platform),
                platform_name(expected)
            ));
        }
        found = true;
    }
    Ok(found)
}
