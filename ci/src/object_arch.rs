//! The machine check every unit's objects pass before the plan writes
//! anything down.
//!
//! A unit's identity names the machine its objects were built for, and
//! the plan stage is the last place a wrong one can be refused: a build
//! script whose `cc` invocation ran a compiler for another machine — the
//! host's `cl.exe` answering an arm64 task (stow#708) — archives foreign
//! objects into outputs and `OUT_DIR` files that otherwise publish
//! unexamined.

use object::macho;
use object::read::archive::ArchiveFile;
use object::read::coff::ImportFile;
use object::read::macho::{
    FatArch, LoadCommandVariant, MachHeader, MachOFatFile32, MachOFatFile64, MachOFile,
};
use object::{Architecture, FileKind, Object as _};

/// The Apple Mach-O platform a unit's Mach-O objects must carry when they
/// record a platform load command (`LC_BUILD_VERSION` or `LC_VERSION_MIN_*`).
///
/// `aarch64-apple-darwin`, `aarch64-apple-ios` and `aarch64-apple-ios-sim`
/// all share `Architecture::Aarch64`, so CPU architecture alone cannot tell
/// a host macOS object compiled by a fallback `cc` from an iOS device or
/// simulator object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MachOPlatform {
    MacOs,
    Ios,
    IosSimulator,
}

impl std::fmt::Display for MachOPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MacOs => f.write_str("macOS"),
            Self::Ios => f.write_str("iOS"),
            Self::IosSimulator => f.write_str("iOS simulator"),
        }
    }
}

/// The platform a Mach-O object's load commands actually named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FoundMachOPlatform {
    Known(MachOPlatform),
    Other(u32),
}

impl std::fmt::Display for FoundMachOPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Known(platform) => platform.fmt(f),
            Self::Other(raw) => write!(f, "Mach-O platform {raw:#x}"),
        }
    }
}

/// The machine a unit's objects must be for, plus the expected Apple Mach-O
/// platform when the triple names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedArch {
    architecture: Architecture,
    macho_platform: Option<MachOPlatform>,
}

impl ExpectedArch {
    /// From a target triple's architecture component — the text before
    /// its first `-`, spelled the way `std::env::consts::ARCH` spells it —
    /// and its Apple platform suffix when it targets macOS or iOS.
    ///
    /// # Errors
    /// Returns an error when the component names no architecture the
    /// check knows — an unknown machine must fail the plan, not pass
    /// unexamined.
    pub fn of_triple(triple: &str) -> stow_types::error::Result<Self> {
        let architecture = match triple.split('-').next().unwrap_or(triple) {
            "x86_64" => Architecture::X86_64,
            "aarch64" => Architecture::Aarch64,
            "wasm32" => Architecture::Wasm32,
            _ => {
                return Err(stow_types::stow_error!(
                    "no object architecture is known for target {triple}"
                ));
            }
        };
        Ok(Self {
            architecture,
            macho_platform: macho_platform_of_triple(triple),
        })
    }

    /// The builder's own machine, for a host-side unit.
    ///
    /// # Errors
    /// Returns an error when the builder's architecture is one the check
    /// does not know.
    pub fn of_host() -> stow_types::error::Result<Self> {
        let mut expected = Self::of_triple(std::env::consts::ARCH)?;
        if cfg!(target_os = "macos") {
            expected.macho_platform = Some(MachOPlatform::MacOs);
        }
        Ok(expected)
    }
}

fn macho_platform_of_triple(triple: &str) -> Option<MachOPlatform> {
    if triple.ends_with("-apple-darwin") {
        Some(MachOPlatform::MacOs)
    } else if triple.ends_with("-apple-ios") {
        Some(MachOPlatform::Ios)
    } else if triple.ends_with("-apple-ios-sim") {
        Some(MachOPlatform::IosSimulator)
    } else {
        None
    }
}

/// Check every object in `bytes` — a single object, or each member of an
/// archive — and fail on the first one built for another machine. `what`
/// names the file the error points at.
///
/// Bytes that are no object format pass: an `OUT_DIR` holds headers and
/// generated sources beside its objects, and an rlib holds `lib.rmeta`.
///
/// # Errors
/// Returns an error when an object in `bytes` is built for a machine or
/// Apple platform other than `expected`, or when recognised object bytes
/// do not parse.
pub fn check(bytes: &[u8], what: &str, expected: ExpectedArch) -> stow_types::error::Result<()> {
    if let Ok(archive) = ArchiveFile::parse(bytes) {
        if archive.is_thin() {
            return Err(stow_types::stow_error!(
                "{what} is a thin archive referencing external files and cannot be verified or published"
            ));
        }
        for member in archive.members() {
            let member = member
                .map_err(|error| stow_types::stow_error!("read a member of {what}: {error}"))?;
            let name = String::from_utf8_lossy(member.name());
            let data = member.data(bytes).map_err(|error| {
                stow_types::stow_error!("read member {name} of {what}: {error}")
            })?;
            check(data, &format!("{what}({name})"), expected)?;
        }
        return Ok(());
    }
    check_one(bytes, what, expected)
}

/// One object's machine against `expected` — the per-item half of
/// [`check`], reached once `bytes` is known not to parse as an archive.
fn check_one(bytes: &[u8], what: &str, expected: ExpectedArch) -> stow_types::error::Result<()> {
    let Ok(kind) = FileKind::parse(bytes) else {
        return Ok(());
    };
    match kind {
        FileKind::MachOFat32 => check_fat(MachOFatFile32::parse(bytes), bytes, what, expected),
        FileKind::MachOFat64 => check_fat(MachOFatFile64::parse(bytes), bytes, what, expected),
        // `object::File` has no COFF short-import variant.
        FileKind::CoffImport => {
            let found = ImportFile::parse(bytes)
                .map_err(|error| unparsable(what, &error))?
                .architecture();
            if found != expected.architecture {
                return Err(wrong_machine(what, &format!("{found:?}"), expected));
            }
            Ok(())
        }
        _ => {
            let file = object::File::parse(bytes).map_err(|error| unparsable(what, &error))?;
            let found = file.architecture();
            if found != expected.architecture {
                return Err(wrong_machine(what, &format!("{found:?}"), expected));
            }
            if let Some(expected_platform) = expected.macho_platform {
                match &file {
                    object::File::MachO32(macho) => {
                        check_macho_platform(macho, what, expected_platform)?;
                    }
                    object::File::MachO64(macho) => {
                        check_macho_platform(macho, what, expected_platform)?;
                    }
                    _ => {}
                }
            }
            Ok(())
        }
    }
}

/// A fat Mach-O serves this unit when at least one slice matches the
/// expected machine (and Apple platform when present).
fn check_fat<Fat: FatArch>(
    fat: object::read::Result<object::read::macho::MachOFatFile<'_, Fat>>,
    bytes: &[u8],
    what: &str,
    expected: ExpectedArch,
) -> stow_types::error::Result<()> {
    let fat = fat.map_err(|error| unparsable(what, &error))?;
    let mut matching_slices = fat
        .arches()
        .iter()
        .filter(|slice| slice.architecture() == expected.architecture)
        .peekable();
    if matching_slices.peek().is_none() {
        let slices: Vec<Architecture> = fat.arches().iter().map(FatArch::architecture).collect();
        return Err(wrong_machine(what, &format!("{slices:?}"), expected));
    }
    let mut last_error = None;
    for slice in matching_slices {
        let slice_bytes = slice
            .data(bytes)
            .map_err(|error| unparsable(what, &error))?;
        match check(slice_bytes, what, expected) {
            Ok(()) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.expect("at least one matching slice was checked"))
}

/// Check a Mach-O object's platform load command (`LC_BUILD_VERSION` or
/// `LC_VERSION_MIN_*`) against `expected` when the object carries one.
/// Objects without a platform load command (for example, bare assembly
/// objects) pass on architecture alone.
fn check_macho_platform<Mach: MachHeader>(
    file: &MachOFile<'_, Mach>,
    what: &str,
    expected: MachOPlatform,
) -> stow_types::error::Result<()> {
    let endian = file.endian();
    let mut commands = file
        .macho_load_commands()
        .map_err(|error| unparsable(what, &error))?;
    while let Some(command) = commands.next().map_err(|error| unparsable(what, &error))? {
        let found = match command
            .variant()
            .map_err(|error| unparsable(what, &error))?
        {
            LoadCommandVariant::BuildVersion(build_version, _) => {
                match build_version.platform.get(endian) {
                    macho::PLATFORM_MACOS => Some(FoundMachOPlatform::Known(MachOPlatform::MacOs)),
                    macho::PLATFORM_IOS => Some(FoundMachOPlatform::Known(MachOPlatform::Ios)),
                    macho::PLATFORM_IOSSIMULATOR => {
                        Some(FoundMachOPlatform::Known(MachOPlatform::IosSimulator))
                    }
                    other => Some(FoundMachOPlatform::Other(other.0)),
                }
            }
            LoadCommandVariant::VersionMin(version_min) => match version_min.cmd.get(endian) {
                macho::LC_VERSION_MIN_MACOSX => {
                    Some(FoundMachOPlatform::Known(MachOPlatform::MacOs))
                }
                macho::LC_VERSION_MIN_IPHONEOS => {
                    Some(FoundMachOPlatform::Known(MachOPlatform::Ios))
                }
                other => Some(FoundMachOPlatform::Other(other.0)),
            },
            _ => None,
        };
        if let Some(found) = found {
            if found != FoundMachOPlatform::Known(expected) {
                return Err(wrong_macho_platform(what, found, expected));
            }
            return Ok(());
        }
    }
    Ok(())
}

/// `bytes` named a known object kind but did not parse — as loud a
/// failure as a wrong machine, since neither should ship.
fn unparsable(what: &str, error: &object::read::Error) -> stow_types::error::Error {
    stow_types::stow_error!("{what} is a recognised object that does not parse: {error}")
}

/// The refusal the whole check exists to deliver.
fn wrong_machine(what: &str, found: &str, expected: ExpectedArch) -> stow_types::error::Error {
    stow_types::stow_error!(
        "{what} is built for {found}, but this unit's objects must be for {:?}: \
         a compiler for another machine produced it",
        expected.architecture
    )
}

/// Refusal when a Mach-O object matches the CPU architecture but was built
/// for a different Apple platform (for example, host macOS on an iOS task).
fn wrong_macho_platform(
    what: &str,
    found: FoundMachOPlatform,
    expected: MachOPlatform,
) -> stow_types::error::Error {
    stow_types::stow_error!(
        "{what} is built for {found}, but this unit's Mach-O objects must be for {expected}: \
         a compiler for another Apple platform produced it"
    )
}

/// A minimal relocatable object holding one empty `.text` section —
/// fixtures are built by the tests that need them, never committed.
#[cfg(any(test, feature = "mock-compile"))]
pub fn relocatable_object(format: object::BinaryFormat, architecture: Architecture) -> Vec<u8> {
    let mut object = object::write::Object::new(format, architecture, object::Endianness::Little);
    let text = object.section_id(object::write::StandardSection::Text);
    object.append_section_data(text, &[], 1);
    object.write().expect("write fixture object")
}

/// A minimal Mach-O relocatable object tagged with an `LC_BUILD_VERSION`
/// load command for `platform` (`object::macho::PLATFORM_*`).
#[cfg(any(test, feature = "mock-compile"))]
pub fn macho_object_with_platform(
    architecture: Architecture,
    platform: macho::Platform,
) -> Vec<u8> {
    let mut object = object::write::Object::new(
        object::BinaryFormat::MachO,
        architecture,
        object::Endianness::Little,
    );
    let mut build_version = object::write::MachOBuildVersion::default();
    build_version.platform = platform;
    object.set_macho_build_version(build_version);
    let text = object.section_id(object::write::StandardSection::Text);
    object.append_section_data(text, &[], 1);
    object.write().expect("write fixture Mach-O object")
}

/// A minimal 32-bit universal (fat) Mach-O holding `(cputype, slice_bytes)`
/// entries.
#[cfg(test)]
pub fn fat_macho(slices: &[(macho::CpuType, &[u8])]) -> Vec<u8> {
    let header_len = 8 + slices.len() * 20;
    let mut offset = u32::try_from(header_len).expect("fat header fits u32");
    let mut out = Vec::new();
    out.extend_from_slice(&macho::FAT_MAGIC.to_be_bytes());
    out.extend_from_slice(
        &u32::try_from(slices.len())
            .expect("slice count")
            .to_be_bytes(),
    );
    for &(cputype, data) in slices {
        let size = u32::try_from(data.len()).expect("slice len fits u32");
        out.extend_from_slice(&cputype.0.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&offset.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        offset += size;
    }
    for &(_, data) in slices {
        out.extend_from_slice(data);
    }
    out
}

/// Archive the supplied objects in the given order with deterministic headers.
pub fn archive(members: &[(&str, &[u8])], thin: bool) -> stow_types::error::Result<Vec<u8>> {
    use ar_archive_writer::{
        ArchiveKind, DEFAULT_OBJECT_READER, NewArchiveMember, write_archive_to_stream,
    };
    let members: Vec<_> = members
        .iter()
        .map(|(name, data)| {
            NewArchiveMember::new(*data, &DEFAULT_OBJECT_READER, (*name).to_owned())
        })
        .collect();
    let mut bytes = std::io::Cursor::new(Vec::new());
    write_archive_to_stream(&mut bytes, &members, ArchiveKind::Gnu, thin, None)?;
    Ok(bytes.into_inner())
}

#[cfg(test)]
pub fn gnu_archive(members: &[(&str, &[u8])]) -> Vec<u8> {
    archive(members, false).unwrap()
}

#[cfg(feature = "mock-compile")]
impl ExpectedArch {
    pub(crate) const fn architecture(self) -> Architecture {
        self.architecture
    }

    /// An unpacked Rust library carries one object per codegen unit and
    /// on Linux a matching DWARF member. Use the runner's object format.
    pub fn mock_debug_archive(self, unit: &str) -> stow_types::error::Result<Vec<u8>> {
        let object = format!("{unit}.o");
        self.macho_platform.map_or_else(
            || {
                let bytes = relocatable_object(object::BinaryFormat::Elf, self.architecture);
                archive(
                    &[(&object, &bytes), (&format!("{unit}.dwo"), &bytes)],
                    false,
                )
            },
            |platform| {
                let tag = match platform {
                    MachOPlatform::MacOs => macho::PLATFORM_MACOS,
                    MachOPlatform::Ios => macho::PLATFORM_IOS,
                    MachOPlatform::IosSimulator => macho::PLATFORM_IOSSIMULATOR,
                };
                let bytes = macho_object_with_platform(self.architecture, tag);
                archive(&[(&object, &bytes)], false)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ExpectedArch, check, fat_macho, gnu_archive, macho_object_with_platform, relocatable_object,
    };
    use object::{Architecture, BinaryFormat, macho};

    #[test]
    fn an_object_for_the_expected_machine_passes() {
        for (format, triple) in [
            (BinaryFormat::Coff, "x86_64-pc-windows-msvc"),
            (BinaryFormat::Coff, "aarch64-pc-windows-msvc"),
            (BinaryFormat::Elf, "x86_64-unknown-linux-gnu"),
            (BinaryFormat::Elf, "aarch64-unknown-linux-gnu"),
            (BinaryFormat::MachO, "aarch64-apple-darwin"),
        ] {
            let expected = ExpectedArch::of_triple(triple).expect("known triple");
            let bytes = relocatable_object(format, expected.architecture);
            check(&bytes, "fixture.o", expected)
                .unwrap_or_else(|error| panic!("{format:?}/{triple} refused: {error}"));
        }
    }

    #[test]
    fn an_object_for_another_machine_is_refused() {
        for (format, found_arch, triple, expected_name) in [
            (
                BinaryFormat::Coff,
                Architecture::X86_64,
                "aarch64-pc-windows-msvc",
                "Aarch64",
            ),
            (
                BinaryFormat::Elf,
                Architecture::X86_64,
                "aarch64-unknown-linux-gnu",
                "Aarch64",
            ),
            (
                BinaryFormat::Elf,
                Architecture::X86_64,
                "wasm32-unknown-unknown",
                "Wasm32",
            ),
            (
                BinaryFormat::MachO,
                Architecture::X86_64,
                "aarch64-apple-darwin",
                "Aarch64",
            ),
        ] {
            let bytes = relocatable_object(format, found_arch);
            let expected = ExpectedArch::of_triple(triple).expect("known triple");
            let error = check(&bytes, "probe.o", expected)
                .expect_err("an object for another machine must be refused");
            let message = error.to_string();
            assert!(
                message.contains("X86_64"),
                "names the machine found ({triple}): {message}"
            );
            assert!(
                message.contains(expected_name),
                "names the machine expected ({triple}): {message}"
            );
        }
    }

    #[test]
    fn a_macho_object_for_another_apple_platform_is_refused() {
        let macos = macho_object_with_platform(Architecture::Aarch64, macho::PLATFORM_MACOS);
        let ios = macho_object_with_platform(Architecture::Aarch64, macho::PLATFORM_IOS);
        let ios_sim =
            macho_object_with_platform(Architecture::Aarch64, macho::PLATFORM_IOSSIMULATOR);

        let darwin_expected = ExpectedArch::of_triple("aarch64-apple-darwin").unwrap();
        let ios_expected = ExpectedArch::of_triple("aarch64-apple-ios").unwrap();
        let ios_sim_expected = ExpectedArch::of_triple("aarch64-apple-ios-sim").unwrap();

        check(&macos, "host.o", darwin_expected).expect("macOS object serves darwin");
        check(&ios, "device.o", ios_expected).expect("iOS object serves ios");
        check(&ios_sim, "sim.o", ios_sim_expected).expect("iOS simulator object serves ios-sim");

        let error = check(&macos, "fallback.o", ios_expected)
            .expect_err("a host macOS arm64 object must not serve an iOS unit");
        let message = error.to_string();
        assert!(message.contains("macOS"), "names found platform: {message}");
        assert!(
            message.contains("iOS"),
            "names expected platform: {message}"
        );

        let error = check(&macos, "fallback.o", ios_sim_expected)
            .expect_err("a host macOS arm64 object must not serve an iOS simulator unit");
        assert!(
            error.to_string().contains("iOS simulator"),
            "names expected simulator platform: {error}"
        );

        let error = check(&ios, "device.o", ios_sim_expected)
            .expect_err("an iOS device object must not serve an iOS simulator unit");
        assert!(error.to_string().contains("iOS simulator"), "{error}");

        let error = check(&ios_sim, "sim.o", ios_expected)
            .expect_err("an iOS simulator object must not serve an iOS device unit");
        assert!(error.to_string().contains("iOS simulator"), "{error}");
    }

    #[test]
    fn a_fat_macho_checks_slice_architecture_and_platform() {
        let x64_macos = macho_object_with_platform(Architecture::X86_64, macho::PLATFORM_MACOS);
        let arm64_macos = macho_object_with_platform(Architecture::Aarch64, macho::PLATFORM_MACOS);

        let universal_macos = fat_macho(&[
            (macho::CPU_TYPE_X86_64, &x64_macos),
            (macho::CPU_TYPE_ARM64, &arm64_macos),
        ]);
        let darwin_expected = ExpectedArch::of_triple("aarch64-apple-darwin").unwrap();
        check(&universal_macos, "libuniversal.a", darwin_expected)
            .expect("universal macOS Mach-O serves aarch64-apple-darwin");

        let ios_expected = ExpectedArch::of_triple("aarch64-apple-ios").unwrap();
        let error = check(&universal_macos, "libuniversal.a", ios_expected)
            .expect_err("universal macOS Mach-O must not serve aarch64-apple-ios");
        assert!(error.to_string().contains("macOS"), "{error}");

        let x64_only = fat_macho(&[(macho::CPU_TYPE_X86_64, &x64_macos)]);
        let error = check(&x64_only, "libx64.a", darwin_expected)
            .expect_err("fat Mach-O lacking arm64 slice must be refused");
        assert!(error.to_string().contains("X86_64"), "{error}");
    }

    #[test]
    fn an_archive_is_checked_member_by_member() {
        let arm64 = relocatable_object(BinaryFormat::Coff, Architecture::Aarch64);
        let x64 = relocatable_object(BinaryFormat::Coff, Architecture::X86_64);
        let archive = gnu_archive(&[("arm64.o", &arm64), ("x86.o", &x64)]);
        let expected =
            ExpectedArch::of_triple("aarch64-pc-windows-msvc").expect("arm64 expectation");
        let error =
            check(&archive, "probe.a", expected).expect_err("a foreign member must be refused");
        let message = error.to_string();
        assert!(message.contains("x86.o"), "names the member: {message}");
    }

    #[test]
    fn a_thin_archive_is_refused() {
        let thin = super::archive(&[("external.o", b"")], true).unwrap();
        let expected = ExpectedArch::of_triple("aarch64-unknown-linux-gnu").unwrap();
        let error = check(&thin, "libthin.a", expected)
            .expect_err("a thin archive referencing external files must be refused");
        assert!(error.to_string().contains("libthin.a"), "{error}");
    }

    #[test]
    fn what_is_not_an_object_passes() {
        let expected = ExpectedArch::of_triple("x86_64-pc-windows-msvc").expect("x64 expectation");
        check(
            b"#ifndef PROBE_H\n#define PROBE_H\n#endif\n",
            "probe.h",
            expected,
        )
        .expect("a C header is not an object");
        check(&[], "empty.bin", expected).expect("an empty file is not an object");
        let archive = gnu_archive(&[("notes.txt", b"generated bindings")]);
        check(&archive, "text.a", expected).expect("a text-only archive passes");
    }

    #[test]
    fn a_target_triple_names_its_machine() {
        for triple in stow_types::api::CI_TARGET_TRIPLES {
            ExpectedArch::of_triple(triple)
                .unwrap_or_else(|error| panic!("{triple} has no known machine: {error}"));
        }
        assert!(ExpectedArch::of_triple("riscv64gc-unknown-linux-gnu").is_err());
    }
}
