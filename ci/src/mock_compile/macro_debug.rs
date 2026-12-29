//! Link just the records the publisher and debugger use. Mock builds
//! exercise the same file parsers and digest checks as a real build.

use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

use object::macho;
use object::write::macho as write;
use stow_types::error::{Context, Result};
use stow_types::rustc::{ParsedRustcArgs, ProcMacroDebug};
use stow_types::stow_error;

use crate::object_arch;

pub(super) fn link(
    path: &Path,
    parsed: &ParsedRustcArgs,
    rustc: &OsStr,
    host: &str,
    format: ProcMacroDebug,
) -> Result<()> {
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| stow_error!("invalid macro filename"))?;
    let unit = super::codegen_unit(parsed)?;
    match format {
        ProcMacroDebug::AppleObjects => {
            let object = format!("{unit}.o");
            let bytes = object_arch::macho_object_with_platform(
                object::Architecture::Aarch64,
                macho::PLATFORM_MACOS,
            );
            std::fs::write(path.with_file_name(&object), bytes)?;
            std::fs::write(path, dylib(name, &object)?)?;
        }
        ProcMacroDebug::MsvcPdb => link_dll(
            path,
            name,
            &unit,
            rustc,
            parsed.target.as_deref().unwrap_or(host),
        )?,
    }
    Ok(())
}

// A macOS dylib with the install name and one N_OSO entry produced by ld.
fn dylib(image: &str, object: &str) -> Result<Vec<u8>> {
    let encoder = write::Encoder::new(object::LittleEndian, true);
    let install = format!("@rpath/{image}");
    let commands = encoder.dylib_command_size(install.len())
        + encoder.build_version_command_size(0)
        + encoder.symtab_command_size();
    let symoff = encoder.mach_header_size() + commands;
    let stroff = symoff + encoder.nlist_size();
    let mut bytes = Vec::new();
    encoder.mach_header(
        &mut bytes,
        &write::MachHeader {
            cputype: macho::CPU_TYPE_ARM64,
            cpusubtype: macho::CPU_SUBTYPE_ARM64_ALL.into(),
            filetype: macho::MH_DYLIB,
            ncmds: 3,
            sizeofcmds: commands.try_into()?,
            flags: macho::FileFlags(0),
        },
    );
    encoder.dylib_command(
        &mut bytes,
        &write::DylibCommand {
            cmd: macho::LC_ID_DYLIB,
            name: install.as_bytes(),
            timestamp: 0,
            current_version: macho::Version(0),
            compatibility_version: macho::Version(0),
        },
    );
    encoder.build_version_command(
        &mut bytes,
        &write::BuildVersionCommand {
            platform: macho::PLATFORM_MACOS,
            minos: macho::Version(0),
            sdk: macho::Version(0),
            ntools: 0,
        },
    );
    encoder.symtab_command(
        &mut bytes,
        &write::SymtabCommand {
            symoff: symoff.try_into()?,
            nsyms: 1,
            stroff: stroff.try_into()?,
            strsize: (object.len() + 2).try_into()?,
        },
    );
    encoder.nlist(
        &mut bytes,
        &write::Nlist {
            n_strx: 1,
            n_type: macho::SymbolFlags(macho::N_OSO.0),
            n_sect: macho::NO_SECT,
            n_desc: macho::SymbolDesc(0),
            n_value: 0,
        },
    );
    bytes.push(0);
    bytes.extend_from_slice(object.as_bytes());
    bytes.push(0);
    Ok(bytes)
}

// Use the running toolchain's linker to generate a real PE/CodeView pair.
// No target toolchain, Windows SDK or import library is needed.
fn link_dll(path: &Path, name: &str, unit: &str, rustc: &OsStr, target: &str) -> Result<()> {
    let arch = object_arch::ExpectedArch::of_triple(target)?;
    let machine = match arch.architecture() {
        object::Architecture::X86_64 => "x64",
        object::Architecture::Aarch64 => "arm64",
        _ => return Err(stow_error!("unsupported mock DLL target {target}")),
    };
    let libdir = Command::new(rustc)
        .args(["--print", "target-libdir"])
        .output()?;
    if !libdir.status.success() {
        return Err(stow_error!(
            "read rustc target directory: {}",
            String::from_utf8_lossy(&libdir.stderr)
        ));
    }
    let libdir = std::str::from_utf8(&libdir.stdout)?.trim();
    let linker = Path::new(libdir)
        .parent()
        .ok_or_else(|| stow_error!("invalid target-libdir {libdir}"))?
        .join("bin")
        .join(format!("rust-lld{}", std::env::consts::EXE_SUFFIX));
    let dir = path
        .parent()
        .ok_or_else(|| stow_error!("missing DLL output directory"))?;
    let object = format!("{unit}.obj");
    let file = dir.join(&object);
    std::fs::write(
        &file,
        object_arch::relocatable_object(object::BinaryFormat::Coff, arch.architecture()),
    )?;
    let result = Command::new(&linker)
        .current_dir(dir)
        .args([
            "-flavor",
            "link",
            "/dll",
            "/noentry",
            "/nodefaultlib",
            "/debug",
            "/Brepro",
            "/pdbaltpath:%_PDB%",
            // lld records cwd and expands relative object and PDB names
            // against it. Use the same virtual root in every mock phase.
            "/pdbsourcepath:/",
        ])
        .arg(format!("/machine:{machine}"))
        .arg(format!("/out:{name}"))
        .arg(object)
        .output()
        .wrap_err_with(|| format!("run {}", linker.display()))?;
    std::fs::remove_file(&file)?;
    if !result.status.success() {
        return Err(stow_error!(
            "link mock macro {name}: {}",
            String::from_utf8_lossy(&result.stderr)
        ));
    }
    Ok(())
}
