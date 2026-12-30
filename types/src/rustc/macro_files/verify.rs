use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::path::{Component, Path};

use object::macho;
use object::read::archive::ArchiveFile;
use object::read::macho::LoadCommandVariant;
use object::{Architecture, BinaryFormat, Object, ObjectKind};

use super::{MacroFiles, ProcMacroDebug, image_stem};
use crate::error::{Context, Result};
use crate::stow_error;

impl MacroFiles {
    /// Interpret already digest-verified bytes, returning only file names
    /// that can be installed directly in the compiler output directory.
    ///
    /// # Errors
    /// Reject incomplete or foreign debug data and nonrelocatable images.
    pub fn verify<'b>(
        &self,
        host: &str,
        image: &[u8],
        debug: &'b [u8],
    ) -> Result<BTreeMap<String, &'b [u8]>> {
        if ProcMacroDebug::for_host(host) != Some(self.format) {
            return Err(stow_error!("wrong proc-macro debug format for {host}"));
        }
        match self.format {
            ProcMacroDebug::AppleObjects => {
                let names = apple_objects(&self.image.file_name, image)?;
                unpack_objects(debug, names)
            }
            ProcMacroDebug::MsvcPdb => {
                verify_pdb(host, image, &self.debug.file_name, debug)?;
                Ok(BTreeMap::from([(self.debug.file_name.clone(), debug)]))
            }
        }
    }
}

/// Names of the loose objects recorded in a macro's linked debug map.
/// Members of dependency archives stay in their original rlibs.
///
/// # Errors
/// Require a relocatable dylib, one stable owner and local codegen names.
pub fn apple_objects<'a>(image_name: &str, image: &'a [u8]) -> Result<BTreeSet<&'a str>> {
    let owner = image_stem(ProcMacroDebug::AppleObjects, image_name)?;
    let (name, _) = owner
        .rsplit_once('-')
        .ok_or_else(|| stow_error!("invalid macro owner"))?;
    let object::File::MachO64(file) =
        object::File::parse(image).wrap_err("parse proc-macro dylib")?
    else {
        return Err(stow_error!("expected a Mach-O proc macro"));
    };
    if file.architecture() != Architecture::Aarch64
        || file.kind() != ObjectKind::Dynamic
        || !crate::rustc::apple::verify_platform(&file, image_name, macho::PLATFORM_MACOS)?
    {
        return Err(stow_error!("wrong proc-macro image for Apple host"));
    }
    let mut commands = file
        .macho_load_commands()
        .wrap_err("read macro load commands")?;
    let mut install = None;
    while let Some(cmd) = commands.next().wrap_err("read macro load command")? {
        if let LoadCommandVariant::IdDylib(id) = cmd.variant().wrap_err("read dylib identity")? {
            let path = cmd
                .string(file.endian(), id.dylib.name)
                .wrap_err("read macro install name")?;
            if install.replace(path).is_some() {
                return Err(stow_error!("duplicate dylib identity"));
            }
        }
    }
    if install != Some(format!("@rpath/{image_name}").as_bytes()) {
        return Err(stow_error!("unexpected install name for {image_name}"));
    }
    let mut objects = BTreeSet::new();
    let mut stable_id = None;
    for file in file.object_map().objects() {
        if file.member().is_some() {
            continue;
        }
        let raw = std::str::from_utf8(file.path()).wrap_err("read macro object path")?;
        if !raw.ends_with(".rcgu.o") {
            continue;
        }
        let path = Path::new(raw);
        let invalid = || stow_error!("unexpected macro debug object {raw}");
        if raw.contains(['\\', '\0'])
            || path
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(invalid());
        }
        let leaf = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(invalid)?;
        let id = leaf
            .strip_prefix(owner)
            .and_then(|n| n.strip_prefix('.'))
            .and_then(|n| n.strip_suffix(".o"))
            .and_then(|unit| crate::rustc::debug_files::codegen_id(unit, name))
            .ok_or_else(invalid)?;
        if stable_id.replace(id).is_some_and(|other| id != other) || !objects.insert(leaf) {
            return Err(invalid());
        }
    }
    if objects.is_empty() {
        return Err(stow_error!("no codegen objects for {image_name}"));
    }
    Ok(objects)
}

fn unpack_objects<'a>(
    debug: &'a [u8],
    mut required: BTreeSet<&str>,
) -> Result<BTreeMap<String, &'a [u8]>> {
    let archive = ArchiveFile::parse(debug).wrap_err("read macro debug archive")?;
    if archive.is_thin() {
        return Err(stow_error!("thin macro debug archive"));
    }
    let mut result = BTreeMap::new();
    for member in archive.members() {
        let member = member.wrap_err("read macro debug member")?;
        let name = std::str::from_utf8(member.name()).wrap_err("read macro debug member name")?;
        if !required.remove(name) {
            return Err(stow_error!("unexpected macro object {name}"));
        }
        let data = member.data(debug).wrap_err("read macro debug object")?;
        let object::File::MachO64(object) =
            object::File::parse(data).wrap_err("parse macro debug object")?
        else {
            return Err(stow_error!("expected a Mach-O debug object for {name}"));
        };
        if !crate::rustc::apple::verify_platform(&object, name, macho::PLATFORM_MACOS)?
            || object.architecture() != Architecture::Aarch64
            || object.kind() != ObjectKind::Relocatable
        {
            return Err(stow_error!("wrong macro object type for {name}"));
        }
        result.insert(name.to_owned(), data);
    }
    if let Some(missing) = required.first() {
        return Err(stow_error!("missing macro object {missing}"));
    }
    Ok(result)
}

fn verify_pdb(host: &str, image: &[u8], name: &str, debug: &[u8]) -> Result<()> {
    let dll = object::File::parse(image).wrap_err("parse proc-macro DLL")?;
    let machine = match dll.architecture() {
        Architecture::X86_64 if host.starts_with("x86_64-") => pdb2::MachineType::Amd64,
        Architecture::Aarch64 if host.starts_with("aarch64-") => pdb2::MachineType::Arm64,
        _ => return Err(stow_error!("wrong proc-macro DLL machine for {host}")),
    };
    if dll.format() != BinaryFormat::Pe || dll.kind() != ObjectKind::Dynamic {
        return Err(stow_error!("not a proc-macro DLL"));
    }
    let record = dll
        .pdb_info()
        .wrap_err("read DLL debug directory")?
        .ok_or_else(|| stow_error!("missing CodeView record for {name}"))?;
    let mut pdb = pdb2::PDB::open(Cursor::new(debug)).wrap_err("open proc-macro PDB")?;
    let info = pdb.pdb_information().wrap_err("read PDB identity")?;
    let dbi = pdb
        .debug_information()
        .wrap_err("read PDB debug information")?;
    if record.path() != name.as_bytes()
        || record.guid() != info.guid.to_bytes_le()
        || record.age() != info.age
        || dbi.age() != Some(record.age())
        || dbi.is_stripped()
        || dbi.machine_type().wrap_err("read PDB machine")? != machine
    {
        return Err(stow_error!("PDB {name} does not match its DLL"));
    }
    Ok(())
}
