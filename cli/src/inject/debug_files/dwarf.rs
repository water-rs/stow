//! In an unpacked Linux archive the linker's input is a DWARF skeleton.
//! Extracting its .dwo doesn't update the path GDB follows from that
//! skeleton. Rebase only this copy, never the signed object or the .dwo.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::Path;
use std::rc::Rc;

use ar_archive_writer::{DEFAULT_OBJECT_READER, NewArchiveMember};
use gimli::{AttributeValue, Dwarf, EndianSlice, RelocateReader, RunTimeEndian};
use object::read::archive::{ArchiveFile, ArchiveKind};
use object::read::elf::FileHeader;
use object::{Endianness, Object as _, ObjectSection as _, RelocationMap, elf};
use stow_types::error::{Context as _, Result};
use stow_types::stow_error;

/// A staticlib carries many crates, plus native objects and the allocator
/// shim. Only a unique object paired with a split unit can be relocated.
pub(super) fn static_units(bytes: &[u8]) -> Result<BTreeMap<&str, &[u8]>> {
    let archive = ArchiveFile::parse(bytes)?;
    if archive.is_thin() {
        return Err(stow_error!("thin static archive has external members"));
    }
    let mut objects = BTreeMap::new();
    let mut files = BTreeMap::new();
    for member in archive.members() {
        let member = member?;
        let name = std::str::from_utf8(member.name())?;
        if name.contains(['/', '\\', '\0']) {
            return Err(stow_error!("invalid static archive member {name}"));
        }
        if let Some(unit) = name.strip_suffix(".rcgu.o")
            && objects.insert(unit, member.data(bytes)?).is_some()
        {
            return Err(stow_error!("duplicate static codegen unit {name}"));
        }
        if name.ends_with(".rcgu.dwo") && files.insert(name, member.data(bytes)?).is_some() {
            return Err(stow_error!("duplicate static debug unit {name}"));
        }
    }
    if files.is_empty()
        || files.keys().any(|name| {
            name.strip_suffix(".rcgu.dwo")
                .is_none_or(|unit| objects.remove(unit).is_none())
        })
    {
        return Err(stow_error!("missing static archive debug pair"));
    }
    // Dependencies may have ordinary, self-contained DWARF or no debug
    // info. A skeleton, however, must have its own companion in the archive.
    for (name, data) in objects {
        let file = object::File::parse(data)?;
        let dwarf = read_dwarf(&file, false)?;
        let mut units = dwarf.units();
        while let Some(header) = units.next()? {
            let unit = dwarf.unit(header)?;
            if unit.dwo_id.is_some() || unit.dwo_name()?.is_some() {
                return Err(stow_error!("missing static debug unit for {name}"));
            }
        }
    }
    Ok(files)
}

pub(super) fn rebase(bytes: &[u8], files: &BTreeMap<&str, &[u8]>, out: &Path) -> Result<Vec<u8>> {
    let source = ArchiveFile::parse(bytes)?;
    let kind = match source.kind() {
        ArchiveKind::Gnu => ar_archive_writer::ArchiveKind::Gnu,
        ArchiveKind::Gnu64 => ar_archive_writer::ArchiveKind::Gnu64,
        kind => return Err(stow_error!("unexpected Linux archive format {kind:?}")),
    };
    let out = std::path::absolute(out)?;
    let mut members = Vec::new();
    for member in source.members() {
        let member = member?;
        let name = std::str::from_utf8(member.name())?;
        let data = member.data(bytes)?;
        // Only rewrite validated pairs. Keep unrelated native objects intact.
        let data = if let Some(unit) = name.strip_suffix(".rcgu.o")
            && let Some((&dwo, debug)) = files.get_key_value(format!("{unit}.rcgu.dwo").as_str())
        {
            rebase_object(data, debug, &out.join(dwo))
                .wrap_err_with(|| format!("restore split DWARF for {name}"))?
        } else {
            Cow::Borrowed(data)
        };
        let mut entry = NewArchiveMember::new(data, &DEFAULT_OBJECT_READER, name.to_owned());
        entry.mtime = member.date().unwrap_or_default();
        entry.uid = member.uid().unwrap_or_default().try_into()?;
        entry.gid = member.gid().unwrap_or_default().try_into()?;
        if let Some(mode) = member.mode() {
            entry.perms = mode.try_into()?;
        }
        members.push(entry);
    }
    let mut output = Cursor::new(Vec::with_capacity(bytes.len()));
    ar_archive_writer::write_archive_to_stream(&mut output, &members, kind, false, None)?;
    let output = output.into_inner();
    if symbols(&source)? != symbols(&ArchiveFile::parse(output.as_slice())?)? {
        return Err(stow_error!(
            "relocating split DWARF changed the archive symbol index"
        ));
    }
    Ok(output)
}

// Compare by ordinal, since names need not be unique and offsets move.
fn symbols<'a>(archive: &ArchiveFile<'a>) -> Result<Vec<(&'a [u8], usize)>> {
    let mut offsets = BTreeMap::new();
    for (index, member) in archive.members().enumerate() {
        offsets.insert(member?.file_range().0, index);
    }
    archive
        .symbols()?
        .into_iter()
        .flatten()
        .map(|symbol| {
            let symbol = symbol?;
            let offset = archive.member(symbol.offset())?.file_range().0;
            let member = offsets
                .get(&offset)
                .ok_or_else(|| stow_error!("invalid symbol member at {offset}"))?;
            Ok((symbol.name(), *member))
        })
        .collect()
}

#[derive(Clone, Debug)]
struct Relocations(Rc<RelocationMap>);

impl gimli::Relocate for Relocations {
    fn relocate_address(&self, at: usize, value: u64) -> gimli::Result<u64> {
        Ok(self.0.relocate(at as u64, value))
    }

    fn relocate_offset(&self, at: usize, value: usize) -> gimli::Result<usize> {
        self.0
            .relocate(at as u64, value as u64)
            .try_into()
            .map_err(|_| gimli::Error::UnsupportedOffset)
    }
}

type DebugReader<'a> = RelocateReader<EndianSlice<'a, RunTimeEndian>, Relocations>;

fn read_dwarf<'a>(file: &object::File<'a>, split: bool) -> Result<Dwarf<DebugReader<'a>>> {
    let endian = if file.is_little_endian() {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    };
    let mut dwarf = Dwarf::load(|id| -> Result<_> {
        let section = if split {
            id.dwo_name()
        } else {
            Some(id.name())
        }
        .and_then(|name| file.section_by_name(name));
        let (data, relocations) = match section {
            Some(section) => (section.data()?, section.relocation_map()?),
            None => (&[][..], RelocationMap::default()),
        };
        Ok(RelocateReader::new(
            EndianSlice::new(data, endian),
            Relocations(Rc::new(relocations)),
        ))
    })?;
    if split {
        dwarf.file_type = gimli::DwarfFileType::Dwo;
    }
    Ok(dwarf)
}

fn unit(file: &object::File<'_>, split: bool) -> Result<(gimli::DwoId, usize)> {
    let dwarf = read_dwarf(file, split)?;
    let mut units = dwarf.units();
    let header = units
        .next()?
        .ok_or_else(|| stow_error!("missing split compilation unit"))?;
    if units.next()?.is_some() {
        return Err(stow_error!("ambiguous split compilation unit"));
    }
    let unit = dwarf.unit(header)?;
    let id = unit
        .dwo_id
        .ok_or_else(|| stow_error!("missing split unit ID"))?;
    let offset = match unit.dwo_name()? {
        Some(AttributeValue::DebugStrRef(offset)) => offset,
        Some(AttributeValue::DebugStrOffsetsIndex(index)) => dwarf.string_offset(&unit, index)?,
        _ => return Err(stow_error!("invalid split unit name reference")),
    };
    Ok((id, offset.0))
}

fn rebase_object<'a>(data: &'a [u8], debug: &[u8], destination: &Path) -> Result<Cow<'a, [u8]>> {
    let file = object::File::parse(data)?;
    let sidecar = object::File::parse(debug)?;
    if [&file, &sidecar].into_iter().any(|f| {
        f.format() != object::BinaryFormat::Elf || f.kind() != object::ObjectKind::Relocatable
    }) || file.architecture() != sidecar.architecture()
        || file.endianness() != sidecar.endianness()
    {
        return Err(stow_error!("expected matching relocatable ELF objects"));
    }
    // LLVM still emits a .dwo for a codegen unit without debug information.
    // Its only section is the section name table. Never treat a broken
    // skeleton or a partial companion as an empty pair.
    let mut sections = sidecar.sections();
    if let Some(names) = sections.next()
        && sections.next().is_none()
        && matches!(
            names.flags(),
            object::SectionFlags::Elf {
                sh_type: elf::SHT_STRTAB,
                ..
            }
        )
        && file.symbol_table().is_some()
    {
        for section in file.sections() {
            let name = section.name_bytes()?;
            if name.starts_with(b".debug_") || name.starts_with(b".zdebug_") {
                return Err(stow_error!("empty companion for a DWARF object"));
            }
        }
        return Ok(Cow::Borrowed(data));
    }
    let (id, offset) = unit(&file, false)?;
    let (debug_id, debug_offset) = unit(&sidecar, true)?;
    let debug_names = sidecar
        .section_by_name(".debug_str.dwo")
        .ok_or_else(|| stow_error!("missing split DWARF strings"))?
        .data()?;
    let debug_name = debug_names
        .get(debug_offset..)
        .and_then(|tail| std::ffi::CStr::from_bytes_until_nul(tail).ok())
        .ok_or_else(|| stow_error!("invalid split DWARF name"))?;
    if id != debug_id
        || Path::new(std::str::from_utf8(debug_name.to_bytes())?).file_name()
            != destination.file_name()
    {
        return Err(stow_error!("mismatched split compilation units"));
    }
    let strings = file
        .section_by_name(".debug_str")
        .ok_or_else(|| stow_error!("missing DWARF strings"))?;
    if !matches!(strings.flags(), object::SectionFlags::Elf { sh_type: elf::SHT_PROGBITS, sh_flags }
        if (elf::SHF_STRINGS | elf::SHF_MERGE).contains(sh_flags))
        || file
            .sections()
            .filter(|s| s.name().ok() == Some(".debug_str"))
            .count()
            != 1
    {
        return Err(stow_error!("invalid ELF debug string section"));
    }
    let table = strings.data()?;
    // LLVM writes the skeleton's dwo_name last. The relocation and all
    // other strings retain their offsets when this one string grows.
    let name = table
        .get(offset..)
        .and_then(|tail| std::ffi::CStr::from_bytes_with_nul(tail).ok())
        .ok_or_else(|| stow_error!("expected a terminal split unit name"))?;
    let name = Path::new(std::str::from_utf8(name.to_bytes())?);
    if name.file_name() != destination.file_name()
        || strings.align() != 1
        || (offset > 0 && table[offset - 1] != 0)
    {
        return Err(stow_error!("invalid split unit path {}", name.display()));
    }
    let path = destination.as_os_str().as_encoded_bytes();
    let size = offset + path.len() + 1;
    let mut copy = Vec::with_capacity(data.len() + size);
    copy.extend_from_slice(data);
    let index = strings.index().0;
    let endian = file.endianness();
    match &file {
        object::File::Elf32(elf) => {
            let header = section(&mut copy, &file, elf.elf_header(), index)?;
            header.sh_offset.set(endian, data.len().try_into()?);
            header.sh_size.set(endian, size.try_into()?);
        }
        object::File::Elf64(elf) => {
            let header = section(&mut copy, &file, elf.elf_header(), index)?;
            header.sh_offset.set(endian, data.len() as u64);
            header.sh_size.set(endian, size as u64);
        }
        _ => return Err(stow_error!("expected an ELF codegen unit")),
    }
    copy.extend_from_slice(&table[..offset]);
    copy.extend_from_slice(path);
    copy.push(0);
    Ok(Cow::Owned(copy))
}

fn section<'a, H: FileHeader<Endian = Endianness>>(
    data: &'a mut [u8],
    file: &object::File<'_>,
    header: &H,
    index: usize,
) -> Result<&'a mut H::SectionHeader> {
    let endian = file.endianness();
    let table: u64 = header.e_shoff(endian).into();
    // A malformed section table must never redirect the write into the
    // ELF header or another section's payload, including executable code.
    let start = table + (index * size_of::<H::SectionHeader>()) as u64;
    let end = start + size_of::<H::SectionHeader>() as u64;
    if table < size_of::<H>() as u64
        || header.e_phnum(endian) != 0
        || file
            .sections()
            .filter_map(|s| s.file_range())
            .any(|(offset, len)| len != 0 && offset < end && start < offset.saturating_add(len))
    {
        return Err(stow_error!("overlapping ELF section header"));
    }
    let following = data
        .get_mut(usize::try_from(table)?..)
        .ok_or_else(|| stow_error!("ELF section table outside the object"))?;
    let (headers, _) = object::pod::slice_from_bytes_mut::<H::SectionHeader>(following, index + 1)
        .map_err(|()| stow_error!("invalid ELF section header {index}"))?;
    Ok(&mut headers[index])
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
