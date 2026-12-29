//! Unpacked rustc debug outputs reconstructed from the verified rlib.
//! No new bundle members or independent hashes are necessary.

use std::collections::BTreeMap;

use object::read::archive::ArchiveFile;

use crate::error::Result;
use crate::stow_error;

/// Read a rustc archive, returning only objects belonging to its own
/// codegen units. Names are validated before a caller can join any path.
///
/// # Errors
/// Reject a thin or malformed archive, a mismatched codegen unit, or
/// ambiguous membership. A native object is never a debug sidecar.
pub fn unpacked<'a>(
    filename: &str,
    bytes: &'a [u8],
    target: &str,
) -> Result<BTreeMap<&'a str, &'a [u8]>> {
    read_units(filename, bytes, target, true)
}

/// Recover a local compilation whose Cargo output name may have changed
/// between checkouts. Keep the original object names recorded by rustc.
///
/// # Errors
/// As for [`unpacked`]. The archive must have a single, unambiguous owner.
pub fn unpacked_local<'a>(
    filename: &str,
    bytes: &'a [u8],
    target: &str,
) -> Result<BTreeMap<&'a str, &'a [u8]>> {
    read_units(filename, bytes, target, false)
}

fn read_units<'a>(
    filename: &str,
    bytes: &'a [u8],
    target: &str,
    pinned: bool,
) -> Result<BTreeMap<&'a str, &'a [u8]>> {
    let stem = filename
        .strip_prefix("lib")
        .and_then(|f| f.strip_suffix(".rlib"))
        .ok_or_else(|| stow_error!("expected a Rust library, got {filename}"))?;
    let name = crate::bundle_schema::artifact_stem(stem, filename)
        .map_err(|e| stow_error!("invalid rlib name: {e}"))?;
    let owner = format!("{name}-");
    let mut source = pinned.then_some(stem);
    let mut stable_id = None;
    let archive = ArchiveFile::parse(bytes).map_err(|e| stow_error!("read {filename}: {e}"))?;
    if archive.is_thin() {
        return Err(stow_error!("thin archive {filename} has external members"));
    }
    let mut objects = BTreeMap::new();
    let mut dwarf = BTreeMap::new();
    for member in archive.members() {
        let member = member.map_err(|e| stow_error!("read member of {filename}: {e}"))?;
        let raw = member.name();
        if !raw.ends_with(b".rcgu.o") && !raw.ends_with(b".rcgu.dwo") {
            continue;
        }
        let member_name =
            std::str::from_utf8(raw).map_err(|e| stow_error!("non-UTF8 codegen unit: {e}"))?;
        let Some((unit, extension)) = member_name.rsplit_once('.') else {
            return Err(stow_error!("invalid codegen unit {member_name}"));
        };
        let unexpected = || stow_error!("unexpected codegen unit {member_name} in {filename}");
        if member_name.contains(['/', '\\', '\0']) {
            return Err(unexpected());
        }
        // A bundled static library can itself be a Rust staticlib. Its
        // codegen objects stay inside the archive, never next to this rlib.
        if !unit.starts_with(&owner) {
            continue;
        }
        let (original, rest) = unit.split_once('.').ok_or_else(unexpected)?;
        if source.is_some_and(|stem| stem != original) {
            return Err(unexpected());
        }
        if source.is_none() {
            crate::bundle_schema::artifact_stem(original, filename).map_err(|_| unexpected())?;
            source = Some(original);
        }
        let id = codegen_id(rest, &name).ok_or_else(unexpected)?;
        if stable_id.replace(id).is_some_and(|other| id != other) {
            return Err(unexpected());
        }
        let contents = member
            .data(bytes)
            .map_err(|e| stow_error!("read {member_name}: {e}"))?;
        let files = if extension == "o" {
            &mut objects
        } else {
            &mut dwarf
        };
        if contents.is_empty() || files.insert(unit, (member_name, contents)).is_some() {
            return Err(stow_error!("empty or duplicate codegen unit {member_name}"));
        }
    }
    if objects.is_empty() {
        return Err(stow_error!("no codegen units in {filename}"));
    }
    let files = if target.contains("-apple-") && dwarf.is_empty() {
        objects
    } else if target.contains("-linux-") && objects.keys().eq(dwarf.keys()) {
        dwarf
    } else {
        return Err(stow_error!(
            "missing or unexpected DWARF members in {filename} for {target}"
        ));
    };
    Ok(files.into_values().collect())
}

// rustc's non-incremental codegen unit is <crate>.<stable-crate-id>-cgu.<index>.
// rustc formats the 64-bit stable crate ID in hexadecimal without padding.
// The index's padding depends on the codegen unit count.
pub(super) fn codegen_id<'a>(unit: &'a str, name: &str) -> Option<&'a str> {
    let (id, index) = unit
        .strip_prefix(name)?
        .strip_prefix('.')?
        .strip_suffix(".rcgu")?
        .split_once("-cgu.")?;
    ((1..=16).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && !index.is_empty()
        && index.bytes().all(|b| b.is_ascii_digit())
        && index.parse::<u32>().is_ok())
    .then_some(id)
}

#[cfg(test)]
mod tests {
    use super::codegen_id;

    #[test]
    fn unpacked_debug_accepts_unpadded_stable_crate_ids_only_within_u64() {
        let valid = |id: &str| codegen_id(&format!("unit.{id}-cgu.00.rcgu"), "unit").is_some();
        for id in ["0", "8870dfb74b0e45b", "ffffffffffffffff"] {
            assert!(valid(id), "{id}");
        }
        for id in ["", "10000000000000000", "A", "0x1", "+1", "../", "a/b", "g"] {
            assert!(!valid(id), "{id}");
        }
    }
}
