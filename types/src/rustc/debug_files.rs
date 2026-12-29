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
    let stem = filename
        .strip_prefix("lib")
        .and_then(|f| f.strip_suffix(".rlib"))
        .ok_or_else(|| stow_error!("expected a Rust library, got {filename}"))?;
    let name = crate::bundle_schema::artifact_stem(stem, filename)
        .map_err(|e| stow_error!("invalid rlib name: {e}"))?;
    let prefix = format!("{stem}.{name}.");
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
        if !valid_unit(unit, &prefix) {
            return Err(stow_error!(
                "unexpected codegen unit {member_name} in {filename}"
            ));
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
// The index's padding depends on the codegen unit count.
fn valid_unit(unit: &str, prefix: &str) -> bool {
    let Some((id, index)) = unit
        .strip_prefix(prefix)
        .and_then(|s| s.strip_suffix(".rcgu"))
        .and_then(|s| s.split_once("-cgu."))
    else {
        return false;
    };
    id.len() == 16
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && !index.is_empty()
        && index.bytes().all(|b| b.is_ascii_digit())
        && index.parse::<u32>().is_ok()
}
