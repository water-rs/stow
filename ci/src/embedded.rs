//! Identify a Cargo script output directory directly in verified object
//! bytes. No builder-supplied path is opened on the publisher.

use sha2::{Digest as _, Sha256};
use std::path::Path;
use stow_types::cargo_layout::UnitDir;

/// The builder and the publisher can be on different operating systems.
/// Match the Cargo-relative part in narrow, wide and escaped spellings.
/// A remapped source location has no such directory.
pub fn directory_digest(package: &str, bytes: &[u8]) -> Option<String> {
    let mut remaining = bytes;
    while let Some(at) = remaining.iter().position(|&b| b == b'b') {
        let start = &remaining[at..];
        remaining = &start[1..];
        let wide = start.starts_with(b"b\0u\0i\0l\0d\0");
        if !wide && !start.starts_with(b"build") {
            continue;
        }
        let offset = bytes.len() - start.len();
        let preceding = &bytes[..offset];
        let slash = if wide { b"/\0".as_slice() } else { b"/" };
        let backslash = if wide { b"\\\0".as_slice() } else { b"\\" };
        if !preceding.ends_with(slash) && !preceding.ends_with(backslash) {
            continue;
        }
        if let Some(path) = cargo_suffix(start, package, wide) {
            return Some(hex::encode(Sha256::digest(path)));
        }
    }
    None
}

fn cargo_suffix<'a>(bytes: &'a [u8], package: &str, wide: bool) -> Option<&'a [u8]> {
    let width = if wide { 2 } else { 1 };
    // Both Cargo layouts use a 16-digit unit hash. The longest spelling
    // doubles the three Windows separators in build/package/hash/out.
    let max = "build//".len() + package.len() + "//0123456789abcdef//out".len();
    let mut text = String::new();
    for (at, chunk) in bytes.chunks_exact(width).take(max).enumerate() {
        if wide && chunk[1] != 0 || !chunk[0].is_ascii_graphic() {
            return None;
        }
        text.push(char::from(chunk[0]));
        let end = (at + 1) * width;
        if !text.ends_with("out")
            || bytes.get(end).is_some_and(|next| {
                (next.is_ascii_alphanumeric() || matches!(next, b'_' | b'-' | b'.'))
                    && (!wide || bytes.get(end + 1) == Some(&0))
            })
        {
            continue;
        }
        let normalized = text.replace(r"\\", "/").replace('\\', "/");
        let Some(unit) = normalized
            .strip_prefix("build/")
            .and_then(|p| p.strip_suffix("/out"))
        else {
            continue;
        };
        let Some(hash) = unit
            .strip_prefix(package)
            .and_then(|tail| tail.strip_prefix(['-', '/']))
        else {
            continue;
        };
        if hash.contains('/') || hash.contains('-') {
            continue;
        }
        let Ok(dir) = UnitDir::new(Path::new(&normalized)) else {
            continue;
        };
        if dir.build_script_stdout().is_ok() {
            return Some(&bytes[..end]);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::directory_digest;
    #[test]
    fn recognizes_only_the_owners_cargo_output_directory() {
        for path in [
            "/tmp/target/debug/build/lib-out-0123456789abcdef/out/source.rs",
            "/tmp/target/debug/build/lib-out/0123456789abcdef/out",
            "/build/other-0123456789abcdef/out\0/build/lib-out-0123456789abcdef/out",
            r"C:\tmp\debug\build\lib-out-0123456789abcdef\out\gen.rs",
            r"C:\\tmp\\debug\\build\\lib-out\\0123456789abcdef\\out",
        ] {
            let mut wide = vec![0xff];
            wide.extend(path.encode_utf16().flat_map(u16::to_le_bytes));
            for bytes in [path.as_bytes(), wide.as_slice()] {
                assert!(directory_digest("lib-out", bytes).is_some(), "{path}");
                assert!(directory_digest("lib", bytes).is_none());
            }
        }
        for path in [
            "/build/lib-out-0123456789abcdeg/out",
            "/build/lib-out-123/out",
            "/build/lib-out-other-0123456789abcdef/out",
            "/build/lib-out/other/0123456789abcdef/out",
            "/build/lib-out-0123456789abcdef/outside",
            "/rebuild/lib-out-0123456789abcdef/out",
            "/build/other/0123456789abcdef/out",
            "stow-ci://build-output/generated.rs",
        ] {
            assert!(
                directory_digest("lib-out", path.as_bytes()).is_none(),
                "{path}"
            );
        }
    }
}
