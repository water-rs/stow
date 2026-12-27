//! Reading build-script directives and no-follow file hashing for CI capture.
//!
//! Shared by the CI builder and the CLI's local artifact cache. Both learn
//! the exact `OUT_DIR` from the process environment — CI records it off the
//! build-script invocation's environment, while cargo exports the same
//! `OUT_DIR` on the library's `rustc` invocation so `env!("OUT_DIR")` works
//! in crate source — so neither side scans directories by crate-name prefix,
//! which would mis-attribute artifacts across duplicate crate versions and
//! prefix-colliding sibling crates.

use std::ffi::OsStr;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
use sha2::{Digest, Sha256};

use crate::artifact::OutDirFile;
use crate::error::Context;

/// Archives selectable by #[link] without a rustc -l argument. Preserve
/// search order and ignore a shadowed file of the same name.
///
/// # Errors
/// Refuses unresolved relative directories and unreadable or thin archives.
pub fn archive_paths(
    dirs: &[std::path::PathBuf],
    cwd: Option<&Path>,
) -> crate::error::Result<Vec<(String, std::path::PathBuf)>> {
    let mut seen = std::collections::BTreeSet::new();
    let mut result = Vec::new();
    for dir in dirs {
        let dir = if dir.is_absolute() {
            dir.clone()
        } else {
            cwd.ok_or_else(|| crate::stow_error!("relative native search directory without cwd"))?
                .join(dir)
        };
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(crate::stow_error!(
                    "read native search directory {}: {e}",
                    dir.display()
                ));
            }
        };
        let start = result.len();
        for entry in entries {
            let entry = entry.wrap_err("read native search entry")?;
            let path = entry.path();
            let name = path
                .file_name()
                .and_then(OsStr::to_str)
                .ok_or_else(|| crate::stow_error!("non-UTF8 native input name"))?;
            if seen.contains(name) {
                continue;
            }
            let kind = entry.file_type().wrap_err("stat native search entry")?;
            let input = native_entry(&path, kind)?;
            let Some(input) = input else { continue };
            seen.insert(name.to_owned());
            // A source-level #[link(modifiers = "+verbatim")] need not
            // supply a -l argument or use a platform archive suffix.
            if has_archive_header(&input)? || archive_suffix(&path) {
                result.push((name.to_owned(), input));
            }
        }
        result[start..].sort_unstable_by(|a, b| a.0.cmp(&b.0));
    }
    Ok(result)
}

fn archive_suffix(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("a") || ext.eq_ignore_ascii_case("lib"))
}

/// Library installations use aliases for both shared objects and archives.
/// Only resolve within the selected search directory. Keep the link name
/// for lookup and open the resolved regular file with no-follow semantics.
fn native_entry(path: &Path, kind: std::fs::FileType) -> crate::error::Result<Option<PathBuf>> {
    let (input, kind) = if kind.is_symlink() {
        let parent = path
            .parent()
            .ok_or_else(|| crate::stow_error!("missing native search directory"))?;
        // System library directories can contain aliases to directories
        // and absent files (e.g. dylibs only in the dyld shared cache).
        // Neither can supply archive bytes or shadow a later archive.
        let target = match path.canonicalize() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !archive_suffix(path) => {
                return Ok(None);
            }
            result => {
                result.wrap_err_with(|| format!("resolve native input {}", path.display()))?
            }
        };
        let kind = target.symlink_metadata()?.file_type();
        if kind.is_dir() {
            return Ok(None);
        }
        if !target.starts_with(parent.canonicalize()?) {
            return Err(crate::stow_error!(
                "native input escapes search directory: {}",
                path.display()
            ));
        }
        (target, kind)
    } else {
        (path.to_owned(), kind)
    };
    if kind.is_dir() {
        return Ok(None);
    }
    if !kind.is_file() {
        return Err(crate::stow_error!(
            "unverifiable native input {}",
            path.display()
        ));
    }
    Ok(Some(input))
}

/// A thin archive points at other files, so hashing it alone is insufficient.
///
/// # Errors
/// Rejects an unreadable archive or a GNU thin archive.
pub fn reject_thin_archive(path: &Path) -> crate::error::Result<()> {
    let input = native_entry(path, path.symlink_metadata()?.file_type())?
        .ok_or_else(|| crate::stow_error!("expected archive file {}", path.display()))?;
    has_archive_header(&input).map(drop)
}

fn has_archive_header(path: &Path) -> crate::error::Result<bool> {
    let mut file = open_regular_nofollow(path)?;
    let mut magic = [0; 8];
    match file.read_exact(&mut magic) {
        Ok(()) if &magic == b"!<thin>\n" => Err(crate::stow_error!(
            "unshareable thin archive {}",
            path.display()
        )),
        // ar (including COFF) and Darwin universal archives, 32- and
        // 64-bit fat headers as defined by mach-o/fat.h.
        Ok(()) => Ok(&magic == b"!<arch>\n"
            || matches!(&magic[..4], b"\xca\xfe\xba\xbe" | b"\xca\xfe\xba\xbf")),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(crate::stow_error!("read archive {}: {e}", path.display())),
    }
}

/// Collect the inputs visible to a rustc invocation on either side of the cache.
///
/// # Errors
/// Fails when the build script or native inputs cannot be verified.
pub fn compiler_inputs(
    name: &str,
    out: Option<&Path>,
    dirs: &[std::path::PathBuf],
    cwd: Option<&Path>,
) -> crate::error::Result<Option<crate::artifact::NativeArtifacts>> {
    read_inputs(name, out, dirs, cwd, |_, _| {})
}

/// Compiler-visible inputs and their source handles' paths. Only the
/// untrusted build job uses the latter, to stage a verified conflict.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CompilerInputs {
    /// Content identities suitable for the upload plan.
    pub inputs: Option<crate::artifact::NativeArtifacts>,
    /// Selected archive names after search-order shadowing.
    pub archives: std::collections::BTreeMap<String, PathBuf>,
}

/// Capture inputs and the exact archive selected for each compiler name.
///
/// # Errors
/// Reject unverifiable native files and build-script directives.
pub fn capture_inputs(
    name: &str,
    out: Option<&Path>,
    dirs: &[PathBuf],
    cwd: Option<&Path>,
) -> crate::error::Result<CompilerInputs> {
    let mut archives = std::collections::BTreeMap::new();
    let inputs = read_inputs(name, out, dirs, cwd, |name, path| {
        archives.insert(name.to_owned(), path);
    })?;
    Ok(CompilerInputs { inputs, archives })
}

fn read_inputs(
    name: &str,
    out: Option<&Path>,
    dirs: &[PathBuf],
    cwd: Option<&Path>,
    mut selected: impl FnMut(&str, PathBuf),
) -> crate::error::Result<Option<crate::artifact::NativeArtifacts>> {
    let (cargo_directives, out_dir_files) = if let Some(dir) = out {
        (
            read_build_script_directives(name, dir)?,
            generated_files(dir)?,
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let mut static_libs = Vec::new();
    for (name, path) in archive_paths(dirs, cwd)? {
        let bytes_sha256 =
            hash_file(&mut open_regular_nofollow(&path)?).wrap_err("hash native archive")?;
        selected(&name, path);
        static_libs.push(crate::artifact::NativeLib { name, bytes_sha256 });
    }
    if cargo_directives.is_empty() && out_dir_files.is_empty() && static_libs.is_empty() {
        return Ok(None);
    }
    Ok(Some(crate::artifact::NativeArtifacts {
        static_libs,
        cargo_directives,
        dep_env_vars: std::collections::BTreeMap::new(),
        out_dir_files,
        original_out_dir: std::path::PathBuf::new(),
    }))
}

/// Fingerprint the files available to rustc, including those read by a macro
/// without emitting dep-info. No generated bytes go into the public archive.
///
/// # Errors
/// Fails on symlinks, special files and names without a portable spelling.
pub fn generated_files(out_dir: &Path) -> crate::error::Result<Vec<OutDirFile>> {
    let (parent, name) = parent_handle(out_dir)?;
    let root = parent
        .open_dir_nofollow(name)
        .wrap_err_with(|| format!("open generated directory {}", out_dir.display()))?;
    let mut pending = vec![(root, String::new())];
    let mut files = Vec::new();
    while let Some((dir, prefix)) = pending.pop() {
        for entry in dir.entries().wrap_err("list generated inputs")? {
            let entry = entry.wrap_err("read generated input")?;
            let name = entry.file_name();
            let component = name
                .to_str()
                .filter(|s| !s.contains(['\\', ':']))
                .ok_or_else(|| crate::stow_error!("unshareable generated path {name:?}"))?;
            let relative_path = format!("{prefix}{component}");
            let kind = entry.file_type().wrap_err("stat generated input")?;
            if kind.is_dir() {
                let child = dir
                    .open_dir_nofollow(&name)
                    .wrap_err_with(|| format!("open generated directory {relative_path}"))?;
                pending.push((child, format!("{relative_path}/")));
            } else if kind.is_file() {
                let mut file = open_regular(&dir, &name)
                    .wrap_err_with(|| format!("open generated file {relative_path}"))?
                    .into_std();
                let sha256 = hash_file(&mut file)
                    .wrap_err_with(|| format!("hash generated file {relative_path}"))?;
                files.push(OutDirFile {
                    relative_path,
                    sha256,
                });
            } else {
                return Err(crate::stow_error!(
                    "unshareable generated input {relative_path}"
                ));
            }
        }
    }
    files.sort_unstable_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(files)
}

/// The `cargo:` directive lines the build script that ran with `out_dir`
/// printed, from the stdout file cargo keeps beside `out_dir` in its
/// layout, read without following a symlink.
///
/// # Errors
///
/// An `out_dir` outside cargo's layout, or one whose stdout file is
/// missing: cargo always runs the build script (and keeps its stdout)
/// before compiling the crate, so its absence means the directory is not
/// what cargo promised.
pub fn read_build_script_directives(
    crate_name: &str,
    out_dir: &Path,
) -> crate::error::Result<Vec<String>> {
    let mut directives = RunDir::open(crate_name, out_dir)?.read_directives(crate_name)?;
    // A script can enumerate implied features from an unordered set.
    // Only sort contiguous feature predicates. Never cross a link, env
    // or other directive, and keep repeated predicates.
    for features in directives.split_mut(|line| !is_feature_directive(line)) {
        features.sort_unstable();
    }
    Ok(directives
        .into_iter()
        .map(|line| normalize_build_script_directive(&line, out_dir))
        .collect())
}

fn is_feature_directive(line: &str) -> bool {
    line.strip_prefix("cargo:rustc-cfg=")
        .or_else(|| line.strip_prefix("cargo::rustc-cfg="))
        .and_then(crate::rustc::parse_feature_cfg)
        .is_some()
}

fn normalize_build_script_directive(line: &str, out_dir: &Path) -> String {
    let Some(body) = line
        .strip_prefix("cargo::")
        .or_else(|| line.strip_prefix("cargo:"))
    else {
        return line.to_owned();
    };
    let Some((name, argument)) = body.split_once('=') else {
        return line.to_owned();
    };
    let value = match name {
        "rustc-env" | "metadata" => {
            let Some((_, value)) = argument.split_once('=') else {
                return line.to_owned();
            };
            value
        }
        "rustc-link-search" => match argument.split_once('=') {
            Some(("native" | "framework" | "dependency" | "crate" | "all", path)) => path,
            _ => argument,
        },
        // Cargo's original metadata syntax is cargo:KEY=VALUE.
        _ if line.starts_with("cargo::") || name.starts_with("rustc-") => return line.to_owned(),
        _ => argument,
    };
    let prefix = &line[..line.len() - value.len()];
    if name == "rustc-env" {
        let normalized = crate::rustc::normalize_out_dir_env_value(value, Some(out_dir));
        return format!("{prefix}{normalized}");
    }
    // Links metadata can carry a search list (libpng-sys uses join_paths
    // for DEP_PNG_INCLUDE). Only treat losslessly encoded lists as paths.
    // In particular, split_paths strips quotes on Windows.
    let metadata = name != "rustc-link-search";
    if metadata && value.contains(if cfg!(windows) { ';' } else { ':' }) {
        let paths = std::env::split_paths(value).collect::<Vec<_>>();
        if std::env::join_paths(&paths).is_ok_and(|joined| joined == value) {
            let entries = paths
                .iter()
                .map(|path| normalize_directive_path(&path.to_string_lossy(), out_dir, true));
            let joined = std::env::join_paths(entries)
                .expect("relocating a path cannot introduce a path list separator");
            return format!("{prefix}{}", joined.to_string_lossy());
        }
        return line.to_owned();
    }
    let path = normalize_directive_path(value, out_dir, metadata);
    format!("{prefix}{path}")
}

fn normalize_directive_path(value: &str, out_dir: &Path, metadata: bool) -> String {
    // A literal dollar-prefixed value must never alias a relocated path.
    if value.starts_with('$') {
        return format!("${value}");
    }
    let path = Path::new(value);
    let (root, relative) = if let Ok(relative) = path.strip_prefix(out_dir) {
        (crate::rustc::OUT_DIR_ENV_PLACEHOLDER, relative)
    } else if metadata && let Some(relative) = forwarded_metadata_path(out_dir, path) {
        ("$CARGO_PROFILE_DIR", relative)
    } else {
        return value.to_owned();
    };
    if relative
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return value.to_owned();
    }
    if relative.as_os_str().is_empty() {
        root.to_owned()
    } else {
        format!("{root}/{}", relative.display())
    }
}

/// A links crate can forward DEP_* metadata from another build script.
/// Keep the sibling's package, Cargo unit hash and full output suffix.
fn forwarded_metadata_path<'a>(out_dir: &Path, path: &'a Path) -> Option<&'a Path> {
    use crate::cargo_layout::UnitDir;

    let owner = UnitDir::new(out_dir).ok()?;
    let relative = path.strip_prefix(owner.profile_dir()).ok()?;
    path.ancestors()
        .take_while(|dir| *dir != owner.profile_dir())
        .any(|dir| {
            UnitDir::new(dir).is_ok_and(|unit| {
                unit.profile_dir() == owner.profile_dir()
                    && unit.layout() == owner.layout()
                    && unit.build_script_stdout().is_ok()
            })
        })
        .then_some(relative)
}

/// The directory of one build script run, which holds its `OUT_DIR` and
/// the file cargo keeps its stdout in.
struct RunDir<'a> {
    /// A handle on the directory holding `OUT_DIR`.
    dir: Dir,
    /// Its path, for messages.
    path: &'a Path,
    /// The directories and the file name of the run's stdout under it.
    stdout: (&'static [&'static str], &'static str),
}

impl<'a> RunDir<'a> {
    /// The run that `out_dir` is the `OUT_DIR` of, placed in cargo's layout.
    fn open(crate_name: &str, out_dir: &'a Path) -> crate::error::Result<Self> {
        let stdout = crate::cargo_layout::UnitDir::new(out_dir)
            .and_then(|unit| unit.build_script_stdout())
            .map_err(|error| {
                crate::stow_error!("build script OUT_DIR for {crate_name}: {error}")
            })?;
        let Some(path) = out_dir.parent() else {
            return Err(crate::stow_error!(
                "build script OUT_DIR {} for {crate_name} has no parent build dir",
                out_dir.display()
            ));
        };
        let dir = Dir::open_ambient_dir(path, ambient_authority())
            .wrap_err_with(|| format!("open build dir {}", path.display()))?;
        Ok(Self { dir, path, stdout })
    }

    /// Parse the run's stdout, refusing a symlink in any component.
    fn read_directives(&self, crate_name: &str) -> crate::error::Result<Vec<String>> {
        let (parents, name) = self.stdout;
        let output_path = parents
            .iter()
            .chain([&name])
            .fold(self.path.to_path_buf(), |path, component| {
                path.join(component)
            });
        let unreadable = |error: std::io::Error| {
            crate::stow_error!(
                "build script output file {} for {crate_name} is unreadable or missing: {error}",
                output_path.display()
            )
        };
        let mut held = None::<Dir>;
        for parent in parents {
            let next = held
                .as_ref()
                .unwrap_or(&self.dir)
                .open_dir_nofollow(parent)
                .map_err(unreadable)?;
            held = Some(next);
        }
        let mut output_file = open_regular(held.as_ref().unwrap_or(&self.dir), OsStr::new(name))
            .map_err(unreadable)?;
        let mut raw = String::new();
        output_file
            .read_to_string(&mut raw)
            .wrap_err_with(|| format!("read build script output {}", output_path.display()))?;
        Ok(parse_build_script_output(&raw))
    }
}

/// Open `name` in `dir` for reading without following a symlink, and check
/// the opened handle (not the path) is a regular file.
fn open_regular(dir: &Dir, name: &OsStr) -> std::io::Result<cap_std::fs::File> {
    let file = dir.open_with(
        name,
        OpenOptions::new().read(true).follow(FollowSymlinks::No),
    )?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok(file)
}

/// Open the regular file at `path` without following a symlink at its final
/// component, and check the opened handle (not the path) is a regular file.
///
/// The parent directory is the host's own (cargo's `deps/`), so only the
/// file name is untrusted: it resolves relative to a directory handle without
/// following symlinks.
///
/// # Errors
///
/// A symlink at `path`, a non-regular file, or any I/O failure.
pub fn open_regular_nofollow(path: &Path) -> crate::error::Result<std::fs::File> {
    let (dir, name) = parent_handle(path)?;
    let file = open_regular(&dir, name)
        .wrap_err_with(|| format!("open {} without following symlinks", path.display()))?;
    Ok(file.into_std())
}

/// Open a generated input below the captured directory, without following
/// links in the directory or the relative path. Return the verified handle.
///
/// # Errors
/// Rejects paths outside the capture, special files and changed bytes.
pub fn open_generated(out: &Path, file: &OutDirFile) -> crate::error::Result<std::fs::File> {
    let (parent, name) = parent_handle(out)?;
    let mut dir = parent.open_dir_nofollow(name)?;
    let path = file.relative_path.as_str();
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        if matches!(part, "" | "." | "..") || part.contains([':', '\\']) {
            return Err(crate::stow_error!("invalid generated input {path:?}"));
        }
        if parts.peek().is_none() {
            let handle = open_regular(&dir, OsStr::new(part))?;
            return verify_digest(handle.into_std(), path, &file.sha256);
        }
        dir = dir.open_dir_nofollow(part)?;
    }
    Err(crate::stow_error!("empty generated path"))
}

/// [`open_regular_nofollow`], additionally requiring the bytes to hash to
/// `expected_sha256`; the handle is returned rewound, so a copy of it carries
/// exactly the verified bytes.
///
/// # Errors
///
/// As [`open_regular_nofollow`], or a digest mismatch.
pub fn open_verified_nofollow(
    path: &Path,
    expected_sha256: &str,
) -> crate::error::Result<std::fs::File> {
    let file = open_regular_nofollow(path)?;
    verify_digest(file, &path.display().to_string(), expected_sha256)
}

fn parent_handle(path: &Path) -> crate::error::Result<(Dir, &OsStr)> {
    let parent = path
        .parent()
        .ok_or_else(|| crate::stow_error!("{} has no parent directory", path.display()))?;
    let name = path
        .file_name()
        .ok_or_else(|| crate::stow_error!("{} has no file name", path.display()))?;
    let dir = Dir::open_ambient_dir(parent, ambient_authority())
        .wrap_err_with(|| format!("open directory {}", parent.display()))?;
    Ok((dir, name))
}

/// Hash `file` from its start, require `expected_sha256`, and rewind it.
fn verify_digest(
    mut file: std::fs::File,
    what: &str,
    expected_sha256: &str,
) -> crate::error::Result<std::fs::File> {
    let actual = hash_file(&mut file).wrap_err_with(|| format!("hash {what}"))?;
    if actual != expected_sha256 {
        return Err(crate::stow_error!(
            "{what} changed since capture: sha256 {actual}, captured {expected_sha256}"
        ));
    }
    file.seek(SeekFrom::Start(0))
        .wrap_err_with(|| format!("rewind {what}"))?;
    Ok(file)
}

/// Hex SHA-256 of everything `file` yields from its current position.
///
/// # Errors
///
/// Any read failure.
pub fn hash_file(file: &mut std::fs::File) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1 << 16];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(hex::encode(hasher.finalize()));
        }
        hasher.update(&buffer[..read]);
    }
}

/// Keep the `cargo:` directive lines of a build script's `output` file.
///
/// `rerun-if-*` and `warning=` are dropped: rebuild hints and diagnostics are
/// irrelevant to a cached artifact, while every other directive
/// (`rustc-link-lib`, `rustc-link-search`, `rustc-cfg`, `rustc-env`, `KEY=VAL`
/// metadata) is exactly what a consumer needs replayed.
#[must_use]
pub fn parse_build_script_output(raw: &str) -> Vec<String> {
    raw.lines()
        .filter_map(|line| {
            let line = line.trim();
            if !line.starts_with("cargo:")
                || line.starts_with("cargo:rerun-if-")
                || line.starts_with("cargo:warning=")
            {
                return None;
            }
            Some(line.to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use sha2::Digest as _;

    use super::read_build_script_directives;

    #[test]
    fn verbatim_archives_follow_search_order_and_bind_their_contents() {
        let root = tempfile::tempdir().unwrap();
        let dirs = [root.path().join("first"), root.path().join("second")];
        for dir in &dirs {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join("Catalog"), b"!<arch>\none").unwrap();
        }
        let inputs = || super::compiler_inputs("demo", None, &dirs, None);
        let original = inputs().unwrap().unwrap().static_libs;
        assert_eq!(original.len(), 1);
        assert_eq!(original[0].name, "Catalog");
        let second = dirs[1].join("Catalog");
        std::fs::write(&second, b"!<arch>\ntwo").unwrap();
        assert_eq!(inputs().unwrap().unwrap().static_libs, original);
        std::fs::remove_file(dirs[0].join("Catalog")).unwrap();
        assert_ne!(inputs().unwrap().unwrap().static_libs, original);
        std::fs::write(&second, b"!<thin>\n").unwrap();
        assert!(inputs().is_err());
        std::fs::remove_file(second).unwrap();
        assert!(inputs().unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn absent_aliases_and_directories_cannot_supply_archive_bytes() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("lib");
        std::fs::create_dir(&dir).unwrap();
        symlink("..", dir.join("framework")).unwrap();
        symlink("../missing", dir.join("libnetwork.dylib")).unwrap();
        symlink("target", dir.join("verbatim")).unwrap();
        let scan = || super::archive_paths(std::slice::from_ref(&dir), None);
        assert_eq!(
            scan().unwrap(),
            [] as [(std::string::String, std::path::PathBuf); 0]
        );
        std::fs::write(dir.join("target"), b"!<arch>\n").unwrap();
        assert!(scan().unwrap().iter().any(|(name, _)| name == "verbatim"));
        symlink("missing", dir.join("libbroken.a")).unwrap();
        assert!(scan().is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_system_library_search_handles_framework_aliases() {
        super::archive_paths(&[std::path::PathBuf::from("/usr/lib")], None).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn library_aliases_bind_the_selected_bytes_and_refuse_escapes() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("lib");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("libva-glx.so.2"), b"\x7fELF").unwrap();
        symlink("libva-glx.so.2", dir.join("libva-glx.so")).unwrap();
        let inputs = || super::compiler_inputs("alsa_sys", None, std::slice::from_ref(&dir), None);
        assert!(inputs().unwrap().is_none());
        let alias = dir.join("libfoo.a");
        let target = dir.join("current");
        std::fs::write(&target, b"one").unwrap();
        symlink("current", &alias).unwrap();
        super::reject_thin_archive(&alias).unwrap();
        let first = inputs().unwrap().unwrap().static_libs;
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].name, "libfoo.a");
        std::fs::write(&target, b"two").unwrap();
        assert_ne!(inputs().unwrap().unwrap().static_libs, first);
        std::fs::remove_file(&alias).unwrap();
        let next = dir.join("next");
        std::fs::write(&next, b"one").unwrap();
        symlink(&next, &alias).unwrap();
        assert_eq!(inputs().unwrap().unwrap().static_libs, first);
        std::fs::write(&next, b"!<thin>\n").unwrap();
        assert!(inputs().is_err());
        assert!(super::reject_thin_archive(&alias).is_err());
        std::fs::remove_file(&next).unwrap();
        assert!(inputs().is_err());
        std::fs::write(root.path().join("outside"), b"bytes").unwrap();
        symlink("../outside", &next).unwrap();
        assert!(inputs().is_err());
        assert!(super::reject_thin_archive(&alias).is_err());
    }

    #[test]
    fn conflicting_files_must_still_match_the_capture() {
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("out");
        let child = out.join("nested");
        std::fs::create_dir_all(&child).unwrap();
        let input = child.join("code.rs");
        std::fs::write(&input, b"first").unwrap();
        let mut file = super::generated_files(&out).unwrap().pop().unwrap();
        let open = |file: &crate::artifact::OutDirFile| super::open_generated(&out, file);
        open(&file).unwrap();
        std::fs::write(&input, b"second").unwrap();
        assert!(open(&file).is_err());
        std::fs::write(&input, b"first").unwrap();
        #[cfg(unix)]
        {
            let other = root.path().join("other");
            std::fs::rename(&child, &other).unwrap();
            std::os::unix::fs::symlink(&other, &child).unwrap();
            assert!(open(&file).is_err());
        }
        for path in [
            "../other/code.rs",
            "nested/./code.rs",
            "/code.rs",
            "C:/code.rs",
        ] {
            file.relative_path = path.to_owned();
            assert!(open(&file).is_err());
        }
    }

    #[test]
    fn generated_inputs_bind_names_contents_and_membership() {
        let root = tempfile::tempdir().unwrap();
        let (run, _) = run_dir(root.path(), Layout::Shared);
        let out = run.join("out");
        std::fs::create_dir_all(out.join("nested")).unwrap();
        let input = out.join("nested/code.rs");
        std::fs::write(&input, b"one").unwrap();
        std::fs::write(out.join("a"), b"").unwrap();
        let snapshot =
            || crate::upload_plan::BuildScriptInputs::of_out_dir("demo", Some(&out)).unwrap();
        let original = snapshot();
        assert!(original.exact_matches(&snapshot()));
        std::fs::write(&input, b"two").unwrap();
        assert!(!original.exact_matches(&snapshot()));
        assert!(!original.superset_honours(&snapshot()));
        std::fs::write(&input, b"one").unwrap();
        std::fs::rename(&input, out.join("other")).unwrap();
        assert!(!original.exact_matches(&snapshot()));
        std::fs::remove_file(out.join("other")).unwrap();
        assert!(!original.exact_matches(&snapshot()));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(out.join("a"), input).unwrap();
            assert!(super::generated_files(&out).is_err());
        }
    }
    use crate::cargo_layout::Layout;

    /// One build script run of `demo` under `root`, laid out as `layout`
    /// lays it out: its run directory, holding the stdout file cargo keeps
    /// (with one directive written) and an `out` directory not yet created.
    pub(super) fn run_dir(root: &Path, layout: Layout) -> (PathBuf, PathBuf) {
        let build = root.join("debug").join("build");
        let (run_dir, stdout) = match layout {
            Layout::Shared => {
                let run_dir = build.join("demo-0123456789abcdef");
                (run_dir.clone(), run_dir.join("output"))
            }
            Layout::BuildUnit => {
                let run_dir = build.join("demo").join("0123456789abcdef");
                (run_dir.clone(), run_dir.join("run").join("stdout"))
            }
        };
        std::fs::create_dir_all(stdout.parent().expect("stdout parent")).expect("run dir");
        std::fs::write(
            &stdout,
            "cargo:rustc-cfg=demo\ncargo:rerun-if-changed=build.rs\n",
        )
        .expect("write stdout");
        (run_dir, stdout)
    }

    #[test]
    fn the_directives_come_from_the_stdout_cargo_keeps_in_either_layout() {
        for layout in [Layout::Shared, Layout::BuildUnit] {
            let root = tempfile::tempdir().expect("tempdir");
            let (run_dir, stdout) = run_dir(root.path(), layout);
            let out_dir = run_dir.join("out");
            std::fs::create_dir(&out_dir).expect("out dir");
            assert_eq!(
                read_build_script_directives("demo", &out_dir).expect("directives"),
                ["cargo:rustc-cfg=demo"],
                "{layout:?}"
            );

            std::fs::remove_file(&stdout).expect("remove stdout");
            let error = read_build_script_directives("demo", &out_dir)
                .expect_err("a run without its stdout is not what cargo promised");
            assert!(
                error.to_string().contains(&stdout.display().to_string()),
                "{layout:?}: {error}"
            );
        }
    }

    #[test]
    fn feature_cfg_runs_ignore_order_but_preserve_duplicates_and_link_order() {
        let root = tempfile::tempdir().unwrap();
        let (build_dir, stdout) = run_dir(root.path(), Layout::Shared);
        let out_dir = build_dir.join("out");
        std::fs::create_dir(&out_dir).unwrap();
        let read = |directives: &[&str]| {
            std::fs::write(&stdout, directives.join("\n")).unwrap();
            read_build_script_directives("demo", &out_dir).unwrap()
        };
        let a = r#"cargo:rustc-cfg=feature="a""#;
        let b = r#"cargo::rustc-cfg=feature="b""#;
        let x = "cargo:rustc-link-lib=x";
        let y = "cargo:rustc-link-lib=y";
        let cfg = "cargo:rustc-cfg=custom";
        let expected = read(&[a, b, b, x, y, cfg, b, a]);
        assert_eq!(expected, read(&[b, a, b, x, y, cfg, a, b]));
        for changed in [
            vec![a, b, x, y, cfg, b, a],
            vec![a, b, a, x, y, cfg, b, a],
            vec![a, b, b, y, x, cfg, b, a],
            vec![a, b, x, b, y, cfg, b, a],
            vec![a, b, b, x, y, b, cfg, a],
        ] {
            assert_ne!(expected, read(&changed));
        }
    }

    #[test]
    fn an_out_dir_outside_cargos_layout_is_refused_by_name() {
        let root = tempfile::tempdir().expect("tempdir");
        let out_dir = root.path().join("out");
        std::fs::create_dir(&out_dir).expect("out dir");
        std::fs::write(root.path().join("output"), "cargo:rustc-cfg=demo\n").expect("output");
        let error = read_build_script_directives("demo", &out_dir).expect_err("directives");
        assert!(
            error.to_string().contains(&out_dir.display().to_string())
                && error.to_string().contains("cargo's build-directory layout"),
            "{error}"
        );
    }

    #[test]
    fn relocated_native_search_and_metadata_preserve_their_identity() {
        let capture = |layout| {
            let root = tempfile::tempdir().unwrap();
            let (run, stdout) = run_dir(root.path(), layout);
            let out = run.join("out");
            let lib = out.join("lib=release");
            std::fs::create_dir_all(&lib).unwrap();
            std::fs::write(lib.join("libzstd.a"), b"!<arch>\narchive").unwrap();
            let directives = [
                format!("cargo:rustc-link-search=native={}", out.display()),
                format!("cargo:root={}", out.display()),
                format!("cargo::rustc-link-search={}", lib.display()),
                format!("cargo::metadata=include={}", lib.display()),
                "cargo:rustc-link-lib=static=zstd".to_owned(),
            ];
            std::fs::write(stdout, directives.join("\n")).unwrap();
            super::compiler_inputs("zstd-sys", Some(&out), &[lib], None)
                .unwrap()
                .unwrap()
        };
        let first = capture(Layout::Shared);
        assert_eq!(first, capture(Layout::BuildUnit));
        assert_eq!(
            first.cargo_directives,
            [
                "cargo:rustc-link-search=native=$OUT_DIR",
                "cargo:root=$OUT_DIR",
                "cargo::rustc-link-search=$OUT_DIR/lib=release",
                "cargo::metadata=include=$OUT_DIR/lib=release",
                "cargo:rustc-link-lib=static=zstd",
            ]
        );
    }

    #[test]
    fn search_paths_and_metadata_do_not_alias_other_inputs() {
        let out = Path::new("/build/out");
        let normalize = |line| super::normalize_build_script_directive(line, out);
        for line in [
            "cargo:root=/build/outside",
            "cargo::metadata=root=/build/out/../other",
            "cargo:rustc-link-search=native=/usr/lib",
            "cargo::rustc-link-arg=/build/out/linker.ld",
            "cargo:rustc-cfg=/build/out",
        ] {
            assert_eq!(normalize(line), line);
        }
        let original = normalize("cargo:rustc-link-search=native=/build/out/lib");
        for line in [
            "cargo:rustc-link-search=native=$OUT_DIR/lib",
            "cargo:rustc-link-search=dependency=/build/out/lib",
            "cargo:rustc-link-search=native=/build/out/bin",
        ] {
            assert_ne!(normalize(line), original);
        }
        assert_ne!(
            normalize("cargo:root=/build/out"),
            normalize("cargo:include=/build/out")
        );
    }

    #[test]
    fn metadata_path_lists_preserve_each_entry_and_its_position() {
        let root = tempfile::tempdir().unwrap();
        let capture = |phase: &str, key: &str, paths: &[&str]| {
            let dir = root.path().join(phase);
            let (run, stdout) = run_dir(&dir, Layout::Shared);
            let out = run.join("out");
            let sibling = dir.join("debug/build/crypto-sys-fedcba9876543210/out");
            let list = std::env::join_paths(paths.iter().map(|path| match *path {
                "own" => out.clone(),
                "dep" => sibling.join("include"),
                "escape" => out.join("../include"),
                "" | "$OUT_DIR" => PathBuf::from(*path),
                other => root.path().join(other),
            }))
            .unwrap();
            let line = format!("{key}{}", list.to_str().unwrap());
            std::fs::write(stdout, line).unwrap();
            read_build_script_directives("demo", &out).unwrap()
        };
        for key in ["cargo:include=", "cargo::metadata=include="] {
            let paths = ["vendor", "dep", "own"];
            let expected = capture("native", key, &paths);
            assert_eq!(expected, capture("explicit", key, &paths));
            #[cfg(windows)]
            {
                let quoted = capture("native", key, &["vendor;headers", "own"]);
                assert_eq!(quoted, capture("explicit", key, &["vendor;headers", "own"]));
                assert_ne!(
                    quoted,
                    capture("explicit", key, &["vendor", "headers", "own"])
                );
            }
            assert_ne!(
                capture("native", key, &["vendor", "", "own"]),
                capture("explicit", key, &["vendor", "own"])
            );
            for different in [
                ["vendor", "own", "dep"],
                ["system", "dep", "own"],
                ["vendor", "dep", "$OUT_DIR"],
                ["vendor", "dep", ""],
                ["vendor", "dep", "escape"],
            ] {
                assert_ne!(expected, capture("explicit", key, &different));
            }
        }
        for key in ["cargo:rustc-link-search=native=", "cargo:rustc-env=DIRS="] {
            let paths = ["vendor", "own"];
            assert_ne!(
                capture("native", key, &paths),
                capture("explicit", key, &paths)
            );
        }
    }

    #[test]
    fn forwarded_metadata_preserves_the_sibling_unit_and_only_relocates_its_root() {
        let root = tempfile::tempdir().unwrap();
        for (layout, sibling) in [
            (Layout::Shared, "crypto-sys-fedcba9876543210"),
            (Layout::BuildUnit, "crypto-sys/fedcba9876543210"),
        ] {
            let capture = |phase: &str, key: &str, unit: &str, suffix: &str| {
                let dir = root.path().join(phase);
                let (run, stdout) = run_dir(&dir, layout);
                let value = dir.join("debug/build").join(unit).join(suffix);
                std::fs::write(stdout, format!("{key}{}", value.display())).unwrap();
                read_build_script_directives("demo", &run.join("out")).unwrap()
            };
            for key in ["cargo:include=", "cargo::metadata=include="] {
                let first = capture("check", key, sibling, "out/include");
                assert_eq!(first, capture("build", key, sibling, "out/include"));
                assert_ne!(first, capture("build", key, sibling, "out/lib"));
                assert_ne!(
                    first,
                    capture(
                        "build",
                        key,
                        &sibling.replace("fedc", "abcd"),
                        "out/include"
                    )
                );
                assert_ne!(
                    first,
                    capture(
                        "build",
                        key,
                        &sibling.replace("crypto", "other"),
                        "out/include"
                    )
                );
            }
            for (key, suffix) in [
                ("cargo:include=", "out/../outside"),
                ("cargo:include=", "other/include"),
                ("cargo:rustc-link-search=native=", "out/lib"),
                ("cargo::rustc-env=LIB_DIR=", "out/lib"),
            ] {
                assert_ne!(
                    capture("check", key, sibling, suffix),
                    capture("build", key, sibling, suffix)
                );
            }
        }
    }

    #[test]
    fn read_build_script_directives_normalizes_out_dir_rustc_env_paths() {
        let root = tempfile::tempdir().expect("tempdir");
        let (build_dir, stdout) = run_dir(root.path(), Layout::Shared);
        let out_dir = build_dir.join("out");
        std::fs::create_dir(&out_dir).expect("out dir");
        let generated = out_dir.join("mime_types_generated.rs");
        std::fs::write(
            &stdout,
            format!(
                "cargo:rustc-env=MIME_TYPES_GENERATED_PATH={}\ncargo:rustc-env=STATIC_VALUE=plain\n",
                generated.display()
            ),
        )
        .expect("write stdout");

        let directives = read_build_script_directives("mime_guess", &out_dir).expect("directives");
        assert_eq!(
            directives,
            vec![
                "cargo:rustc-env=MIME_TYPES_GENERATED_PATH=$OUT_DIR/mime_types_generated.rs",
                "cargo:rustc-env=STATIC_VALUE=plain",
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_open_refuses_a_symlink_and_checks_the_digest() {
        use super::{open_regular_nofollow, open_verified_nofollow};

        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real.rlib");
        std::fs::write(&real, b"bytes").expect("write");
        let link = dir.path().join("link.rlib");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let sha = hex::encode(sha2::Sha256::digest(b"bytes"));

        assert!(open_regular_nofollow(&link).is_err());
        assert!(open_verified_nofollow(&link, &sha).is_err());
        assert!(open_regular_nofollow(dir.path()).is_err());
        assert!(open_verified_nofollow(&real, &sha).is_ok());
        let error = open_verified_nofollow(&real, "00").expect_err("digest mismatch");
        assert!(
            error.to_string().contains("changed since capture"),
            "{error}"
        );
    }

    #[cfg(unix)]
    mod symlink_escape {
        use std::os::unix::fs::symlink;

        use super::super::read_build_script_directives;
        use super::run_dir;
        use crate::cargo_layout::Layout;

        #[test]
        fn a_symlink_on_the_way_to_the_stdout_is_rejected_in_either_layout() {
            for layout in [Layout::Shared, Layout::BuildUnit] {
                let root = tempfile::tempdir().expect("tempdir");
                let (build_dir, stdout) = run_dir(root.path(), layout);
                std::fs::create_dir(build_dir.join("out")).expect("out dir");
                let outside = root.path().join("outside");
                std::fs::create_dir_all(&outside).expect("create outside");
                std::fs::write(outside.join("stdout"), "cargo:rustc-cfg=planted\n")
                    .expect("planted");
                std::fs::write(outside.join("output"), "cargo:rustc-cfg=planted\n")
                    .expect("planted");
                let swapped = match layout {
                    Layout::Shared => stdout,
                    Layout::BuildUnit => stdout.parent().expect("run dir").to_path_buf(),
                };
                if swapped.is_dir() {
                    std::fs::remove_dir_all(&swapped).expect("remove run dir");
                    symlink(&outside, &swapped).expect("symlink run dir");
                } else {
                    std::fs::remove_file(&swapped).expect("remove output");
                    symlink(outside.join("output"), &swapped).expect("symlink output");
                }

                read_build_script_directives("demo", &build_dir.join("out"))
                    .expect_err("a planted stdout must not be read");
            }
        }
    }
}
