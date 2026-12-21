use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use fs2::FileExt;
use stow_types::error::Context;
use walkdir::{DirEntry, WalkDir};

const STABLE_MACOS_BASE: &str = "/private/tmp/stow-workspaces";
const STABLE_UNIX_BASE: &str = "/tmp/stow-workspaces";
const STABLE_WINDOWS_BASE: &str = "C:\\stow-workspaces";
const LOCKS_DIR: &str = "locks";
const READY_MARKER_FILE: &str = ".stow-workspace-ready";
const EXCLUDED_TOP_LEVEL_NAMES: &[&str] = &[".git", "target", ".stow-rustc-capture"];

/// Task-shape inputs that must isolate one stable mirror from another even
/// when the source tree contents are identical.
///
/// The mirror is destructively prepared per task (lockfile policy, capture
/// dir, target dirs), so two tasks may share a mirror only when every one of
/// these matches — otherwise a slow build on one shape would have its state
/// stomped by a concurrent task of another shape.
#[derive(Debug, Clone)]
pub struct MirrorTaskKey {
    pub task_id: String,
    pub preserve_lockfile: bool,
}

/// The mirror contains mutable capture snapshots and phase outputs.
/// The build must own the lock until it has staged every referenced file.
pub struct LockedMirror {
    pub root: PathBuf,
    pub lock: File,
}

pub fn materialize_workspace(
    source_root: &Path,
    key: &MirrorTaskKey,
) -> stow_types::error::Result<LockedMirror> {
    let source_root = source_root.canonicalize().wrap_err_with(|| {
        format!(
            "canonicalize source workspace root {}",
            source_root.display()
        )
    })?;
    let workspace_hash = compute_workspace_hash(&source_root, key)?;
    let base_root = stable_workspace_base();
    std::fs::create_dir_all(base_root.join(LOCKS_DIR))
        .wrap_err_with(|| format!("create stable workspace base {}", base_root.display()))?;
    let mirror_root = base_root.join(&workspace_hash);
    let lock_path = base_root
        .join(LOCKS_DIR)
        .join(format!("{workspace_hash}.lock"));
    let lock_file = open_lock_file(&lock_path)?;
    lock_file
        .lock_exclusive()
        .wrap_err_with(|| format!("lock stable workspace {}", lock_path.display()))?;

    if !mirror_is_ready(&mirror_root) {
        if mirror_root.exists() {
            stow_types::fs::remove_dir_all(&mirror_root).wrap_err_with(|| {
                format!(
                    "remove incomplete stable workspace {}",
                    mirror_root.display()
                )
            })?;
        }
        let staging = tempfile::Builder::new()
            .prefix(&workspace_hash)
            .tempdir_in(&base_root)
            .wrap_err_with(|| format!("stage stable workspace in {}", base_root.display()))?;
        populate_workspace(&source_root, staging.path())?;
        write_ready_marker(staging.path())?;
        std::fs::rename(staging.path(), &mirror_root)
            .wrap_err_with(|| format!("install stable workspace {}", mirror_root.display()))?;
    }
    Ok(LockedMirror {
        root: mirror_root,
        lock: lock_file,
    })
}

fn mirror_is_ready(mirror_root: &Path) -> bool {
    mirror_root.join("Cargo.toml").is_file() && mirror_root.join(READY_MARKER_FILE).is_file()
}

fn write_ready_marker(root: &Path) -> stow_types::error::Result<()> {
    let marker = root.join(READY_MARKER_FILE);
    std::fs::write(&marker, b"ready")
        .wrap_err_with(|| format!("write stable workspace marker {}", marker.display()))
}

fn compute_workspace_hash(
    source_root: &Path,
    key: &MirrorTaskKey,
) -> stow_types::error::Result<String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"stow-workspace-v2");
    hash_str_component(&mut hasher, &key.task_id);
    hasher.update(if key.preserve_lockfile {
        b"lockfile-preserved"
    } else {
        b"lockfile-stripped"
    });

    for entry in WalkDir::new(source_root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| should_include_entry(source_root, entry))
    {
        let entry = entry?;
        let path = entry.path();
        if path == source_root {
            continue;
        }
        let relative = path.strip_prefix(source_root).wrap_err_with(|| {
            format!(
                "strip workspace prefix {} from {}",
                source_root.display(),
                path.display()
            )
        })?;
        hash_path_component(&mut hasher, relative);
        if entry.file_type().is_dir() {
            hasher.update(b"dir");
            continue;
        }
        if entry.file_type().is_symlink() {
            hasher.update(b"symlink");
            let target = std::fs::read_link(path)
                .wrap_err_with(|| format!("read workspace symlink {}", path.display()))?;
            hash_path_component(&mut hasher, &target);
            continue;
        }
        if entry.file_type().is_file() {
            hasher.update(b"file");
            let bytes = std::fs::read(path)
                .wrap_err_with(|| format!("read workspace file {}", path.display()))?;
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
            continue;
        }
        return Err(stow_types::stow_error!(
            "unsupported workspace entry type {}",
            path.display()
        ));
    }

    Ok(hasher.finalize().to_hex().to_string())
}

fn populate_workspace(source_root: &Path, mirror_root: &Path) -> stow_types::error::Result<()> {
    for entry in WalkDir::new(source_root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| should_include_entry(source_root, entry))
    {
        let entry = entry?;
        let path = entry.path();
        if path == source_root {
            continue;
        }
        let relative = path.strip_prefix(source_root).wrap_err_with(|| {
            format!(
                "strip workspace prefix {} from {}",
                source_root.display(),
                path.display()
            )
        })?;
        let destination = mirror_root.join(relative);

        if entry.file_type().is_dir() {
            std::fs::create_dir_all(&destination).wrap_err_with(|| {
                format!("create stable workspace dir {}", destination.display())
            })?;
            continue;
        }

        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)
                .wrap_err_with(|| format!("create stable workspace parent {}", parent.display()))?;
        }

        if entry.file_type().is_symlink() {
            let target = std::fs::read_link(path)
                .wrap_err_with(|| format!("read workspace symlink {}", path.display()))?;
            create_symlink(&target, &destination).wrap_err_with(|| {
                format!(
                    "create stable workspace symlink {} -> {}",
                    destination.display(),
                    target.display()
                )
            })?;
            continue;
        }

        if entry.file_type().is_file() {
            reflink_copy::reflink_or_copy(path, &destination).wrap_err_with(|| {
                format!(
                    "copy workspace file {} into stable mirror {}",
                    path.display(),
                    destination.display()
                )
            })?;
            let metadata = std::fs::metadata(path)
                .wrap_err_with(|| format!("read workspace metadata {}", path.display()))?;
            std::fs::set_permissions(&destination, metadata.permissions()).wrap_err_with(|| {
                format!(
                    "set stable workspace permissions on {}",
                    destination.display()
                )
            })?;
            continue;
        }

        return Err(stow_types::stow_error!(
            "unsupported workspace entry type {}",
            path.display()
        ));
    }

    Ok(())
}

fn should_include_entry(source_root: &Path, entry: &DirEntry) -> bool {
    if entry.path() == source_root {
        return true;
    }
    let Ok(relative) = entry.path().strip_prefix(source_root) else {
        return false;
    };
    let mut components = relative.components();
    let Some(first) = components.next() else {
        return true;
    };
    !EXCLUDED_TOP_LEVEL_NAMES.contains(&first.as_os_str().to_string_lossy().as_ref())
}

fn hash_path_component(hasher: &mut blake3::Hasher, path: &Path) {
    hash_str_component(hasher, &path.to_string_lossy());
}

fn hash_str_component(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

#[cfg(test)]
pub fn open_mirror_probe(root: &Path) -> File {
    open_lock_file(
        &root
            .parent()
            .unwrap()
            .join(LOCKS_DIR)
            .join(root.file_name().unwrap())
            .with_extension("lock"),
    )
    .unwrap()
}

fn open_lock_file(path: &Path) -> stow_types::error::Result<File> {
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .wrap_err_with(|| format!("open stable workspace lock {}", path.display()))
}

fn stable_workspace_base() -> PathBuf {
    if cfg!(target_os = "macos") {
        return PathBuf::from(STABLE_MACOS_BASE);
    }
    if cfg!(windows) {
        return PathBuf::from(STABLE_WINDOWS_BASE);
    }
    PathBuf::from(STABLE_UNIX_BASE)
}

#[cfg(unix)]
fn create_symlink(target: &Path, destination: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, destination)
}

#[cfg(windows)]
fn create_symlink(target: &Path, destination: &Path) -> std::io::Result<()> {
    let metadata = std::fs::symlink_metadata(target)?;
    if metadata.file_type().is_dir() {
        std::os::windows::fs::symlink_dir(target, destination)
    } else {
        std::os::windows::fs::symlink_file(target, destination)
    }
}

#[cfg(test)]
mod tests {
    use super::populate_workspace;

    /// A regular file lands in the mirror as a real file holding the
    /// source's bytes — a clone-or-copy, never a view of the source: a
    /// rewrite of the source afterwards must not reach the mirror.
    #[test]
    fn populate_workspace_copies_regular_files_independent_of_the_source() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let source_root = tempdir.path().join("source");
        let mirror_root = tempdir.path().join("mirror");
        std::fs::create_dir_all(source_root.join("src")).expect("create source tree");
        std::fs::write(source_root.join("Cargo.toml"), b"[package]\n").expect("write manifest");
        std::fs::write(source_root.join("src/lib.rs"), b"pub fn f() {}\n").expect("write lib");

        populate_workspace(&source_root, &mirror_root).expect("populate mirror");

        let manifest = mirror_root.join("Cargo.toml");
        let lib = mirror_root.join("src/lib.rs");
        for path in [&manifest, &lib] {
            assert!(
                std::fs::symlink_metadata(path)
                    .expect("mirror entry metadata")
                    .file_type()
                    .is_file(),
                "mirror entry {} is not a regular file",
                path.display()
            );
        }
        assert_eq!(
            std::fs::read(&manifest).expect("read manifest"),
            b"[package]\n"
        );
        assert_eq!(std::fs::read(&lib).expect("read lib"), b"pub fn f() {}\n");

        std::fs::write(source_root.join("src/lib.rs"), b"changed\n").expect("rewrite source");
        assert_eq!(
            std::fs::read(&lib).expect("read lib"),
            b"pub fn f() {}\n",
            "a rewrite of the source reached the mirrored file"
        );
    }
}
