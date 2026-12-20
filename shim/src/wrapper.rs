//! Wrapper-shim materialization for native targets.
//!
//! A wrapper is the runtime executable itself under a wrapper name: a
//! symlink on Unix, a copy on Windows, where an `AppContainer` (the trusted
//! build sandbox) refuses to run batch files and `cmd.exe`'s re-tokenization
//! of `%*` is unsafe for rustc argument lists anyway. Either way the runtime
//! recovers its role from the file stem it was started under
//! ([`WrapperRole`]) and, for the rustc role under a capture build, hands the
//! invocation to the `stow-capture` executable placed beside it.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use stow_types::error::Context;

const RUSTC_WRAPPER_PATH: &str = "stow-rustc-wrapper";
const CC_LAUNCHER_PATH: &str = "stow-cc-launcher";
const CC_COMPILER_PATH: &str = "stow-cc";
const CXX_COMPILER_PATH: &str = "stow-cxx";
const BS_LAUNCHER_PATH: &str = "stow-bs-launcher";
const TEST_RUNNER_PATH: &str = "stow-test-runner";
const RUNTIME_LINK_PATH: &str = "stow-runtime";
const CAPTURE_LINK_PATH: &str = "stow-capture";
const BUILD_SCRIPT_REAL_SUFFIX: &str = ".stow-real";

/// Environment variable the trusted build stage sets inside its sandbox. When
/// present, the rustc wrapper routes every invocation to the capture
/// executable instead of the runtime.
pub const CAPTURE_DIR_ENV: &str = "STOW_BUILD_RUSTC_CAPTURE_DIR";
/// Real C compiler the compiler-shaped `cc` shim invokes; recorded by the
/// driver before it overwrites `CC`.
pub const REAL_CC_ENV: &str = "STOW_REAL_CC";
/// Real C++ compiler the compiler-shaped `cxx` shim invokes; recorded by the
/// driver before it overwrites `CXX`.
pub const REAL_CXX_ENV: &str = "STOW_REAL_CXX";
/// Marker a compiler-shaped shim emits as `stow cc`'s executable when no
/// real compiler was recorded — [`REAL_CC_ENV`] unset.
///
/// The runtime resolves the platform's toolchain per invocation the way
/// the `cc` crate does, rather than wiring a snapshot resolved at setup
/// time.
pub const RESOLVE_CC: &str = "stow-resolve-cc";
/// [`RESOLVE_CC`] for the `cxx` role.
pub const RESOLVE_CXX: &str = "stow-resolve-cxx";

/// The job a wrapper executable performs, recovered from its file stem.
///
/// Each variant corresponds to one of the materialized wrapper names, so a
/// runtime binary copied under that name knows which subcommand the caller
/// meant without any argument marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapperRole {
    /// `RUSTC_WRAPPER`: argv is `<rustc> <rustc args…>`.
    Rustc,
    /// `CMAKE_*_COMPILER_LAUNCHER`: argv is `<compiler> <compiler args…>`.
    CcLauncher,
    /// `CC`: argv is `<compiler args…>`; the compiler comes from
    /// [`REAL_CC_ENV`].
    Cc,
    /// `CXX`: argv is `<compiler args…>`; the compiler comes from
    /// [`REAL_CXX_ENV`].
    Cxx,
    /// Build-script launcher: argv is `<real_exe> <args…>`.
    BuildScript,
    /// Cargo `target.<triple>.runner` shim: argv is `<test_exe> <args…>`.
    TestRunner,
}

impl WrapperRole {
    /// The role `program` (argv\[0\]) plays, or `None` when it is not one of
    /// the wrapper names.
    #[must_use]
    pub fn from_program(program: &Path) -> Option<Self> {
        match program.file_stem()?.to_str()? {
            RUSTC_WRAPPER_PATH => Some(Self::Rustc),
            CC_LAUNCHER_PATH => Some(Self::CcLauncher),
            CC_COMPILER_PATH => Some(Self::Cc),
            CXX_COMPILER_PATH => Some(Self::Cxx),
            BS_LAUNCHER_PATH => Some(Self::BuildScript),
            TEST_RUNNER_PATH => Some(Self::TestRunner),
            _ => None,
        }
    }

    /// The runtime subcommand line this role stands for: the arguments a
    /// runtime binary parses in place of `wrapped` when it was started under
    /// this role's name.
    #[must_use]
    pub fn runtime_args(self, wrapped: &[OsString]) -> Vec<OsString> {
        let mut args: Vec<OsString> = match self {
            Self::Rustc => vec![OsString::from("rustc")],
            Self::CcLauncher => vec![OsString::from("cc")],
            Self::Cc => vec![
                OsString::from("cc"),
                std::env::var_os(REAL_CC_ENV).unwrap_or_else(|| OsString::from(RESOLVE_CC)),
            ],
            Self::Cxx => vec![
                OsString::from("cc"),
                std::env::var_os(REAL_CXX_ENV).unwrap_or_else(|| OsString::from(RESOLVE_CXX)),
            ],
            Self::BuildScript => vec![OsString::from("build-script")],
            Self::TestRunner => vec![OsString::from("test-runner")],
        };
        args.extend(wrapped.iter().cloned());
        args
    }

    /// Whether this invocation belongs to the capture executable: the rustc
    /// role inside a trusted build sandbox, signalled by [`CAPTURE_DIR_ENV`].
    #[must_use]
    pub fn delegates_to_capture(self) -> bool {
        self == Self::Rustc
            && std::env::var_os(CAPTURE_DIR_ENV).is_some_and(|value| !value.is_empty())
    }
}

/// The capture executable materialized beside a wrapper: `stow-capture` (with
/// the platform executable suffix) in the wrapper's directory.
#[must_use]
pub fn capture_executable_beside(program: &Path) -> PathBuf {
    let dir = program.parent().unwrap_or_else(|| Path::new(""));
    dir.join(executable_file_name(CAPTURE_LINK_PATH))
}

/// The runtime executable materialized beside a wrapper: `stow-runtime`
/// (with the platform executable suffix) in the wrapper's directory. A
/// wrapper is the runtime under another name, and a process started from
/// that name would play the wrapper's role, so what starts the daemon from
/// a wrapper starts this instead.
#[must_use]
pub fn runtime_executable_beside(program: &Path) -> PathBuf {
    let dir = program.parent().unwrap_or_else(|| Path::new(""));
    dir.join(executable_file_name(RUNTIME_LINK_PATH))
}

fn executable_file_name(base: &str) -> String {
    format!("{base}{}", std::env::consts::EXE_SUFFIX)
}

/// Filesystem paths to the materialized rustc / cc wrappers.
///
/// `cc_launcher` and `cc_compiler` differ by calling convention, and using one
/// where the other belongs breaks every C build. `RUSTC_WRAPPER` and
/// `CMAKE_*_COMPILER_LAUNCHER` are *launchers*: the program to run arrives as
/// the first argument. `CC` and `CXX` are not — they are invoked with compiler
/// arguments only, so a launcher-shaped shim tries to execute the first flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapperShimPaths {
    /// Path to the rustc wrapper.
    pub rustc_wrapper: PathBuf,
    /// Launcher-shaped cc shim, for `CMAKE_*_COMPILER_LAUNCHER`.
    pub cc_launcher: PathBuf,
    /// Compiler-shaped cc shim, for `CC`.
    pub cc_compiler: PathBuf,
    /// Compiler-shaped c++ shim, for `CXX`.
    pub cxx_compiler: PathBuf,
    /// Thin-client launcher for cached crates.io build-script executions.
    pub bs_launcher: PathBuf,
    /// Sandboxed Cargo `target.<triple>.runner` shim for `cargo test` and `cargo nextest`.
    pub test_runner: PathBuf,
}

/// Compute the wrapper paths [`materialize_wrapper_shims`] will place under
/// `tools_dir` without creating directories or writing files.
#[must_use]
pub fn planned_wrapper_shims(tools_dir: &Path) -> WrapperShimPaths {
    WrapperShimPaths {
        rustc_wrapper: tools_dir.join(executable_file_name(RUSTC_WRAPPER_PATH)),
        cc_launcher: tools_dir.join(executable_file_name(CC_LAUNCHER_PATH)),
        cc_compiler: tools_dir.join(executable_file_name(CC_COMPILER_PATH)),
        cxx_compiler: tools_dir.join(executable_file_name(CXX_COMPILER_PATH)),
        bs_launcher: tools_dir.join(executable_file_name(BS_LAUNCHER_PATH)),
        test_runner: tools_dir.join(executable_file_name(TEST_RUNNER_PATH)),
    }
}

/// The durable per-user directory stow's tools — the managed mold
/// install — are installed into.
///
/// The wrapper shims no longer live here: one shared directory let any
/// stow binary re-point every other's wrappers, so the CLI materializes
/// them under the cargo home instead — one directory per stow binary
/// (stow#645). The CI runner still places its sandbox's own shims here;
/// its grants name this directory.
///
/// Resolves to `dirs::data_local_dir()/stow/tools`:
/// `~/Library/Application Support/stow/tools` on macOS,
/// `~/.local/share/stow/tools` on Linux, `%LOCALAPPDATA%\stow\tools` on
/// Windows.
///
/// The tools dir must outlive a reboot: `stow setup` writes the mold
/// install's paths into `.cargo/config.toml` and the job environment, and
/// a base under the system temp directory is purged by the OS, leaving
/// every cargo invocation pointing at a tool that no longer exists.
///
/// # Errors
/// Returns an error when the platform has no per-user local data directory.
pub fn tools_dir() -> stow_types::error::Result<PathBuf> {
    let base = dirs::data_local_dir().ok_or_else(|| {
        stow_types::stow_error!("resolve per-user local data directory for stow tools")
    })?;
    Ok(tools_dir_in(&base))
}

/// The tools dir under an explicit per-user local data directory —
/// [`tools_dir`] resolves the platform's; a test pins its own so nothing
/// reads the developer's home.
#[must_use]
pub fn tools_dir_in(data_local_dir: &Path) -> PathBuf {
    data_local_dir.join("stow").join("tools")
}

/// Idempotently materialize the rustc / cc wrappers under `tools_dir`,
/// pointing them at the supplied runtime / capture executables.
///
/// The directory is the caller's own: the CLI passes its per-(cargo
/// home, binary) shim dir, the CI runner its runner-scoped
/// [`tools_dir`].
///
/// A wrapper already resolving to its executable is left in place, and an
/// absent one is created by a step that refuses an existing name, so
/// concurrent runs never replace one another's wrappers under a cargo
/// executing them. Only a wrapper resolving to something else is
/// replaced, by a temp-file-plus-rename, so it resolves to either the old
/// or the new runtime, never to a partially written one.
///
/// # Errors
/// Returns an error when the tool directory cannot be created, or a link or
/// executable cannot be written or renamed into place.
pub fn materialize_wrapper_shims(
    tools_dir: &Path,
    runtime_executable: &Path,
    capture_executable: &Path,
) -> stow_types::error::Result<WrapperShimPaths> {
    fs::create_dir_all(tools_dir)
        .wrap_err_with(|| format!("create wrapper tool dir {}", tools_dir.display()))?;

    materialize_in(tools_dir, runtime_executable, capture_executable)
}

/// Unix: symlinks to the runtime under each wrapper name, exactly as
/// Windows places copies of it.
///
/// These wrappers run once per compiler invocation — hundreds of times in a
/// build — so anything they do is multiplied by the unit count. An `sh`
/// script cost a whole extra fork and exec of a shell for each one: 28.4ms
/// per rustc invocation against 23.7ms through a symlink, measured as the
/// median of 40 `rustc -vV` runs on an M-series Mac. The runtime recovers
/// its role from the name it was started under ([`WrapperRole`]) and
/// handles the capture-sandbox branch the script used to test for, so the
/// shell bought nothing.
#[cfg(unix)]
fn materialize_in(
    base: &Path,
    runtime_executable: &Path,
    capture_executable: &Path,
) -> stow_types::error::Result<WrapperShimPaths> {
    place_link(&base.join(RUNTIME_LINK_PATH), runtime_executable)?;
    place_link(&base.join(CAPTURE_LINK_PATH), capture_executable)?;

    let wrapper_link = |name: &str| -> stow_types::error::Result<PathBuf> {
        let path = base.join(name);
        place_link(&path, runtime_executable)?;
        Ok(path)
    };
    Ok(WrapperShimPaths {
        rustc_wrapper: wrapper_link(RUSTC_WRAPPER_PATH)?,
        cc_launcher: wrapper_link(CC_LAUNCHER_PATH)?,
        cc_compiler: wrapper_link(CC_COMPILER_PATH)?,
        cxx_compiler: wrapper_link(CXX_COMPILER_PATH)?,
        bs_launcher: wrapper_link(BS_LAUNCHER_PATH)?,
        test_runner: wrapper_link(TEST_RUNNER_PATH)?,
    })
}

/// Windows: the executables themselves, placed under the wrapper names.
///
/// `stow-runtime.exe` and `stow-capture.exe` mirror the Unix symlinks; the
/// four wrappers are the runtime under its role names (see [`WrapperRole`]).
/// A copy is a hard link when the tool directory shares a volume with the
/// executable and a byte copy otherwise; either way the file is staged and
/// renamed into place so a wrapper cargo is executing is never half-written.
#[cfg(windows)]
fn materialize_in(
    base: &Path,
    runtime_executable: &Path,
    capture_executable: &Path,
) -> stow_types::error::Result<WrapperShimPaths> {
    // Five of the six placements share one source; each `fs::read` of a
    // ~50MB executable runs the antivirus scan again, so the source bytes
    // are read at most once per call.
    let mut runtime_bytes = None;
    let mut capture_bytes = None;
    place_executable(
        base,
        RUNTIME_LINK_PATH,
        runtime_executable,
        &mut runtime_bytes,
    )?;
    place_executable(
        base,
        CAPTURE_LINK_PATH,
        capture_executable,
        &mut capture_bytes,
    )?;
    Ok(WrapperShimPaths {
        rustc_wrapper: place_executable(
            base,
            RUSTC_WRAPPER_PATH,
            runtime_executable,
            &mut runtime_bytes,
        )?,
        cc_launcher: place_executable(
            base,
            CC_LAUNCHER_PATH,
            runtime_executable,
            &mut runtime_bytes,
        )?,
        cc_compiler: place_executable(
            base,
            CC_COMPILER_PATH,
            runtime_executable,
            &mut runtime_bytes,
        )?,
        cxx_compiler: place_executable(
            base,
            CXX_COMPILER_PATH,
            runtime_executable,
            &mut runtime_bytes,
        )?,
        bs_launcher: place_executable(
            base,
            BS_LAUNCHER_PATH,
            runtime_executable,
            &mut runtime_bytes,
        )?,
        test_runner: place_executable(
            base,
            TEST_RUNNER_PATH,
            runtime_executable,
            &mut runtime_bytes,
        )?,
    })
}

/// Put `executable` at `<base>/<name>.exe`, leaving an identical file alone.
/// `source_bytes` caches the source read across placements of one executable.
///
/// Concurrent runs place the same wrappers while builds execute them, and
/// a lookup racing a replace of the name can find it absent on Windows
/// (`MoveFileExW` with `MOVEFILE_REPLACE_EXISTING` is what
/// `std::fs::rename` calls there). So an identical file is never
/// replaced, an absent name is filled by a step that refuses an existing
/// one — a hard link to the executable, or a no-replace rename of a staged
/// copy — and only a name holding other bytes is replaced.
#[cfg(windows)]
fn place_executable(
    base: &Path,
    name: &str,
    executable: &Path,
    source_bytes: &mut Option<Vec<u8>>,
) -> stow_types::error::Result<PathBuf> {
    let destination = base.join(executable_file_name(name));
    match same_contents(&destination, executable, source_bytes)? {
        Some(true) => return Ok(destination),
        Some(false) => {
            replace_executable(&destination, executable)?;
            return Ok(destination);
        }
        None => {}
    }
    let created = match fs::hard_link(executable, &destination) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(link_error) => {
            let temp_path = staging_path(&destination)?;
            copy_for_placement(executable, &temp_path, &link_error)?;
            match tempfile::TempPath::from_path(temp_path).persist_noclobber(&destination) {
                Ok(()) => true,
                Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => false,
                Err(error) => {
                    return Err(error.error).wrap_err_with(|| {
                        format!("place wrapper executable {}", destination.display())
                    });
                }
            }
        }
    };
    // A name another run filled after this one found it empty is judged
    // like any other; this run's staged copy, if any, is gone by now.
    if !created && same_contents(&destination, executable, source_bytes)? != Some(true) {
        replace_executable(&destination, executable)?;
    }
    Ok(destination)
}

/// Replace `destination`, which holds other bytes, with `executable` by a
/// staged hard link or copy renamed over it.
#[cfg(windows)]
fn replace_executable(destination: &Path, executable: &Path) -> stow_types::error::Result<()> {
    let temp_path = staging_path(destination)?;
    if let Err(link_error) = fs::hard_link(executable, &temp_path) {
        copy_for_placement(executable, &temp_path, &link_error)?;
    }
    fs::rename(&temp_path, destination).map_err(|error| {
        let _ = fs::remove_file(&temp_path);
        stow_types::stow_error!(
            "atomically replace wrapper executable {}: {error}",
            destination.display()
        )
    })
}

/// The byte-copy half of a placement, taken when the hard link failed.
#[cfg(windows)]
fn copy_for_placement(
    executable: &Path,
    temp_path: &Path,
    link_error: &std::io::Error,
) -> stow_types::error::Result<()> {
    fs::copy(executable, temp_path).wrap_err_with(|| {
        format!(
            "copy {} to {} (hard link failed: {link_error})",
            executable.display(),
            temp_path.display()
        )
    })?;
    Ok(())
}

/// Whether `destination` already holds the bytes of `source`; `None` when
/// nothing is there. The destination is opened once and judged through
/// that handle, never looked up by name again. A destination placed by
/// hard link shares the source's file index — the same file by
/// construction — so the byte-for-byte comparison (and its antivirus
/// re-scan of both executables) only runs for a destination that is a
/// real copy.
#[cfg(windows)]
fn same_contents(
    destination: &Path,
    source: &Path,
    source_bytes: &mut Option<Vec<u8>>,
) -> stow_types::error::Result<Option<bool>> {
    let destination_file = match fs::File::open(destination) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .wrap_err_with(|| format!("open wrapper executable {}", destination.display()));
        }
    };
    let destination_meta = destination_file
        .metadata()
        .wrap_err_with(|| format!("stat wrapper executable {}", destination.display()))?;
    let source_meta = fs::metadata(source)
        .wrap_err_with(|| format!("stat wrapper executable source {}", source.display()))?;
    if destination_meta.len() != source_meta.len() {
        return Ok(Some(false));
    }
    let compare_error = || {
        format!(
            "compare wrapper executable {} with source {}",
            destination.display(),
            source.display()
        )
    };
    let destination_handle =
        same_file::Handle::from_file(destination_file).wrap_err_with(compare_error)?;
    if destination_handle == same_file::Handle::from_path(source).wrap_err_with(compare_error)? {
        return Ok(Some(true));
    }
    let mut destination_bytes = Vec::new();
    std::io::Read::read_to_end(&mut destination_handle.as_file(), &mut destination_bytes)
        .wrap_err_with(|| format!("read wrapper executable {}", destination.display()))?;
    let source_bytes = match source_bytes {
        Some(bytes) => bytes,
        None => source_bytes
            .insert(fs::read(source).wrap_err_with(|| {
                format!("read wrapper executable source {}", source.display())
            })?),
    };
    Ok(Some(destination_bytes == *source_bytes))
}

/// Point `link_path` at `target`, leaving a link that already does so in
/// place.
///
/// Every stow run places the same links, often while another build is
/// executing through them, so a link that already names `target` is
/// never replaced. An absent one is created in one step — `symlink(2)`
/// refuses an existing name — and a run that finds the name taken by
/// another run's link judges that link the same way. Only a path holding
/// anything else is replaced, by renaming a staged link over it.
#[cfg(unix)]
fn place_link(link_path: &Path, target: &Path) -> stow_types::error::Result<()> {
    match link_names(link_path, target)? {
        Some(true) => return Ok(()),
        Some(false) => return replace_link_atomic(link_path, target),
        None => {}
    }
    match std::os::unix::fs::symlink(target, link_path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if link_names(link_path, target)? == Some(true) {
                Ok(())
            } else {
                replace_link_atomic(link_path, target)
            }
        }
        Err(error) => Err(error).wrap_err_with(|| {
            format!(
                "create wrapper tool link {} -> {}",
                link_path.display(),
                target.display()
            )
        }),
    }
}

/// Whether `link_path` is a link naming `target`; `None` when nothing is
/// there.
#[cfg(unix)]
fn link_names(link_path: &Path, target: &Path) -> stow_types::error::Result<Option<bool>> {
    match fs::read_link(link_path) {
        Ok(current) => Ok(Some(current == target)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        // `EINVAL`: something other than a link holds the name.
        Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => Ok(Some(false)),
        Err(error) => {
            Err(error).wrap_err_with(|| format!("read wrapper tool link {}", link_path.display()))
        }
    }
}

#[cfg(unix)]
fn replace_link_atomic(link_path: &Path, target: &Path) -> stow_types::error::Result<()> {
    let temp_path = staging_path(link_path)?;
    std::os::unix::fs::symlink(target, &temp_path).wrap_err_with(|| {
        format!(
            "create temporary wrapper tool link {} -> {}",
            temp_path.display(),
            target.display()
        )
    })?;
    fs::rename(&temp_path, link_path).map_err(|error| {
        let _ = fs::remove_file(&temp_path);
        stow_types::stow_error!(
            "atomically replace wrapper tool link {} -> {}: {error}",
            link_path.display(),
            target.display()
        )
    })
}

/// A per-process staging name next to `path`, so concurrent `stow setup`
/// runs never write the same temp file and the final rename is atomic.
fn staging_path(path: &Path) -> stow_types::error::Result<PathBuf> {
    let parent = path.parent().ok_or_else(|| {
        stow_types::stow_error!("wrapper path {} has no parent directory", path.display())
    })?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            stow_types::stow_error!(
                "wrapper path {} has invalid UTF-8 file name",
                path.display()
            )
        })?;
    let temp_path = parent.join(format!(".{file_name}.{}.tmp", std::process::id()));
    // A crashed earlier run under a reused pid may have left its staging file.
    if fs::symlink_metadata(&temp_path).is_ok() {
        fs::remove_file(&temp_path)
            .wrap_err_with(|| format!("remove stale staging file {}", temp_path.display()))?;
    }
    Ok(temp_path)
}

/// Companion path beside a compiled build-script executable `exe` that holds
/// the real compiled binary while `exe` itself carries the thin-client
/// launcher.
///
/// On Unix (`EXE_SUFFIX == ""`) this is `<exe>.stow-real`; on Windows
/// (`EXE_SUFFIX == ".exe"`) the `.exe` suffix stays at the end so the OS can
/// execute `<stem>.stow-real.exe`.
#[must_use]
pub fn build_script_real_path(exe: &Path) -> PathBuf {
    build_script_real_path_with_suffix(exe, std::env::consts::EXE_SUFFIX)
}

fn build_script_real_path_with_suffix(exe: &Path, exe_suffix: &str) -> PathBuf {
    let parent = exe.parent().unwrap_or_else(|| Path::new(""));
    let Some(name) = exe.file_name().and_then(|name| name.to_str()) else {
        let mut fallback = exe.as_os_str().to_os_string();
        fallback.push(BUILD_SCRIPT_REAL_SUFFIX);
        return PathBuf::from(fallback);
    };
    let base = if !exe_suffix.is_empty()
        && name.len() >= exe_suffix.len()
        && name.as_bytes()[name.len() - exe_suffix.len()..]
            .eq_ignore_ascii_case(exe_suffix.as_bytes())
    {
        &name[..name.len() - exe_suffix.len()]
    } else {
        name
    };
    parent.join(format!("{base}{BUILD_SCRIPT_REAL_SUFFIX}{exe_suffix}"))
}

/// When the runtime binary was started under a build-script executable's name
/// (either rustc's `<out_dir>/build_script_build-<hash>` or Cargo's hardlinked
/// `<out_dir>/build-script-build`), locate the sibling `.stow-real` compiled
/// binary. Returns `None` without touching the filesystem for stow's own
/// command and compiler-wrapper names.
#[must_use]
pub fn resolve_build_script_real_exe(program: &Path) -> Option<PathBuf> {
    let stem = program.file_stem()?.to_str()?;
    if matches!(
        stem,
        "stow"
            | "stow-cli"
            | "cargo-stow"
            | RUNTIME_LINK_PATH
            | CAPTURE_LINK_PATH
            | RUSTC_WRAPPER_PATH
            | CC_LAUNCHER_PATH
            | CC_COMPILER_PATH
            | CXX_COMPILER_PATH
            | BS_LAUNCHER_PATH
            | TEST_RUNNER_PATH
    ) {
        return None;
    }
    let exact = build_script_real_path(program);
    if exact.is_file() {
        return Some(exact);
    }
    // Cargo's shared layout hardlinks `build_script_build-<hash>` to
    // `build-script-build` in the same directory and executes the alias.
    if !stem.starts_with("build-script-") && !stem.starts_with("build_script_") {
        return None;
    }
    let parent = program.parent()?;
    let normalized = stem.replace('-', "_");
    let suffix = format!("{BUILD_SCRIPT_REAL_SUFFIX}{}", std::env::consts::EXE_SUFFIX);
    let direct_normalized = parent.join(format!("{normalized}{suffix}"));
    if direct_normalized.is_file() {
        return Some(direct_normalized);
    }
    // Prefer the hash matching the enclosing `build/<pkg>-<hash>` directory.
    if let Some(dir_hash) = parent
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.rsplit_once('-').map(|(_, hash)| hash))
    {
        let hashed = parent.join(format!("{normalized}-{dir_hash}{suffix}"));
        if hashed.is_file() {
            return Some(hashed);
        }
    }
    let prefix = format!("{normalized}-");
    let mut matched = None;
    for entry in fs::read_dir(parent).ok()? {
        let entry = entry.ok()?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().into_string().ok() else {
            continue;
        };
        if name.starts_with(&prefix) && name.ends_with(&suffix) {
            if matched.is_some() {
                return None;
            }
            matched = Some(path);
        }
    }
    matched
}

/// Coordinates writing executable files (`O_WRONLY` / `O_RDWR`) with spawning
/// child processes inside a multi-threaded process on Unix.
///
/// On Linux, a thread spawning a child (`fork` / `vfork` / `posix_spawn`)
/// inherits every open file descriptor — including `O_CLOEXEC` descriptors —
/// until the child completes `execve`. If another thread concurrently holds a
/// writable descriptor to a staged executable (such as a wrapped build-script
/// launcher or a materialized build-script binary), closes it, renames it into
/// place, and signals Cargo, Cargo's `execve` races with the child's inherited
/// writable descriptor and fails with `ETXTBSY` (`Text file busy`, os error
/// 26).
///
/// Acquiring [`Self::write_executable`] while a writable descriptor to an
/// executable file is open (and dropping the descriptor before the closure
/// returns) and [`Self::spawn_process`] / [`Self::spawn_process_async`]
/// strictly around process creation (never across child execution) lets
/// multiple spawns proceed concurrently while guaranteeing no child process
/// ever inherits a writable descriptor to an executable inode.
#[derive(Debug, Clone, Default)]
pub struct ExecWriteGate {
    #[cfg(unix)]
    lock: std::sync::Arc<async_lock::RwLock<()>>,
}

impl ExecWriteGate {
    /// Run `op` while holding exclusive access against concurrent child
    /// spawns on Unix. Callers must close any writable executable file
    /// descriptor opened inside `op` before `op` returns.
    #[cfg_attr(not(unix), allow(clippy::unused_self))]
    pub fn write_executable<T>(&self, op: impl FnOnce() -> T) -> T {
        #[cfg(unix)]
        let _guard = self.lock.write_blocking();
        op()
    }

    /// Run a child-process spawn (`Command::spawn`) while holding shared
    /// access against concurrent executable-file writes on Unix. Never wrap
    /// `wait` or I/O loops inside `op` — only the `spawn()` syscall itself.
    #[cfg_attr(not(unix), allow(clippy::unused_self))]
    pub fn spawn_process<T>(&self, op: impl FnOnce() -> T) -> T {
        #[cfg(unix)]
        let _guard = self.lock.read_blocking();
        op()
    }

    /// Run an async child-process creation future (such as starting a `heel`
    /// sandbox runner or spawning a sandboxed child) while holding shared
    /// access against concurrent executable-file writes on Unix (`stow#1933`).
    /// Never await child completion inside `op` — only process creation.
    #[cfg_attr(not(unix), allow(clippy::unused_self))]
    pub async fn spawn_process_async<F: std::future::Future>(&self, op: F) -> F::Output {
        #[cfg(unix)]
        let _guard = self.lock.read().await;
        op.await
    }

    /// Spawn `command` under [`Self::spawn_process`].
    ///
    /// # Errors
    ///
    /// Propagates any error returned by [`std::process::Command::spawn`].
    pub fn spawn_command(
        &self,
        command: &mut std::process::Command,
    ) -> std::io::Result<std::process::Child> {
        self.spawn_process(|| command.spawn())
    }

    /// Run `command` capturing `stdout` and `stderr` (matching
    /// [`std::process::Command::output`]), holding [`Self::spawn_process`]
    /// only across `spawn()` and releasing it before waiting for output.
    ///
    /// # Errors
    ///
    /// Propagates any error from spawning or collecting output from `command`.
    pub fn output_command(
        &self,
        command: &mut std::process::Command,
    ) -> std::io::Result<std::process::Output> {
        command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let child = self.spawn_command(command)?;
        child.wait_with_output()
    }

    /// Run `command` and wait for its exit status, holding
    /// [`Self::spawn_process`] only across `spawn()`.
    ///
    /// # Errors
    ///
    /// Propagates any error from spawning or waiting on `command`.
    pub fn status_command(
        &self,
        command: &mut std::process::Command,
    ) -> std::io::Result<std::process::ExitStatus> {
        let mut child = self.spawn_command(command)?;
        child.wait()
    }
}

/// Move a freshly produced build-script executable `exe` beside itself at
/// [`build_script_real_path`] and place a thin-client launcher pointing to
/// `launcher_target` (the stow runtime binary) at `exe`.
///
/// The launcher at `exe` must be a regular file with a fresh modification time
/// rather than a symlink or hard link to `launcher_target`: Cargo checks
/// `fs::metadata(exe).modified()` against every `[build-dependencies]` output,
/// so inheriting `launcher_target`'s older installation mtime marks the build
/// script and its entire downstream chain dirty on every incremental build.
///
/// Idempotent: if `exe` is already wrapped with `launcher_target` and its
/// `.stow-real` sibling is present, stamps `exe`'s mtime to now and leaves the
/// real binary untouched.
///
/// # Errors
///
/// Returns an error if moving the real executable or placing the launcher
/// fails.
pub fn wrap_build_script_executable(
    exe: &Path,
    launcher_target: &Path,
) -> stow_types::error::Result<()> {
    wrap_build_script_executable_with_gate(exe, launcher_target, &ExecWriteGate::default())
}

/// Like [`wrap_build_script_executable`], coordinating writable launcher
/// creation through `gate` so concurrent child spawns in a multi-threaded
/// daemon cannot inherit the writable descriptor and trigger Linux `ETXTBSY`.
///
/// # Errors
///
/// Returns an error if moving the real executable or placing the launcher
/// fails.
pub fn wrap_build_script_executable_with_gate(
    exe: &Path,
    launcher_target: &Path,
    gate: &ExecWriteGate,
) -> stow_types::error::Result<()> {
    let real_path = build_script_real_path(exe);
    if is_already_wrapped(exe, &real_path, launcher_target)? {
        stamp_mtime_now(exe)?;
        return Ok(());
    }
    fs::rename(exe, &real_path).wrap_err_with(|| {
        format!(
            "move compiled build script {} to {}",
            exe.display(),
            real_path.display()
        )
    })?;
    if let Err(error) = place_build_script_launcher(exe, &real_path, launcher_target, gate) {
        // Restore the real binary so a placement failure never leaves Cargo
        // without its compiled build script.
        let _ = fs::rename(&real_path, exe);
        return Err(error);
    }
    Ok(())
}

/// Remove a previously wrapped build-script launcher and its `.stow-real`
/// sibling before rustc compiles into `exe`. Leaves an unwrapped regular file
/// untouched.
///
/// # Errors
///
/// Returns an error if removing the stale launcher or `.stow-real` fails for a
/// reason other than `NotFound`.
pub fn unwrap_build_script_executable_if_wrapped(exe: &Path) -> stow_types::error::Result<()> {
    let real_path = build_script_real_path(exe);
    if !real_path.exists() {
        return Ok(());
    }
    remove_if_exists(exe)?;
    remove_if_exists(&real_path)?;
    Ok(())
}

fn remove_if_exists(path: &Path) -> stow_types::error::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).wrap_err_with(|| format!("remove {}", path.display())),
    }
}

fn stamp_mtime_now(path: &Path) -> stow_types::error::Result<()> {
    // Open read-only on Unix (`futimens` checks file ownership, never FD write
    // mode) and without data-write access on Windows so stamping an already-
    // placed executable never increments Unix `i_writecount` or fails with
    // `ETXTBSY` / sharing violations against a running executable.
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_WRITE_ATTRIBUTES};
        options.access_mode(FILE_GENERIC_READ | FILE_WRITE_ATTRIBUTES);
    }
    let file = options.open(path).wrap_err_with(|| {
        format!(
            "open wrapped build script {} to stamp mtime",
            path.display()
        )
    })?;
    file.set_modified(std::time::SystemTime::now())
        .wrap_err_with(|| format!("stamp mtime on wrapped build script {}", path.display()))?;
    Ok(())
}

#[cfg(unix)]
fn shell_quote_unix_path(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt as _;
    let raw = path.as_os_str().as_bytes();
    let mut quoted = Vec::with_capacity(raw.len() + 2);
    quoted.push(b'\'');
    for &byte in raw {
        if byte == b'\'' {
            quoted.extend_from_slice(b"'\\''");
        } else {
            quoted.push(byte);
        }
    }
    quoted.push(b'\'');
    quoted
}

#[cfg(unix)]
fn build_script_launcher_script(real_path: &Path, launcher_target: &Path) -> Vec<u8> {
    let mut script = Vec::with_capacity(128);
    script.extend_from_slice(b"#!/bin/sh\ndir=${0%\"${0##*/}\"}\nexec ");
    script.extend_from_slice(&shell_quote_unix_path(launcher_target));
    // Cargo can hardlink the launcher under a different basename. Keep the
    // compiled name but resolve its parent at invocation, after relocation.
    let name = real_path
        .file_name()
        .expect("compiled build script has a name");
    script.extend_from_slice(b" build-script \"${dir:-./}\"");
    script.extend_from_slice(&shell_quote_unix_path(Path::new(name)));
    script.extend_from_slice(b" \"$@\"\n");
    script
}

#[cfg(unix)]
fn is_already_wrapped(
    exe: &Path,
    real_path: &Path,
    launcher_target: &Path,
) -> stow_types::error::Result<bool> {
    if !real_path.is_file() {
        return Ok(false);
    }
    let meta = match fs::symlink_metadata(exe) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error)
                .wrap_err_with(|| format!("stat build-script launcher {}", exe.display()));
        }
    };
    if !meta.file_type().is_file() {
        return Ok(false);
    }
    let expected = build_script_launcher_script(real_path, launcher_target);
    let current =
        fs::read(exe).wrap_err_with(|| format!("read build-script launcher {}", exe.display()))?;
    Ok(current == expected)
}

#[cfg(windows)]
fn is_already_wrapped(
    exe: &Path,
    real_path: &Path,
    launcher_target: &Path,
) -> stow_types::error::Result<bool> {
    if !real_path.is_file() {
        return Ok(false);
    }
    // Never treat a hard link to `launcher_target` as already wrapped: a hard
    // link shares `launcher_target`'s older mtime and triggers Cargo rebuilds.
    if let (Ok(dest_handle), Ok(src_handle)) = (
        same_file::Handle::from_path(exe),
        same_file::Handle::from_path(launcher_target),
    ) && dest_handle == src_handle
    {
        return Ok(false);
    }
    let mut source_bytes = None;
    Ok(same_contents(exe, launcher_target, &mut source_bytes)? == Some(true))
}

#[cfg(unix)]
fn place_build_script_launcher(
    exe: &Path,
    real_path: &Path,
    launcher_target: &Path,
    gate: &ExecWriteGate,
) -> stow_types::error::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    let script = build_script_launcher_script(real_path, launcher_target);
    let temp_path = staging_path(exe)?;
    gate.write_executable(|| -> stow_types::error::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .wrap_err_with(|| {
                format!(
                    "create temporary build-script launcher {}",
                    temp_path.display()
                )
            })?;
        file.write_all(&script).wrap_err_with(|| {
            format!(
                "write temporary build-script launcher {}",
                temp_path.display()
            )
        })?;
        file.set_permissions(fs::Permissions::from_mode(0o755))
            .wrap_err_with(|| {
                format!(
                    "set executable mode on build-script launcher {}",
                    temp_path.display()
                )
            })?;
        drop(file);
        Ok(())
    })
    .inspect_err(|_| {
        let _ = fs::remove_file(&temp_path);
    })?;
    fs::rename(&temp_path, exe).map_err(|error| {
        let _ = fs::remove_file(&temp_path);
        stow_types::stow_error!(
            "atomically install build-script launcher {}: {error}",
            exe.display()
        )
    })?;
    Ok(())
}

#[cfg(windows)]
fn place_build_script_launcher(
    exe: &Path,
    _real_path: &Path,
    launcher_target: &Path,
    _gate: &ExecWriteGate,
) -> stow_types::error::Result<()> {
    // Always stage a private copy (never a hard link) with a fresh mtime so
    // Cargo's dependency-mtime check sees `exe` as freshly built.
    let temp_path = staging_path(exe)?;
    fs::copy(launcher_target, &temp_path).wrap_err_with(|| {
        format!(
            "copy build-script launcher {} to {}",
            launcher_target.display(),
            temp_path.display()
        )
    })?;
    stamp_mtime_now(&temp_path)?;
    fs::rename(&temp_path, exe).map_err(|error| {
        let _ = fs::remove_file(&temp_path);
        stow_types::stow_error!(
            "atomically install build-script launcher {}: {error}",
            exe.display()
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::{
        REAL_CC_ENV, REAL_CXX_ENV, RESOLVE_CC, RESOLVE_CXX, WrapperRole, capture_executable_beside,
        runtime_executable_beside,
    };

    /// Every wrapper resolves to the runtime executable itself, so starting
    /// one costs exactly one process. The `sh` scripts this replaced cost a
    /// shell as well, on every compiler invocation in the build.
    #[cfg(unix)]
    #[test]
    fn unix_wrappers_are_the_runtime_under_another_name() {
        let base = std::env::temp_dir().join(format!("stow-shim-test-{}", std::process::id()));
        std::fs::create_dir_all(&base).expect("create the test tool dir");
        let runtime = base.join("runtime-executable");
        let capture = base.join("capture-executable");
        std::fs::write(&runtime, b"runtime").expect("write the runtime executable");
        std::fs::write(&capture, b"capture").expect("write the capture executable");

        let paths = super::materialize_wrapper_shims(&base, &runtime, &capture)
            .expect("materialize the wrapper shims");
        for wrapper in [
            &paths.rustc_wrapper,
            &paths.cc_launcher,
            &paths.cc_compiler,
            &paths.cxx_compiler,
            &paths.bs_launcher,
            &paths.test_runner,
        ] {
            assert_eq!(
                std::fs::read_link(wrapper).expect("wrapper is a link"),
                runtime,
                "{} does not resolve to the runtime",
                wrapper.display()
            );
            assert!(
                WrapperRole::from_program(wrapper).is_some(),
                "{} carries no role",
                wrapper.display()
            );
        }
        assert_eq!(
            std::fs::read_link(capture_executable_beside(&paths.rustc_wrapper))
                .expect("capture is a link"),
            capture
        );

        // Materialization is idempotent: a second run replaces the links in
        // place rather than failing on the existing ones.
        super::materialize_wrapper_shims(&base, &runtime, &capture)
            .expect("re-materialize the wrapper shims");
        std::fs::remove_dir_all(&base).expect("remove the test tool dir");
    }

    fn args(parts: &[&str]) -> Vec<OsString> {
        parts.iter().map(OsString::from).collect()
    }

    #[test]
    fn roles_are_recovered_from_wrapper_file_stems() {
        assert_eq!(
            WrapperRole::from_program(Path::new(
                "C:/Users/ci/AppData/Local/stow/tools/stow-rustc-wrapper.exe"
            )),
            Some(WrapperRole::Rustc)
        );
        assert_eq!(
            WrapperRole::from_program(Path::new(
                "/home/ci/.local/share/stow/tools/stow-cc-launcher"
            )),
            Some(WrapperRole::CcLauncher)
        );
        assert_eq!(
            WrapperRole::from_program(Path::new("stow-cc.exe")),
            Some(WrapperRole::Cc)
        );
        assert_eq!(
            WrapperRole::from_program(Path::new("stow-cxx")),
            Some(WrapperRole::Cxx)
        );
        assert_eq!(
            WrapperRole::from_program(Path::new("stow-bs-launcher")),
            Some(WrapperRole::BuildScript)
        );
        assert_eq!(
            WrapperRole::from_program(Path::new("stow-test-runner")),
            Some(WrapperRole::TestRunner)
        );
        assert_eq!(
            WrapperRole::from_program(Path::new("stow-test-runner.exe")),
            Some(WrapperRole::TestRunner)
        );
        assert_eq!(WrapperRole::from_program(Path::new("stow-cli.exe")), None);
        assert_eq!(WrapperRole::from_program(Path::new("cargo-stow")), None);
    }

    #[cfg(unix)]
    #[test]
    fn relocated_launchers_execute_their_own_compiled_sibling() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!("stow 'relocate-{}", std::process::id()));
        let old = root.join("old");
        let new = root.join("new 'directory");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::create_dir(&new).unwrap();
        let runtime = root.join("stow-runtime");
        std::fs::write(&runtime, b"#!/bin/sh\nexec cat \"$2\"\n").unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
        let name = "build_script_build-a'b";
        let source = old.join(name);
        std::fs::write(&source, b"original").unwrap();
        super::wrap_build_script_executable(&source, &runtime).unwrap();
        let copied = new.join(name);
        std::fs::copy(&source, &copied).unwrap();
        let real = super::build_script_real_path(&copied);
        std::fs::write(&real, b"relocated").unwrap();
        let alias = new.join("build-script-build");
        std::fs::hard_link(&copied, &alias).unwrap();
        let relative = std::process::Command::new("sh")
            .arg(name)
            .current_dir(&new)
            .output()
            .unwrap();
        assert!(relative.status.success());
        assert_eq!(relative.stdout, b"relocated");
        for path in [&copied, &alias] {
            let output = std::process::Command::new(path).output().unwrap();
            assert!(output.status.success());
            assert_eq!(output.stdout, b"relocated");
        }
        std::fs::remove_file(&real).unwrap();
        let missing = std::process::Command::new(&alias).output().unwrap();
        assert!(!missing.status.success());
        assert!(missing.stdout.is_empty());
        std::fs::write(&real, b"relocated").unwrap();
        std::fs::remove_dir_all(old).unwrap();
        super::wrap_build_script_executable(&copied, &runtime).unwrap();
        let output = std::process::Command::new(alias).output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"relocated");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn build_script_wrap_and_resolve_handles_direct_and_shared_layout() {
        let base = std::env::temp_dir().join(format!(
            "stow-bs-wrap-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let build_dir = base.join("pkg-deadbeef");
        std::fs::create_dir_all(&build_dir).expect("create build dir");
        let launcher = base.join(format!("stow-runtime{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(&launcher, b"stow-runtime-bytes").expect("write launcher");
        let ancient =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        std::fs::File::options()
            .write(true)
            .open(&launcher)
            .expect("open launcher")
            .set_modified(ancient)
            .expect("backdate launcher mtime");

        let exe_name = format!(
            "build_script_build-deadbeef{}",
            std::env::consts::EXE_SUFFIX
        );
        let exe_path = build_dir.join(&exe_name);
        std::fs::write(&exe_path, b"real-bs-bytes").expect("write real bs");

        super::wrap_build_script_executable(&exe_path, &launcher).expect("wrap bs");
        let wrapped_mtime = std::fs::metadata(&exe_path)
            .expect("stat wrapped bs")
            .modified()
            .expect("wrapped bs mtime");
        assert!(
            wrapped_mtime > ancient,
            "wrapped build script must carry a fresh mtime, not inherit the launcher's older mtime"
        );
        let real_path = super::build_script_real_path(&exe_path);
        assert_eq!(
            std::fs::read(&real_path).expect("read real bs"),
            b"real-bs-bytes"
        );
        assert_eq!(
            super::resolve_build_script_real_exe(&exe_path),
            Some(real_path.clone())
        );
        // Cargo's shared layout alias `build-script-build` in the same dir.
        let alias = build_dir.join(format!(
            "build-script-build{}",
            std::env::consts::EXE_SUFFIX
        ));
        assert_eq!(
            super::resolve_build_script_real_exe(&alias),
            Some(real_path.clone())
        );

        // Idempotent re-wrap leaves real binary untouched.
        super::wrap_build_script_executable(&exe_path, &launcher).expect("re-wrap bs");
        assert_eq!(
            std::fs::read(&real_path).expect("read real bs after re-wrap"),
            b"real-bs-bytes"
        );

        // Unwrap cleans both files.
        super::unwrap_build_script_executable_if_wrapped(&exe_path).expect("unwrap bs");
        assert!(!exe_path.exists());
        assert!(!real_path.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn launcher_roles_prepend_only_the_subcommand() {
        assert_eq!(
            WrapperRole::Rustc.runtime_args(&args(&["/toolchain/bin/rustc", "-vV"])),
            args(&["rustc", "/toolchain/bin/rustc", "-vV"])
        );
        assert_eq!(
            WrapperRole::CcLauncher.runtime_args(&args(&["clang", "-c", "a.c"])),
            args(&["cc", "clang", "-c", "a.c"])
        );
    }

    #[test]
    fn compiler_roles_emit_the_resolve_marker_without_a_recorded_compiler() {
        // Safe here because nextest runs each test in its own process.
        unsafe {
            std::env::remove_var(REAL_CC_ENV);
            std::env::remove_var(REAL_CXX_ENV);
        }
        assert_eq!(
            WrapperRole::Cc.runtime_args(&args(&["-c", "a.c"])),
            args(&["cc", RESOLVE_CC, "-c", "a.c"])
        );
        assert_eq!(
            WrapperRole::Cxx.runtime_args(&args(&["-c", "a.cc"])),
            args(&["cc", RESOLVE_CXX, "-c", "a.cc"])
        );
    }

    #[test]
    fn capture_executable_sits_beside_the_wrapper() {
        let tools = Path::new("/home/ci/.local/share/stow/tools");
        let capture = capture_executable_beside(&tools.join("stow-rustc-wrapper"));
        assert_eq!(
            capture,
            tools.join(format!("stow-capture{}", std::env::consts::EXE_SUFFIX))
        );
    }

    #[test]
    fn runtime_executable_sits_beside_the_wrapper() {
        let tools = Path::new("/home/ci/.local/share/stow/tools");
        let runtime = runtime_executable_beside(&tools.join("stow-runtime"));
        assert_eq!(
            runtime,
            tools.join(format!("stow-runtime{}", std::env::consts::EXE_SUFFIX))
        );
    }

    #[cfg(unix)]
    #[test]
    fn stamp_mtime_now_does_not_open_executable_for_writing() {
        use std::os::unix::fs::PermissionsExt as _;

        let base = std::env::temp_dir().join(format!(
            "stow-stamp-ro-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&base).expect("create temp dir");
        let script = base.join("build_script_build");
        std::fs::write(&script, b"#!/bin/sh\nexit 0\n").expect("write script");
        let ancient =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        std::fs::File::options()
            .write(true)
            .open(&script)
            .expect("open script")
            .set_modified(ancient)
            .expect("backdate script");
        // Mode 0555 (no write bits): opening with `.write(true)` would fail
        // with EACCES, proving `stamp_mtime_now` opens read-only on Unix.
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o555))
            .expect("chmod 0555");

        super::stamp_mtime_now(&script).expect("stamp mtime read-only on 0555 executable");
        let updated = std::fs::metadata(&script)
            .expect("stat script")
            .modified()
            .expect("updated mtime");
        assert!(
            updated > ancient,
            "mtime must advance on read-only executable"
        );

        let _ = std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn exec_write_gate_prevents_etxtbsy_under_concurrent_spawns() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let base = std::env::temp_dir().join(format!(
            "stow-etxtbsy-gate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&base).expect("create temp dir");
        let launcher = base.join("fake-stow");
        std::fs::write(&launcher, b"#!/bin/sh\nexit 0\n").expect("write fake launcher");
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake launcher");

        let gate = super::ExecWriteGate::default();
        let stop = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::new();
        for _ in 0..4 {
            let stop = Arc::clone(&stop);
            let gate = gate.clone();
            workers.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let mut cmd = std::process::Command::new("/bin/sh");
                    cmd.arg("-c").arg("exit 0").env("STOW_GATE_PROBE", "1");
                    let out = gate.output_command(&mut cmd).expect("spawn /bin/sh");
                    assert!(out.status.success());
                }
            }));
        }

        for i in 0..150 {
            let exe = base.join(format!("build_script_build-{i}"));
            std::fs::write(&exe, b"placeholder").expect("write placeholder");
            super::wrap_build_script_executable_with_gate(&exe, &launcher, &gate)
                .expect("wrap build script with gate");
            let mut run = std::process::Command::new(&exe);
            let status = gate
                .status_command(&mut run)
                .unwrap_or_else(|error| panic!("exec wrapped build script {i} failed: {error}"));
            assert!(status.success(), "wrapped script {i} exited non-zero");
        }

        stop.store(true, Ordering::Relaxed);
        for worker in workers {
            worker.join().expect("join spawner thread");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn exec_write_gate_spawn_process_async_excludes_write_executable() {
        use std::future::Future;
        use std::pin::pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Context, Poll, Waker};

        struct YieldOnce(bool);
        impl Future for YieldOnce {
            type Output = ();
            fn poll(mut self: std::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                if self.0 {
                    Poll::Ready(())
                } else {
                    self.0 = true;
                    Poll::Pending
                }
            }
        }

        let gate = super::ExecWriteGate::default();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Hold the async spawn read guard across a pending poll point.
        let mut spawn_fut = pin!(gate.spawn_process_async(YieldOnce(false)));
        assert!(spawn_fut.as_mut().poll(&mut cx).is_pending());

        let writer_entered = Arc::new(AtomicBool::new(false));
        let writer_entered_bg = Arc::clone(&writer_entered);
        let gate_bg = gate.clone();
        let writer = std::thread::spawn(move || {
            gate_bg.write_executable(|| {
                writer_entered_bg.store(true, Ordering::Release);
            });
        });

        // Give the background writer thread time to contend on the write lock;
        // it must not enter while `spawn_process_async` is still in flight.
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(
            !writer_entered.load(Ordering::Acquire),
            "write_executable must wait until spawn_process_async finishes"
        );

        // Completing `spawn_process_async` releases the read guard and unblocks the writer.
        assert!(spawn_fut.as_mut().poll(&mut cx).is_ready());
        writer.join().expect("join writer thread");
        assert!(writer_entered.load(Ordering::Acquire));
    }

    #[test]
    fn build_script_real_path_handles_multibyte_utf8_names_without_panicking() {
        let _ = super::build_script_real_path(Path::new("/tmp/éabc"));
        assert_eq!(
            super::build_script_real_path_with_suffix(Path::new("/tmp/éabc"), ".exe"),
            Path::new("/tmp/éabc.stow-real.exe")
        );
        assert_eq!(
            super::build_script_real_path_with_suffix(Path::new("/tmp/éabc.EXE"), ".exe"),
            Path::new("/tmp/éabc.stow-real.exe")
        );
        assert_eq!(
            super::build_script_real_path_with_suffix(Path::new("/tmp/é"), ".exe"),
            Path::new("/tmp/é.stow-real.exe")
        );
    }
}
