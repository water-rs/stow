//! Compiler-driven `rustc --emit=dep-info` input discovery and `.d` dep-info
//! formatting (`stow#1880`).
//!
//! Replaces heuristic directory walking for local/path/git and
//! build-script-bearing units by asking the session's `rustc` to report the
//! exact source files, included assets, `OUT_DIR` generated files, and
//! `# env-dep:` environment reads for the invocation, folding build-script
//! `rerun-if-changed` and `rustc-env` directives alongside them. Pre-compile
//! `rustc --emit=dep-info` probes run in the wrapper process inside its
//! confined environment rather than in the daemon.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::{ErrorKind, Read as _};
use std::path::{Component, Path, PathBuf};
#[cfg(test)]
use std::process::Stdio;

use stow_types::rustc::{EnvDep, ParsedRustcArgs, parse_tracked_env_deps};

use crate::daemon::wrapper::{ExpansionOutput, InvocationEnv};
use crate::toolchain::ToolchainFileHashCache;

/// Filename storing a direct-mode input snapshot alongside a local cache entry
/// so subsequent lookups validate recorded inputs in-process without spawning
/// `rustc --emit=dep-info`.
pub const DEP_INFO_INPUTS_FILE_NAME: &str = "dep-info-inputs.json";

/// Maximum `.d` dep-info payload size accepted from a wrapper-side
/// `rustc --emit=dep-info` probe before failing closed.
pub const MAX_DEP_INFO_PROBE_BYTES: usize = 16 * 1024 * 1024;

const DEP_INFO_INPUTS_SNAPSHOT_VERSION: u32 = 3;

/// Serializable direct-mode input snapshot captured from a compiled `.d` file
/// (or pre-compile probe) and stored inside a local cache entry directory.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DepInfoInputSnapshot {
    version: u32,
    probe_key: String,
    files: Vec<SnapshotFileEntry>,
    absent_module_siblings: Vec<SnapshotPath>,
    env_deps: Vec<EnvDep>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct SnapshotFileEntry {
    raw_path: SnapshotPath,
    canonical_label: String,
    blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
enum SnapshotPath {
    OutDirRel(String),
    ManifestDirRel(String),
    CwdRelative(String),
    Absolute(String),
}

struct SnapshotRoots<'a> {
    resolved_out: Option<&'a Path>,
    canonical_out: Option<&'a Path>,
    resolved_manifest: Option<&'a Path>,
    canonical_manifest: Option<&'a Path>,
}

/// Outcome of validating candidate local cache entry snapshots against the
/// current invocation's filesystem and environment state.
#[derive(Debug)]
pub enum DirectSnapshotLookup {
    /// A stored snapshot matched every recorded input; `DiscoveredInputs` was
    /// reconstructed without spawning `rustc --emit=dep-info`.
    Matched(DiscoveredInputs),
    /// Every candidate entry carried a valid snapshot and none matched (or
    /// there were no candidates at all). When no remote bucket L2 is enabled,
    /// no local cache hit is possible.
    AllMismatched,
    /// At least one candidate lacked a readable snapshot or the probe key
    /// could not be computed; fall back to `rustc --emit=dep-info`.
    NeedProbe,
}

/// A direct snapshot is safe only without externs. With externs a
/// path build must observe macro expansion again on each lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputEvidence {
    Direct(DepInfoInputSnapshot),
    Expanded([u8; 32]),
    DepInfoOnly,
}

impl DiscoveredInputs {
    pub(crate) fn into_snapshot(self) -> Option<DepInfoInputSnapshot> {
        match self.evidence {
            InputEvidence::Direct(snapshot) => Some(snapshot),
            InputEvidence::Expanded(_) | InputEvidence::DepInfoOnly => None,
        }
    }
}

/// Result of one compiler-driven `rustc --emit=dep-info` input discovery pass
/// (plus build-script `rerun-if-changed` / `rustc-env` directives when
/// `OUT_DIR` is present).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredInputs {
    /// BLAKE3 hex digest over all normalized discovered source files,
    /// `OUT_DIR` inputs, and build-script `rerun-if-changed` / `rustc-env`
    /// inputs (used as `UnitSource::Path { source_digest }`).
    pub(crate) source_digest: String,
    /// BLAKE3 hex digest over compiler-reported `OUT_DIR` / out-of-package
    /// inputs and build-script `rerun-if-changed` / `rustc-env` inputs, folded
    /// into `local_fingerprint` for crates.io and git units with `OUT_DIR`
    /// without altering public GHCR `compile_key`.
    pub(crate) out_dir_digest: Option<String>,
    /// Exact lexical file paths discovered in this single pass (compiler `.d`
    /// paths plus `rerun-if-changed` files, directory files, and missing
    /// paths), deduplicated in deterministic order so cache hits write `.d`
    /// without a second walk or TOCTOU window.
    pub(crate) tracked_files: Vec<PathBuf>,
    /// Tracked `# env-dep:` entries reported by `rustc` (excluding ephemeral
    /// `OUT_DIR`), sorted and deduplicated.
    pub(crate) env_deps: Vec<EnvDep>,
    pub(crate) evidence: InputEvidence,
}

/// Parsed rules and `# env-dep:` entries from a rustc `.d` dep-info file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDepInfo {
    /// Deduplicated prerequisite file paths in order of first appearance.
    pub(crate) files: Vec<PathBuf>,
    /// Tracked `# env-dep:` entries (excluding `OUT_DIR`), sorted and deduped.
    pub(crate) env_deps: Vec<EnvDep>,
}

/// Escape one path for a rustc/Cargo `.d` dep-info rule line.
///
/// Cargo's `parse_rustc_dep_info` only unescapes `\ ` back to `' '` — escaping
/// `#` as `\#` leaves a literal backslash in the path and triggers infinite
/// Cargo rebuilds (`stow#1880`). Returns `None` (fail closed) when `path` is
/// not valid UTF-8 or contains characters that cannot be represented on one
/// make-rule line (`\n`, `\r`, `\0`).
#[must_use]
pub fn escape_dep_info_path(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    if raw.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\0')) {
        return None;
    }
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == ' ' {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    Some(escaped)
}

/// Parse a rustc `.d` dep-info document into deduplicated prerequisite paths
/// and tracked `# env-dep:` entries (excluding ephemeral `OUT_DIR`).
///
/// Handles CRLF line endings, multiple make rules, Windows drive letters
/// (`C:\...`, splitting strictly on `": "`), backslash-escaped spaces (`\ `),
/// literal `#` characters in filenames, and `# env-dep:` comments.
///
/// # Errors
/// Returns an error if a rule line ends with a dangling trailing backslash.
pub fn parse_rustc_dep_info_content(content: &str) -> Result<ParsedDepInfo, String> {
    let mut files = Vec::new();
    let mut seen = HashSet::new();

    for raw_line in content.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(colon_pos) = line.find(": ") else {
            continue;
        };
        let rhs = &line[colon_pos + 2..];
        let mut chars = rhs.chars().peekable();
        let mut current = String::new();
        while let Some(ch) = chars.next() {
            match ch {
                ' ' | '\t' => {
                    if !current.is_empty() {
                        let path = PathBuf::from(std::mem::take(&mut current));
                        if seen.insert(path.clone()) {
                            files.push(path);
                        }
                    }
                }
                '\\' => match chars.peek().copied() {
                    Some(' ') => {
                        let _ = chars.next();
                        current.push(' ');
                    }
                    None => {
                        return Err("malformed rustc dep-info line: trailing backslash".to_owned());
                    }
                    Some(_) => {
                        current.push('\\');
                    }
                },
                other => current.push(other),
            }
        }
        if !current.is_empty() {
            let path = PathBuf::from(current);
            if seen.insert(path.clone()) {
                files.push(path);
            }
        }
    }

    let env_deps = parse_tracked_env_deps(content);
    Ok(ParsedDepInfo { files, env_deps })
}

/// Construct the base argv for a `rustc --emit=dep-info` discovery probe from
/// `parsed`, excluding `--emit=dep-info=<path>` so the wrapper can attach its
/// own temporary output path.
///
/// Preserves crate identity, cfg/edition/target, externs, search paths,
/// cfg-affecting `-C` flags, `-Z` flags, `--cap-lints=allow`, and the trailing
/// input `.rs` file while stripping `--emit`, `--out-dir`, `--json`,
/// diagnostic formatting flags, `--remap-path-prefix`/`--remap-path-scope`,
/// and non-cfg codegen/link flags.
///
/// # Errors
/// Returns an error when `parsed.input_path` is absent.
#[allow(clippy::too_many_lines)]
pub fn build_dep_info_probe_base_args(parsed: &ParsedRustcArgs) -> Result<Vec<OsString>, String> {
    let input_path = parsed
        .input_path
        .as_ref()
        .ok_or_else(|| format!("unit `{}` has no input .rs path", parsed.crate_name))?;

    let mut args = Vec::with_capacity(32);
    args.push(OsString::from("--crate-name"));
    args.push(OsString::from(&parsed.crate_name));

    for crate_type in &parsed.crate_types {
        args.push(OsString::from("--crate-type"));
        args.push(OsString::from(crate_type));
    }
    if let Some(edition) = &parsed.edition {
        args.push(OsString::from("--edition"));
        args.push(OsString::from(edition));
    }
    if let Some(target) = &parsed.target {
        args.push(OsString::from("--target"));
        args.push(OsString::from(target));
    }
    for feature in &parsed.features {
        args.push(OsString::from("--cfg"));
        args.push(OsString::from(format!("feature=\"{feature}\"")));
    }
    for cfg in &parsed.cfg_args {
        args.push(OsString::from("--cfg"));
        args.push(OsString::from(cfg));
    }
    if parsed.extern_proc_macro {
        args.push(OsString::from("--extern"));
        args.push(OsString::from("proc_macro"));
    }
    for ext in &parsed.extern_crates {
        args.push(OsString::from("--extern"));
        let mut pair = OsString::from(&ext.crate_name);
        pair.push("=");
        pair.push(&ext.path);
        args.push(pair);
    }
    for native_dir in &parsed.native_search_paths {
        args.push(OsString::from("-L"));
        let mut spec = OsString::from("native=");
        spec.push(native_dir);
        args.push(spec);
    }
    for search in &parsed.library_search_paths {
        args.push(OsString::from("-L"));
        args.push(OsString::from(search));
    }

    if let Some(opt_level) = &parsed.opt_level {
        args.push(OsString::from("-C"));
        args.push(OsString::from(format!("opt-level={opt_level}")));
    }
    if let Some(panic) = &parsed.panic_strategy {
        args.push(OsString::from("-C"));
        args.push(OsString::from(format!("panic={panic}")));
    }
    if let Some(debug_assertions) = parsed.debug_assertions {
        args.push(OsString::from("-C"));
        args.push(OsString::from(if debug_assertions {
            "debug-assertions=yes"
        } else {
            "debug-assertions=no"
        }));
    }
    if let Some(overflow_checks) = parsed.overflow_checks {
        args.push(OsString::from("-C"));
        args.push(OsString::from(if overflow_checks {
            "overflow-checks=yes"
        } else {
            "overflow-checks=no"
        }));
    }

    for option in &parsed.extra_codegen {
        if let Some(rest) = option.strip_prefix("-C ") {
            let key = rest.split_once('=').map_or(rest, |(key, _)| key);
            if matches!(
                key,
                "incremental"
                    | "extra-filename"
                    | "metadata"
                    | "save-temps"
                    | "linker"
                    | "linker-flavor"
                    | "link-arg"
                    | "link-args"
                    | "link-self-contained"
                    | "split-debuginfo"
                    | "strip"
                    | "debuginfo"
                    | "codegen-units"
                    | "embed-bitcode"
            ) {
                continue;
            }
            args.push(OsString::from("-C"));
            args.push(OsString::from(rest));
        } else if let Some(rest) = option.strip_prefix("-Z ") {
            args.push(OsString::from("-Z"));
            args.push(OsString::from(rest));
        }
        // `--remap-path-prefix` and `--remap-path-scope` are intentionally
        // omitted so rustc writes real unremapped paths into `.d`.
    }

    // Lints must never make the dep-info probe fail while real rustc owns
    // warning/error reporting.
    args.push(OsString::from("--cap-lints=allow"));
    args.push(input_path.as_os_str().to_os_string());
    Ok(args)
}

/// Only request evidence the real command will produce. An empty metadata
/// placeholder (e.g. for a bin) cannot establish the crate's expansion.
pub fn expansion_output(parsed: &ParsedRustcArgs, host: &str) -> Option<ExpansionOutput> {
    if !parsed.is_restorable_artifact() || !parsed.emit.contains("dep-info") {
        return None;
    }
    let name = |path: PathBuf| {
        let base = path.file_name()?.to_str()?;
        (path.parent()? == parsed.out_dir.as_deref()?).then(|| base.to_owned())
    };
    // An external linker can still be writing an image after rustc has
    // announced metadata, even after killing rustc. Wait for the final
    // archive or dynamic library in that case, including mixed crates.
    let links_image =
        parsed.emits_link() && (parsed.produces_dynamic_library() || parsed.produces_cdylib());
    if !links_image
        && parsed.emit.contains("metadata")
        && (parsed.produces_rlib() || parsed.produces_dynamic_library())
    {
        return Some(ExpansionOutput::Metadata(name(
            parsed.output_rmeta_path()?,
        )?));
    }
    if !parsed.emits_link() {
        return None;
    }
    if let Some(path) = parsed.output_rlib_path() {
        return Some(ExpansionOutput::Archive(name(path)?));
    }
    Some(ExpansionOutput::Dynamic(name(
        parsed.output_dynamic_library_path(host).ok()??,
    )?))
}

impl ExpansionOutput {
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Metadata(name) | Self::Archive(name) | Self::Dynamic(name) => name,
        }
    }

    // Mach-O install names include the build directory. The .rustc section
    // bears the compiler's crate hash without that linker path.
    pub(crate) fn digest(&self, bytes: &[u8]) -> Option<[u8; 32]> {
        use object::{Object as _, ObjectSection as _};
        use sha2::Digest as _;
        let bytes = match self {
            Self::Metadata(_) | Self::Archive(_) => bytes,
            Self::Dynamic(_) => object::File::parse(bytes)
                .ok()?
                .section_by_name(".rustc")?
                .data()
                .ok()?,
        };
        (!bytes.is_empty()).then(|| sha2::Sha256::digest(bytes).into())
    }
}

/// Construct the argv for a `rustc --emit=dep-info=<dep_info_out>` discovery
/// probe from `parsed`.
///
/// # Errors
/// Returns an error when `parsed.input_path` is absent.
#[cfg(test)]
pub fn build_dep_info_probe_args(
    parsed: &ParsedRustcArgs,
    dep_info_out: &Path,
) -> Result<Vec<OsString>, String> {
    let mut base = build_dep_info_probe_base_args(parsed)?;
    let mut emit_arg = OsString::from("--emit=dep-info=");
    emit_arg.push(dep_info_out);
    let mut args = Vec::with_capacity(base.len() + 1);
    args.push(emit_arg);
    args.append(&mut base);
    Ok(args)
}

/// Execute `rustc --emit=dep-info=<temp_file>` strictly inside the wrapper
/// process so proc macros inherit the wrapper's own confined sandbox,
/// environment, and working directory.
///
/// # Errors
/// Returns an error if `temp_dir` cannot be created, the temporary `.d` file
/// cannot be created or read, `rustc` fails to spawn or exits non-zero, or the
/// emitted `.d` file exceeds [`MAX_DEP_INFO_PROBE_BYTES`] or is not valid
/// UTF-8.
pub fn run_dep_info_probe_in_wrapper(
    rustc: &Path,
    base_args: &[OsString],
    temp_dir: &Path,
) -> Result<(String, Option<[u8; 32]>), String> {
    let temp_path = temporary_dep_info(temp_dir)?;
    let mut emit_arg = OsString::from("--emit=dep-info=");
    emit_arg.push(temp_path.as_os_str());

    let mut args = Vec::with_capacity(base_args.len() + 1);
    args.push(emit_arg);
    args.extend_from_slice(base_args);
    expansion::run_source_probe(rustc, &args)?;
    read_probe(&temp_path).map(|content| (content, None))
}

fn read_probe(temp_path: &Path) -> Result<String, String> {
    let file = std::fs::File::open(temp_path).map_err(|error| {
        format!(
            "open rustc dep-info probe output {}: {error}",
            temp_path.display()
        )
    })?;
    let limit = u64::try_from(MAX_DEP_INFO_PROBE_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| {
            format!(
                "read rustc dep-info probe output {}: {error}",
                temp_path.display()
            )
        })?;
    if bytes.len() > MAX_DEP_INFO_PROBE_BYTES {
        return Err(format!(
            "rustc dep-info probe output {} exceeds {MAX_DEP_INFO_PROBE_BYTES} bytes",
            temp_path.display()
        ));
    }
    let content = String::from_utf8(bytes).map_err(|error| {
        format!(
            "rustc dep-info probe output {} is not valid UTF-8: {error}",
            temp_path.display()
        )
    })?;
    Ok(content)
}

fn temporary_dep_info(temp_dir: &Path) -> Result<tempfile::TempPath, String> {
    std::fs::create_dir_all(temp_dir).map_err(|error| {
        format!(
            "create dep-info probe temp directory {}: {error}",
            temp_dir.display()
        )
    })?;
    Ok(tempfile::Builder::new()
        .prefix(".stow-dep-info-")
        .suffix(".d")
        .tempfile_in(temp_dir)
        .map_err(|error| {
            format!(
                "create temporary dep-info file in {}: {error}",
                temp_dir.display()
            )
        })?
        .into_temp_path())
}
mod expansion;
pub use expansion::run_expanding_compiler;

/// Locate the build-script stdout file beside `out_dir` under either Cargo
/// layout: `<unit>/output` for `Layout::Shared` (`build/<pkg>-<hash>/out`) and
/// `<unit>/run/stdout` for `Layout::BuildUnit` (`build/<pkg>/<hash>/out`).
#[must_use]
pub fn resolve_build_script_stdout_path(out_dir: &Path) -> Option<PathBuf> {
    let parent = out_dir.parent()?;
    let (dirs, file_name) = stow_types::cargo_layout::UnitDir::new(out_dir)
        .and_then(|unit| unit.build_script_stdout())
        .ok()?;
    let mut path = parent.to_path_buf();
    for dir in dirs {
        path.push(dir);
    }
    path.push(file_name);
    Some(path)
}

/// Parse `cargo:rerun-if-changed=` / `cargo::rerun-if-changed=` paths from a
/// build script's stdout.
#[must_use]
pub fn parse_rerun_if_changed_paths(output: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for line in output.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = line
            .strip_prefix("cargo::rerun-if-changed=")
            .or_else(|| line.strip_prefix("cargo:rerun-if-changed="))
        {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                paths.push(trimmed.to_owned());
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

/// Parse `cargo:rustc-env=` / `cargo::rustc-env=` directives from a build
/// script's stdout (excluding ephemeral `OUT_DIR` and normalizing values rooted
/// under `out_dir` to `$OUT_DIR/...`).
#[must_use]
fn parse_build_script_rustc_envs(output: &str, out_dir: Option<&Path>) -> Vec<String> {
    let mut envs = Vec::new();
    for line in output.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = line
            .strip_prefix("cargo::rustc-env=")
            .or_else(|| line.strip_prefix("cargo:rustc-env="))
        {
            let name = rest.split_once('=').map_or(rest, |(name, _)| name);
            if !stow_types::rustc::is_ephemeral_out_dir_env(name) {
                let normalized = match rest.split_once('=') {
                    Some((key, value)) => format!(
                        "{key}={}",
                        stow_types::rustc::normalize_out_dir_env_value(value, out_dir)
                    ),
                    None => rest.to_owned(),
                };
                envs.push(normalized);
            }
        }
    }
    envs.sort();
    envs.dedup();
    envs
}

/// Convert `path` relative to `root` into a forward-slash UTF-8 string.
/// Returns `Err` if `path` contains any non-UTF-8 component.
pub fn relative_unix_path(root: &Path, path: &Path) -> Result<Option<String>, String> {
    let Ok(rel) = path.strip_prefix(root) else {
        return Ok(None);
    };
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                let text = part.to_str().ok_or_else(|| {
                    format!("discovered path {} is not valid UTF-8", path.display())
                })?;
                parts.push(text);
            }
            Component::ParentDir => parts.push(".."),
            Component::RootDir | Component::Prefix(_) => return Ok(None),
        }
    }
    Ok(Some(parts.join("/")))
}

fn diff_to_unix_rel(diff: &Path) -> Result<Option<String>, String> {
    let mut parts = Vec::new();
    for component in diff.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => parts.push(".."),
            Component::Normal(part) => {
                let text = part.to_str().ok_or_else(|| {
                    format!("discovered path {} is not valid UTF-8", diff.display())
                })?;
                parts.push(text);
            }
            Component::RootDir | Component::Prefix(_) => return Ok(None),
        }
    }
    Ok(Some(parts.join("/")))
}

fn path_to_unix_abs(path: &Path) -> Result<String, String> {
    let text = path
        .to_str()
        .ok_or_else(|| format!("discovered path {} is not valid UTF-8", path.display()))?;
    Ok(if cfg!(windows) {
        text.replace('\\', "/")
    } else {
        text.to_owned()
    })
}

/// Normalize a canonical (or lexical) path for cross-worktree cache key
/// stability:
/// 1. Inside `OUT_DIR` -> `out/<unix-rel>`
/// 2. Inside `manifest_dir` -> `pkg/<unix-rel>`
/// 3. Relative to `manifest_dir` via `pathdiff` -> `rel/<unix-rel>`
/// 4. Fallback -> `abs/<unix-path>`
pub fn normalize_path_label(
    path: &Path,
    canonical_out_dir: Option<&Path>,
    canonical_manifest_dir: Option<&Path>,
) -> Result<String, String> {
    if let Some(out_dir) = canonical_out_dir
        && let Some(rel) = relative_unix_path(out_dir, path)?
    {
        return Ok(format!("out/{rel}"));
    }
    if let Some(manifest_dir) = canonical_manifest_dir
        && let Some(rel) = relative_unix_path(manifest_dir, path)?
    {
        return Ok(format!("pkg/{rel}"));
    }
    if let Some(manifest_dir) = canonical_manifest_dir
        && let Some(diff) = pathdiff::diff_paths(path, manifest_dir)
        && let Some(rel) = diff_to_unix_rel(&diff)?
    {
        return Ok(format!("rel/{rel}"));
    }
    Ok(format!("abs/{}", path_to_unix_abs(path)?))
}

fn resolve_missing_path(declared: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut cursor = declared;
    let base = loop {
        if let Ok(canon) = std::fs::canonicalize(cursor) {
            break Some(canon);
        }
        let Some(name) = cursor.file_name() else {
            break None;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            break None;
        };
        cursor = parent;
    };
    base.map_or_else(
        || declared.to_path_buf(),
        |mut path| {
            for part in tail.into_iter().rev() {
                path.push(part);
            }
            path
        },
    )
}

/// Normalize a non-existent path by canonicalizing its deepest existing
/// ancestor (so symlinks like macOS `/var` -> `/private/var` align with
/// `canonical_manifest_dir` / `canonical_out_dir`) before normalizing.
fn normalize_missing_path_label(
    declared: &Path,
    canonical_out_dir: Option<&Path>,
    canonical_manifest_dir: Option<&Path>,
) -> Result<String, String> {
    let resolved = resolve_missing_path(declared);
    normalize_path_label(&resolved, canonical_out_dir, canonical_manifest_dir)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryHash {
    File([u8; 32]),
    Dir,
    Missing,
}

// file!() and caller locations use the lexical crate root, even when
// two roots have identical package-relative names and source bytes.
// Only stow's virtual remaps are absent from the regular argv identity.
fn visible_crate_root(parsed: &ParsedRustcArgs) -> Option<PathBuf> {
    let input = parsed.input_path.as_ref()?;
    let scoped = parsed
        .extra_codegen
        .iter()
        .any(|arg| arg.starts_with("--remap-path-scope="));
    if !scoped {
        for (from, to) in parsed.virtual_path_remaps.iter().rev() {
            if let Ok(rest) = input.strip_prefix(from) {
                return Some(Path::new(to).join(rest));
            }
        }
    }
    Some(input.clone())
}

// Bind the name the compiler opened to the file it reached. A set of
// canonical names alone cannot distinguish two aliases swapping targets.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct InputPath {
    logical: String,
    canonical: String,
}

impl SnapshotRoots<'_> {
    fn input_path(&self, declared: &Path, canonical: String) -> Result<InputPath, String> {
        let logical = normalize_path_label(declared, self.resolved_out, self.resolved_manifest)?;
        Ok(InputPath { logical, canonical })
    }
}

fn hash_entry_map(
    domain: &[u8],
    crate_root: Option<&Path>,
    entries: &BTreeMap<InputPath, EntryHash>,
    rustc_envs: &[String],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    if let Some(root) = crate_root {
        let bytes = root.as_os_str().as_encoded_bytes();
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    hasher.update(&(entries.len() as u64).to_le_bytes());
    for (path, entry) in entries {
        for label in [&path.logical, &path.canonical] {
            hasher.update(&(label.len() as u64).to_le_bytes());
            hasher.update(label.as_bytes());
        }
        match entry {
            EntryHash::File(digest) => {
                hasher.update(&[1]);
                hasher.update(digest);
            }
            EntryHash::Dir => {
                hasher.update(&[2]);
            }
            EntryHash::Missing => {
                hasher.update(&[3]);
            }
        }
    }
    hasher.update(&(rustc_envs.len() as u64).to_le_bytes());
    for directive in rustc_envs {
        hasher.update(&(directive.len() as u64).to_le_bytes());
        hasher.update(directive.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

fn collect_rerun_dir_files(
    declared_root: &Path,
    canonical_root: &Path,
    out: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<(), String> {
    let mut ancestors = BTreeSet::new();
    ancestors.insert(canonical_root.to_path_buf());
    collect_rerun_dir_files_recursive(declared_root, &mut ancestors, out)
}

fn collect_rerun_dir_files_recursive(
    declared_dir: &Path,
    ancestors: &mut BTreeSet<PathBuf>,
    out: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<(), String> {
    let entries = std::fs::read_dir(declared_dir).map_err(|error| {
        format!(
            "read rerun-if-changed dir {}: {error}",
            declared_dir.display()
        )
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            format!(
                "iterate rerun-if-changed dir {}: {error}",
                declared_dir.display()
            )
        })?;
        let child_path = entry.path();
        if child_path.to_str().is_none() {
            return Err(format!(
                "rerun-if-changed path {} is not valid UTF-8",
                child_path.display()
            ));
        }
        children.push(child_path);
    }
    children.sort();
    for child in children {
        let _sym_meta = std::fs::symlink_metadata(&child)
            .map_err(|error| format!("stat rerun-if-changed path {}: {error}", child.display()))?;
        let canonical = std::fs::canonicalize(&child).map_err(|error| {
            format!(
                "resolve rerun-if-changed path {} (broken symlink or unreadable): {error}",
                child.display()
            )
        })?;
        let meta = std::fs::metadata(&canonical).map_err(|error| {
            format!(
                "stat rerun-if-changed target {}: {error}",
                canonical.display()
            )
        })?;
        if meta.is_dir() {
            if !ancestors.insert(canonical.clone()) {
                return Err(format!(
                    "symlink cycle in rerun-if-changed directory {}",
                    child.display()
                ));
            }
            let res = collect_rerun_dir_files_recursive(&child, ancestors, out);
            ancestors.remove(&canonical);
            res?;
        } else if meta.is_file() {
            out.push((child, canonical));
        } else {
            return Err(format!(
                "unsupported non-regular file in rerun-if-changed dir: {}",
                child.display()
            ));
        }
    }
    Ok(())
}

/// Parse raw `.d` content captured by a wrapper-side `rustc --emit=dep-info`
/// probe and compute [`DiscoveredInputs`] on a blocking worker using the
/// daemon's stat-memoized BLAKE3 cache.
///
/// # Errors
/// Returns an error on malformed `.d` content, broken symlinks, unreadable
/// inputs, non-UTF-8 discovered paths, or blocking task failure.
pub async fn finalize_probed_unit_inputs(
    dep_info_content: String,
    parsed: &ParsedRustcArgs,
    rustc_vv: Option<&str>,
    file_hashes: &ToolchainFileHashCache,
    manifest_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> Result<DiscoveredInputs, String> {
    let parsed = parsed.clone();
    let rustc_vv = rustc_vv.map(str::to_owned);
    let file_hashes = file_hashes.clone();
    let manifest_dir = manifest_dir.map(Path::to_path_buf);
    let cwd = cwd.map(Path::to_path_buf);

    tokio::task::spawn_blocking(move || {
        let parsed_dep_info = parse_rustc_dep_info_content(&dep_info_content)?;
        finalize_discovered_inputs(
            parsed_dep_info,
            &parsed,
            rustc_vv.as_deref(),
            &file_hashes,
            manifest_dir.as_deref(),
            cwd.as_deref(),
        )
    })
    .await
    .map_err(|error| format!("dep-info finalization task failed: {error}"))?
}

fn resolve_dir_opt(raw: Option<&Path>, cwd: Option<&Path>) -> Option<PathBuf> {
    let path = raw?;
    let resolved = if path.is_relative() {
        cwd.map_or_else(|| path.to_path_buf(), |base| base.join(path))
    } else {
        path.to_path_buf()
    };
    Some(std::fs::canonicalize(&resolved).unwrap_or(resolved))
}

#[cfg(test)]
fn run_rustc_dep_info_probe(
    rustc: &Path,
    parsed: &ParsedRustcArgs,
    invocation_env: &InvocationEnv,
    cwd: Option<&Path>,
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> Result<ParsedDepInfo, String> {
    let temp = tempfile::Builder::new()
        .prefix("stow-dep-info-")
        .suffix(".d")
        .tempfile()
        .map_err(|error| format!("create temporary dep-info file: {error}"))?;
    let dep_info_path = temp.path().to_path_buf();
    let probe_args = build_dep_info_probe_args(parsed, &dep_info_path)?;

    let mut command = std::process::Command::new(rustc);
    command.args(&probe_args);
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    let Some(env_vars) = invocation_env.vars_slice() else {
        return Err("invocation omitted environment snapshot for dep-info probe".to_owned());
    };
    let has_full_process_env = env_vars
        .iter()
        .any(|(name, value)| stow_types::env_name::eq(name, "PATH") && value.is_some());
    if has_full_process_env {
        command.env_clear();
    }
    for (name, value) in env_vars {
        if let Some(value) = value {
            command.env(name, value);
        } else if !has_full_process_env {
            command.env_remove(name);
        }
    }
    if let Some(manifest_dir) = invocation_env.manifest_dir()? {
        command.env(stow_types::rustc::MANIFEST_DIR_ENV, manifest_dir);
    }
    if let Some(out_dir) = invocation_env.out_dir()? {
        command.env("OUT_DIR", out_dir);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let child = exec_write_gate
        .spawn_command(&mut command)
        .map_err(|error| {
            format!(
                "spawn rustc dep-info probe `{}` for `{}`: {error}",
                rustc.display(),
                parsed.crate_name
            )
        })?;
    let output = child.wait_with_output().map_err(|error| {
        format!(
            "wait on rustc dep-info probe `{}` for `{}`: {error}",
            rustc.display(),
            parsed.crate_name
        )
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let snippet: String = stderr.chars().take(240).collect();
        return Err(format!(
            "rustc dep-info probe failed for `{}` with status {}: {}",
            parsed.crate_name,
            output.status,
            snippet.trim()
        ));
    }

    let content = std::fs::read_to_string(&dep_info_path).map_err(|error| {
        format!(
            "read rustc dep-info probe output {}: {error}",
            dep_info_path.display()
        )
    })?;
    parse_rustc_dep_info_content(&content)
}

/// Parse an already-written rustc `.d` dep-info file (e.g. immediately after
/// the real `rustc` compile succeeded in `finish_rustc_compile`) and compute
/// the exact same [`DiscoveredInputs`] without spawning a second `rustc`
/// process (`stow#1880`).
pub async fn discover_unit_inputs_from_dep_info_file(
    dep_info_path: &Path,
    parsed: &ParsedRustcArgs,
    rustc_vv: Option<&str>,
    file_hashes: &ToolchainFileHashCache,
    manifest_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> Result<DiscoveredInputs, String> {
    let dep_info_path = dep_info_path.to_path_buf();
    let parsed = parsed.clone();
    let rustc_vv = rustc_vv.map(str::to_owned);
    let file_hashes = file_hashes.clone();
    let manifest_dir = manifest_dir.map(Path::to_path_buf);
    let cwd = cwd.map(Path::to_path_buf);

    tokio::task::spawn_blocking(move || {
        discover_unit_inputs_from_dep_info_file_blocking(
            &dep_info_path,
            &parsed,
            rustc_vv.as_deref(),
            &file_hashes,
            manifest_dir.as_deref(),
            cwd.as_deref(),
        )
    })
    .await
    .map_err(|error| format!("dep-info file discovery task failed: {error}"))?
}

pub fn discover_unit_inputs_from_dep_info_file_blocking(
    dep_info_path: &Path,
    parsed: &ParsedRustcArgs,
    rustc_vv: Option<&str>,
    file_hashes: &ToolchainFileHashCache,
    manifest_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> Result<DiscoveredInputs, String> {
    let content = std::fs::read_to_string(dep_info_path).map_err(|error| {
        format!(
            "read compiled dep-info {}: {error}",
            dep_info_path.display()
        )
    })?;
    let parsed_dep_info = parse_rustc_dep_info_content(&content)?;
    finalize_discovered_inputs(
        parsed_dep_info,
        parsed,
        rustc_vv,
        file_hashes,
        manifest_dir,
        cwd,
    )
}

#[cfg(test)]
pub fn discover_unit_inputs_blocking(
    rustc: &Path,
    parsed: &ParsedRustcArgs,
    invocation_env: &InvocationEnv,
    file_hashes: &ToolchainFileHashCache,
    manifest_dir: Option<&Path>,
    cwd: Option<&Path>,
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> Result<DiscoveredInputs, String> {
    let parsed_dep_info =
        run_rustc_dep_info_probe(rustc, parsed, invocation_env, cwd, exec_write_gate)?;
    finalize_discovered_inputs(
        parsed_dep_info,
        parsed,
        None,
        file_hashes,
        manifest_dir,
        cwd,
    )
}

/// Validate candidate local cache entry snapshots in `entry_dirs` against the
/// current invocation so warm hits (and fast misses when every candidate
/// mismatches) avoid spawning `rustc --emit=dep-info`.
pub async fn try_match_dep_info_snapshots(
    entry_dirs: Vec<PathBuf>,
    rustc_vv: &str,
    parsed: &ParsedRustcArgs,
    invocation_env: &InvocationEnv,
    file_hashes: &ToolchainFileHashCache,
    manifest_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> DirectSnapshotLookup {
    let rustc_vv = rustc_vv.to_owned();
    let parsed = parsed.clone();
    let invocation_env = invocation_env.clone();
    let file_hashes = file_hashes.clone();
    let manifest_dir = manifest_dir.map(Path::to_path_buf);
    let cwd = cwd.map(Path::to_path_buf);

    tokio::task::spawn_blocking(move || {
        try_match_dep_info_snapshots_blocking(
            &entry_dirs,
            &rustc_vv,
            &parsed,
            &invocation_env,
            &file_hashes,
            manifest_dir.as_deref(),
            cwd.as_deref(),
        )
    })
    .await
    .unwrap_or(DirectSnapshotLookup::NeedProbe)
}

fn hash_probe_str(hasher: &mut blake3::Hasher, value: &str) {
    let len = u64::try_from(value.len()).expect("string length fits in u64");
    hasher.update(&len.to_le_bytes());
    hasher.update(value.as_bytes());
}

fn hash_probe_opt_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(value) => {
            hasher.update(&[1]);
            hash_probe_str(hasher, value);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn compute_dep_info_probe_key(rustc_vv: &str, parsed: &ParsedRustcArgs) -> Result<String, String> {
    let input = visible_crate_root(parsed)
        .ok_or_else(|| format!("unit `{}` has no input .rs path", parsed.crate_name))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"stow-dep-info-probe-key-v2\0");
    hash_probe_str(&mut hasher, rustc_vv);
    hash_probe_str(&mut hasher, &parsed.crate_name);
    hash_probe_str(&mut hasher, input.to_str().ok_or("non-UTF8 crate root")?);

    hasher.update(&(parsed.crate_types.len() as u64).to_le_bytes());
    for crate_type in &parsed.crate_types {
        hash_probe_str(&mut hasher, crate_type);
    }
    hash_probe_opt_str(&mut hasher, parsed.edition.as_deref());
    hash_probe_opt_str(&mut hasher, parsed.target.as_deref());

    hasher.update(&(parsed.features.len() as u64).to_le_bytes());
    for feature in &parsed.features {
        hash_probe_str(&mut hasher, feature);
    }
    hasher.update(&(parsed.cfg_args.len() as u64).to_le_bytes());
    for cfg in &parsed.cfg_args {
        hash_probe_str(&mut hasher, cfg);
    }
    hasher.update(&[u8::from(parsed.extern_proc_macro)]);
    hash_probe_opt_str(&mut hasher, parsed.opt_level.as_deref());
    hash_probe_opt_str(&mut hasher, parsed.panic_strategy.as_deref());
    hasher.update(&[match parsed.debug_assertions {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    }]);
    hasher.update(&[match parsed.overflow_checks {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    }]);

    let mut relevant_codegen = Vec::new();
    for option in &parsed.extra_codegen {
        if let Some(rest) = option.strip_prefix("-C ") {
            let key = rest.split_once('=').map_or(rest, |(key, _)| key);
            if matches!(
                key,
                "incremental"
                    | "extra-filename"
                    | "metadata"
                    | "save-temps"
                    | "linker"
                    | "linker-flavor"
                    | "link-arg"
                    | "link-args"
                    | "link-self-contained"
                    | "split-debuginfo"
                    | "strip"
                    | "debuginfo"
                    | "codegen-units"
                    | "embed-bitcode"
            ) {
                continue;
            }
            relevant_codegen.push(option.as_str());
        } else if option.starts_with("-Z ") {
            relevant_codegen.push(option.as_str());
        }
    }
    hasher.update(&(relevant_codegen.len() as u64).to_le_bytes());
    for opt in relevant_codegen {
        hash_probe_str(&mut hasher, opt);
    }

    Ok(hasher.finalize().to_hex().to_string())
}

fn join_relative_unix_path(base: &Path, rel: &str) -> PathBuf {
    let mut path = base.to_path_buf();
    if !rel.is_empty() {
        for part in rel.split('/') {
            path.push(part);
        }
    }
    path
}

// Relocate only lexical prefixes. A canonical match can traverse a directory
// alias, losing the name the compiler opened and the path to revalidate.
fn encode_snapshot_path(
    raw_path: &Path,
    resolved: &Path,
    roots: &SnapshotRoots<'_>,
) -> Result<SnapshotPath, String> {
    if let Some(out_dir) = roots.resolved_out
        && let Some(rel) = relative_unix_path(out_dir, resolved)?
    {
        return Ok(SnapshotPath::OutDirRel(rel));
    }
    if let Some(manifest_dir) = roots.resolved_manifest
        && let Some(rel) = relative_unix_path(manifest_dir, resolved)?
    {
        return Ok(SnapshotPath::ManifestDirRel(rel));
    }
    let raw_str = raw_path
        .to_str()
        .ok_or_else(|| format!("dep-info path {} is not valid UTF-8", raw_path.display()))?;
    if raw_path.is_relative() {
        Ok(SnapshotPath::CwdRelative(raw_str.to_owned()))
    } else {
        Ok(SnapshotPath::Absolute(raw_str.to_owned()))
    }
}

fn module_sibling_counterpart(path: &Path) -> Option<PathBuf> {
    let file_name = path.file_name()?;
    if file_name == OsStr::new("mod.rs") {
        let dir = path.parent()?;
        let stem = dir.file_name()?;
        if stem.is_empty() {
            return None;
        }
        let grand_parent = dir.parent()?;
        let mut sibling_name = stem.to_os_string();
        sibling_name.push(".rs");
        return Some(grand_parent.join(sibling_name));
    }
    if path.extension() == Some(OsStr::new("rs")) {
        let stem = path.file_stem()?;
        if stem.is_empty() || stem == OsStr::new("mod") {
            return None;
        }
        let parent = path.parent()?;
        return Some(parent.join(stem).join("mod.rs"));
    }
    None
}

fn decode_snapshot_path(encoded: &SnapshotPath, roots: &SnapshotRoots<'_>) -> Option<PathBuf> {
    match encoded {
        SnapshotPath::OutDirRel(rel) => Some(join_relative_unix_path(roots.resolved_out?, rel)),
        SnapshotPath::ManifestDirRel(rel) => {
            Some(join_relative_unix_path(roots.resolved_manifest?, rel))
        }
        SnapshotPath::CwdRelative(raw) | SnapshotPath::Absolute(raw) => Some(PathBuf::from(raw)),
    }
}

fn validate_snapshot_files(
    snapshot: &DepInfoInputSnapshot,
    file_hashes: &ToolchainFileHashCache,
    roots: &SnapshotRoots<'_>,
    cwd: Option<&Path>,
) -> Option<Vec<PathBuf>> {
    let mut raw_files = Vec::with_capacity(snapshot.files.len());
    for entry in &snapshot.files {
        let raw_path = decode_snapshot_path(&entry.raw_path, roots)?;
        let resolved = if raw_path.is_relative() {
            cwd?.join(&raw_path)
        } else {
            raw_path.clone()
        };
        std::fs::symlink_metadata(&resolved).ok()?;
        let canonical = std::fs::canonicalize(&resolved).ok()?;
        let label =
            normalize_path_label(&canonical, roots.canonical_out, roots.canonical_manifest).ok()?;
        if label != entry.canonical_label {
            return None;
        }
        let digest = file_hashes.hash_file(&canonical).ok()?;
        if blake3::Hash::from(digest).to_hex().as_str() != entry.blake3_hex {
            return None;
        }
        raw_files.push(raw_path);
    }
    for sibling in &snapshot.absent_module_siblings {
        let raw_path = decode_snapshot_path(sibling, roots)?;
        let resolved = if raw_path.is_relative() {
            cwd?.join(&raw_path)
        } else {
            raw_path
        };
        match std::fs::symlink_metadata(&resolved) {
            Err(error)
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Ok(_) | Err(_) => return None,
        }
    }
    Some(raw_files)
}

pub fn try_match_dep_info_snapshots_blocking(
    entry_dirs: &[PathBuf],
    rustc_vv: &str,
    parsed: &ParsedRustcArgs,
    invocation_env: &InvocationEnv,
    file_hashes: &ToolchainFileHashCache,
    manifest_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> DirectSnapshotLookup {
    if entry_dirs.is_empty() {
        return DirectSnapshotLookup::AllMismatched;
    }
    // An ordinary rlib can re-export a procedural macro. Checking the
    // old files (even with identical externs) cannot discover a new file
    // selected during expansion. Ask rustc inside the wrapper sandbox.
    if !parsed.extern_crates.is_empty() {
        return DirectSnapshotLookup::NeedProbe;
    }
    let resolved_manifest_dir = manifest_dir.map(|dir| {
        if dir.is_relative() {
            cwd.map_or_else(|| dir.to_path_buf(), |base| base.join(dir))
        } else {
            dir.to_path_buf()
        }
    });
    let canonical_manifest_dir = resolve_dir_opt(manifest_dir, cwd);
    let resolved_out_dir = parsed.build_script_out_dir.as_deref().map(|dir| {
        if dir.is_relative() {
            cwd.map_or_else(|| dir.to_path_buf(), |base| base.join(dir))
        } else {
            dir.to_path_buf()
        }
    });
    let canonical_out_dir = resolved_out_dir
        .as_deref()
        .map(|dir| std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()));
    let roots = SnapshotRoots {
        resolved_out: resolved_out_dir.as_deref(),
        canonical_out: canonical_out_dir.as_deref(),
        resolved_manifest: resolved_manifest_dir.as_deref(),
        canonical_manifest: canonical_manifest_dir.as_deref(),
    };

    let Ok(probe_key) = compute_dep_info_probe_key(rustc_vv, parsed) else {
        return DirectSnapshotLookup::NeedProbe;
    };

    let mut saw_missing_or_corrupt_snapshot = false;
    for entry_dir in entry_dirs {
        let snapshot_path = entry_dir.join(DEP_INFO_INPUTS_FILE_NAME);
        let Ok(raw_json) = std::fs::read_to_string(&snapshot_path) else {
            saw_missing_or_corrupt_snapshot = true;
            continue;
        };
        let Ok(snapshot) = serde_json::from_str::<DepInfoInputSnapshot>(&raw_json) else {
            saw_missing_or_corrupt_snapshot = true;
            continue;
        };
        if snapshot.version != DEP_INFO_INPUTS_SNAPSHOT_VERSION {
            saw_missing_or_corrupt_snapshot = true;
            continue;
        }
        if snapshot.probe_key != probe_key {
            continue;
        }
        if !invocation_env.matches_env_deps(&snapshot.env_deps) {
            continue;
        }
        let Some(raw_files) = validate_snapshot_files(&snapshot, file_hashes, &roots, cwd) else {
            continue;
        };
        let reconstructed = ParsedDepInfo {
            files: raw_files,
            env_deps: snapshot.env_deps,
        };
        if let Ok(discovered) = finalize_discovered_inputs(
            reconstructed,
            parsed,
            Some(rustc_vv),
            file_hashes,
            manifest_dir,
            cwd,
        ) {
            return DirectSnapshotLookup::Matched(discovered);
        }
        // Snapshot matched on `.d` files, but `finalize_discovered_inputs`
        // failed (e.g. broken symlink in `rerun-if-changed`); fail closed
        // via probe rather than returning a stale fast-miss.
        return DirectSnapshotLookup::NeedProbe;
    }

    if saw_missing_or_corrupt_snapshot {
        DirectSnapshotLookup::NeedProbe
    } else {
        DirectSnapshotLookup::AllMismatched
    }
}

#[allow(clippy::too_many_lines)]
fn finalize_discovered_inputs(
    parsed_dep_info: ParsedDepInfo,
    parsed: &ParsedRustcArgs,
    rustc_vv: Option<&str>,
    file_hashes: &ToolchainFileHashCache,
    manifest_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> Result<DiscoveredInputs, String> {
    let resolved_manifest_dir = manifest_dir.map(|dir| {
        if dir.is_relative() {
            cwd.map_or_else(|| dir.to_path_buf(), |base| base.join(dir))
        } else {
            dir.to_path_buf()
        }
    });
    let canonical_manifest_dir = resolve_dir_opt(manifest_dir, cwd);
    let resolved_out_dir = parsed.build_script_out_dir.as_deref().map(|dir| {
        if dir.is_relative() {
            cwd.map_or_else(|| dir.to_path_buf(), |base| base.join(dir))
        } else {
            dir.to_path_buf()
        }
    });
    let canonical_out_dir = resolved_out_dir
        .as_deref()
        .map(|dir| std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()));
    let roots = SnapshotRoots {
        resolved_out: resolved_out_dir.as_deref(),
        canonical_out: canonical_out_dir.as_deref(),
        resolved_manifest: resolved_manifest_dir.as_deref(),
        canonical_manifest: canonical_manifest_dir.as_deref(),
    };

    let mut parsed_dep_info = parsed_dep_info;
    if let Some(out_dir) = resolved_out_dir.as_deref() {
        for dep in &mut parsed_dep_info.env_deps {
            if let Some(value) = dep.value.as_mut() {
                *value = stow_types::rustc::normalize_out_dir_env_value(value, Some(out_dir));
            }
        }
    }

    let mut all_entries: BTreeMap<InputPath, EntryHash> = BTreeMap::new();
    let mut out_or_ext_entries: BTreeMap<InputPath, EntryHash> = BTreeMap::new();
    let mut tracked_files: Vec<PathBuf> = Vec::with_capacity(parsed_dep_info.files.len() + 4);
    let mut tracked_seen: HashSet<PathBuf> =
        HashSet::with_capacity(parsed_dep_info.files.len() + 4);
    let mut snapshot_files: Vec<SnapshotFileEntry> =
        Vec::with_capacity(parsed_dep_info.files.len());
    let mut absent_module_siblings: Vec<SnapshotPath> = Vec::new();
    let mut absent_sibling_seen: HashSet<SnapshotPath> = HashSet::new();
    let mut snapshot_complete = rustc_vv.is_some() && parsed.extern_crates.is_empty();

    for raw_path in parsed_dep_info.files {
        if escape_dep_info_path(&raw_path).is_none() {
            return Err(format!(
                "discovered dep-info path {} is not representable in UTF-8 dep-info",
                raw_path.display()
            ));
        }
        let resolved = if raw_path.is_relative() {
            let base = cwd.ok_or_else(|| {
                format!(
                    "relative dep-info path {} requires invocation cwd",
                    raw_path.display()
                )
            })?;
            base.join(&raw_path)
        } else {
            raw_path.clone()
        };
        let canonical = std::fs::canonicalize(&resolved).map_err(|error| {
            format!(
                "resolve discovered source {} (broken symlink or missing): {error}",
                resolved.display()
            )
        })?;
        let digest = file_hashes
            .hash_file(&canonical)
            .map_err(|error| format!("hash discovered source {}: {error}", canonical.display()))?;
        let label = normalize_path_label(
            &canonical,
            canonical_out_dir.as_deref(),
            canonical_manifest_dir.as_deref(),
        )?;
        if snapshot_complete {
            match encode_snapshot_path(&raw_path, &resolved, &roots) {
                Ok(encoded_raw) => snapshot_files.push(SnapshotFileEntry {
                    raw_path: encoded_raw,
                    canonical_label: label.clone(),
                    blake3_hex: blake3::Hash::from(digest).to_hex().to_string(),
                }),
                Err(_) => snapshot_complete = false,
            }
        }
        if snapshot_complete
            && let Some(resolved_counterpart) = module_sibling_counterpart(&resolved)
        {
            match std::fs::symlink_metadata(&resolved_counterpart) {
                Err(error)
                    if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
                {
                    let raw_counterpart = module_sibling_counterpart(&raw_path)
                        .unwrap_or_else(|| resolved_counterpart.clone());
                    match encode_snapshot_path(&raw_counterpart, &resolved_counterpart, &roots) {
                        Ok(encoded_sibling) => {
                            if absent_sibling_seen.insert(encoded_sibling.clone()) {
                                absent_module_siblings.push(encoded_sibling);
                            }
                        }
                        Err(_) => snapshot_complete = false,
                    }
                }
                Ok(_) => {}
                Err(_) => snapshot_complete = false,
            }
        }
        let label = roots.input_path(&resolved, label)?;
        let is_out_or_external =
            !label.canonical.starts_with("pkg/") || !label.logical.starts_with("pkg/");
        all_entries.insert(label.clone(), EntryHash::File(digest));
        if is_out_or_external {
            out_or_ext_entries.insert(label, EntryHash::File(digest));
        }
        if tracked_seen.insert(raw_path.clone()) {
            tracked_files.push(raw_path);
        }
    }

    let mut build_script_rustc_envs = Vec::new();
    if let Some(out_dir) = resolved_out_dir.as_deref()
        && let Some(stdout_path) = resolve_build_script_stdout_path(out_dir)
    {
        match std::fs::read_to_string(&stdout_path) {
            Ok(stdout_text) => {
                build_script_rustc_envs =
                    parse_build_script_rustc_envs(&stdout_text, Some(out_dir));
                for raw in parse_rerun_if_changed_paths(&stdout_text) {
                    let candidate = Path::new(&raw);
                    let declared = if candidate.is_relative() {
                        let base = resolved_manifest_dir.as_deref().ok_or_else(|| {
                            format!(
                                "relative rerun-if-changed path `{raw}` requires CARGO_MANIFEST_DIR"
                            )
                        })?;
                        base.join(candidate)
                    } else {
                        candidate.to_path_buf()
                    };
                    if escape_dep_info_path(&declared).is_none() {
                        return Err(format!(
                            "rerun-if-changed path {} is not representable in UTF-8 dep-info",
                            declared.display()
                        ));
                    }
                    match std::fs::symlink_metadata(&declared) {
                        Err(error)
                            if matches!(
                                error.kind(),
                                ErrorKind::NotFound | ErrorKind::NotADirectory
                            ) =>
                        {
                            let label = normalize_missing_path_label(
                                &declared,
                                canonical_out_dir.as_deref(),
                                canonical_manifest_dir.as_deref(),
                            )?;
                            let key = roots.input_path(&declared, format!("rerun:{label}"))?;
                            all_entries.insert(key.clone(), EntryHash::Missing);
                            out_or_ext_entries.insert(key, EntryHash::Missing);
                            if tracked_seen.insert(declared.clone()) {
                                tracked_files.push(declared);
                            }
                        }
                        Err(error) => {
                            return Err(format!(
                                "stat rerun-if-changed path {}: {error}",
                                declared.display()
                            ));
                        }
                        Ok(_) => {
                            let canonical = std::fs::canonicalize(&declared).map_err(|error| {
                                format!(
                                    "resolve rerun-if-changed path {} (broken symlink): {error}",
                                    declared.display()
                                )
                            })?;
                            let meta = std::fs::metadata(&canonical).map_err(|error| {
                                format!(
                                    "stat rerun-if-changed target {}: {error}",
                                    canonical.display()
                                )
                            })?;
                            let label = normalize_path_label(
                                &canonical,
                                canonical_out_dir.as_deref(),
                                canonical_manifest_dir.as_deref(),
                            )?;
                            let key = roots.input_path(&declared, format!("rerun:{label}"))?;
                            if meta.is_file() {
                                let digest =
                                    file_hashes.hash_file(&canonical).map_err(|error| {
                                        format!(
                                            "hash rerun-if-changed file {}: {error}",
                                            canonical.display()
                                        )
                                    })?;
                                all_entries.insert(key.clone(), EntryHash::File(digest));
                                out_or_ext_entries.insert(key, EntryHash::File(digest));
                                // Record the declared lexical path so Cargo watches symlinks.
                                if tracked_seen.insert(declared.clone()) {
                                    tracked_files.push(declared);
                                }
                            } else if meta.is_dir() {
                                all_entries.insert(key.clone(), EntryHash::Dir);
                                out_or_ext_entries.insert(key, EntryHash::Dir);
                                let mut dir_files = Vec::new();
                                collect_rerun_dir_files(&declared, &canonical, &mut dir_files)?;
                                for (child_declared, child_canonical) in dir_files {
                                    let child_digest = file_hashes
                                        .hash_file(&child_canonical)
                                        .map_err(|error| {
                                            format!(
                                                "hash rerun-if-changed dir file {}: {error}",
                                                child_canonical.display()
                                            )
                                        })?;
                                    let child_label = normalize_path_label(
                                        &child_canonical,
                                        canonical_out_dir.as_deref(),
                                        canonical_manifest_dir.as_deref(),
                                    )?;
                                    let child_key = roots.input_path(
                                        &child_declared,
                                        format!("rerun:{child_label}"),
                                    )?;
                                    all_entries
                                        .insert(child_key.clone(), EntryHash::File(child_digest));
                                    out_or_ext_entries
                                        .insert(child_key, EntryHash::File(child_digest));
                                    if tracked_seen.insert(child_declared.clone()) {
                                        tracked_files.push(child_declared);
                                    }
                                }
                            } else {
                                return Err(format!(
                                    "unsupported rerun-if-changed entry: {}",
                                    declared.display()
                                ));
                            }
                        }
                    }
                }
            }
            Err(error)
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(error) => {
                return Err(format!(
                    "read build-script stdout {}: {error}",
                    stdout_path.display()
                ));
            }
        }
    }

    let source_digest = hash_entry_map(
        b"stow-dep-info-source-v3\0",
        visible_crate_root(parsed).as_deref(),
        &all_entries,
        &build_script_rustc_envs,
    );
    let out_dir_digest = if resolved_out_dir.is_some()
        || !out_or_ext_entries.is_empty()
        || !build_script_rustc_envs.is_empty()
    {
        Some(hash_entry_map(
            b"stow-dep-info-out-ext-v2\0",
            None,
            &out_or_ext_entries,
            &build_script_rustc_envs,
        ))
    } else {
        None
    };

    let snapshot = if snapshot_complete {
        rustc_vv.and_then(|vv| {
            let probe_key = compute_dep_info_probe_key(vv, parsed).ok()?;
            Some(DepInfoInputSnapshot {
                version: DEP_INFO_INPUTS_SNAPSHOT_VERSION,
                probe_key,
                files: snapshot_files,
                absent_module_siblings,
                env_deps: parsed_dep_info.env_deps.clone(),
            })
        })
    } else {
        None
    };

    Ok(DiscoveredInputs {
        evidence: snapshot.map_or(InputEvidence::DepInfoOnly, InputEvidence::Direct),
        source_digest,
        out_dir_digest,
        tracked_files,
        env_deps: parsed_dep_info.env_deps,
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use stow_types::rustc::{EnvDep, ParsedRustcArgs};

    use super::{
        DEP_INFO_INPUTS_FILE_NAME, DirectSnapshotLookup, build_dep_info_probe_args,
        build_dep_info_probe_base_args, discover_unit_inputs_blocking,
        discover_unit_inputs_from_dep_info_file_blocking, escape_dep_info_path,
        finalize_probed_unit_inputs, parse_rustc_dep_info_content, run_dep_info_probe_in_wrapper,
        try_match_dep_info_snapshots_blocking,
    };
    use crate::daemon::session::os_bytes;
    use crate::daemon::wrapper::InvocationEnv;
    use crate::toolchain::ToolchainFileHashCache;

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn virtual_crate_roots_share_only_the_same_visible_path() {
        let key = |root: &str, source: &str| {
            let parsed = ParsedRustcArgs::parse(&args(&[
                "--crate-name",
                "demo",
                "--crate-type",
                "lib",
                &format!("--remap-path-prefix={root}=stow-ci://workspace"),
                source,
            ]))
            .unwrap();
            super::compute_dep_info_probe_key("rustc", &parsed).unwrap()
        };
        let a = key("/work/a", "/work/a/old/src/lib.rs");
        assert_eq!(a, key("/work/b", "/work/b/old/src/lib.rs"));
        assert_ne!(a, key("/work/a", "/work/a/new/src/lib.rs"));
    }

    #[test]
    fn escape_dep_info_path_escapes_only_spaces_never_hash() {
        assert_eq!(
            escape_dep_info_path(Path::new("/tmp/dir with # and space/a # b.txt")).as_deref(),
            Some(r"/tmp/dir\ with\ #\ and\ space/a\ #\ b.txt")
        );
        assert_eq!(
            escape_dep_info_path(Path::new("/tmp/a  b.txt")).as_deref(),
            Some(r"/tmp/a\ \ b.txt")
        );
        assert_eq!(
            escape_dep_info_path(Path::new("/tmp/foo#bar/lib.rs")).as_deref(),
            Some("/tmp/foo#bar/lib.rs")
        );
        assert_eq!(escape_dep_info_path(Path::new("/tmp/bad\nline.rs")), None);
        assert_eq!(escape_dep_info_path(Path::new("/tmp/bad\rline.rs")), None);
    }

    #[test]
    fn parse_rustc_dep_info_handles_spaces_hashes_windows_drives_and_multiple_rules() {
        let content = concat!(
            "C:\\work\\out.d: C:\\work\\src\\lib.rs C:\\work\\dir\\ with\\ #\\ space\\a\\ #\\ b.txt C:\\work\\a\\ \\ b.txt\r\n",
            "C:\\work\\libfoo.rlib: C:\\work\\src\\lib.rs C:\\work\\extra.rs\r\n",
            "\r\n",
            "C:\\work\\src\\lib.rs:\r\n",
            "# env-dep:OUT_DIR=C:\\target\\out\r\n",
            "# env-dep:PORT=8080\r\n",
            "# env-dep:UNSET_VAR\r\n",
        );
        let parsed = parse_rustc_dep_info_content(content).expect("parse dep-info");
        assert_eq!(
            parsed.files,
            vec![
                PathBuf::from(r"C:\work\src\lib.rs"),
                PathBuf::from(r"C:\work\dir with # space\a # b.txt"),
                PathBuf::from(r"C:\work\a  b.txt"),
                PathBuf::from(r"C:\work\extra.rs"),
            ]
        );
        assert_eq!(
            parsed.env_deps,
            vec![
                EnvDep {
                    name: "PORT".to_owned(),
                    value: Some("8080".to_owned()),
                },
                EnvDep {
                    name: "UNSET_VAR".to_owned(),
                    value: None,
                },
            ]
        );

        assert!(
            parse_rustc_dep_info_content("out.d: trailing\\").is_err(),
            "trailing backslash must fail closed"
        );
    }

    #[test]
    fn build_dep_info_probe_args_strips_ephemeral_and_keeps_cfg_flags() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--crate-type",
            "proc-macro",
            "--edition=2021",
            "--emit=dep-info,metadata,link",
            "--out-dir",
            "/tmp/out",
            "--json=artifacts",
            "--error-format=json",
            "--color=always",
            "--diagnostic-width=120",
            "--cfg",
            "feature=\"std\"",
            "--cfg",
            "my_cfg",
            "--extern",
            "proc_macro",
            "-C",
            "metadata=abc",
            "-C",
            "extra-filename=-abc",
            "-C",
            "linker=mold",
            "-C",
            "target-feature=+crt-static",
            "--remap-path-prefix=/work=stow-ci://workspace",
            "src/lib.rs",
        ]))
        .expect("parse");

        let probe = build_dep_info_probe_args(&parsed, Path::new("/tmp/probe.d")).expect("probe");
        let joined: Vec<String> = probe
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(joined.contains(&"--emit=dep-info=/tmp/probe.d".to_owned()));
        assert!(joined.contains(&"--cap-lints=allow".to_owned()));
        assert!(joined.contains(&"proc_macro".to_owned()));
        assert!(joined.contains(&"target-feature=+crt-static".to_owned()));
        assert!(!joined.iter().any(|a| a == "--out-dir"));
        assert!(!joined.iter().any(|a| a.starts_with("--json")));
        assert!(!joined.iter().any(|a| a.starts_with("--remap-path-prefix")));
        assert!(!joined.iter().any(|a| a.starts_with("metadata=")));
        assert!(!joined.iter().any(|a| a.starts_with("extra-filename=")));
        assert!(!joined.iter().any(|a| a.starts_with("linker=")));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn discover_unit_inputs_tracks_out_of_package_src_target_nested_crate_and_rerun_missing() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonicalize");
        let pkg = root.join("pkg");
        let src = pkg.join("src");
        let src_target = src.join("target");
        let nested_fixture = pkg.join("fixtures/nested/src");
        let build_unit = root.join("target/debug/build/pkg/0123456789abcdef");
        let out_dir = build_unit.join("out");
        let run_dir = build_unit.join("run");
        std::fs::create_dir_all(&src_target).expect("src/target");
        std::fs::create_dir_all(&nested_fixture).expect("nested");
        std::fs::create_dir_all(&out_dir).expect("out");
        std::fs::create_dir_all(&run_dir).expect("run");

        let shared_txt = root.join("shared.txt");
        let shared_rs = root.join("shared.rs");
        std::fs::write(&shared_txt, "shared-v1").expect("shared.txt");
        std::fs::write(&shared_rs, "pub const EXT: u32 = 1;\n").expect("shared.rs");
        std::fs::write(src_target.join("mod.rs"), "pub const T: u32 = 1;\n")
            .expect("src/target/mod.rs");
        std::fs::write(
            pkg.join("fixtures/nested/Cargo.toml"),
            "[package]\nname = \"nested\"\nversion = \"0.1.0\"\n",
        )
        .expect("nested Cargo.toml");
        std::fs::write(nested_fixture.join("lib.rs"), "pub fn f() {}\n").expect("nested lib.rs");
        std::fs::write(out_dir.join("gen.rs"), "pub const GEN: u32 = 10;\n").expect("gen.rs");
        let missing_file = root.join("not-yet-created.txt");
        std::fs::write(
            run_dir.join("stdout"),
            format!(
                "cargo:rerun-if-changed={}\ncargo:rustc-env=PORT=33333\n",
                missing_file.display()
            ),
        )
        .expect("run/stdout");
        std::fs::write(
            src.join("lib.rs"),
            concat!(
                "mod target;\n",
                "#[path = \"../../shared.rs\"]\n",
                "mod ext;\n",
                "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n",
                "pub const SHARED: &str = include_str!(\"../../shared.txt\");\n",
                "pub const NESTED: &str = include_str!(\"../fixtures/nested/src/lib.rs\");\n",
                "pub fn port() -> &'static str { env!(\"PORT\") }\n",
            ),
        )
        .expect("lib.rs");

        let rustc = which::which("rustc").expect("rustc on PATH");
        let mut parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "pkg",
            "--crate-type",
            "lib",
            "--edition=2021",
            "--emit=dep-info,metadata,link",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            root.join("deps").to_str().expect("utf8"),
            src.join("lib.rs").to_str().expect("utf8"),
        ]))
        .expect("parse");
        parsed.build_script_out_dir = Some(out_dir.clone());

        let env = InvocationEnv {
            manifest_dir: Some(os_bytes::encode(pkg.as_os_str())),
            out_dir: Some(os_bytes::encode(out_dir.as_os_str())),
            ..InvocationEnv::in_dir(&root)
        }
        .with_var("PORT", "33333");

        let hashes = ToolchainFileHashCache::default();
        let gate = crate::wrapper_shim::ExecWriteGate::default();
        let d1 = discover_unit_inputs_blocking(
            &rustc,
            &parsed,
            &env,
            &hashes,
            Some(&pkg),
            Some(&root),
            &gate,
        )
        .expect("discover v1");
        assert!(
            d1.tracked_files.contains(&missing_file),
            "missing rerun-if-changed path must be tracked in .d: {:?}",
            d1.tracked_files
        );
        assert!(
            d1.env_deps
                .iter()
                .any(|d| d.name == "PORT" && d.value.as_deref() == Some("33333")),
            "env-dep PORT must be captured: {:?}",
            d1.env_deps
        );

        // Creating the previously missing rerun-if-changed file changes the digest.
        std::fs::write(&missing_file, "now-exists").expect("create missing file");
        let d2 = discover_unit_inputs_blocking(
            &rustc,
            &parsed,
            &env,
            &hashes,
            Some(&pkg),
            Some(&root),
            &gate,
        )
        .expect("discover v2");
        assert_ne!(d1.source_digest, d2.source_digest);

        // Editing src/target/mod.rs changes the digest.
        std::fs::write(src_target.join("mod.rs"), "pub const T: u32 = 2;\n").expect("edit target");
        let d3 = discover_unit_inputs_blocking(
            &rustc,
            &parsed,
            &env,
            &hashes,
            Some(&pkg),
            Some(&root),
            &gate,
        )
        .expect("discover v3");
        assert_ne!(d2.source_digest, d3.source_digest);

        // Editing nested fixture crate changes the digest.
        std::fs::write(nested_fixture.join("lib.rs"), "pub fn f() -> u32 { 2 }\n")
            .expect("edit nested");
        let d4 = discover_unit_inputs_blocking(
            &rustc,
            &parsed,
            &env,
            &hashes,
            Some(&pkg),
            Some(&root),
            &gate,
        )
        .expect("discover v4");
        assert_ne!(d3.source_digest, d4.source_digest);

        // Editing OUT_DIR/gen.rs changes BOTH source_digest and out_dir_digest.
        std::fs::write(out_dir.join("gen.rs"), "pub const GEN: u32 = 99;\n").expect("edit gen.rs");
        let d5 = discover_unit_inputs_blocking(
            &rustc,
            &parsed,
            &env,
            &hashes,
            Some(&pkg),
            Some(&root),
            &gate,
        )
        .expect("discover v5");
        assert_ne!(d4.source_digest, d5.source_digest);
        assert_ne!(d4.out_dir_digest, d5.out_dir_digest);
    }

    #[cfg(unix)]
    #[test]
    fn logical_paths_bind_aliases_to_contents_in_sources_and_rerun_directories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let inputs = root.join("inputs");
        std::fs::create_dir(&inputs).unwrap();
        std::fs::write(root.join("first"), "Alpha").unwrap();
        std::fs::write(root.join("second"), "Beta").unwrap();
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "pkg",
            "--crate-type",
            "lib",
            "lib.rs",
        ]))
        .unwrap();
        let out = root.join("target/debug/build/pkg-0123456789abcdef/out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(
            super::resolve_build_script_stdout_path(&out).unwrap(),
            "cargo::rerun-if-changed=inputs",
        )
        .unwrap();
        let hashes = ToolchainFileHashCache::default();
        let discover = |parsed: &ParsedRustcArgs, files| {
            super::finalize_discovered_inputs(
                super::ParsedDepInfo {
                    files,
                    env_deps: Vec::new(),
                },
                parsed,
                None,
                &hashes,
                Some(&root),
                Some(&root),
            )
            .unwrap()
        };
        let a = inputs.join("a");
        let b = inputs.join("b");
        let bind = |first: &str, second: &str| {
            for (name, target) in [(&a, first), (&b, second)] {
                if name.is_symlink() {
                    std::fs::remove_file(name).unwrap();
                }
                std::os::unix::fs::symlink(root.join(target), name).unwrap();
            }
        };
        bind("first", "second");
        let before = discover(&parsed, vec![a.clone(), b.clone()]);
        let mut rerun = parsed.clone();
        rerun.build_script_out_dir = Some(out);
        let directory = discover(&rerun, Vec::new());
        assert!(directory.tracked_files.contains(&a));
        assert!(directory.tracked_files.contains(&b));
        bind("second", "first");
        assert_ne!(
            before.source_digest,
            discover(&parsed, vec![a.clone(), b.clone()]).source_digest
        );
        assert_ne!(
            directory.out_dir_digest,
            discover(&rerun, Vec::new()).out_dir_digest
        );
        bind("first", "first");
        assert_ne!(
            discover(&parsed, vec![a.clone()]).source_digest,
            discover(&parsed, vec![a, b]).source_digest
        );
    }

    #[cfg(unix)]
    #[test]
    fn discover_unit_inputs_tracks_lexical_symlink_and_fails_closed_on_broken_symlink() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonicalize");
        let pkg = root.join("pkg");
        let src = pkg.join("src");
        let build_out = root.join("target/debug/build/pkg-0123456789abcdef/out");
        let external = root.join("external");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::create_dir_all(&build_out).expect("build_out");
        std::fs::create_dir_all(&external).expect("external");
        std::fs::write(src.join("lib.rs"), "pub fn x() {}\n").expect("lib.rs");

        let target_v1 = external.join("target_v1.txt");
        let target_v2 = external.join("target_v2.txt");
        std::fs::write(&target_v1, "v1").expect("v1");
        std::fs::write(&target_v2, "v2").expect("v2");
        let link = external.join("link.txt");
        std::os::unix::fs::symlink(&target_v1, &link).expect("symlink");

        let output_file = build_out.parent().expect("parent").join("output");
        std::fs::write(
            &output_file,
            format!("cargo::rerun-if-changed={}\n", link.display()),
        )
        .expect("output");

        let rustc = which::which("rustc").expect("rustc");
        let mut parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "pkg",
            "--crate-type",
            "lib",
            "--edition=2021",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            root.join("deps").to_str().expect("utf8"),
            src.join("lib.rs").to_str().expect("utf8"),
        ]))
        .expect("parse");
        parsed.build_script_out_dir = Some(build_out.clone());

        let env = InvocationEnv {
            manifest_dir: Some(os_bytes::encode(pkg.as_os_str())),
            out_dir: Some(os_bytes::encode(build_out.as_os_str())),
            ..InvocationEnv::in_dir(&root)
        };
        let hashes = ToolchainFileHashCache::default();
        let gate = crate::wrapper_shim::ExecWriteGate::default();
        let d1 = discover_unit_inputs_blocking(
            &rustc,
            &parsed,
            &env,
            &hashes,
            Some(&pkg),
            Some(&root),
            &gate,
        )
        .expect("discover v1");
        assert!(d1.tracked_files.contains(&link));
        assert!(!d1.tracked_files.contains(&target_v1));

        std::fs::remove_file(&link).expect("rm link");
        std::os::unix::fs::symlink(&target_v2, &link).expect("retarget");
        let d2 = discover_unit_inputs_blocking(
            &rustc,
            &parsed,
            &env,
            &hashes,
            Some(&pkg),
            Some(&root),
            &gate,
        )
        .expect("discover v2");
        assert_ne!(d1.source_digest, d2.source_digest);

        // Broken symlink in rerun-if-changed must fail closed!
        std::fs::remove_file(&link).expect("rm link");
        std::os::unix::fs::symlink(external.join("does-not-exist"), &link).expect("broken link");
        let err = discover_unit_inputs_blocking(
            &rustc,
            &parsed,
            &env,
            &hashes,
            Some(&pkg),
            Some(&root),
            &gate,
        );
        assert!(err.is_err(), "broken symlink must fail closed: {err:?}");
    }

    #[cfg(unix)]
    #[test]
    fn direct_snapshot_rechecks_an_alias_into_the_manifest_directory() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let pkg = root.join("pkg");
        let other = root.join("other");
        let alias = root.join("alias");
        for path in [&pkg, &other] {
            std::fs::create_dir(path).unwrap();
            std::fs::write(path.join("input.rs"), "42").unwrap();
        }
        std::os::unix::fs::symlink(&pkg, &alias).unwrap();
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "pkg",
            "--crate-type",
            "lib",
            "lib.rs",
        ]))
        .unwrap();
        let hashes = ToolchainFileHashCache::default();
        let original = super::finalize_discovered_inputs(
            super::ParsedDepInfo {
                files: vec![alias.join("input.rs")],
                env_deps: Vec::new(),
            },
            &parsed,
            Some("rustc"),
            &hashes,
            Some(&pkg),
            Some(&root),
        )
        .unwrap();
        let super::InputEvidence::Direct(snapshot) = &original.evidence else {
            panic!("expected a direct snapshot");
        };
        std::fs::write(
            root.join(DEP_INFO_INPUTS_FILE_NAME),
            serde_json::to_vec(snapshot).unwrap(),
        )
        .unwrap();
        let replay = || {
            try_match_dep_info_snapshots_blocking(
                std::slice::from_ref(&root),
                "rustc",
                &parsed,
                &InvocationEnv::in_dir(&root),
                &hashes,
                Some(&pkg),
                Some(&root),
            )
        };
        let DirectSnapshotLookup::Matched(matched) = replay() else {
            panic!("unchanged alias must match");
        };
        assert_eq!(matched.source_digest, original.source_digest);
        assert_eq!(matched.tracked_files, original.tracked_files);
        std::fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&other, &alias).unwrap();
        assert!(matches!(replay(), DirectSnapshotLookup::AllMismatched));
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn direct_dep_info_snapshot_matches_relocated_out_dir_and_invalidates_on_edits() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonicalize");
        let pkg = root.join("pkg");
        let src = pkg.join("src");
        let out_a = root
            .join("target-a")
            .join("debug")
            .join("build")
            .join("pkg-0123456789abcdef")
            .join("out");
        let out_b = root
            .join("target-b")
            .join("debug")
            .join("build")
            .join("pkg-0123456789abcdef")
            .join("out");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::create_dir_all(&out_a).expect("out_a");
        std::fs::create_dir_all(&out_b).expect("out_b");

        std::fs::write(
            src.join("lib.rs"),
            "pub const GEN: u32 = include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n",
        )
        .expect("lib.rs");
        std::fs::write(out_a.join("gen.rs"), "42\n").expect("gen_a");
        std::fs::write(out_b.join("gen.rs"), "42\n").expect("gen_b");

        let dep_info_file = root.join("pkg.d");
        let env_dep_line = stow_types::rustc::format_dep_info_env_dep(&stow_types::rustc::EnvDep {
            name: "MIME_PATH".to_owned(),
            value: Some(out_a.join("gen.rs").to_str().expect("utf8").to_owned()),
        });
        std::fs::write(
            &dep_info_file,
            format!(
                "libpkg.rlib: {} {}\n{env_dep_line}\n",
                escape_dep_info_path(&src.join("lib.rs")).expect("escape lib.rs"),
                escape_dep_info_path(&out_a.join("gen.rs")).expect("escape gen.rs"),
            ),
        )
        .expect("write dep-info");

        let deps_a = root.join("target-a").join("debug").join("deps");
        let mut parsed_a = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "pkg",
            "--crate-type",
            "lib",
            "--edition=2021",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            deps_a.to_str().expect("utf8"),
            src.join("lib.rs").to_str().expect("utf8"),
        ]))
        .expect("parse a");
        parsed_a.build_script_out_dir = Some(out_a);

        let rustc_vv = "rustc 1.100.1 (test)\nhost: x86_64-unknown-linux-gnu\n";
        let hashes = ToolchainFileHashCache::default();
        let discovered = discover_unit_inputs_from_dep_info_file_blocking(
            &dep_info_file,
            &parsed_a,
            Some(rustc_vv),
            &hashes,
            Some(&pkg),
            Some(&root),
        )
        .expect("discover from .d");
        let super::InputEvidence::Direct(snapshot) = &discovered.evidence else {
            panic!("snapshot recorded")
        };

        let entry_dir = root.join("cache-entry");
        std::fs::create_dir_all(&entry_dir).expect("entry dir");
        std::fs::write(
            entry_dir.join(DEP_INFO_INPUTS_FILE_NAME),
            serde_json::to_vec(snapshot).expect("encode snapshot"),
        )
        .expect("write snapshot");

        // Same inputs at a relocated OUT_DIR match without spawning rustc.
        let mut parsed_b = parsed_a;
        parsed_b.build_script_out_dir = Some(out_b.clone());
        let env_b = InvocationEnv::in_dir(&root)
            .with_var("CARGO_MANIFEST_DIR", pkg.to_str().expect("utf8"))
            .with_var("OUT_DIR", out_b.to_str().expect("utf8"))
            .with_var("MIME_PATH", out_b.join("gen.rs").to_str().expect("utf8"));
        match try_match_dep_info_snapshots_blocking(
            std::slice::from_ref(&entry_dir),
            rustc_vv,
            &parsed_b,
            &env_b,
            &hashes,
            Some(&pkg),
            Some(&root),
        ) {
            DirectSnapshotLookup::Matched(matched) => {
                assert_eq!(matched.source_digest, discovered.source_digest);
                assert_eq!(matched.out_dir_digest, discovered.out_dir_digest);
            }
            other => {
                panic!("expected direct snapshot match across relocated OUT_DIR, got {other:?}")
            }
        }

        // Editing the relocated OUT_DIR file invalidates the snapshot.
        std::fs::write(out_b.join("gen.rs"), "99\n").expect("edit gen_b");
        let hashes_after_out = ToolchainFileHashCache::default();
        assert!(matches!(
            try_match_dep_info_snapshots_blocking(
                std::slice::from_ref(&entry_dir),
                rustc_vv,
                &parsed_b,
                &env_b,
                &hashes_after_out,
                Some(&pkg),
                Some(&root),
            ),
            DirectSnapshotLookup::AllMismatched
        ));

        // Restoring gen_b and editing src/lib.rs also invalidates the snapshot.
        std::fs::write(out_b.join("gen.rs"), "42\n").expect("restore gen_b");
        std::fs::write(src.join("lib.rs"), "pub const GEN: u32 = 1;\n").expect("edit lib.rs");
        let hashes_after_src = ToolchainFileHashCache::default();
        assert!(matches!(
            try_match_dep_info_snapshots_blocking(
                std::slice::from_ref(&entry_dir),
                rustc_vv,
                &parsed_b,
                &env_b,
                &hashes_after_src,
                Some(&pkg),
                Some(&root),
            ),
            DirectSnapshotLookup::AllMismatched
        ));

        // A candidate entry without a snapshot file falls back to NeedProbe.
        let legacy_entry = root.join("legacy-entry");
        std::fs::create_dir_all(&legacy_entry).expect("legacy dir");
        assert!(matches!(
            try_match_dep_info_snapshots_blocking(
                &[entry_dir, legacy_entry],
                rustc_vv,
                &parsed_b,
                &env_b,
                &hashes_after_src,
                Some(&pkg),
                Some(&root),
            ),
            DirectSnapshotLookup::NeedProbe
        ));
    }

    fn test_rustc_and_vv() -> (PathBuf, String) {
        let rustc = which::which("rustc").expect("rustc on PATH");
        let rustc_vv = String::from_utf8(
            std::process::Command::new(&rustc)
                .arg("-vV")
                .output()
                .expect("rustc -vV")
                .stdout,
        )
        .expect("utf8 rustc -vV");
        (rustc, rustc_vv)
    }

    fn probe_and_write_snapshot_entry(
        rustc: &Path,
        rustc_vv: &str,
        pkg: &Path,
        root: &Path,
        entry_dir: &Path,
    ) -> (ParsedRustcArgs, super::DiscoveredInputs) {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "pkg",
            "--crate-type",
            "lib",
            "--edition=2021",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            root.join("deps").to_str().expect("utf8"),
            pkg.join("src/lib.rs").to_str().expect("utf8"),
        ]))
        .expect("parse");
        let base_args = build_dep_info_probe_base_args(&parsed).expect("base probe args");
        let probe_tmp = root.join("probe-tmp");
        let (dep_info_content, _) =
            run_dep_info_probe_in_wrapper(rustc, &base_args, &probe_tmp).expect("wrapper probe");
        let parsed_dep_info =
            parse_rustc_dep_info_content(&dep_info_content).expect("parse dep-info");
        let hashes = ToolchainFileHashCache::default();
        let discovered = super::finalize_discovered_inputs(
            parsed_dep_info,
            &parsed,
            Some(rustc_vv),
            &hashes,
            Some(pkg),
            Some(root),
        )
        .expect("finalize discovered inputs");
        let super::InputEvidence::Direct(snapshot) = &discovered.evidence else {
            panic!("snapshot created")
        };
        std::fs::create_dir_all(entry_dir).expect("entry dir");
        std::fs::write(
            entry_dir.join(DEP_INFO_INPUTS_FILE_NAME),
            serde_json::to_vec(snapshot).expect("encode snapshot"),
        )
        .expect("write snapshot");
        (parsed, discovered)
    }

    #[test]
    fn e0761_adding_mod_rs_sibling_invalidates_direct_snapshot() {
        let (rustc, rustc_vv) = test_rustc_and_vv();
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonicalize");
        let pkg = root.join("pkg");
        let src = pkg.join("src");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::write(src.join("lib.rs"), "pub mod item;\n").expect("lib.rs");
        std::fs::write(src.join("item.rs"), "pub const V: u32 = 1;\n").expect("item.rs");

        let entry_dir = root.join("entry");
        let (parsed, discovered) =
            probe_and_write_snapshot_entry(&rustc, &rustc_vv, &pkg, &root, &entry_dir);
        let env = InvocationEnv::in_dir(&root)
            .with_var("CARGO_MANIFEST_DIR", pkg.to_str().expect("utf8"));
        let hashes = ToolchainFileHashCache::default();
        let lookup = || {
            try_match_dep_info_snapshots_blocking(
                std::slice::from_ref(&entry_dir),
                &rustc_vv,
                &parsed,
                &env,
                &hashes,
                Some(&pkg),
                Some(&root),
            )
        };

        match lookup() {
            DirectSnapshotLookup::Matched(matched) => {
                assert_eq!(matched.source_digest, discovered.source_digest);
            }
            other => panic!("expected snapshot match before sibling added, got {other:?}"),
        }

        // Adding `src/item/mod.rs` without touching `lib.rs` or `item.rs` introduces E0761.
        std::fs::create_dir_all(src.join("item")).expect("mkdir src/item");
        std::fs::write(src.join("item/mod.rs"), "pub const V: u32 = 2;\n")
            .expect("write item/mod.rs");
        assert!(matches!(lookup(), DirectSnapshotLookup::AllMismatched));

        // Removing the conflicting sibling lets the snapshot match again.
        std::fs::remove_file(src.join("item/mod.rs")).expect("rm item/mod.rs");
        assert!(matches!(lookup(), DirectSnapshotLookup::Matched(_)));
    }

    #[test]
    fn e0761_adding_rs_sibling_invalidates_direct_snapshot() {
        let (rustc, rustc_vv) = test_rustc_and_vv();
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonicalize");
        let pkg = root.join("pkg");
        let src = pkg.join("src");
        std::fs::create_dir_all(src.join("item")).expect("src/item");
        std::fs::write(src.join("lib.rs"), "pub mod item;\n").expect("lib.rs");
        std::fs::write(src.join("item/mod.rs"), "pub const V: u32 = 1;\n").expect("item/mod.rs");

        let entry_dir = root.join("entry");
        let (parsed, _) =
            probe_and_write_snapshot_entry(&rustc, &rustc_vv, &pkg, &root, &entry_dir);
        let env = InvocationEnv::in_dir(&root)
            .with_var("CARGO_MANIFEST_DIR", pkg.to_str().expect("utf8"));
        let hashes = ToolchainFileHashCache::default();
        let lookup = || {
            try_match_dep_info_snapshots_blocking(
                std::slice::from_ref(&entry_dir),
                &rustc_vv,
                &parsed,
                &env,
                &hashes,
                Some(&pkg),
                Some(&root),
            )
        };

        assert!(matches!(lookup(), DirectSnapshotLookup::Matched(_)));

        std::fs::write(src.join("item.rs"), "pub const V: u32 = 2;\n").expect("write item.rs");
        assert!(matches!(lookup(), DirectSnapshotLookup::AllMismatched));

        std::fs::remove_file(src.join("item.rs")).expect("rm item.rs");
        assert!(matches!(lookup(), DirectSnapshotLookup::Matched(_)));
    }

    #[test]
    fn e0761_nested_submodule_and_preexisting_counterpart_and_v1_upgrade() {
        let (rustc, rustc_vv) = test_rustc_and_vv();
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonicalize");
        let pkg = root.join("pkg");
        let src = pkg.join("src");
        std::fs::create_dir_all(src.join("a")).expect("src/a");
        std::fs::create_dir_all(src.join("alt")).expect("src/alt");
        // `alt/mod.rs` already exists when `#[path = "alt.rs"]` compiles: it
        // must NOT be recorded as absent (no false misses).
        std::fs::write(src.join("alt.rs"), "pub const ALT: u32 = 1;\n").expect("alt.rs");
        std::fs::write(src.join("alt/mod.rs"), "// pre-existing unused file\n")
            .expect("alt/mod.rs");
        std::fs::write(src.join("a/mod.rs"), "pub mod b;\n").expect("a/mod.rs");
        std::fs::write(src.join("a/b.rs"), "pub const B: u32 = 1;\n").expect("a/b.rs");
        std::fs::write(
            src.join("lib.rs"),
            "pub mod a;\n#[path = \"alt.rs\"]\npub mod alt_alias;\n",
        )
        .expect("lib.rs");

        let entry_dir = root.join("entry");
        let (parsed, _) =
            probe_and_write_snapshot_entry(&rustc, &rustc_vv, &pkg, &root, &entry_dir);
        let env = InvocationEnv::in_dir(&root)
            .with_var("CARGO_MANIFEST_DIR", pkg.to_str().expect("utf8"));
        let hashes = ToolchainFileHashCache::default();
        let lookup = |dirs: &[PathBuf]| {
            try_match_dep_info_snapshots_blocking(
                dirs,
                &rustc_vv,
                &parsed,
                &env,
                &hashes,
                Some(&pkg),
                Some(&root),
            )
        };

        // Matches despite pre-existing `src/alt/mod.rs`.
        assert!(matches!(
            lookup(std::slice::from_ref(&entry_dir)),
            DirectSnapshotLookup::Matched(_)
        ));

        // Adding nested conflicting sibling `src/a/b/mod.rs` invalidates snapshot.
        std::fs::create_dir_all(src.join("a/b")).expect("mkdir src/a/b");
        std::fs::write(src.join("a/b/mod.rs"), "pub const B: u32 = 2;\n")
            .expect("write a/b/mod.rs");
        assert!(matches!(
            lookup(std::slice::from_ref(&entry_dir)),
            DirectSnapshotLookup::AllMismatched
        ));

        // Removing `src/a/b/mod.rs` restores the snapshot match.
        std::fs::remove_file(src.join("a/b/mod.rs")).expect("rm a/b/mod.rs");
        assert!(matches!(
            lookup(std::slice::from_ref(&entry_dir)),
            DirectSnapshotLookup::Matched(_)
        ));

        // A legacy v1 snapshot JSON (without `absent_module_siblings`) must
        // fail schema parsing / version checking and request a fresh probe.
        let v1_entry = root.join("v1-entry");
        std::fs::create_dir_all(&v1_entry).expect("v1 dir");
        std::fs::write(
            v1_entry.join(DEP_INFO_INPUTS_FILE_NAME),
            r#"{"version":1,"probe_key":"legacy","files":[],"env_deps":[]}"#,
        )
        .expect("write v1 snapshot");
        assert!(matches!(
            lookup(std::slice::from_ref(&v1_entry)),
            DirectSnapshotLookup::NeedProbe
        ));
    }

    #[test]
    fn expansion_waits_for_every_image_linker_even_with_an_rlib() {
        use super::ExpansionOutput::{Archive, Dynamic, Metadata};
        let dir = tempfile::tempdir().unwrap();
        let output = |kinds: &str, emit: &str| {
            let parsed = ParsedRustcArgs::parse(&args(&[
                "--crate-name",
                "sample",
                "--crate-type",
                kinds,
                "--emit",
                emit,
                "-Cmetadata=abc",
                "--out-dir",
                dir.path().to_str().unwrap(),
                "lib.rs",
            ]))
            .unwrap();
            super::expansion_output(&parsed, "x86_64-unknown-linux-gnu")
        };
        let all = "dep-info,metadata,link";
        for mixed in ["rlib,cdylib", "cdylib,lib", "lib,dylib"] {
            assert!(matches!(output(mixed, all), Some(Archive(_))));
            assert!(matches!(
                output(mixed, "dep-info,metadata"),
                Some(Metadata(_))
            ));
        }
        for image in ["dylib", "proc-macro"] {
            assert!(matches!(output(image, all), Some(Dynamic(_))));
        }
        assert!(matches!(output("rlib", all), Some(Metadata(_))));
        assert!(matches!(output("rlib,staticlib", all), Some(Metadata(_))));
        assert_eq!(output("cdylib", all), None);
    }

    #[test]
    fn optimized_expansion_preserves_layout_and_constant_evidence() {
        let (rustc, host) = test_rustc_and_vv();
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("lib.rs");
        let probe = |level: &str, source: &str| {
            std::fs::write(&src, source).unwrap();
            let argv = args(&[
                "--crate-name",
                "expanded",
                "--crate-type",
                "lib",
                "-C",
                &format!("opt-level={level}"),
                "-Cmetadata=abc",
                "--out-dir",
                root.path().to_str().unwrap(),
                "--emit=dep-info,metadata,link",
                "--error-format=json",
                "--json=artifacts",
                src.to_str().unwrap(),
            ]);
            let parsed = ParsedRustcArgs::parse(&argv).unwrap();
            let request = super::expansion_output(&parsed, &host).unwrap();
            let expected = parsed.output_rmeta_path().unwrap();
            let out = std::process::Command::new(&rustc)
                .args(&argv)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            let actual = std::fs::read(&expected).unwrap();
            let digest = request.digest(&actual);
            std::fs::remove_file(parsed.output_rlib_path().unwrap()).unwrap();
            std::fs::remove_file(parsed.output_dep_info_path().unwrap()).unwrap();
            digest.unwrap()
        };
        let source = "#[repr(align(8))] pub struct Item; pub const N: u8 = 1;";
        let first = probe("3", source);
        assert_eq!(first, probe("3", source));
        assert_ne!(first, probe("3", &source.replace("align(8)", "align(4)")));
        assert_ne!(first, probe("3", &source.replace("= 1", "= 2")));
        assert_ne!(first, probe("0", source));
    }

    #[tokio::test]
    async fn wrapper_dep_info_probe_runs_rustc_finalizes_inputs_and_cleans_up_temp_file() {
        let (rustc, rustc_vv) = test_rustc_and_vv();
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonicalize");
        let pkg = root.join("pkg");
        let src = pkg.join("src");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::write(src.join("lib.rs"), "pub mod item;\n").expect("lib.rs");
        std::fs::write(src.join("item.rs"), "pub const X: u32 = 7;\n").expect("item.rs");

        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "pkg",
            "--crate-type",
            "lib",
            "--edition=2021",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            root.join("deps").to_str().expect("utf8"),
            src.join("lib.rs").to_str().expect("utf8"),
        ]))
        .expect("parse");

        let base_args = build_dep_info_probe_base_args(&parsed).expect("base args");
        assert!(
            !base_args
                .iter()
                .any(|arg| arg.to_string_lossy().starts_with("--emit=")),
            "base probe args must not include --emit=dep-info"
        );
        assert_eq!(
            base_args.last().map(|a| a.to_string_lossy().into_owned()),
            Some(src.join("lib.rs").to_string_lossy().into_owned())
        );

        let probe_dir = root.join("nested/probe-tmp");
        let (dep_info_content, _) =
            run_dep_info_probe_in_wrapper(&rustc, &base_args, &probe_dir).expect("wrapper probe");
        assert!(
            std::fs::read_dir(&probe_dir)
                .expect("read probe dir")
                .next()
                .is_none(),
            "temporary .d probe file must be removed automatically"
        );

        let hashes = ToolchainFileHashCache::default();
        let discovered = finalize_probed_unit_inputs(
            dep_info_content,
            &parsed,
            Some(&rustc_vv),
            &hashes,
            Some(&pkg),
            Some(&root),
        )
        .await
        .expect("finalize probed inputs");
        assert!(discovered.tracked_files.contains(&src.join("lib.rs")));
        assert!(discovered.tracked_files.contains(&src.join("item.rs")));
        let snapshot = discovered.into_snapshot().expect("snapshot built");
        assert_eq!(snapshot.version, super::DEP_INFO_INPUTS_SNAPSHOT_VERSION);
        assert_ne!(snapshot.absent_module_siblings, Vec::new());

        // Introducing E0761 causes the wrapper probe itself to fail closed and
        // still clean up its temporary .d file.
        std::fs::create_dir_all(src.join("item")).expect("mkdir src/item");
        std::fs::write(src.join("item/mod.rs"), "pub const X: u32 = 8;\n").expect("item/mod.rs");
        let err = run_dep_info_probe_in_wrapper(&rustc, &base_args, &probe_dir)
            .expect_err("E0761 must fail wrapper dep-info probe");
        assert!(
            err.contains("rustc dep-info probe failed"),
            "unexpected error: {err}"
        );
        assert!(
            std::fs::read_dir(&probe_dir)
                .expect("read probe dir after error")
                .next()
                .is_none(),
            "temporary .d probe file must be removed on probe error too"
        );
    }
}
