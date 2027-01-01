#[cfg(unix)]
pub mod closure;
pub mod debug_files;

use std::collections::BTreeSet;
use stow_types::bundle::ArtifactBundleFile;
use stow_types::error::Context;
use stow_types::public_cache::{StableUnitIdentity, stable_c_metadata_for_compile_key};

use crate::artifact_cache::CachedArtifactBundle;
use crate::rustc_args::ParsedRustcArgs;

fn create_plain_directory(
    directory: &std::path::Path,
    purpose: &str,
) -> stow_types::error::Result<()> {
    match std::fs::create_dir(directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if !std::fs::symlink_metadata(directory)?.is_dir() {
                return Err(stow_types::stow_error!(
                    "invalid {purpose} directory {}",
                    directory.display()
                ));
            }
        }
        Err(error) => return Err(error.into()),
    }

    Ok(())
}

// A semantic hit can carry a linked library for a metadata-only request.
// Select the same files for Cargo, stable aliases and the dependency catalog.
fn requested_files<'a>(
    parsed: &'a ParsedRustcArgs,
    bundle: &'a CachedArtifactBundle,
) -> impl Iterator<Item = &'a ArtifactBundleFile> {
    let binary = parsed.is_binary();
    crate::artifact_cache::distinct_outputs(&bundle.outputs).filter(move |file| {
        binary
            || if file.media_type == stow_types::bundle::STOW_RMETA_MEDIA_TYPE {
                parsed.emit.contains("metadata")
            } else {
                parsed.emits_link()
            }
    })
}

// Only compiler products are referenced by --extern. The signed debug
// archive is unpacked once for its owner and never staged as a dependency.
fn compiler_product(file: &ArtifactBundleFile) -> bool {
    stow_types::rustc::ProcMacroDebug::from_media_type(&file.media_type).is_none()
}

pub fn requested_outputs<'a>(
    parsed: &'a ParsedRustcArgs,
    bundle: &'a CachedArtifactBundle,
) -> impl Iterator<Item = &'a ArtifactBundleFile> {
    requested_files(parsed, bundle).filter(|file| compiler_product(file))
}

pub fn closure_outputs(bundle: &CachedArtifactBundle) -> impl Iterator<Item = &ArtifactBundleFile> {
    bundle.outputs.iter().filter(|file| compiler_product(file))
}

pub async fn write_artifacts(
    parsed: &ParsedRustcArgs,
    bundle: &CachedArtifactBundle,
    host: &str,
) -> stow_types::error::Result<()> {
    // A builder consumes the original compiler inputs. Rebasing an
    // extern into its ephemeral output directory would change those bytes.
    write_outputs(
        parsed,
        bundle,
        host,
        None,
        &crate::wrapper_shim::ExecWriteGate::default(),
        false,
    )
    .await
    .map(|_| ())
}

/// Receipts describe the exact bytes placed at each destination. The
/// dependency instance still comes from the verified bundle.
#[derive(Debug)]
pub struct Materialized {
    pub metadata: String,
    pub paths: Vec<(std::path::PathBuf, String)>,
}

/// Materialize a cached bundle's outputs, per-entry-key stable aliases, and
/// `.d` dep-info file (populating `tracked_files` when supplied from a single
/// compiler-driven discovery pass, failing closed if `.d` cannot be written)
/// (`stow#1880`), coordinating writable executable staging through
/// `exec_write_gate` so concurrent daemon spawns cannot inherit a writable
/// executable descriptor on Unix (`ETXTBSY`).
pub async fn write_artifacts_with_tracked_files_gated(
    parsed: &ParsedRustcArgs,
    bundle: &CachedArtifactBundle,
    host: &str,
    tracked_files: Option<&[std::path::PathBuf]>,
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> stow_types::error::Result<Materialized> {
    write_outputs(parsed, bundle, host, tracked_files, exec_write_gate, true).await
}

async fn write_outputs(
    parsed: &ParsedRustcArgs,
    bundle: &CachedArtifactBundle,
    host: &str,
    tracked_files: Option<&[std::path::PathBuf]>,
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
    consumer: bool,
) -> stow_types::error::Result<Materialized> {
    let out_dir = parsed
        .out_dir
        .as_ref()
        .ok_or_else(|| stow_types::stow_error!("cached rustc invocation is missing --out-dir"))?;
    async_fs::create_dir_all(out_dir)
        .await
        .wrap_err_with(|| format!("create rustc out dir {}", out_dir.display()))?;

    if parsed.is_proc_macro()
        && let Some(reason) = parsed.uncacheable_sidecar_reason(host)
    {
        return Err(stow_types::stow_error!(
            "unsupported proc-macro debug outputs: {reason:?}"
        ));
    }
    if !parsed.is_binary() {
        stow_types::bundle_schema::validate_library_outputs(
            &crate::parsed_crate_types(parsed)?,
            &parsed.emit,
            requested_files(parsed, bundle),
        )
        .map_err(|e| stow_types::stow_error!("{e}"))?;
    }
    if let Some(files) = stow_types::rustc::macro_files::MacroFiles::required(
        parsed.proc_macro_debug(host),
        requested_files(parsed, bundle),
    )? {
        debug_files::restore_macro(parsed, bundle, files, host).await?;
    }
    let metadata = stable_c_metadata_for_compile_key(&bundle.compile_key)?;
    let alias = parsed_with_stable_identity(
        parsed,
        &metadata,
        &format!("-{}", bundle.stable_alias_identity()?),
    );
    let mut paths = Vec::new();
    for file in requested_outputs(parsed, bundle) {
        let output = expected_output_path(parsed, out_dir, file, host)?;
        let stable = expected_output_path(&alias, out_dir, file, host)?;
        let mut destinations = vec![output];
        if stable != destinations[0] {
            destinations.push(stable);
        }
        let projected = if parsed.can_restore_debug_files(host)
            && (file.media_type == stow_types::bundle::STOW_RLIB_MEDIA_TYPE
                || (consumer
                    && bundle.target.contains("-linux-")
                    && file.media_type == stow_types::bundle::STOW_STATICLIB_MEDIA_TYPE))
        {
            debug_files::restore(parsed, bundle, file, &destinations, consumer).await?
        } else {
            None
        };
        for path in destinations {
            // Each unmodified alias uses the immutable cache entry, keeping
            // the source outside the virtual CoW mount (stow#1935).
            if projected.is_none() {
                write_artifact_file(&path, file, bundle, exec_write_gate).await?;
            }
            paths.push((path, projected.as_ref().unwrap_or(&file.sha256).clone()));
        }
    }
    write_dep_info(parsed, tracked_files, &bundle.env_deps).await?;
    Ok(Materialized { metadata, paths })
}

async fn write_artifact_file(
    output_path: &std::path::Path,
    file: &ArtifactBundleFile,
    bundle: &CachedArtifactBundle,
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> stow_types::error::Result<()> {
    let source_path = bundle.output_source_path(file);
    if !source_path.exists() {
        return Err(stow_types::stow_error!(
            "cached artifact source {} does not exist",
            source_path.display()
        ));
    }
    write_cached_output_gated(
        &source_path,
        output_path,
        Some(file.sha256.as_str()),
        is_build_script(file),
        exec_write_gate,
    )
    .await
}

/// A build script is run by cargo, so its served file carries the
/// executable mode rustc would have given it: a bundle's pack records no
/// modes, and the cache entry it unpacked into holds a plain file.
fn is_build_script(file: &ArtifactBundleFile) -> bool {
    file.media_type == stow_types::bundle::STOW_BUILD_SCRIPT_MEDIA_TYPE
}

/// Give `file`, open at `path`, the executable mode a build script
/// needs ([`is_build_script`]) when `executable`; the mode goes on the
/// handle, never on the path a concurrent serve may be placing.
fn set_served_mode(
    file: &std::fs::File,
    path: &std::path::Path,
    executable: bool,
) -> stow_types::error::Result<()> {
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o755))
            .wrap_err_with(|| format!("mark served build script {} executable", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (file, path, executable);
    Ok(())
}

/// Materialize a dependency bundle's original outputs into `out_dir`,
/// coordinating executable staging through `exec_write_gate` so concurrent
/// daemon spawns cannot trigger Linux `ETXTBSY`.
pub async fn materialize_original_outputs_gated(
    out_dir: &std::path::Path,
    bundle: &CachedArtifactBundle,
    #[cfg(unix)] copies: Option<&closure::ClosureCopies>,
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> stow_types::error::Result<Materialized> {
    let mut paths = Vec::new();
    for file in closure_outputs(bundle) {
        let source_path = bundle.output_source_path(file);
        if !source_path.exists() {
            return Err(stow_types::stow_error!(
                "cached artifact source {} does not exist",
                source_path.display()
            ));
        }
        let original_path = closure_output_path(out_dir, bundle, file)?;
        let debug = debug_files::Dependency::candidate(bundle, file);
        #[cfg(unix)]
        if let Some(copies) = copies
            && !is_build_script(file)
            && let Ok(unit) = stow_types::cargo_layout::UnitDir::new(out_dir)
            && unit.layout() == stow_types::cargo_layout::Layout::BuildUnit
        {
            let digest = copies
                .materialize(
                    unit.profile_dir(),
                    &source_path,
                    &original_path,
                    &bundle.compile_key,
                    &file.sha256,
                    debug,
                )
                .await?;
            paths.push((original_path, digest));
            continue;
        }
        if let Some(debug) = debug {
            async_fs::create_dir_all(out_dir).await?;
            let source = source_path.clone();
            let destination = original_path.clone();
            let sha = file.sha256.clone();
            if let Some(projection) =
                smol::unblock(move || debug.restore(&source, &destination, &sha)).await?
            {
                paths.push((original_path, projection.digest));
                continue;
            }
        }
        write_cached_output_gated(
            &source_path,
            &original_path,
            Some(&file.sha256),
            is_build_script(file),
            exec_write_gate,
        )
        .await?;
        paths.push((original_path, file.sha256.clone()));
    }
    Ok(Materialized {
        metadata: bundle.c_metadata.clone(),
        paths,
    })
}

pub async fn materialize_local_build_stable_aliases(
    parsed: &ParsedRustcArgs,
    identity: &StableUnitIdentity,
    alias_extra_filename: &str,
    host: &str,
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> stow_types::error::Result<()> {
    let stable_parsed =
        parsed_with_stable_identity(parsed, &identity.c_metadata, alias_extra_filename);

    materialize_optional_local_alias(
        parsed.output_rlib_path(),
        stable_parsed.output_rlib_path(),
        false,
        exec_write_gate,
    )
    .await?;
    materialize_optional_local_alias(
        parsed.output_rmeta_path(),
        stable_parsed.output_rmeta_path(),
        false,
        exec_write_gate,
    )
    .await?;
    // When `before_compile_receipt` wrapped a freshly compiled build-script
    // binary into `<exe>.stow-real`, clone the real compiled binary rather
    // than the stow thin-client launcher (`stow#1880`).
    let linked_source = parsed
        .output_linked_image_path(host)
        .map_err(stow_types::error::Error::msg)?
        .map(|source| {
            if parsed.is_build_script() {
                let real_path = crate::wrapper_shim::build_script_real_path(&source);
                if real_path.is_file() {
                    return real_path;
                }
            }
            source
        });
    materialize_optional_local_alias(
        linked_source,
        stable_parsed
            .output_linked_image_path(host)
            .map_err(stow_types::error::Error::msg)?,
        parsed.is_build_script(),
        exec_write_gate,
    )
    .await?;
    materialize_optional_local_alias(
        parsed
            .output_cdylib_path(host)
            .map_err(stow_types::error::Error::msg)?,
        stable_parsed
            .output_cdylib_path(host)
            .map_err(stow_types::error::Error::msg)?,
        false,
        exec_write_gate,
    )
    .await?;
    materialize_optional_local_alias(
        parsed
            .output_staticlib_path(host)
            .map_err(stow_types::error::Error::msg)?,
        stable_parsed
            .output_staticlib_path(host)
            .map_err(stow_types::error::Error::msg)?,
        false,
        exec_write_gate,
    )
    .await?;
    Ok(())
}

pub fn parsed_with_stable_identity(
    parsed: &ParsedRustcArgs,
    c_metadata: &str,
    extra_filename: &str,
) -> ParsedRustcArgs {
    let mut stable = parsed.clone();
    stable.c_metadata = Some(c_metadata.to_owned());
    if let Some(first) = stable.c_metadata_values.first_mut() {
        c_metadata.clone_into(first);
    } else {
        stable.c_metadata_values.push(c_metadata.to_owned());
    }
    stable.extra_filename.clone_from(&extra_filename.to_owned());
    stable
}

async fn materialize_optional_local_alias(
    source_path: Option<std::path::PathBuf>,
    alias_path: Option<std::path::PathBuf>,
    executable: bool,
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> stow_types::error::Result<()> {
    let (Some(source_path), Some(alias_path)) = (source_path, alias_path) else {
        return Ok(());
    };
    if source_path == alias_path {
        return Ok(());
    }
    if !source_path.exists() {
        return Ok(());
    }
    write_cached_output_gated(&source_path, &alias_path, None, executable, exec_write_gate).await
}

pub fn expected_output_path(
    parsed: &ParsedRustcArgs,
    out_dir: &std::path::Path,
    file: &ArtifactBundleFile,
    host: &str,
) -> stow_types::error::Result<std::path::PathBuf> {
    let expected = if file.media_type == stow_types::bundle::STOW_RLIB_MEDIA_TYPE {
        parsed.output_rlib_path()
    } else if file.media_type == stow_types::bundle::STOW_RMETA_MEDIA_TYPE {
        parsed.output_rmeta_path()
    } else if file.media_type == stow_types::bundle::STOW_CDYLIB_MEDIA_TYPE {
        parsed
            .output_cdylib_path(host)
            .map_err(stow_types::error::Error::msg)?
    } else if file.media_type == stow_types::bundle::STOW_STATICLIB_MEDIA_TYPE {
        parsed
            .output_staticlib_path(host)
            .map_err(stow_types::error::Error::msg)?
    } else if file.media_type == stow_types::bundle::STOW_DYLIB_MEDIA_TYPE
        || file.media_type == stow_types::bundle::STOW_PROC_MACRO_MEDIA_TYPE
        || file.media_type == stow_types::bundle::STOW_BUILD_SCRIPT_MEDIA_TYPE
    {
        parsed
            .output_linked_image_path(host)
            .map_err(stow_types::error::Error::msg)?
    } else {
        return Err(stow_types::stow_error!(
            "unexpected cached artifact media type {}",
            file.media_type
        ));
    };

    let expected = expected.ok_or_else(|| {
        stow_types::stow_error!(
            "cached artifact media type {} does not match this rustc invocation",
            file.media_type
        )
    })?;
    if expected.parent() != Some(out_dir) {
        return Err(stow_types::stow_error!(
            "expected output path {} escaped rustc out dir {}",
            expected.display(),
            out_dir.display()
        ));
    }

    Ok(expected)
}

pub fn original_output_path(
    out_dir: &std::path::Path,
    file: &ArtifactBundleFile,
) -> stow_types::error::Result<std::path::PathBuf> {
    let file_name = std::path::Path::new(&file.file_name);
    if file_name.components().count() != 1 {
        return Err(stow_types::stow_error!(
            "cached artifact file name {} is not a single path component",
            file.file_name
        ));
    }
    Ok(out_dir.join(file_name))
}

/// Output path used when materializing a closure dependency (or recording its
/// materialized alias) in `out_dir`: remote bundles keep their published CI
/// filename, while local entries substitute their full per-entry-key alias
/// suffix (`-{entry_key}`) so fingerprinted/env-scoped variants sharing one
/// `c_metadata` never overwrite each other in `deps/` (`stow#1880`).
pub fn closure_output_path(
    out_dir: &std::path::Path,
    bundle: &CachedArtifactBundle,
    file: &ArtifactBundleFile,
) -> stow_types::error::Result<std::path::PathBuf> {
    let original = original_output_path(out_dir, file)?;
    if bundle.provenance != crate::artifact_cache::ArtifactProvenance::Local {
        return Ok(original);
    }
    let alias_id = bundle.stable_alias_identity()?;
    if alias_id == bundle.c_metadata {
        return Ok(original);
    }
    let old_suffix = format!("-{}", bundle.c_metadata);
    let aliased_name = file.file_name.rsplit_once(&old_suffix).map_or_else(
        || file.file_name.clone(),
        |(prefix, ext)| format!("{prefix}-{alias_id}{ext}"),
    );
    let aliased = std::path::Path::new(&aliased_name);
    if aliased.components().count() != 1 {
        return Err(stow_types::stow_error!(
            "aliased artifact file name {aliased_name} is not a single path component"
        ));
    }
    Ok(out_dir.join(aliased))
}

async fn write_cached_output_gated(
    source_path: &std::path::Path,
    output_path: &std::path::Path,
    expected_sha256: Option<&str>,
    executable: bool,
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> stow_types::error::Result<()> {
    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        async_fs::create_dir_all(parent)
            .await
            .wrap_err_with(|| format!("create cached artifact parent {}", parent.display()))?;
    }

    let source_path = source_path.to_path_buf();
    let output_path = output_path.to_path_buf();
    let expected_sha256 = expected_sha256.map(str::to_owned);
    let source_for_copy = source_path.clone();
    let output_for_copy = output_path.clone();
    let exec_write_gate = exec_write_gate.clone();
    let materialized = smol::unblock(move || {
        materialize_cached_file_blocking_gated(
            &source_for_copy,
            &output_for_copy,
            expected_sha256.as_deref(),
            executable,
            &exec_write_gate,
        )
    })
    .await?;
    if materialized {
        tracing::debug!(
            source = %source_path.display(),
            output = %output_path.display(),
            "materialized cached artifact"
        );
    } else {
        tracing::debug!(
            output = %output_path.display(),
            "cached artifact already materialized in target"
        );
    }
    Ok(())
}

/// Write a dep-info file cargo parses into an empty path-dependency list plus
/// any `# env-dep:` lines recorded when the served artifact was compiled.
///
/// The file must exist — cargo only translates dep-info into the unit's
/// fingerprint when `rustc_dep_info_loc.exists()`, and a missing fingerprint
/// dep-info is a `StaleItem::MissingFile` that forces a rebuild — but it must
/// name no path: every path it names lands in the fingerprint dep-info and is
/// compared against this unit's invocation time, which cargo took before the
/// wrapper wrote anything, so a named path is always newer and always dirties
/// the unit (stow#634). Registry sources need no entry — cargo's own
/// translation drops package-relative paths for registry packages — and the
/// build script's products are tracked through the build-script-run unit, not
/// this one. The file keeps the make-rule shape (`<stem>:` with no
/// prerequisites): `parse_rustc_dep_info` reads prerequisites only from the
/// first line containing `": "`, which a bare trailing colon never forms, so
/// the parsed list stays empty while every `# env-dep:` line is still parsed
/// into Cargo's fingerprint so subsequent environment changes trigger a
/// rebuild even without `cargo clean` (stow#1857).
async fn write_dep_info(
    parsed: &ParsedRustcArgs,
    tracked_files: Option<&[std::path::PathBuf]>,
    env_deps: &[stow_types::rustc::EnvDep],
) -> stow_types::error::Result<()> {
    let dep_info_path = parsed.output_dep_info_path().ok_or_else(|| {
        stow_types::stow_error!("cached rustc invocation is missing dep-info path")
    })?;
    let stem = dep_info_path
        .file_stem()
        .and_then(|value| value.to_str())
        .ok_or_else(|| {
            stow_types::stow_error!("dep-info path {} is not UTF-8", dep_info_path.display())
        })?;
    let out_dir = dep_info_path.parent().ok_or_else(|| {
        stow_types::stow_error!(
            "dep-info path {} has no parent directory",
            dep_info_path.display()
        )
    })?;
    async_fs::create_dir_all(out_dir)
        .await
        .wrap_err_with(|| format!("create dep-info dir {}", out_dir.display()))?;
    let mut contents = format!("{stem}:");
    if let Some(files) = tracked_files {
        for path in files {
            let escaped = crate::dep_info::escape_dep_info_path(path).ok_or_else(|| {
                stow_types::stow_error!(
                    "dep-info tracked path {} is not representable in UTF-8 dep-info",
                    path.display()
                )
            })?;
            contents.push(' ');
            contents.push_str(&escaped);
        }
    }
    contents.push('\n');
    for dep in env_deps {
        contents.push_str(&stow_types::rustc::format_dep_info_env_dep(dep));
        contents.push('\n');
    }
    write_file_if_changed(&dep_info_path, contents.as_bytes()).await?;
    Ok(())
}

async fn write_file_if_changed(
    path: &std::path::Path,
    contents: &[u8],
) -> stow_types::error::Result<()> {
    match async_fs::read(path).await {
        Ok(existing) if existing == contents => return Ok(()),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(
                stow_types::error::Error::from(error).wrap_err(format!("read {}", path.display()))
            );
        }
    }
    async_fs::write(path, contents)
        .await
        .wrap_err_with(|| format!("write {}", path.display()))
}

#[cfg(test)]
fn materialize_cached_file_blocking(
    source_path: &std::path::Path,
    output_path: &std::path::Path,
    expected_sha256: Option<&str>,
    executable: bool,
) -> stow_types::error::Result<bool> {
    materialize_cached_file_blocking_gated(
        source_path,
        output_path,
        expected_sha256,
        executable,
        &crate::wrapper_shim::ExecWriteGate::default(),
    )
}

fn materialize_cached_file_blocking_gated(
    source_path: &std::path::Path,
    output_path: &std::path::Path,
    expected_sha256: Option<&str>,
    executable: bool,
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> stow_types::error::Result<bool> {
    let source_len = std::fs::metadata(source_path)
        .wrap_err_with(|| format!("stat cached artifact source {}", source_path.display()))?
        .len();
    let served = serve_output(
        output_path,
        |found| {
            output_holds_cached_file(found, source_path, output_path, source_len, expected_sha256)
        },
        || {
            let staged = stage_clone_gated(
                source_path,
                output_path,
                executable.then_some(exec_write_gate),
            )
            .wrap_err_with(|| {
                format!(
                    "clone or copy cached artifact {} into {}",
                    source_path.display(),
                    output_path.display()
                )
            })?;
            // The stamp and the mode go on the staged file: a rename keeps
            // the file, its mtime and its mode, so the final path never
            // holds an unstamped output or a build script cargo cannot
            // run.
            let (_, path) = staged.into_parts();
            let file = open_to_read_and_stamp(&path)
                .wrap_err_with(|| format!("open staged artifact {}", path.display()))?;
            if let Some(expected) = expected_sha256
                && sha256_open_file(&file, &path)? != expected
            {
                return Err(stow_types::stow_error!(
                    "cached output {} does not match its recorded SHA-256",
                    source_path.display()
                ));
            }
            set_served_mode(&file, &path, executable)?;
            stamp_materialized_mtime(&file, &path)?;
            Ok(tempfile::NamedTempFile::from_parts(file, path))
        },
    )
    .wrap_err_with(|| {
        format!(
            "materialize cached artifact {} at {}",
            source_path.display(),
            output_path.display()
        )
    })?;
    match served {
        Served::Kept(found) => {
            set_served_mode(&found, output_path, executable)?;
            stamp_materialized_mtime(&found, output_path)?;
            Ok(false)
        }
        Served::Placed(_) => Ok(true),
    }
}

/// Whether `found`, the file open at `output_path`, already holds the
/// cached file's bytes. Every check reads the open file, never the path
/// again, so what is judged is what is left in place.
fn output_holds_cached_file(
    found: &std::fs::File,
    source_path: &std::path::Path,
    output_path: &std::path::Path,
    source_len: u64,
    expected_sha256: Option<&str>,
) -> stow_types::error::Result<bool> {
    let output_metadata = found
        .metadata()
        .wrap_err_with(|| format!("stat cached artifact target {}", output_path.display()))?;
    if output_metadata.len() != source_len {
        return Ok(false);
    }
    // Both a compiler and a build script may rewrite an existing file
    // without changing its length or mtime. Only the open bytes count.
    let output_hash = sha256_open_file(found, output_path)?;
    if let Some(expected_sha256) = expected_sha256 {
        return Ok(output_hash == expected_sha256);
    }
    Ok(output_hash == sha256_file(source_path)?)
}

/// What [`serve_output`] left at its destination.
pub enum Served<F> {
    /// The destination already held the served bytes and was left in
    /// place; the handle is open on that file.
    Kept(std::fs::File),
    /// A staged file was placed at the destination; `F` is what staging
    /// produced alongside it.
    Placed(F),
}

/// Put the bytes `stage` produces at `destination`, one of several serves
/// that may be placing the same bytes there at once (stow#1444).
///
/// A destination that already holds them — `holds_served_bytes` judges
/// the open file — is never replaced: once any serve has placed the
/// bytes, the path keeps that file, and no reader, in stow or outside it,
/// can find the path absent or half-written. An absent destination is
/// filled by a no-replace rename of a whole staged file, so of the serves
/// that found it absent the first one's file is placed and the others
/// find it there. Only a destination holding other bytes is replaced by
/// a rename over it, which is the one step whose replace a concurrent
/// lookup can observe: on Windows `std::fs::rename` is `MoveFileExW` with
/// `MOVEFILE_REPLACE_EXISTING`, which does not keep the name resolvable
/// to an opener throughout. Every serve looks the destination up by name
/// at most twice and handles absence as absence, so no serve fails on
/// another's replace.
///
/// # Errors
/// The destination cannot be opened, judged, staged or placed.
pub fn serve_output<F>(
    destination: &std::path::Path,
    holds_served_bytes: impl Fn(&std::fs::File) -> stow_types::error::Result<bool>,
    stage: impl Fn() -> stow_types::error::Result<tempfile::NamedTempFile<F>>,
) -> stow_types::error::Result<Served<F>> {
    let found_other_bytes = match open_served_output(destination)? {
        Some(found) if holds_served_bytes(&found)? => return Ok(Served::Kept(found)),
        Some(_) => true,
        None => false,
    };
    if found_other_bytes {
        return replace_output(stage()?, destination).map(Served::Placed);
    }
    match stage()?.persist_noclobber(destination) {
        Ok(placed) => Ok(Served::Placed(placed)),
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            // Another serve placed a file after this one found the path
            // empty. Its file is kept when it holds the bytes; otherwise
            // the bytes are placed over it. This staged file is dropped
            // either way — tempfile marks a staged file it failed to
            // persist as temporary on Windows, which no served output
            // may carry — and a replacement is staged afresh.
            drop(error);
            match open_served_output(destination)? {
                Some(found) if holds_served_bytes(&found)? => Ok(Served::Kept(found)),
                Some(_) | None => replace_output(stage()?, destination).map(Served::Placed),
            }
        }
        Err(error) => Err(error.error)
            .wrap_err_with(|| format!("place staged output at {}", destination.display())),
    }
}

/// The file at `destination` opened for [`serve_output`]'s judgment, or
/// `None` when nothing is there.
fn open_served_output(
    destination: &std::path::Path,
) -> stow_types::error::Result<Option<std::fs::File>> {
    match open_to_read_and_stamp(destination) {
        Ok(found) => Ok(Some(found)),
        // Another serve's replace of the output in flight leaves nothing to
        // judge, the same as an absent output: this serve places its own.
        Err(error) if replace_in_flight(&error) => Ok(None),
        Err(error) => Err(error).wrap_err_with(|| format!("open {}", destination.display())),
    }
}

/// Open `path` to read it and to restamp its modification time through
/// the same handle.
///
/// Windows checks a handle's access on `SetFileInformationByHandle`, and
/// a timestamp needs `FILE_WRITE_ATTRIBUTES`, which read access does not
/// carry; it is asked for without write access to the data, which a
/// running executable refuses. Unix checks the caller's ownership of the
/// file, not the descriptor's mode, for an explicit `futimens`.
pub fn open_to_read_and_stamp(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_WRITE_ATTRIBUTES};
        options.access_mode(FILE_GENERIC_READ | FILE_WRITE_ATTRIBUTES);
    }
    options.open(path)
}

/// Rename `staged` over `destination`, which holds other bytes, returning
/// what staging produced.
fn replace_output<F>(
    staged: tempfile::NamedTempFile<F>,
    destination: &std::path::Path,
) -> stow_types::error::Result<F> {
    let (file, mut path) = staged.into_parts();
    std::fs::rename(&path, destination).wrap_err_with(|| {
        format!(
            "replace {} with staged {}",
            destination.display(),
            path.display()
        )
    })?;
    path.disable_cleanup(true);
    Ok(file)
}

/// Clone a file to a new name, preserving its permissions. Returns the
/// byte count when a filesystem requires a copy instead.
///
/// # Errors
/// Fails if the destination is occupied or the file cannot be copied.
pub fn clone_or_copy_new(
    source: &std::path::Path,
    staged: &std::path::Path,
) -> std::io::Result<Option<u64>> {
    clone_open_file(&std::fs::File::open(source)?, staged)
}

pub fn clone_open_file(
    source: &std::fs::File,
    staged: &std::path::Path,
) -> std::io::Result<Option<u64>> {
    // fclonefileat creates its own destination atomically. Windows and
    // Linux can clone into an open file instead.
    #[cfg(target_vendor = "apple")]
    match reflink_copy::reflink_file_to_path(source, staged) {
        Ok(()) => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Err(error),
        Err(_) => {}
    }
    stage_open_file(source, staged, reflink_copy::reflink_file)
}

fn stage_open_file(
    mut input: &std::fs::File,
    staged: &std::path::Path,
    clone: impl FnOnce(&std::fs::File, &std::fs::File) -> std::io::Result<()>,
) -> std::io::Result<Option<u64>> {
    use std::io::Seek as _;

    // A path-based failed clone can leave the name delete-pending on
    // Windows. Keep the exclusive creation through the whole operation.
    let mut output = std::fs::File::create_new(staged)?;
    // make_in takes ownership only after its callback succeeds.
    let mut cleanup = tempfile::TempPath::try_from_path(staged)?;
    let copied = if clone(input, &output).is_ok() {
        None
    } else {
        // The failed operation may already have extended the file.
        output.set_len(0)?;
        output.rewind()?;
        input.rewind()?;
        Some(std::io::copy(&mut input, &mut output)?)
    };
    output.set_permissions(input.metadata()?.permissions())?;
    cleanup.disable_cleanup(true);
    Ok(copied)
}

/// Clone `source` (APFS `clonefile`, Linux `FICLONE`, optional Linux FUSE
/// virtual copy-on-write, else a byte copy) to a uniquely named file beside
/// `destination`, not yet visible at it, for [`serve_output`] to place. The
/// staged file is removed on drop if it is never placed.
pub fn stage_clone(
    source: &std::path::Path,
    destination: &std::path::Path,
) -> std::io::Result<tempfile::NamedTempFile<Option<u64>>> {
    stage_clone_gated(source, destination, None)
}

/// Like [`stage_clone`], acquiring `exec_write_gate` while the staged file may
/// hold an open writable descriptor (`try_virtual_clone` fallback, `reflink`,
/// or a byte copy) when materializing an executable file inside a
/// multi-threaded daemon on Unix (`ETXTBSY`).
pub fn stage_clone_gated(
    source: &std::path::Path,
    destination: &std::path::Path,
    exec_write_gate: Option<&crate::wrapper_shim::ExecWriteGate>,
) -> std::io::Result<tempfile::NamedTempFile<Option<u64>>> {
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let clone_file = |staged: &std::path::Path| -> std::io::Result<Option<u64>> {
        if crate::fuse_cow::try_virtual_clone(source, staged)? {
            return Ok(None);
        }
        clone_or_copy_new(source, staged)
    };
    tempfile::Builder::new()
        .prefix(".stow-stage-")
        .make_in(parent, |staged| {
            exec_write_gate.map_or_else(
                || clone_file(staged),
                |gate| gate.write_executable(|| clone_file(staged)),
            )
        })
}

/// Rename `staged` over `destination`, whose contents change from one
/// write to the next.
///
/// The rename is `std::fs::rename`: `rename(2)`, and on Windows
/// `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING`, retried as a
/// POSIX-semantics `FileRenameInfoEx` only when that is refused with
/// `ERROR_ACCESS_DENIED` — which a destination another handle holds open,
/// or another replace of it in flight, causes. Neither path keeps the
/// name resolvable to a concurrent opener on Windows, so a destination
/// placed here is read only under a lock that excludes the replace, or
/// by a reader that takes its absence for what it is. A destination that
/// every writer fills with the same bytes goes through [`serve_output`]
/// instead, which never replaces it once it holds them.
pub fn place_staged<F>(
    staged: tempfile::NamedTempFile<F>,
    destination: &std::path::Path,
) -> std::io::Result<()> {
    // Closing the staged file first: the rename moves a path, and the
    // staged file is removed with it if the rename fails.
    let mut staged = staged.into_temp_path();
    std::fs::rename(&staged, destination)?;
    staged.disable_cleanup(true);
    Ok(())
}

/// Whether `error`, from opening or reading a destination that
/// [`place_staged`] or [`replace_output`] renames over, without a lock
/// excluding the replace, is the replace in flight rather
/// than a fault: the name is absent, or on Windows refused for the
/// moment the replace holds it.
///
/// `ERROR_ACCESS_DENIED` is what `CreateFileW` returns for a name whose
/// previous file the replace has marked delete-pending (the NT status
/// `STATUS_DELETE_PENDING` maps to it); the Rust standard library opens
/// with every share mode, so a reader never gets
/// `ERROR_SHARING_VIOLATION` from it. See the `MoveFileExW` and
/// `CreateFileW` documentation, and stow#1472 for the observed failure.
fn replace_in_flight(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound || refused_open(error)
}

/// Whether `error` is Windows refusing to open a file a rename is
/// replacing (`ERROR_ACCESS_DENIED`).
#[cfg(windows)]
fn refused_open(error: &std::io::Error) -> bool {
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
    error.raw_os_error() == i32::try_from(ERROR_ACCESS_DENIED).ok()
}

/// No other platform refuses an open during a replace.
#[cfg(not(windows))]
const fn refused_open(_error: &std::io::Error) -> bool {
    false
}

/// Stamp a materialized output with the mtime rustc's own write would
/// have left: this invocation, not the moment the cache entry was
/// staged. A reflink shares the source's inode metadata, so without the
/// stamp a served output keeps an older build's mtime — older than the
/// files cargo's other units wrote this build, which cargo's
/// dependency-mtime check reads as "a dependency was rebuilt" and
/// rebuilds the unit forever (stow#634).
pub fn stamp_materialized_mtime(
    file: &std::fs::File,
    path: &std::path::Path,
) -> stow_types::error::Result<()> {
    file.set_modified(std::time::SystemTime::now())
        .wrap_err_with(|| format!("stamp mtime on {}", path.display()))
}

fn sha256_file(path: &std::path::Path) -> stow_types::error::Result<String> {
    let file = std::fs::File::open(path)
        .wrap_err_with(|| format!("open artifact file {}", path.display()))?;
    sha256_open_file(&file, path)
}

/// The hash of the bytes `file`, freshly opened at `path`, holds.
fn sha256_open_file(
    file: &std::fs::File,
    path: &std::path::Path,
) -> stow_types::error::Result<String> {
    crate::artifact_cache::sha256_open_file(file)
        .map(|(digest, _)| digest)
        .wrap_err_with(|| format!("read artifact file {}", path.display()))
}

/// The `-L dependency=` arguments a rustc invocation needs to load the
/// dependencies of crates stow served together with their closure
/// (stow#1711).
///
/// A served closure puts the served unit's dependency outputs in the
/// unit's own out dir ([`materialize_original_outputs_gated`]). Under cargo's
/// per-unit build-dir layout that directory is on a dependent's search
/// path only when the unit is also some other unit's dependency; a direct
/// dependency arrives as `--extern` alone, and a crate its closure added
/// outside cargo's graph is then nowhere rustc looks. Each `--extern`
/// whose directory lies under one of `roots`, is not searched already and
/// holds another crate's library is returned as a search path.
///
/// # Errors
///
/// Listing such a directory failed for a reason other than its absence.
pub fn closure_search_args(
    args: &[std::ffi::OsString],
    roots: &[std::path::PathBuf],
) -> stow_types::error::Result<Vec<std::ffi::OsString>> {
    let mut searched = BTreeSet::new();
    let mut externs = Vec::new();
    let mut iter = args.iter().map(|arg| arg.to_str());
    while let Some(arg) = iter.next() {
        let Some(arg) = arg else { continue };
        if arg == "-L" {
            if let Some(Some(value)) = iter.next() {
                note_crate_search_path(value, &mut searched);
            }
        } else if let Some(value) = arg.strip_prefix("-L") {
            note_crate_search_path(value, &mut searched);
        } else if arg == "--extern" {
            if let Some(Some(value)) = iter.next() {
                externs.extend(extern_path(value));
            }
        } else if let Some(value) = arg.strip_prefix("--extern=") {
            externs.extend(extern_path(value));
        }
    }
    let mut extra = Vec::new();
    for path in externs {
        let Some(dir) = path.parent() else { continue };
        if searched.contains(dir) || !roots.iter().any(|root| dir.starts_with(root)) {
            continue;
        }
        let own = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .and_then(library_crate);
        let listing = match std::fs::read_dir(dir) {
            Ok(listing) => listing,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).wrap_err_with(|| format!("list {}", dir.display())),
        };
        for entry in listing {
            let entry = entry.wrap_err_with(|| format!("list {}", dir.display()))?;
            let name = entry.file_name();
            if name
                .to_str()
                .and_then(library_crate)
                .is_some_and(|crate_name| Some(crate_name) != own)
            {
                let mut search = std::ffi::OsString::from("dependency=");
                search.push(dir);
                extra.push(std::ffi::OsString::from("-L"));
                extra.push(search);
                break;
            }
        }
        searched.insert(dir.to_path_buf());
    }
    Ok(extra)
}

/// Record `value`, one `-L [KIND=]PATH`, when rustc searches it for
/// crates: the `dependency`, `crate` and `all` kinds, or no kind.
fn note_crate_search_path(value: &str, searched: &mut BTreeSet<std::path::PathBuf>) {
    let path = match value.split_once('=') {
        Some(("dependency" | "crate" | "all", path)) => path,
        Some(("native" | "framework", _)) => return,
        _ => value,
    };
    searched.insert(std::path::PathBuf::from(path));
}

/// The path of one `--extern [OPTIONS:]NAME=PATH`; `None` for a bare name.
fn extern_path(value: &str) -> Option<std::path::PathBuf> {
    value
        .split_once('=')
        .map(|(_, path)| std::path::PathBuf::from(path))
}

/// The crate a library file holds: `lib<crate>[-<hash>]` with `.rlib`,
/// `.rmeta` or a proc-macro's `.dylib`/`.so`, or `<crate>[-<hash>].dll`.
fn library_crate(file_name: &str) -> Option<&str> {
    let (stem, extension) = file_name.rsplit_once('.')?;
    let stem = match extension {
        "rlib" | "rmeta" | "dylib" | "so" => stem.strip_prefix("lib")?,
        "dll" => stem,
        _ => return None,
    };
    Some(
        stem.split_once('-')
            .map_or(stem, |(crate_name, _)| crate_name),
    )
}

#[cfg(test)]
pub mod tests {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    use sha2::Digest;
    use stow_types::artifact::ArtifactKind;
    use stow_types::bundle::{
        ArtifactBlobConfig, ArtifactBundleFile, ArtifactBundleManifest, STOW_RMETA_MEDIA_TYPE,
    };

    use super::{materialize_cached_file_blocking, write_artifacts};
    use crate::artifact_cache::CachedArtifactBundle;
    use crate::rustc_args::ParsedRustcArgs;

    fn failed_clone(source: &Path, staged: &Path) -> std::io::Result<Option<u64>> {
        use std::io::{Seek as _, Write as _};
        let mut observer = None;
        let copied = super::stage_open_file(
            &std::fs::File::open(source)?,
            staged,
            |mut input, mut output| {
                // A failed clone is free to change the length and cursor. The
                // copy must repair the same file, even with another open handle.
                observer = Some(std::fs::File::open(staged)?);
                input.seek(std::io::SeekFrom::End(0))?;
                output.write_all(b"partial clone longer than the completed input")?;
                Err(std::io::ErrorKind::Unsupported.into())
            },
        )?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut observer.unwrap(), &mut bytes)?;
        assert_eq!(bytes, std::fs::read(source)?);
        Ok(copied)
    }

    #[test]
    fn staging_never_overwrites_an_occupied_candidate() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let occupied = dir.path().join("occupied");
        std::fs::write(&source, b"second").unwrap();
        std::fs::write(&occupied, b"first").unwrap();
        for error in [
            super::clone_or_copy_new(&source, &occupied).unwrap_err(),
            failed_clone(&source, &occupied).unwrap_err(),
        ] {
            assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        }
        assert_eq!(std::fs::read(&occupied).unwrap(), b"first");
        let fresh = dir.path().join("fresh");
        assert_eq!(failed_clone(&source, &fresh).unwrap(), Some(6));
        assert_eq!(std::fs::read(&fresh).unwrap(), b"second");
    }

    #[cfg(unix)]
    #[test]
    fn failed_staging_releases_only_its_own_name_and_preserves_executable_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged");
        // A directory opens for reading but cannot supply file contents.
        assert!(failed_clone(dir.path(), &staged).is_err());
        assert!(!staged.exists());
        let executable = dir.path().join("executable");
        std::fs::write(&executable, b"build script").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o751)).unwrap();
        failed_clone(&executable, &staged).unwrap();
        assert_eq!(
            staged.metadata().unwrap().permissions(),
            executable.metadata().unwrap().permissions()
        );
    }

    #[cfg(unix)]
    #[test]
    fn staging_leaves_a_sibling_symlink_and_its_target_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let sibling = dir.path().join("sibling");
        let link = dir.path().join("link");
        std::fs::write(&source, b"incoming").unwrap();
        std::fs::write(&sibling, b"existing").unwrap();
        std::os::unix::fs::symlink(&sibling, &link).unwrap();
        assert_eq!(
            super::clone_or_copy_new(&source, &link).unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert!(link.is_symlink());
        assert_eq!(std::fs::read(&sibling).unwrap(), b"existing");
    }

    #[tokio::test]
    async fn incomplete_rust_library_writes_nothing_and_metadata_only_reuses_the_linked_bundle() {
        use stow_types::bundle::{ArtifactBundleFile, STOW_RLIB_MEDIA_TYPE};
        let root = tempfile::tempdir().unwrap();
        let mut parsed = semantic_test_parsed_args(&root.path().join("deps"));
        let host = "aarch64-apple-darwin";
        let mut bundle = semantic_test_bundle(
            root.path().join("cache"),
            root.path(),
            "libitoa-0123abcd.rmeta",
        );
        let metadata = bundle.outputs.pop().unwrap();
        let path = bundle.output_source_path(&metadata);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"test").unwrap();
        let linked = ArtifactBundleFile {
            file_name: "libitoa-0123abcd.rlib".into(),
            media_type: STOW_RLIB_MEDIA_TYPE.into(),
            sha256: hex::encode(sha2::Sha256::digest(b"archive")),
        };
        std::fs::write(bundle.output_source_path(&linked), b"archive").unwrap();
        bundle.outputs.push(linked);
        parsed.emit.insert("link".into());
        let error = super::write_artifacts(&parsed, &bundle, host)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("missing library outputs"),
            "{error}"
        );
        assert!(!parsed.output_rlib_path().unwrap().exists());
        bundle.outputs.push(metadata);
        parsed.emit.remove("link");
        super::write_artifacts(&parsed, &bundle, host)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(parsed.output_rmeta_path().unwrap()).unwrap(),
            b"test"
        );
        assert!(!parsed.output_rlib_path().unwrap().exists());
    }

    #[tokio::test]
    async fn mixed_library_restore_is_complete_before_success() {
        use stow_types::bundle::{
            ArtifactBundleFile, STOW_CDYLIB_MEDIA_TYPE, STOW_RLIB_MEDIA_TYPE,
            STOW_STATICLIB_MEDIA_TYPE,
        };
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("deps");
        let mut parsed = semantic_test_parsed_args(&out);
        let host = "x86_64-unknown-linux-gnu";
        parsed.target = Some(host.to_owned());
        parsed
            .crate_types
            .extend(["cdylib".into(), "staticlib".into()]);
        parsed.emit = ["link".into()].into();
        let mut bundle = semantic_test_bundle(
            root.path().join("cache"),
            root.path(),
            "libitoa-0123abcd.rlib",
        );
        bundle.outputs.clear();
        for (ext, media) in [
            ("rlib", STOW_RLIB_MEDIA_TYPE),
            ("so", STOW_CDYLIB_MEDIA_TYPE),
            ("a", STOW_STATICLIB_MEDIA_TYPE),
        ] {
            let file = ArtifactBundleFile {
                file_name: format!("libitoa-0123abcd.{ext}"),
                media_type: media.into(),
                sha256: hex::encode(sha2::Sha256::digest(ext.as_bytes())),
            };
            let path = bundle.output_source_path(&file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, ext).unwrap();
            bundle.outputs.push(file);
        }
        let mut metadata = parsed.clone();
        metadata.emit = ["metadata".into()].into();

        let meta = ArtifactBundleFile {
            file_name: "libitoa-0123abcd.rmeta".into(),
            media_type: stow_types::bundle::STOW_RMETA_MEDIA_TYPE.into(),
            sha256: hex::encode(sha2::Sha256::digest(b"metadata")),
        };
        std::fs::write(bundle.output_source_path(&meta), b"metadata").unwrap();
        bundle.outputs.push(meta);
        super::write_artifacts(&metadata, &bundle, host)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(metadata.output_rmeta_path().unwrap()).unwrap(),
            b"metadata"
        );
        assert!(!metadata.output_rlib_path().unwrap().exists());
        assert!(!metadata.output_cdylib_path(host).unwrap().unwrap().exists());
        assert!(
            !metadata
                .output_staticlib_path(host)
                .unwrap()
                .unwrap()
                .exists()
        );
        bundle.outputs.pop().unwrap();
        let archive = bundle.outputs.pop().unwrap();
        let err = super::write_artifacts(&parsed, &bundle, host)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("missing library outputs"), "{err}");
        assert!(!parsed.output_rlib_path().unwrap().exists());
        bundle.outputs.push(archive);
        super::write_artifacts(&parsed, &bundle, host)
            .await
            .unwrap();
        let alias = bundle.stable_alias_identity().unwrap();
        for ext in ["rlib", "so", "a"] {
            for name in ["expected", &alias] {
                assert_eq!(
                    std::fs::read(out.join(format!("libitoa-{name}.{ext}"))).unwrap(),
                    ext.as_bytes()
                );
            }
        }
    }

    /// `ParsedRustcArgs` fixture for the semantic-bundle test: an `itoa` lib
    /// unit whose `-C metadata` (`expected`) deliberately differs from the
    /// bundle's `c_metadata` (`0123abcd`) — the mismatch under test.
    pub fn semantic_test_parsed_args(out_dir: &Path) -> ParsedRustcArgs {
        ParsedRustcArgs {
            crate_name: "itoa".to_owned(),
            crate_types: vec!["lib".to_owned()],
            edition: None,
            features: BTreeSet::default(),
            cfgs: BTreeSet::default(),
            cfg_args: Vec::new(),
            check_cfgs: Vec::new(),
            emit: ["metadata".into()].into(),
            json: BTreeSet::default(),
            error_format: None,
            color: None,
            diagnostic_width: None,
            verbose: false,
            unused_externs_lint_flags: Vec::new(),
            cap_lints: Vec::new(),
            lint_flags: Vec::new(),
            input_path: Some(PathBuf::from(
                "/root/.cargo/registry/src/index.crates.io-0123abcd/itoa-1.0.18/src/lib.rs",
            )),
            target: Some("aarch64-apple-darwin".to_owned()),
            c_metadata: Some("expected".to_owned()),
            c_metadata_values: vec!["expected".to_owned()],
            out_dir: Some(out_dir.to_path_buf()),
            extra_filename: "-expected".to_owned(),
            opt_level: Some("0".to_owned()),
            debuginfo: None,
            panic_strategy: None,
            debug_assertions: Some(true),
            overflow_checks: None,
            strip: None,
            native_search_paths: Vec::new(),
            native_link_search_dirs: Vec::new(),
            library_search_paths: Vec::new(),
            link_libs: Vec::new(),
            bundled_static_libs: Vec::new(),
            build_script_out_dir: None,
            cargo_bin_name: false,
            extern_crates: Vec::new(),
            extern_proc_macro: false,
            bare_externs: Vec::new(),
            uncacheable_flags: Vec::new(),
            unrecognized_flags: Vec::new(),
            embed_metadata: None,
            embed_bitcode: false,
            deployment: stow_types::node_profile::DeploymentTargets::EMPTY,
            extra_codegen: Vec::new(),
            link_options: Vec::new(),
            virtual_path_remaps: Vec::new(),
        }
    }

    /// Cache entry fixture: a remote `itoa` artifact whose only output is
    /// `bundle_file`, staged under `cache_dir` with a lease lock in
    /// `temp_dir`.
    pub fn semantic_test_bundle(
        cache_dir: PathBuf,
        temp_dir: &Path,
        bundle_file: &str,
    ) -> CachedArtifactBundle {
        let lease_lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(temp_dir.join("lease.lock"))
            .and_then(crate::file_lock::FileLock::shared)
            .expect("create lease lock");
        let manifest = ArtifactBundleManifest {
            oci_reference: "ghcr.io/water-rs/stow-cache-v2-1.91.1:itoa.test".to_owned(),
            oci_digest: "sha256:test".to_owned(),
            config: ArtifactBlobConfig {
                dependency_identity: stow_types::identity::DependencyIdentity::leaf()
                    .expect("leaf identity"),
                compile_key: "0123456789abcdef0123456789abcdef".to_owned(),
                crate_name: stow_types::identity::CrateName::parse("itoa").unwrap(),
                crate_version: stow_types::identity::CrateVersion::new(
                    semver::Version::parse("1.0.17").unwrap(),
                ),
                c_metadata: stow_types::identity::CMetadata::parse("0123abcd").unwrap(),
                extra_filename: "-0123abcd".to_owned(),
                target: stow_types::identity::TargetTriple::parse("aarch64-apple-darwin").unwrap(),
                rustc_version: stow_types::identity::WireRustcVersion::parse("1.91.1").unwrap(),
                features_json: stow_types::identity::FeaturesJson::default(),
                dependency_c_metadata_json: stow_types::identity::DependencyCMetadataJson::default(
                ),
                dependency_compile_keys_json: "[]".to_owned(),
                profile: stow_types::platform::Profile {
                    opt_level: "0".to_owned(),
                    debuginfo: 0,
                    debug_assertions: true,
                    overflow_checks: true,
                    panic: stow_types::platform::PanicStrategy::Unwind,
                    strip: stow_types::platform::StripLevel::None,
                },
                emit: vec!["metadata".to_owned()],
                artifact_size: 4,
                compile_millis: 0,
                kind: ArtifactKind::Rlib,
                crate_types: vec![stow_types::artifact::RustCrateType::Lib],
                outputs: vec![ArtifactBundleFile {
                    file_name: bundle_file.to_owned(),
                    media_type: STOW_RMETA_MEDIA_TYPE.to_owned(),
                    sha256: hex::encode(sha2::Sha256::digest(b"test")),
                }],
                native: None,
                env_deps: Vec::new(),
                native_archive: None,
            },
            sigstore_signatures: Vec::new(),
        };
        let profile = manifest.config.profile.clone();
        let emit = manifest.config.emit.clone();
        let kind = manifest.config.kind.clone();
        let crate_types = manifest.config.crate_types.clone();
        CachedArtifactBundle {
            bundle_digest: None,
            target: "aarch64-apple-darwin".to_owned(),
            provenance: crate::artifact_cache::ArtifactProvenance::Remote,
            reach: stow_types::public_cache::Reach::Public,
            oci_reference: manifest.oci_reference,
            oci_digest: manifest.oci_digest,
            compile_key: manifest.config.compile_key.clone(),
            crate_name: manifest.config.crate_name.as_str().to_owned(),
            crate_version: manifest.config.crate_version.to_string(),
            c_metadata: manifest.config.c_metadata.as_str().to_owned(),
            features_json: manifest.config.features_json.raw(),
            dependency_c_metadata_json: manifest.config.dependency_c_metadata_json.raw(),
            dependency_compile_keys_json: manifest.config.dependency_compile_keys_json.clone(),
            dependency_instances_json: "[]".to_owned(),
            env_deps: Vec::new(),
            native: None,
            local_fingerprint: String::new(),
            rustc_vv: String::new(),
            min_glibc: None,
            diagnostics: crate::daemon::wrapper::RustcDiagnostics::default(),
            compile_millis: manifest.config.compile_millis,
            size_bytes: 0,
            profile,
            emit,
            kind,
            crate_types,
            outputs: manifest.config.outputs,
            sigstore_signatures: manifest.sigstore_signatures,
            tier: crate::state_db::CacheTier::CratesIo,
            entry_dir: cache_dir,
            rustc_version: "1.91.1".to_owned(),
            cache_key: "v2/aarch64-apple-darwin/0123abcd".to_owned(),
            verified_marker_version: None,
            verified_marker_policy: None,
            _lease_lock: lease_lock,
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn per_unit_closures_share_only_the_verified_copy() {
        use std::fs;
        use std::os::unix::fs::MetadataExt as _;
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("debug");
        let name = "libitoa-0123abcd.rmeta";
        let mut bundle = semantic_test_bundle(root.path().join("cache"), root.path(), name);
        let source = bundle.output_source_path(&bundle.outputs[0]);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, b"first").unwrap();
        bundle.outputs[0].sha256 = hex::encode(sha2::Sha256::digest(b"first"));
        let copies = super::closure::ClosureCopies::default();
        let gate = crate::wrapper_shim::ExecWriteGate::default();
        let units: Vec<_> = (0..16)
            .map(|i| profile.join(format!("build/unit/{i:016x}/out")))
            .collect();
        let serve = async |out: &Path| {
            super::materialize_original_outputs_gated(out, &bundle, Some(&copies), &gate).await
        };
        futures_util::future::try_join_all(units.iter().map(|out| serve(out)))
            .await
            .unwrap();
        let first = units[0].join(name);
        let copy = first.canonicalize().unwrap();
        assert!(copy.starts_with(profile.canonicalize().unwrap().join(".stow-closure")));
        assert_ne!(
            fs::metadata(&source).unwrap().ino(),
            fs::metadata(&copy).unwrap().ino()
        );
        for out in &units {
            let alias = out.join(name);
            assert!(fs::read_link(&alias).unwrap().is_relative());
            assert_eq!(alias.canonicalize().unwrap(), copy);
        }
        let before = fs::metadata(&first).unwrap();
        serve(&units[1]).await.unwrap();
        let after = fs::metadata(&first).unwrap();
        assert_eq!(before.ino(), after.ino());
        assert_eq!(before.modified().unwrap(), after.modified().unwrap());
        rewrite_with_preserved_mtime(&first, b"wrong");
        assert_eq!(fs::read(&source).unwrap(), b"first");
        serve(&units[1]).await.unwrap();
        assert_eq!(fs::read(&first).unwrap(), b"first");
        let deps = profile.join("deps");
        serve(&deps).await.unwrap();
        assert!(fs::symlink_metadata(deps.join(name)).unwrap().is_file());
        fs::write(&source, b"other").unwrap();
        bundle.outputs[0].sha256 = hex::encode(sha2::Sha256::digest(b"other"));
        super::materialize_original_outputs_gated(&units[1], &bundle, Some(&copies), &gate)
            .await
            .unwrap();
        fs::remove_file(&source).unwrap();
        assert_eq!(fs::read(&first).unwrap(), b"first");
        assert_eq!(fs::read(units[1].join(name)).unwrap(), b"other");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn closure_shares_linked_libraries_but_stages_scripts_as_executables() {
        use std::os::unix::fs::PermissionsExt as _;
        use stow_types::bundle::{
            STOW_BUILD_SCRIPT_MEDIA_TYPE, STOW_CDYLIB_MEDIA_TYPE, STOW_DYLIB_MEDIA_TYPE,
            STOW_PROC_MACRO_MEDIA_TYPE, STOW_STATICLIB_MEDIA_TYPE,
        };

        let root = tempfile::tempdir().unwrap();
        let copies = super::closure::ClosureCopies::default();
        let gate = crate::wrapper_shim::ExecWriteGate::default();
        for (name, media) in [
            ("libderive-0123abcd.so", STOW_PROC_MACRO_MEDIA_TYPE),
            ("libdep-0123abcd.dylib", STOW_DYLIB_MEDIA_TYPE),
            ("libffi-0123abcd.so", STOW_CDYLIB_MEDIA_TYPE),
            ("libdep-0123abcd.a", STOW_STATICLIB_MEDIA_TYPE),
            ("build-script-0123abcd", STOW_BUILD_SCRIPT_MEDIA_TYPE),
        ] {
            let mut bundle = semantic_test_bundle(root.path().join("cache"), root.path(), name);
            let source = bundle.output_source_path(&bundle.outputs[0]);
            std::fs::create_dir_all(source.parent().unwrap()).unwrap();
            std::fs::write(&source, name).unwrap();
            bundle.outputs[0].sha256 = hex::encode(sha2::Sha256::digest(name.as_bytes()));
            bundle.outputs[0].media_type = media.to_owned();
            let mut files = BTreeSet::new();
            for unit in ["first", "second"] {
                let out = root
                    .path()
                    .join("debug/build")
                    .join(unit)
                    .join("0123456789abcdef/out");
                super::materialize_original_outputs_gated(&out, &bundle, Some(&copies), &gate)
                    .await
                    .unwrap();
                let file = out.join(name);
                let metadata = std::fs::symlink_metadata(&file).unwrap();
                if media == STOW_BUILD_SCRIPT_MEDIA_TYPE {
                    assert!(metadata.is_file());
                    assert_eq!(metadata.permissions().mode() & 0o111, 0o111);
                } else {
                    assert!(metadata.is_symlink());
                }
                files.insert(file.canonicalize().unwrap());
            }
            assert_eq!(
                files.len(),
                if media == STOW_BUILD_SCRIPT_MEDIA_TYPE {
                    2
                } else {
                    1
                }
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn closure_rejects_a_redirected_store_and_a_bad_source() {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("debug");
        let out = profile.join("build/unit/0123456789abcdef/out");
        let alias = out.join("libdep-0123abcd.rlib");
        let source = root.path().join("source");
        std::fs::write(&source, b"bad").unwrap();
        let expected = hex::encode(sha2::Sha256::digest(b"good"));
        let copies = super::closure::ClosureCopies::default();
        let serve =
            || copies.materialize(&profile, &source, &alias, "compile-key", &expected, None);
        assert!(
            serve()
                .await
                .unwrap_err()
                .to_string()
                .contains("digest mismatch")
        );
        assert!(!alias.is_symlink());
        std::fs::write(&source, b"good").unwrap();
        serve().await.unwrap();
        let store = profile.join(".stow-closure");
        std::fs::rename(&store, root.path().join("outside")).unwrap();
        std::os::unix::fs::symlink(root.path().join("outside"), store).unwrap();
        assert!(
            serve()
                .await
                .unwrap_err()
                .to_string()
                .contains("invalid closure directory")
        );
    }

    /// A served build script is a real file at the path cargo asked
    /// rustc to write, runnable by the cargo that spawns it, whichever
    /// invocation spelling and output directory asked: one bundle serves
    /// the native and the `--target` builds alike.

    #[test]
    fn a_direct_extern_holding_a_served_closure_is_searched() {
        let root = tempfile::tempdir().expect("build dir");
        let unit = |name: &str, files: &[&str]| {
            let dir = root
                .path()
                .join("debug/build")
                .join(name)
                .join("0123456789abcdef/out");
            std::fs::create_dir_all(&dir).expect("unit out dir");
            for file in files {
                std::fs::write(dir.join(file), b"").expect("output");
            }
            dir
        };
        let served = unit(
            "semver",
            &[
                "libsemver-0123456789abcdef.rmeta",
                "libserde_core-fedcba9876543210.rlib",
            ],
        );
        // A closure that is one proc-macro library still needs the search.
        let derive = unit(
            "bytemuck",
            &[
                "libbytemuck-0123456789abcdef.rmeta",
                "libbytemuck_derive-fedcba9876543210.dylib",
            ],
        );
        let plain = unit("itoa", &["libitoa-0123456789abcdef.rmeta"]);
        let searched = unit(
            "memchr",
            &[
                "libmemchr-0123456789abcdef.rmeta",
                "libcfg_if-fedcba9876543210.rlib",
            ],
        );
        let outside = tempfile::tempdir().expect("outside dir");
        std::fs::write(outside.path().join("libother-0123456789abcdef.rlib"), b"").expect("output");
        std::fs::write(outside.path().join("libfar-0123456789abcdef.rmeta"), b"").expect("output");
        let args: Vec<std::ffi::OsString> = [
            "--extern".to_owned(),
            format!(
                "semver={}",
                served.join("libsemver-0123456789abcdef.rmeta").display()
            ),
            format!(
                "--extern=itoa={}",
                plain.join("libitoa-0123456789abcdef.rmeta").display()
            ),
            "--extern".to_owned(),
            format!(
                "bytemuck={}",
                derive.join("libbytemuck-0123456789abcdef.rmeta").display()
            ),
            "--extern".to_owned(),
            format!(
                "memchr={}",
                searched.join("libmemchr-0123456789abcdef.rmeta").display()
            ),
            format!("-Ldependency={}", searched.display()),
            "--extern".to_owned(),
            format!(
                "far={}",
                outside
                    .path()
                    .join("libfar-0123456789abcdef.rmeta")
                    .display()
            ),
        ]
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect();

        let extra =
            super::closure_search_args(&args, &[root.path().to_path_buf()]).expect("search args");
        assert_eq!(
            extra,
            [
                std::ffi::OsString::from("-L"),
                std::ffi::OsString::from(format!("dependency={}", served.display())),
                std::ffi::OsString::from("-L"),
                std::ffi::OsString::from(format!("dependency={}", derive.display())),
            ]
        );
    }

    #[test]
    fn a_build_script_is_served_as_an_executable_file_for_every_spelling() {
        smol::block_on(async {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let cache_dir = tempdir.path().join("cache-entry");
            std::fs::create_dir_all(cache_dir.join("files")).expect("cache files dir");
            let image = b"#!/bin/sh\nexit 0\n";
            let bundle_file = "build_script_build-0123abcd";
            std::fs::write(cache_dir.join("files").join(bundle_file), image).expect("image");
            let mut bundle = semantic_test_bundle(cache_dir, tempdir.path(), bundle_file);
            bundle.outputs = vec![ArtifactBundleFile {
                file_name: bundle_file.to_owned(),
                media_type: stow_types::bundle::STOW_BUILD_SCRIPT_MEDIA_TYPE.to_owned(),
                sha256: hex::encode(sha2::Sha256::digest(image)),
            }];
            bundle.kind = ArtifactKind::BuildScript;
            bundle.crate_types = vec![stow_types::artifact::RustCrateType::Bin];

            // A plain build, and a `--target` build whose cargo hands the
            // host unit the target's debug settings.
            for (label, codegen) in [
                ("native", vec![]),
                (
                    "target",
                    vec!["-C", "debuginfo=2", "-C", "split-debuginfo=unpacked"],
                ),
            ] {
                let out_dir = tempdir.path().join(label).join("build/pkg-aaaa");
                let out_dir_arg = out_dir.to_str().expect("utf8").to_owned();
                let mut args = vec![
                    "--crate-name",
                    "build_script_build",
                    "--edition=2021",
                    "/root/.cargo/registry/src/index.crates.io-0123abcd/itoa-1.0.18/build.rs",
                    "--crate-type",
                    "bin",
                    "--emit=dep-info,link",
                    "-C",
                    "metadata=expected",
                    "-C",
                    "extra-filename=-expected",
                ];
                args.extend(codegen);
                args.extend(["--out-dir", out_dir_arg.as_str()]);
                let args = args
                    .into_iter()
                    .map(std::ffi::OsString::from)
                    .collect::<Vec<_>>();
                let parsed = ParsedRustcArgs::parse(&args).expect("parse build script");
                assert!(parsed.is_build_script());

                write_artifacts(&parsed, &bundle, "aarch64-apple-darwin")
                    .await
                    .expect("serve the build script");

                let served = out_dir.join("build_script_build-expected");
                let metadata = std::fs::symlink_metadata(&served).expect("served file");
                assert!(metadata.is_file(), "{label}: a real file, not a link");
                assert_eq!(std::fs::read(&served).expect("read"), image, "{label}");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    assert_eq!(metadata.permissions().mode() & 0o111, 0o111, "{label}");
                }
            }
        });
    }

    /// Cargo's build-unit layout compiles a build script into its unit's
    /// `out` with no `-C extra-filename` and runs it from there under
    /// its bare crate name: the bundle's stable-named executable is
    /// served at exactly that path.
    #[test]
    fn a_build_script_is_served_where_the_build_unit_layout_runs_it() {
        smol::block_on(async {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let cache_dir = tempdir.path().join("cache-entry");
            std::fs::create_dir_all(cache_dir.join("files")).expect("cache files dir");
            let image = b"#!/bin/sh\nexit 0\n";
            let bundle_file = "build_script_build-0123abcd";
            std::fs::write(cache_dir.join("files").join(bundle_file), image).expect("image");
            let mut bundle = semantic_test_bundle(cache_dir, tempdir.path(), bundle_file);
            bundle.outputs = vec![ArtifactBundleFile {
                file_name: bundle_file.to_owned(),
                media_type: stow_types::bundle::STOW_BUILD_SCRIPT_MEDIA_TYPE.to_owned(),
                sha256: hex::encode(sha2::Sha256::digest(image)),
            }];
            bundle.kind = ArtifactKind::BuildScript;
            bundle.crate_types = vec![stow_types::artifact::RustCrateType::Bin];

            let out_dir = tempdir
                .path()
                .join("target/debug/build/itoa/0123456789abcdef/out");
            let args = [
                "--crate-name",
                "build_script_build",
                "--edition=2021",
                "/root/.cargo/registry/src/index.crates.io-0123abcd/itoa-1.0.18/build.rs",
                "--crate-type",
                "bin",
                "--emit=dep-info,link",
                "-C",
                "metadata=fedcba9876543210",
                "--out-dir",
                out_dir.to_str().expect("utf8"),
            ]
            .map(std::ffi::OsString::from);
            let parsed = ParsedRustcArgs::parse(&args).expect("parse build script");
            assert!(parsed.is_build_script());
            assert_eq!(parsed.extra_filename, "");

            write_artifacts(&parsed, &bundle, "aarch64-apple-darwin")
                .await
                .expect("serve the build script");

            let program = stow_types::cargo_layout::UnitDir::new(&out_dir)
                .expect("a build-unit out dir")
                .build_script_program("build_script_build")
                .expect("the program cargo runs");
            assert_eq!(program, out_dir.join("build_script_build"));
            let metadata = std::fs::symlink_metadata(&program).expect("served file");
            assert!(metadata.is_file(), "a real file, not a link");
            assert_eq!(std::fs::read(&program).expect("read"), image);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                assert_eq!(metadata.permissions().mode() & 0o111, 0o111);
            }
        });
    }

    #[test]
    fn missing_macro_debug_output_never_installs_the_program() {
        use stow_types::bundle::STOW_PROC_MACRO_MEDIA_TYPE;
        for (host, image) in [
            ("aarch64-apple-darwin", "libitoa-0123456789abcdef.dylib"),
            ("x86_64-pc-windows-msvc", "itoa-0123456789abcdef.dll"),
        ] {
            let root = tempfile::tempdir().unwrap();
            let out = root.path().join("deps");
            let cache = root.path().join("cache");
            let mut parsed = semantic_test_parsed_args(&out);
            parsed.target = None;
            parsed.emit = ["link".into()].into();
            parsed.crate_types = vec!["proc-macro".into()];
            parsed.debuginfo = Some("1".into());
            std::fs::create_dir_all(cache.join("files")).unwrap();
            std::fs::write(cache.join("files").join(image), b"test").unwrap();
            let mut bundle = semantic_test_bundle(cache, root.path(), image);
            bundle.target = host.into();
            bundle.c_metadata = "0123456789abcdef".into();
            bundle.kind = ArtifactKind::ProcMacro;
            bundle.crate_types = vec![stow_types::artifact::RustCrateType::ProcMacro];
            bundle.outputs[0].media_type = STOW_PROC_MACRO_MEDIA_TYPE.into();
            if host.ends_with("-apple-darwin") {
                let error = smol::block_on(write_artifacts(&parsed, &bundle, host)).unwrap_err();
                assert!(
                    error.to_string().contains("unsupported proc-macro"),
                    "{error}"
                );
                assert!(std::fs::read_dir(&out).unwrap().next().is_none());
            }
            parsed.extra_codegen.push(format!(
                "-C split-debuginfo={}",
                stow_types::rustc::cargo_default_split_debuginfo(host)
            ));
            let error = smol::block_on(write_artifacts(&parsed, &bundle, host)).unwrap_err();
            assert!(error.to_string().contains("missing debug file"), "{error}");
            assert!(std::fs::read_dir(&out).unwrap().next().is_none());
            let mut debug = bundle.outputs[0].clone();
            let format = parsed.proc_macro_debug(host).unwrap();
            debug.file_name =
                stow_types::rustc::macro_files::companion_name(format, image).unwrap();
            debug.media_type = format.media_type().into();
            std::fs::write(bundle.output_source_path(&debug), b"changed").unwrap();
            bundle.outputs.push(debug);
            assert_eq!(super::closure_outputs(&bundle).count(), 1);
            assert_eq!(super::requested_outputs(&parsed, &bundle).count(), 1);
            let error = smol::block_on(write_artifacts(&parsed, &bundle, host)).unwrap_err();
            assert!(error.to_string().contains("digest mismatch"), "{error}");
            assert!(std::fs::read_dir(&out).unwrap().next().is_none());
        }
    }

    #[test]
    fn accepts_semantic_bundle_file_name_mismatch() {
        smol::block_on(async {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let out_dir = tempdir.path().join("deps");
            let cache_dir = tempdir.path().join("cache-entry");
            let expected_file = "libitoa-expected.rmeta";
            let bundle_file = "libitoa-other.rmeta";
            let parsed = semantic_test_parsed_args(&out_dir);
            std::fs::create_dir_all(cache_dir.join("files")).expect("cache files dir");
            std::fs::write(cache_dir.join("files").join(bundle_file), b"test")
                .expect("write cached test artifact");
            let bundle = semantic_test_bundle(cache_dir, tempdir.path(), bundle_file);

            write_artifacts(&parsed, &bundle, "aarch64-apple-darwin")
                .await
                .expect("semantic bundle should be copied to expected output name");
            assert!(out_dir.join(expected_file).exists());
            assert!(out_dir.join("libitoa-0123456789abcdef.rmeta").exists());
            assert!(out_dir.join("itoa-expected.d").exists());
        });
    }

    #[test]
    fn corrupt_source_does_not_replace_an_output_or_stamp_it() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("cached");
        let output = dir.path().join("out");
        std::fs::write(&source, b"changed").unwrap();
        std::fs::write(&output, b"previous").unwrap();
        let expected = hex::encode(sha2::Sha256::digest(b"original"));
        assert!(
            materialize_cached_file_blocking(&source, &output, Some(&expected), false,).is_err()
        );
        assert_eq!(std::fs::read(&output).unwrap(), b"previous");
    }

    #[test]
    fn unchanged_verified_output_is_kept() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let source = tempdir.path().join("cache").join("lib.rlib");
        let output = tempdir.path().join("target").join("lib.rlib");
        std::fs::create_dir_all(source.parent().unwrap()).expect("source parent");
        std::fs::create_dir_all(output.parent().unwrap()).expect("output parent");
        std::fs::write(&source, b"artifact").expect("source");
        let sha256 = hex::encode(sha2::Sha256::digest(b"artifact"));

        assert!(
            materialize_cached_file_blocking(&source, &output, Some(&sha256), false,)
                .expect("first materialization")
        );
        assert!(
            !materialize_cached_file_blocking(&source, &output, Some(&sha256), false,)
                .expect("verified bytes avoid a copy")
        );
    }

    #[test]
    fn an_untrusted_build_script_cannot_pass_off_planted_bytes_as_verified() {
        let dir = tempfile::tempdir().expect("tempdir");
        let source = dir.path().join("source.rlib");
        let output = dir.path().join("deps/libvictim-abc.rlib");
        std::fs::create_dir_all(output.parent().unwrap()).expect("output parent");
        std::fs::write(&source, b"genuine artifact").expect("source");
        let sha256 = hex::encode(sha2::Sha256::digest(b"genuine artifact"));

        std::fs::write(&output, b"poisoned artifac").expect("plant");
        assert_eq!(
            std::fs::metadata(&output).expect("plant metadata").len(),
            std::fs::metadata(&source).expect("source metadata").len(),
            "the plant has to match the declared length or nothing is being tested"
        );
        // Plant a matching receipt beside the wrong bytes. The same
        // directory is writable to build scripts inside the sandbox.
        let marker_dir = output.parent().unwrap().join(".stow-materialized");
        std::fs::create_dir(&marker_dir).unwrap();
        let name = hex::encode(sha2::Sha256::digest(output.to_str().unwrap().as_bytes()));
        let meta = output.metadata().unwrap();
        let time = meta
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        std::fs::write(
            marker_dir.join(format!("{name}.marker")),
            format!(
                "stow-materialized-v1 {} {} {} {sha256}\n",
                meta.len(),
                time.as_secs(),
                time.subsec_nanos()
            ),
        )
        .unwrap();
        assert!(
            materialize_cached_file_blocking(&source, &output, Some(&sha256), false,)
                .expect("materialization"),
            "the plant must be replaced, not believed"
        );
        assert_eq!(
            std::fs::read(&output).expect("output"),
            b"genuine artifact",
            "the bytes left behind are the verified ones"
        );
    }

    pub fn rewrite_with_preserved_mtime(path: &std::path::Path, bytes: &[u8]) {
        use std::io::Write as _;
        let before = std::fs::metadata(path).unwrap();
        assert_eq!(before.len(), bytes.len() as u64);
        let mut file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.write_all(bytes).unwrap();
        file.set_modified(before.modified().unwrap()).unwrap();
        drop(file);
        let after = std::fs::metadata(path).unwrap();
        assert_eq!(after.len(), before.len());
        assert_eq!(after.modified().unwrap(), before.modified().unwrap());
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn restored_mtime_cannot_hide_rewritten_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("cached.rlib");
        let output = dir.path().join("output.rlib");
        std::fs::write(&source, b"first").unwrap();
        let sha = hex::encode(sha2::Sha256::digest(b"first"));
        let serve =
            || materialize_cached_file_blocking(&source, &output, Some(&sha), false).unwrap();
        assert!(serve());
        assert!(!serve());
        rewrite_with_preserved_mtime(&output, b"other");
        assert!(serve());
        assert_eq!(std::fs::read(output).unwrap(), b"first");
    }

    #[test]
    fn changed_output_is_replaced() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let source = tempdir.path().join("cache").join("lib.rlib");
        let output = tempdir.path().join("target").join("lib.rlib");
        std::fs::create_dir_all(source.parent().unwrap()).expect("source parent");
        std::fs::create_dir_all(output.parent().unwrap()).expect("output parent");
        std::fs::write(&source, b"artifact").expect("source");
        let sha256 = hex::encode(sha2::Sha256::digest(b"artifact"));

        materialize_cached_file_blocking(&source, &output, Some(&sha256), false)
            .expect("first materialization");
        std::fs::write(&output, b"changed!").expect("change materialized file with same length");
        // Force a distinct mtime even where a filesystem ticks coarsely.
        let changed = std::fs::File::options()
            .write(true)
            .open(&output)
            .expect("open changed output");
        changed
            .set_modified(
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
            )
            .expect("set changed output mtime");
        drop(changed);

        assert!(
            materialize_cached_file_blocking(&source, &output, Some(&sha256), false,)
                .expect("rewritten file is rejected")
        );
        assert_eq!(std::fs::read(&output).expect("output"), b"artifact");
    }

    /// The materialized output is a clone-or-copy of the cache entry,
    /// never a view of it: a rewrite of the cached source afterwards
    /// must not reach the bytes a build already materialized — a
    /// hardlink would carry it straight through.
    #[test]
    fn materialized_output_keeps_its_bytes_when_the_cache_entry_changes() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let source = tempdir.path().join("cache").join("lib.rlib");
        let output = tempdir.path().join("target").join("lib.rlib");
        std::fs::create_dir_all(source.parent().unwrap()).expect("source parent");
        std::fs::create_dir_all(output.parent().unwrap()).expect("output parent");
        std::fs::write(&source, b"artifact").expect("source");
        let sha256 = hex::encode(sha2::Sha256::digest(b"artifact"));

        materialize_cached_file_blocking(&source, &output, Some(&sha256), false)
            .expect("materialize cached file");

        std::fs::write(&source, b"replaced").expect("rewrite cache entry");
        assert_eq!(
            std::fs::read(&output).expect("output"),
            b"artifact",
            "a rewrite of the cache entry reached the materialized output"
        );
    }

    /// Two serves of one build can need the same dependency output at
    /// once. Every one of them must succeed and the output must be the
    /// cached bytes whole, whichever placement wins — from an empty path,
    /// and from a path holding other bytes of the same length, which every
    /// serve that finds them replaces while the others look the path up.
    #[test]
    fn concurrent_materializations_of_one_output_all_succeed() {
        const THREADS: usize = 32;
        const ROUNDS: usize = 20;
        let tempdir = tempfile::tempdir().expect("tempdir");
        let source = tempdir.path().join("cache").join("lib.rlib");
        let output_dir = tempdir.path().join("target").join("deps");
        std::fs::create_dir_all(source.parent().unwrap()).expect("source parent");
        std::fs::create_dir_all(&output_dir).expect("output parent");
        let contents = vec![0x5a_u8; 256 * 1024];
        std::fs::write(&source, &contents).expect("source");
        let sha256 = hex::encode(sha2::Sha256::digest(&contents));

        for expected in [Some(sha256.as_str()), None] {
            for round in 0..ROUNDS {
                let output = output_dir.join(format!("lib-{}-{round}.rlib", expected.is_some()));
                if round % 2 == 1 {
                    std::fs::write(&output, vec![0xa5_u8; contents.len()]).expect("stale output");
                }
                let barrier = std::sync::Barrier::new(THREADS);
                std::thread::scope(|scope| {
                    let handles: Vec<_> = (0..THREADS)
                        .map(|_| {
                            scope.spawn(|| {
                                barrier.wait();
                                materialize_cached_file_blocking(&source, &output, expected, false)
                            })
                        })
                        .collect();
                    for handle in handles {
                        handle
                            .join()
                            .expect("materializer thread")
                            .expect("every concurrent materialization succeeds");
                    }
                });
                assert_eq!(std::fs::read(&output).expect("output"), contents);
            }
        }
        let leftovers: Vec<_> = std::fs::read_dir(&output_dir)
            .expect("read dir")
            .map(|entry| entry.expect("entry").file_name())
            .filter(|name| {
                let name = name.to_string_lossy();
                name.starts_with(".stow-stage-")
            })
            .collect();
        assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");
    }

    #[test]
    fn dep_info_write_preserves_mtime_when_contents_match() {
        smol::block_on(async {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let path = tempdir.path().join("crate.d");
            super::write_file_if_changed(&path, b"crate: crate.d\n")
                .await
                .expect("initial write");
            // A fixed mtime far in the past: any rewrite moves it to now,
            // whatever the filesystem's timestamp granularity — no sleep
            // to step past a tick (stow#810).
            let before =
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
            std::fs::File::options()
                .write(true)
                .open(&path)
                .expect("open the dep-info file")
                .set_modified(before)
                .expect("set the dep-info mtime");
            super::write_file_if_changed(&path, b"crate: crate.d\n")
                .await
                .expect("idempotent write");
            let after = std::fs::metadata(&path)
                .expect("metadata after")
                .modified()
                .expect("mtime after");

            assert_eq!(before, after);
        });
    }

    #[test]
    fn replace_in_flight_is_absence_and_on_windows_a_refused_open() {
        assert!(super::replace_in_flight(&std::io::Error::from(
            std::io::ErrorKind::NotFound
        )));
        assert!(!super::replace_in_flight(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
        assert!(!super::replace_in_flight(&std::io::Error::from(
            std::io::ErrorKind::UnexpectedEof
        )));
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_DISK_FULL};
            let os = |code: u32| std::io::Error::from_raw_os_error(code as i32);
            assert!(super::replace_in_flight(&os(ERROR_ACCESS_DENIED)));
            assert!(!super::replace_in_flight(&os(ERROR_DISK_FULL)));
        }
    }

    /// Issue #1880: after `before_compile_receipt` wraps a compiled build-script
    /// binary into `<exe>.stow-real`, `materialize_local_build_stable_aliases`
    /// must clone the real compiled binary (`.stow-real`) rather than the stow
    /// wrapper launcher.
    #[test]
    fn materialize_local_build_stable_aliases_clones_real_build_script_binary_over_wrapper() {
        smol::block_on(async {
            let dir = tempfile::tempdir().expect("tempdir");
            let out_dir = dir.path().join("build/demo-abc/out");
            std::fs::create_dir_all(&out_dir).expect("create out_dir");
            let host = if cfg!(windows) {
                "x86_64-pc-windows-msvc"
            } else {
                "aarch64-apple-darwin"
            };
            let parsed = ParsedRustcArgs::parse(&[
                std::ffi::OsString::from("--crate-name"),
                std::ffi::OsString::from("build_script_build"),
                std::ffi::OsString::from("--crate-type"),
                std::ffi::OsString::from("bin"),
                std::ffi::OsString::from("--emit=dep-info,link"),
                std::ffi::OsString::from("-C"),
                std::ffi::OsString::from("metadata=cargo1111"),
                std::ffi::OsString::from("-C"),
                std::ffi::OsString::from("extra-filename=-cargo1111"),
                std::ffi::OsString::from("--out-dir"),
                out_dir.as_os_str().to_os_string(),
                std::ffi::OsString::from("build.rs"),
            ])
            .expect("parse build script");
            let exe_path = parsed
                .output_linked_image_path(host)
                .expect("exe path")
                .expect("some exe path");
            let real_path = crate::wrapper_shim::build_script_real_path(&exe_path);
            std::fs::write(&exe_path, b"STOW_WRAPPER_LAUNCHER_BYTES").expect("write wrapper");
            std::fs::write(&real_path, b"REAL_BUILD_SCRIPT_BINARY_BYTES").expect("write real");

            let identity = stow_types::public_cache::StableUnitIdentity {
                compile_key: "0123456789abcdef0123456789abcdef".to_owned(),
                c_metadata: "0123456789abcdef".to_owned(),
                extra_filename: "-0123456789abcdef".to_owned(),
                crate_name: "build_script_build".to_owned(),
                version: "1.0.0".to_owned(),
                source: stow_types::public_cache::UnitSource::CratesIo {
                    package: "demo".to_owned(),
                    version: "1.0.0".to_owned(),
                },
                reach: stow_types::public_cache::Reach::LocalOnly,
            };
            let alias_extra = "-0123456789abcdef-f1122334455667788";
            super::materialize_local_build_stable_aliases(
                &parsed,
                &identity,
                alias_extra,
                host,
                &crate::wrapper_shim::ExecWriteGate::default(),
            )
            .await
            .expect("materialize stable aliases");

            let expected_alias =
                super::parsed_with_stable_identity(&parsed, &identity.c_metadata, alias_extra)
                    .output_linked_image_path(host)
                    .expect("alias path")
                    .expect("some alias path");
            assert_eq!(
                std::fs::read(&expected_alias).expect("read alias"),
                b"REAL_BUILD_SCRIPT_BINARY_BYTES",
                "stable alias must contain the real build-script binary, not the wrapper shim"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(&expected_alias)
                    .expect("alias meta")
                    .permissions()
                    .mode();
                assert_ne!(
                    mode & 0o111,
                    0,
                    "build-script stable alias must preserve executable bit"
                );
            }
        });
    }

    /// Issue #1935: `write_artifacts_with_tracked_files_gated` must materialize
    /// cached bundle stable aliases directly from `bundle.output_source_path`
    /// with verified SHA-256 digests, avoiding a copy of the primary output in
    /// `out_dir`, keeping Linux FUSE virtual `CoW` aliases zero-byte in backing
    /// storage.
    #[test]
    fn write_artifacts_materializes_stable_aliases_directly_from_bundle_source() {
        smol::block_on(async {
            let dir = tempfile::tempdir().expect("tempdir");
            let entry_dir = dir.path().join("cache/entry");
            let files_dir = entry_dir.join("files");
            let out_dir = dir.path().join("target/debug/deps");
            std::fs::create_dir_all(&files_dir).expect("create files_dir");
            std::fs::create_dir_all(&out_dir).expect("create out_dir");

            let rmeta_bytes = b"cached-rmeta-payload-1935";
            let rmeta_name = "libitoa-0123abcd.rmeta";
            std::fs::write(files_dir.join(rmeta_name), rmeta_bytes).expect("write rmeta");
            let rmeta_sha = hex::encode(sha2::Sha256::digest(rmeta_bytes));

            let mut bundle = semantic_test_bundle(entry_dir, dir.path(), rmeta_name);
            bundle.provenance = crate::artifact_cache::ArtifactProvenance::Local;
            bundle.local_fingerprint = "f1122334455667788".to_owned();
            bundle.outputs[0].sha256.clone_from(&rmeta_sha);

            let parsed = semantic_test_parsed_args(&out_dir);
            super::write_artifacts_with_tracked_files_gated(
                &parsed,
                &bundle,
                "aarch64-apple-darwin",
                None,
                &crate::wrapper_shim::ExecWriteGate::default(),
            )
            .await
            .expect("write artifacts");

            let alias_id = bundle.stable_alias_identity().expect("alias_id");
            let alias_rmeta = out_dir.join(format!("libitoa-{alias_id}.rmeta"));
            assert_eq!(
                std::fs::read(&alias_rmeta).expect("read alias rmeta"),
                rmeta_bytes
            );
            assert_eq!(super::sha256_file(&alias_rmeta).unwrap(), rmeta_sha);
            rewrite_with_preserved_mtime(&alias_rmeta, &rmeta_bytes.map(|_| 0));
            write_artifacts(&parsed, &bundle, "aarch64-apple-darwin")
                .await
                .unwrap();
            assert_eq!(std::fs::read(alias_rmeta).unwrap(), rmeta_bytes);
        });
    }
}
