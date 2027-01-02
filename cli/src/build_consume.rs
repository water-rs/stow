//! The verified cache-consumption machinery `stow-build` reuses: the same
//! signed-index → digest-check → cosign-verify → inject chain the user CLI
//! runs, as a narrow facade over the CLI's internal modules. One
//! implementation serves both callers, so the builder cannot drift from the
//! verification a stranger's machine gets.

use std::path::Path;

use stow_types::index::ArtifactIndexRow;
use stow_types::rustc::ParsedRustcArgs;

use crate::artifact_cache::{self, CachedArtifactBundle};
use crate::fetch::{self, BundleRef};
use crate::inject;
use crate::verify;

use crate::config::StowConfig;
use crate::state_db::StateDb;

pub use crate::daemon::wrapper::ServedOutput as ArtifactNotifications;
pub use crate::index::IndexSlice;
pub use crate::inject::clone_or_copy_new;

/// The `--json=…artifacts…` notification lines a served unit owes cargo.
///
/// `parsed` is the invocation exactly as cargo spelled it; the result is
/// empty when it did not ask for artifact notifications. The CLI's
/// served decisions carry the same lines (stow#633).
///
/// # Errors
///
/// Returns an error when an emit kind the invocation requested has no
/// output path to name.
pub fn artifact_notifications(
    parsed: &ParsedRustcArgs,
    host: &str,
) -> stow_types::error::Result<ArtifactNotifications> {
    crate::build_served_output(
        parsed,
        host,
        &crate::daemon::wrapper::RustcDiagnostics::default(),
    )
}

/// Write notification `lines` to this process's stderr, each
/// `\n`-terminated and flushed. The caller must be the process cargo
/// spawned — cargo reads the notifications from its child (stow#633).
///
/// # Errors
///
/// A write or flush failure is an error, not a warning: exiting without
/// the lines leaves cargo blind to artifacts it was told were emitted.
pub fn write_artifact_notifications(
    lines: &ArtifactNotifications,
) -> stow_types::error::Result<()> {
    crate::write_served_output(lines)
}

/// The edge/registry/verify-mode configuration the consumption path loads
/// the same way the CLI does — opaque so the builder goes through the same
/// entry points a user invocation would.
#[derive(Debug)]
pub struct ConsumeConfig {
    config: StowConfig,
    slices: crate::index::ConfirmedSlices,
}

impl ConsumeConfig {
    /// Load the config from the environment exactly as the CLI does.
    ///
    /// The consumption path reads the index, the registry and the trust
    /// root and never the state database, and the builder's entry point
    /// is not this crate's, so the config carries a handle that is
    /// already closed: a state-database read added here fails instead of
    /// leaving a connection open at the builder's exit (stow#682).
    ///
    /// # Errors
    ///
    /// Returns an error when the environment config is invalid.
    pub fn load() -> stow_types::error::Result<Self> {
        Ok(Self {
            config: StowConfig::load(StateDb::closed())?,
            slices: crate::index::ConfirmedSlices::default(),
        })
    }

    /// The OCI registry base URL the config resolved — where the GHCR
    /// prefetch in `stow-build` pulls bundle blobs from.
    #[must_use]
    pub fn registry_base_url(&self) -> &str {
        &self.config.registry_base_url
    }

    /// The registry HTTP client every session of this process shares —
    /// the cell the index pull above draws from too.
    ///
    /// # Errors
    ///
    /// Whatever building the client fails with.
    pub async fn registry_http(&self) -> stow_types::error::Result<stow_oci::RegistryHttp> {
        self.config.patient_registry_http().await
    }
}

/// Pull and signature-verify the index slice for `(target, rustc_version)`,
/// revalidating against the registry even when the local pointer is fresh.
///
/// The build prefetch is the release-critical reader: the scheduler's
/// dependency gate dispatched this task because the published rows it
/// counted already exist — a slice served from `index_refresh_interval`'s
/// TTL cache can predate that publish and silently stage nothing for a
/// dependency the gate promised, which is exactly the own-node failure
/// consumption exists to prevent. `stow check`/`stow index status` keep
/// the TTL through [`crate::index::ensure_slice`]; this path does not,
/// and for the same reason it never falls back to the cached slice when
/// the registry cannot be asked.
///
/// # Errors
///
/// Returns an error when the registry cannot confirm the slice or the
/// slice fails verification; the build fails with it (stow#817).
pub async fn ensure_slice(
    config: &ConsumeConfig,
    target: &str,
    rustc_version: &str,
) -> stow_types::error::Result<IndexSlice> {
    Ok(config
        .slices
        .fetch(&config.config, target, rustc_version, None)
        .await?)
}

/// Pull and signature-verify one provisional pre-release index slice (stow#282).
///
/// Used only by `stow-build` during a pre-release preheat wave; verifies that
/// the slice's recorded `rustc_full_version` matches
/// `expected_rustc_full_version`. Consumer CLIs never pull provisional slices.
///
/// # Errors
///
/// Returns an error when the registry cannot confirm the provisional slice,
/// signature verification fails, or its recorded `rustc_full_version` does
/// not match `expected_rustc_full_version`.
pub async fn ensure_provisional_slice(
    config: &ConsumeConfig,
    target: &str,
    rustc_version: &str,
    expected_rustc_full_version: &str,
) -> stow_types::error::Result<IndexSlice> {
    Ok(config
        .slices
        .fetch(
            &config.config,
            target,
            rustc_version,
            Some(expected_rustc_full_version),
        )
        .await?)
}

/// A verified published bundle staged for a build task's sandbox, with the
/// two identity fields the capture wrapper cross-checks before injecting.
#[derive(Debug)]
pub struct ServedBundle {
    /// The stable compile key the bundle was published under.
    pub compile_key: String,
    /// The crate name the bundle's identity was verified against.
    pub crate_name: String,
    inner: CachedArtifactBundle,
}

/// Why a row the signed index names could not be staged.
///
/// The two are not the same failure and must not be handled the same way.
/// Bytes that never arrived are the ordinary state of a cache: the crate
/// has not been built for this slice yet, the edge is unreachable, GHCR
/// returned a 404. Bytes that arrived and then failed the digest,
/// identity or signature check are not ordinary at all — the signed index
/// vouched for that artifact, so either the publisher produced something
/// it cannot stand behind or someone has write access to the registry
/// they should not have. Compiling quietly past that would hide the one
/// class of bug the whole verification chain exists to surface, and it
/// would hide it on the machine that produces what every user installs.
#[derive(Debug)]
pub enum StageFailure {
    /// The bundle never arrived. The unit compiles; nothing is wrong.
    Unavailable(stow_types::error::Error),
    /// The bundle arrived and did not verify against what the signed
    /// index vouches for.
    Unverifiable(stow_types::error::Error),
}

impl std::fmt::Display for StageFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(error) | Self::Unverifiable(error) => error.fmt(f),
        }
    }
}

/// Download, digest-check, cosign-verify and stage the bundle `row` names
/// under `entry_dir`, for the build sandbox's read-only grant.
///
/// The chain is the wrapper's own: bytes stream from the edge byte path
/// digest-checked against the row's `bundle_digest`, the bundle's identity
/// fields must byte-match the signature-covered `oci/config.json`, and the
/// cosign signature must verify against the pinned `build-crate.yml`
/// identity — anything less and the call errors before a byte lands.
///
/// # Errors
///
/// [`StageFailure::Unavailable`] when the bundle could not be fetched,
/// [`StageFailure::Unverifiable`] when it arrived and failed any check.
pub async fn stage_verified_bundle(
    config: &ConsumeConfig,
    slice: &IndexSlice,
    row: &ArtifactIndexRow,
    entry_dir: &Path,
) -> Result<(), StageFailure> {
    let target = slice.index.header.target.as_str();
    let rustc_version = slice.index.header.rustc_version.as_str();
    let bundle_ref = BundleRef::from_index_row(target, rustc_version, row);
    let bytes = fetch::download_bundle_bytes(&config.config, &bundle_ref)
        .await
        .map_err(|error| {
            StageFailure::Unavailable(stow_types::error::Error::msg(format!(
                "fetch bundle for `{}` {}: {error}",
                row.crate_name, row.version
            )))
        })?;
    stage_bundle_bytes(config, slice, row, entry_dir, bytes)
        .await
        .map(drop)
}

/// The fetch-agnostic tail of [`stage_verified_bundle`].
///
/// Bytes already in hand, digest-checked against the row by whoever
/// fetched them, now parsed, identity-checked, cosign-verified and
/// staged. Returns the verified bindings for selecting dependent outputs.
/// The CI consume path reaches it from a GHCR digest pull; the
/// CLI's user path from the edge byte path.
///
/// # Errors
///
/// [`StageFailure::Unverifiable`] on any check failure; the caller owns
/// the fetch and reports transport failures itself.
pub async fn stage_bundle_bytes(
    config: &ConsumeConfig,
    slice: &IndexSlice,
    row: &ArtifactIndexRow,
    entry_dir: &Path,
    bytes: Vec<u8>,
) -> Result<Vec<stow_types::bundle::PublishedDependency>, StageFailure> {
    let bundle = verified_bundle(config, slice, row, bytes).await?;
    let dependencies = bundle
        .manifest
        .config
        .published_dependencies()
        .map_err(StageFailure::Unverifiable)?;
    // The store decodes and writes every output of the bundle, and the
    // candidates stage concurrently on one async thread — run inline it
    // made them take turns (stow#717).
    let entry_dir = entry_dir.to_path_buf();
    smol::unblock(move || artifact_cache::store_bundle_entry_dir(&entry_dir, &bundle))
        .await
        .map_err(StageFailure::Unverifiable)?;
    Ok(dependencies)
}

async fn verified_bundle(
    config: &ConsumeConfig,
    slice: &IndexSlice,
    row: &ArtifactIndexRow,
    bytes: Vec<u8>,
) -> Result<crate::fetch::ArtifactBundle, StageFailure> {
    let target = slice.index.header.target.as_str();
    let rustc_version = slice.index.header.rustc_version.as_str();
    // Past this point the bytes are in hand and the index vouched for
    // them, so every remaining failure is a statement about the artifact
    // rather than about reachability.
    let bundle = fetch::parse_downloaded_bundle(bytes, &row.bundle_digest)
        .await
        .map_err(StageFailure::Unverifiable)?;
    fetch::validate_bundle_identity(
        &bundle,
        row.crate_name.as_str(),
        row.c_metadata.as_str(),
        target,
        rustc_version,
    )
    .map_err(StageFailure::Unverifiable)?;
    verify::verify_bundle_signature(&config.config, &bundle)
        .await
        .map_err(StageFailure::Unverifiable)?;
    row.verify_config(&bundle.manifest.config)
        .map_err(StageFailure::Unverifiable)?;
    Ok(bundle)
}

/// Verify a consumed blob against its signed index row in the publisher.
///
/// # Errors
/// Returns an error for any digest, identity or signature mismatch.
pub async fn verified_config(
    config: &ConsumeConfig,
    slice: &IndexSlice,
    row: &ArtifactIndexRow,
    bytes: Vec<u8>,
) -> stow_types::error::Result<stow_types::bundle::ArtifactBlobConfig> {
    stow_types::registry::verify_oci_digest(&bytes, &row.bundle_digest)?;
    Ok(verified_bundle(config, slice, row, bytes)
        .await
        .map_err(|error| stow_types::stow_error!("{error}"))?
        .manifest
        .config)
}

/// Load a bundle [`stage_verified_bundle`] staged under `store_dir`, when
/// the entry exists and parses — a miss is exactly a cold cache and the
/// calling unit compiles.
///
/// # Errors
///
/// Returns an error when the entry exists but its manifest is unreadable.
pub fn load_served_bundle(
    store_dir: &Path,
    lease_dir: &Path,
    compile_key: &str,
) -> stow_types::error::Result<Option<ServedBundle>> {
    let Some(bundle) = artifact_cache::load_bundle_entry_dir(
        &store_dir.join(compile_key),
        lease_dir,
        compile_key,
    )?
    else {
        return Ok(None);
    };
    Ok(Some(ServedBundle {
        compile_key: bundle.compile_key.clone(),
        crate_name: bundle.crate_name.clone(),
        inner: bundle,
    }))
}

/// The script inputs of a refused serve. The builder can select a pair of
/// contradictory files from these observations before replaying the build.
#[derive(Debug)]
pub struct BuildScriptMismatch<'a> {
    /// Inputs declared by the signed dependency, if any.
    pub signed: Option<&'a stow_types::artifact::NativeArtifacts>,
    /// Inputs observed at the compiler, including the selected archive paths.
    pub observed: Box<stow_types::native_capture::CompilerInputs>,
    /// First unequal field, for diagnostics without revealing input values.
    pub field: &'static str,
    /// Position of the first difference within the field.
    pub index: usize,
}

/// Write the requested artifacts on a verified cache hit.
///
/// The inner error reports a script mismatch without writing outputs. A
/// mismatch alone does not establish that the dependency is unshareable.
///
/// # Errors
///
/// Returns an error when an input cannot be verified or an output cannot be materialized.
pub async fn serve_bundle_outputs<'a>(
    parsed: &ParsedRustcArgs,
    bundle: &'a ServedBundle,
    host: &str,
) -> stow_types::error::Result<Result<(), BuildScriptMismatch<'a>>> {
    let name = parsed.crate_name.clone();
    let out_dir = parsed.build_script_out_dir.clone();
    let dirs = parsed.native_link_search_dirs.clone();
    let observed = smol::unblock(move || {
        let cwd = std::env::current_dir()?;
        stow_types::native_capture::capture_inputs(&name, out_dir.as_deref(), &dirs, Some(&cwd))
    })
    .await?;
    let signed = bundle.inner.native.as_deref();
    let actual = stow_types::upload_plan::BuildScriptInputs::of(observed.inputs.as_ref());
    let expected = stow_types::upload_plan::BuildScriptInputs::of(signed);
    if let Some((field, index)) = expected.exact_mismatch(&actual) {
        return Ok(Err(BuildScriptMismatch {
            signed,
            observed: Box::new(observed),
            field,
            index,
        }));
    }
    for dep in &bundle.inner.env_deps {
        let matches = match (std::env::var(&dep.name), &dep.value) {
            (Err(std::env::VarError::NotPresent), None) => true,
            (Ok(value), Some(expected)) => {
                value == *expected
                    || stow_types::rustc::normalize_out_dir_env_value(
                        &value,
                        parsed.build_script_out_dir.as_deref(),
                    ) == *expected
            }
            _ => false,
        };
        if !matches {
            return Err(stow_types::stow_error!(
                "unshareable dependency {}: rustc environment {} differs",
                parsed.crate_name,
                dep.name
            ));
        }
    }
    inject::write_artifacts(parsed, &bundle.inner, host).await?;
    Ok(Ok(()))
}

/// The path spellings a generated input can leave in a compiled artifact.
#[derive(Debug)]
pub struct OutputDirectory(Vec<Vec<u8>>);

impl OutputDirectory {
    /// Collect both Cargo's spelling and the resolved directory.
    #[must_use]
    pub fn new(path: &Path) -> Self {
        Self(crate::build_script_cache::out_dir_needles(path))
    }

    /// Test the already verified output, including Windows wide strings.
    #[must_use]
    pub fn embedded_in(&self, bytes: &[u8]) -> bool {
        self.0.is_empty() || crate::build_script_cache::contains_any_bytes(bytes, &self.0)
    }
}

/// Only erase an output path that rustc used exclusively to locate input
/// files.
///
/// Even when no path bytes survive codegen, its length or hash can.
/// Unknown macro expansions and unreadable source pin the invocation.
#[must_use]
pub fn relocatable_env_paths(dep_info: &str, out_dir: &Path, cwd: Option<&Path>) -> bool {
    let deps = stow_types::rustc::parse_dep_info_env_deps(dep_info);
    let mut paths = std::collections::BTreeMap::new();
    for dep in deps {
        if let Some(value) = dep.value {
            if stow_types::rustc::is_ephemeral_out_dir_env(&dep.name) {
                if Path::new(&value) != out_dir {
                    return false;
                }
            } else if !Path::new(&value).starts_with(out_dir) {
                continue;
            }
            paths.insert(dep.name, false);
        }
    }
    if paths.is_empty() {
        return true;
    }
    let Ok(info) = crate::dep_info::parse_rustc_dep_info_content(dep_info) else {
        return false;
    };
    if !info.files.iter().any(|path| path.starts_with(out_dir)) {
        return false;
    }
    for path in info.files {
        if path.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        let path = if path.is_absolute() {
            path
        } else if let Some(cwd) = cwd {
            cwd.join(path)
        } else {
            return false;
        };
        let Ok(source) = std::fs::read_to_string(path) else {
            return false;
        };
        if !source.contains(['!', '#']) {
            continue;
        }
        let Ok(tokens) = source.parse::<proc_macro2::TokenStream>() else {
            return false;
        };
        if !check_path_uses(tokens, &mut paths, false) {
            return false;
        }
    }
    paths.values().all(|used| *used)
}

fn check_path_uses(
    tokens: proc_macro2::TokenStream,
    paths: &mut std::collections::BTreeMap<String, bool>,
    macro_tokens: bool,
) -> bool {
    use proc_macro2::Delimiter;
    use proc_macro2::TokenTree::{Group, Ident, Literal, Punct};
    let tokens: Vec<_> = tokens.into_iter().collect();
    for (i, token) in tokens.iter().enumerate() {
        match token {
            Literal(lit) if literal_name(lit).is_some_and(|key| paths.contains_key(&key)) => {
                return false;
            }
            Group(group) => {
                let prefix = &tokens[..i];
                if let [.., Ident(name), Punct(bang)] = prefix
                    && bang.as_char() == '!'
                    && (*name == "include" || *name == "include_bytes" || *name == "include_str")
                    && let Some(key) = include_env_name(group.stream())
                    && let Some(used) = paths.get_mut(&key)
                {
                    *used = true;
                    continue;
                }
                if let [.., Ident(name), Punct(bang)] = prefix
                    && bang.as_char() == '!'
                    && (*name == "env" || *name == "option_env")
                    && !known_env_name_or_disjoint_prefix(group.stream(), paths)
                {
                    return false;
                }
                // A call like std::env::var("OUT_DIR") passes the name as
                // data. Within a macro, even call-shaped tokens can instead
                // be matched and forwarded to env! by the expansion.
                let quoted = macro_tokens
                    || matches!(prefix, [.., Punct(p)] if matches!(p.as_char(), '!' | '#' | '$'))
                    || matches!(prefix, [.., Punct(bang), Ident(_)] if bang.as_char() == '!');
                if !quoted
                    && group.delimiter() == Delimiter::Parenthesis
                    && matches!(prefix, [.., Ident(_)])
                    && single_literal_argument(group.stream())
                {
                    continue;
                }
                if !check_path_uses(group.stream(), paths, quoted) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn single_literal_argument(args: proc_macro2::TokenStream) -> bool {
    use proc_macro2::TokenTree::{Literal, Punct};
    let mut args = args.into_iter();
    let Some(Literal(_)) = args.next() else {
        return false;
    };
    match args.next() {
        None => true,
        Some(Punct(comma)) => comma.as_char() == ',' && args.next().is_none(),
        _ => false,
    }
}

// A macro can compute an unrelated name, e.g. a Cargo binary lookup.
// Only a fixed first argument to concat! can rule out every path name.
// The caller still walks all arguments for nested reads and literals.
fn known_env_name_or_disjoint_prefix(
    args: proc_macro2::TokenStream,
    paths: &std::collections::BTreeMap<String, bool>,
) -> bool {
    use proc_macro2::TokenTree::{Group, Ident, Literal, Punct};
    let mut args = args.into_iter();
    match args.next() {
        Some(Literal(_)) => true,
        Some(Ident(name)) if name == "concat" => {
            let (Some(Punct(bang)), Some(Group(group))) = (args.next(), args.next()) else {
                return false;
            };
            let mut parts = group.stream().into_iter();
            let Some(Literal(first)) = parts.next() else {
                return false;
            };
            bang.as_char() == '!'
                && matches!(parts.next(), Some(Punct(comma)) if comma.as_char() == ',')
                && literal_name(&first)
                    .is_some_and(|prefix| paths.keys().all(|key| !key.starts_with(&prefix)))
        }
        _ => false,
    }
}

fn include_env_name(tokens: proc_macro2::TokenStream) -> Option<String> {
    use proc_macro2::TokenTree::{Group, Ident, Literal, Punct};
    let mut tokens: Vec<_> = tokens.into_iter().collect();
    if let [Ident(name), Punct(bang), Group(group)] = tokens.as_slice()
        && *name == "concat"
        && bang.as_char() == '!'
    {
        tokens = group.stream().into_iter().collect();
    }
    let [Ident(name), Punct(bang), Group(group), suffix @ ..] = tokens.as_slice() else {
        return None;
    };
    if *name != "env" || bang.as_char() != '!' {
        return None;
    }
    // Some build scripts export the generated filename separately.
    // Keep its env-dep. A macro may supply the filename as a parameter.
    let mut rest = suffix;
    while !rest.is_empty() {
        let [Punct(comma), tail @ ..] = rest else {
            return None;
        };
        if comma.as_char() != ',' {
            return None;
        }
        rest = match tail {
            [] => break,
            [Literal(_), next @ ..] => next,
            [Punct(dollar), Ident(_), next @ ..] if dollar.as_char() == '$' => next,
            [Ident(var), Punct(mark), Group(arg), next @ ..]
                if *var == "env"
                    && mark.as_char() == '!'
                    && matches!(
                        arg.stream().into_iter().collect::<Vec<_>>().as_slice(),
                        [Literal(_)]
                    ) =>
            {
                next
            }
            _ => return None,
        };
    }
    let args: Vec<_> = group.stream().into_iter().collect();
    let [Literal(key)] = args.as_slice() else {
        return None;
    };
    literal_name(key)
}

fn literal_name(key: &proc_macro2::Literal) -> Option<String> {
    litrs::StringLit::parse(key.to_string())
        .ok()
        .map(|lit| lit.value().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inject::tests::{semantic_test_bundle, semantic_test_parsed_args};
    use std::fs;
    use stow_types::native_capture::compiler_inputs;

    fn staged(root: &Path, native: stow_types::artifact::NativeArtifacts) -> ServedBundle {
        let mut inner = semantic_test_bundle(root.join("cache"), root, "libitoa-other.rmeta");
        let source = inner.output_source_path(&inner.outputs[0]);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(source, b"test").unwrap();
        inner.native = Some(Box::new(native));
        ServedBundle {
            compile_key: inner.compile_key.clone(),
            crate_name: inner.crate_name.clone(),
            inner,
        }
    }

    #[test]
    fn refused_archive_retains_the_file_selected_by_search_order() {
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("deps");
        let mut parsed = semantic_test_parsed_args(&out);
        let first = root.path().join("first");
        let second = root.path().join("second");
        for dir in [&first, &second] {
            fs::create_dir(dir).unwrap();
            fs::write(dir.join("libinput.a"), b"!<arch>\nsigned").unwrap();
        }
        parsed.native_link_search_dirs = vec![first.clone(), second];
        let native = compiler_inputs(
            &parsed.crate_name,
            None,
            &parsed.native_link_search_dirs,
            None,
        )
        .unwrap()
        .unwrap();
        let bundle = staged(root.path(), native);
        let serve = || smol::block_on(serve_bundle_outputs(&parsed, &bundle, &bundle.inner.target));
        let selected = first.join("libinput.a");
        fs::write(&selected, b"!<arch>\nconsumer").unwrap();
        let refusal = serve().unwrap().unwrap_err();
        assert_eq!((refusal.field, refusal.index), ("archives", 0));
        assert_eq!(refusal.observed.archives["libinput.a"], selected);
        assert_ne!(
            refusal.signed.unwrap().static_libs[0].bytes_sha256,
            refusal.observed.inputs.unwrap().static_libs[0].bytes_sha256
        );
        assert!(!out.exists());
        fs::remove_file(selected).unwrap();
        serve().unwrap().unwrap();
        assert_eq!(
            fs::read(out.join("libitoa-expected.rmeta")).unwrap(),
            b"test"
        );
    }

    #[test]
    fn script_mismatches_return_the_inputs_without_serving() {
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("deps");
        let script = root.path().join("debug/build/itoa-0123456789abcdef");
        let generated = script.join("out");
        fs::create_dir_all(&generated).unwrap();
        fs::write(script.join("output"), b"").unwrap();
        let input = generated.join("configuration.rs");
        fs::write(&input, b"original").unwrap();
        let mut parsed = semantic_test_parsed_args(&out);
        parsed.build_script_out_dir = Some(generated.clone());
        let native = compiler_inputs(&parsed.crate_name, Some(&generated), &[], None)
            .unwrap()
            .unwrap();
        let signed = native.out_dir_files[0].clone();
        let bundle = staged(root.path(), native);
        let serve = || smol::block_on(serve_bundle_outputs(&parsed, &bundle, &bundle.inner.target));
        fs::write(&input, b"changed").unwrap();
        let difference = serve().unwrap().unwrap_err();
        assert_eq!((difference.field, difference.index), ("generated", 0));
        assert_eq!(
            difference.signed.unwrap().out_dir_files,
            std::slice::from_ref(&signed)
        );
        let observed = &difference.observed.inputs.as_ref().unwrap().out_dir_files[0];
        assert_eq!(observed.relative_path, signed.relative_path);
        assert_ne!(observed.sha256, signed.sha256);
        let renamed = generated.join("renamed.rs");
        fs::rename(&input, &renamed).unwrap();
        let moved = serve().unwrap().unwrap_err();
        assert_ne!(
            moved.observed.inputs.unwrap().out_dir_files[0].relative_path,
            signed.relative_path
        );
        fs::remove_file(renamed).unwrap();
        assert!(serve().unwrap().unwrap_err().observed.inputs.is_none());
        assert!(!out.exists());
        fs::write(input, b"original").unwrap();
        serve().unwrap().unwrap();
        assert_eq!(
            fs::read(out.join("libitoa-expected.rmeta")).unwrap(),
            b"test"
        );
    }
}
