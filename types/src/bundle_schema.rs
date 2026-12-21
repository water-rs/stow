//! Schema/identity validation for assembled artifact bundles.
//!
//! The trusted publish stage assembles the bundle tar the edge later streams
//! byte-for-byte; before the tar is pushed it must prove to be a well-formed
//! stow bundle whose embedded config matches the stable public-cache identity,
//! because nothing between GHCR and the CLI inspects it again.

use std::io::Cursor;

use crate::artifact::RustCrateType;
use crate::bundle::{
    ArtifactBlobConfig, ArtifactBundleFile, ArtifactBundleManifest, STOW_BUILD_SCRIPT_MEDIA_TYPE,
    STOW_BUNDLE_MANIFEST_PATH, STOW_CDYLIB_MEDIA_TYPE, STOW_DYLIB_MEDIA_TYPE,
    STOW_PROC_MACRO_MEDIA_TYPE, STOW_RLIB_MEDIA_TYPE, STOW_RMETA_MEDIA_TYPE,
    STOW_STATICLIB_MEDIA_TYPE,
};
use crate::public_cache::stable_c_metadata_for_compile_key;

/// An assembled bundle failed schema or identity validation.
#[derive(Debug, thiserror::Error)]
#[error("invalid bundle: {0}")]
pub struct BundleSchemaError(pub String);

/// Validate an assembled bundle tar: it must carry a `manifest.json` whose
/// config names a stable public-cache identity and canonical output files.
///
/// # Errors
/// Returns [`BundleSchemaError`] when the tar cannot be read, the manifest is
/// missing or malformed, or the config's identity is inconsistent.
pub fn validate_bundle_schema(bytes: &[u8]) -> Result<(), BundleSchemaError> {
    let mut archive = tar::Archive::new(Cursor::new(bytes));
    let mut manifest_bytes = None::<Vec<u8>>;
    for entry in archive
        .entries()
        .map_err(|error| BundleSchemaError(format!("read bundle entries: {error}")))?
    {
        let mut entry =
            entry.map_err(|error| BundleSchemaError(format!("read bundle entry: {error}")))?;
        let path = entry
            .path()
            .map_err(|error| BundleSchemaError(format!("read bundle path: {error}")))?
            .to_string_lossy()
            .to_string();
        if path != STOW_BUNDLE_MANIFEST_PATH {
            continue;
        }
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut bytes)
            .map_err(|error| BundleSchemaError(format!("read bundle manifest payload: {error}")))?;
        manifest_bytes = Some(bytes);
        break;
    }
    let manifest_bytes = manifest_bytes
        .ok_or_else(|| BundleSchemaError("bundle is missing manifest.json".to_owned()))?;
    let manifest = serde_json::from_slice::<ArtifactBundleManifest>(&manifest_bytes)
        .map_err(|error| BundleSchemaError(format!("parse bundle manifest json: {error}")))?;
    validate_bundle_config_identity(&manifest.config)?;
    Ok(())
}

/// Check that a C-ABI library invocation can be restored in full.
///
/// # Errors
/// Reject missing, duplicated or undeclared files before any output is installed.
pub fn validate_library_outputs<'a, 'e>(
    types: &[RustCrateType],
    emit: impl IntoIterator<Item = &'e String>,
    files: impl IntoIterator<Item = &'a ArtifactBundleFile>,
) -> Result<(), BundleSchemaError> {
    let mut files = files.into_iter();
    if !types
        .iter()
        .any(|t| matches!(t, RustCrateType::Cdylib | RustCrateType::Staticlib))
    {
        if files.any(|f| {
            matches!(
                f.media_type.as_str(),
                STOW_CDYLIB_MEDIA_TYPE | STOW_STATICLIB_MEDIA_TYPE
            )
        }) {
            return Err(BundleSchemaError("undeclared C library".into()));
        }
        return Ok(());
    }
    let mut expected = std::collections::BTreeSet::new();
    let mut emit = emit.into_iter().peekable();
    let mut link = emit.peek().is_none();
    for mode in emit {
        match mode.as_str() {
            "metadata" => {
                expected.insert(STOW_RMETA_MEDIA_TYPE);
            }
            "link" => link = true,
            "dep-info" => (),
            other => {
                return Err(BundleSchemaError(format!(
                    "unsupported library emit {other}"
                )));
            }
        }
    }
    if link {
        for ty in types {
            expected.insert(match ty {
                RustCrateType::Lib | RustCrateType::Rlib => STOW_RLIB_MEDIA_TYPE,
                RustCrateType::Dylib => STOW_DYLIB_MEDIA_TYPE,
                RustCrateType::Cdylib => STOW_CDYLIB_MEDIA_TYPE,
                RustCrateType::Staticlib => STOW_STATICLIB_MEDIA_TYPE,
                RustCrateType::ProcMacro | RustCrateType::Bin => {
                    return Err(BundleSchemaError(
                        "incompatible C library crate types".into(),
                    ));
                }
            });
        }
    }
    if expected.is_empty() {
        return Err(BundleSchemaError(
            "library requested no restorable output".into(),
        ));
    }
    for file in files {
        if !expected.remove(file.media_type.as_str()) {
            return Err(BundleSchemaError(format!(
                "unexpected library output {}",
                file.file_name
            )));
        }
    }
    if !expected.is_empty() {
        return Err(BundleSchemaError(format!(
            "missing library outputs {expected:?}"
        )));
    }
    Ok(())
}

fn validate_bundle_config_identity(config: &ArtifactBlobConfig) -> Result<(), BundleSchemaError> {
    validate_library_outputs(&config.crate_types, &config.emit, &config.outputs)?;
    config
        .published_dependencies()
        .map_err(|e| BundleSchemaError(e.to_string()))?;
    let stable_c_metadata =
        stable_c_metadata_for_compile_key(&config.compile_key).map_err(|error| {
            BundleSchemaError(format!(
                "bundle compile_key {} is not a valid stable public-cache identity: {error}",
                config.compile_key
            ))
        })?;
    if stable_c_metadata != config.c_metadata.as_str() {
        return Err(BundleSchemaError(format!(
            "bundle c_metadata {} does not match stable compile_key prefix {}",
            config.c_metadata, stable_c_metadata
        )));
    }

    // The lib name — rustc's `--crate-name`, the stem every artifact file
    // is named after — is not `config.crate_name` underscored: `[lib]
    // name = "…"` names a lib target nothing like the package, and the
    // package is all the config carries (stow#578). Derive it from the
    // outputs instead: every artifact rustc writes is
    // `lib?<name>-<metadata>.<ext>`, so the outputs themselves name the
    // one lib name a bundle may hold.
    //
    // Every output carries the stable identity's name and nothing else:
    // the name cargo asked the builder's rustc for is that build's own,
    // hashed per invocation in cargo's shared layout and bare in its
    // build-unit one, so shipping it would make one node's bundle depend
    // on the layout that built it. A consumer is served at the names its
    // own cargo asks for.
    let mut lib_name = None::<String>;
    let mut file_names = std::collections::BTreeSet::new();

    for output in &config.outputs {
        if !file_names.insert(output.file_name.as_str()) {
            return Err(BundleSchemaError(format!(
                "bundle output {} appears twice",
                output.file_name
            )));
        }
        let (stem, kind) = classify_bundle_output(config, output)?;
        match &lib_name {
            Some(name) if *name != stem => {
                return Err(BundleSchemaError(format!(
                    "bundle outputs {} name two different lib stems ({name} and {stem})",
                    output.file_name
                )));
            }
            Some(_) => {}
            None => lib_name = Some(stem.clone()),
        }
        if !is_canonical_output(config, output, &stem, kind) {
            return Err(BundleSchemaError(format!(
                "bundle output {} is not named for stable metadata {}",
                output.file_name, config.c_metadata
            )));
        }
    }

    Ok(())
}

fn is_canonical_output(
    config: &ArtifactBlobConfig,
    output: &ArtifactBundleFile,
    stem: &str,
    kind: BundleOutputKind,
) -> bool {
    let canonical_stem = format!("lib{stem}{extra}", extra = config.extra_filename);
    match kind {
        BundleOutputKind::Executable => output.file_name == canonical_executable_name(config, stem),
        BundleOutputKind::Rlib => output.file_name == format!("{canonical_stem}.rlib"),
        BundleOutputKind::Rmeta => output.file_name == format!("{canonical_stem}.rmeta"),
        BundleOutputKind::CLibrary(prefix, ext) => {
            output.file_name == format!("{prefix}{stem}{}.{ext}", config.extra_filename)
        }
        BundleOutputKind::Dynamic => {
            // Dynamic output names are platform-shaped: unix takes
            // `lib<crate><extra>.{so,dylib}`, Windows takes
            // `<crate><extra>.dll` with no `lib` prefix.
            let prefix = if config.target.is_windows() {
                format!("{stem}{extra}.dll", extra = config.extra_filename)
            } else {
                format!("{canonical_stem}.")
            };
            output.file_name.starts_with(&prefix)
        }
    }
}

/// Which canonical check a bundle output participates in.
#[derive(Clone, Copy)]
enum BundleOutputKind {
    Rlib,
    Rmeta,
    Dynamic,
    CLibrary(&'static str, &'static str),
    Executable,
}

/// Read one bundle output: its lib stem and which canonical kind it is,
/// or the schema violation the name carries.
fn classify_bundle_output(
    config: &ArtifactBlobConfig,
    output: &ArtifactBundleFile,
) -> Result<(String, BundleOutputKind), BundleSchemaError> {
    let file_name = std::path::Path::new(&output.file_name);
    if file_name.components().count() != 1 {
        return Err(BundleSchemaError(format!(
            "bundle output {} is not a single path component",
            output.file_name
        )));
    }
    let stem = match output.media_type.as_str() {
        STOW_RLIB_MEDIA_TYPE => {
            return Ok((
                output_lib_stem(&output.file_name, "rlib")?,
                BundleOutputKind::Rlib,
            ));
        }
        STOW_RMETA_MEDIA_TYPE => {
            return Ok((
                output_lib_stem(&output.file_name, "rmeta")?,
                BundleOutputKind::Rmeta,
            ));
        }
        STOW_BUILD_SCRIPT_MEDIA_TYPE => {
            return Ok((
                output_executable_stem(&output.file_name, config.target.is_windows())?,
                BundleOutputKind::Executable,
            ));
        }
        STOW_CDYLIB_MEDIA_TYPE | STOW_STATICLIB_MEDIA_TYPE => {
            let (prefix, ext) = if output.media_type == STOW_CDYLIB_MEDIA_TYPE {
                crate::rustc::dynamic_library_naming(config.target.as_str())
            } else {
                crate::rustc::staticlib_naming(config.target.as_str())
            }
            .map_err(BundleSchemaError)?;
            let body = output
                .file_name
                .strip_prefix(prefix)
                .and_then(|name| name.strip_suffix(&format!(".{ext}")))
                .ok_or_else(|| malformed_output(&output.file_name))?;
            return Ok((
                artifact_stem(body, &output.file_name)?,
                BundleOutputKind::CLibrary(prefix, ext),
            ));
        }
        STOW_DYLIB_MEDIA_TYPE | STOW_PROC_MACRO_MEDIA_TYPE => {
            if config.target.is_windows() {
                output_windows_dynamic_stem(&output.file_name)?
            } else {
                output_dynamic_stem(&output.file_name)?
            }
        }
        other => {
            return Err(BundleSchemaError(format!(
                "bundle output {} has unsupported media type {}",
                output.file_name, other
            )));
        }
    };
    Ok((stem, BundleOutputKind::Dynamic))
}

/// The error an output name that names no rustc artifact shape raises.
fn malformed_output(file_name: &str) -> BundleSchemaError {
    BundleSchemaError(format!(
        "bundle output {file_name} does not match `lib?<crate>-<metadata>` artifact name shape"
    ))
}

/// Parse `<name>-<metadata>` from an artifact body: `<name>` is the lib
/// name (rustc's `--crate-name`, a crate identifier), `<metadata>` the
/// 16-hex `-C metadata`, which the caller then holds to the stable
/// identity's.
fn artifact_stem(body: &str, file_name: &str) -> Result<String, BundleSchemaError> {
    let (name, metadata) = body
        .rsplit_once('-')
        .ok_or_else(|| malformed_output(file_name))?;
    // A crate identifier is letters, digits and `_` and never opens with
    // a digit; rustc's metadata is 16 lowercase hex digits.
    let crate_identifier = !name.is_empty()
        && !name.as_bytes()[0].is_ascii_digit()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    let metadata_suffix = metadata.len() == 16
        && metadata
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !crate_identifier || !metadata_suffix {
        return Err(malformed_output(file_name));
    }
    Ok(name.to_owned())
}

/// The lib stem of a `lib<crate>-<metadata>.<ext>` output.
fn output_lib_stem(file_name: &str, ext: &str) -> Result<String, BundleSchemaError> {
    let body = file_name
        .strip_prefix("lib")
        .and_then(|rest| rest.strip_suffix(&format!(".{ext}")))
        .ok_or_else(|| malformed_output(file_name))?;
    artifact_stem(body, file_name)
}

/// The file name rustc gives a bundle's executable: `<crate><extra>`,
/// with `.exe` on Windows.
fn canonical_executable_name(config: &ArtifactBlobConfig, stem: &str) -> String {
    let suffix = if config.target.is_windows() {
        ".exe"
    } else {
        ""
    };
    format!("{stem}{extra}{suffix}", extra = config.extra_filename)
}

/// The crate stem of an executable output — `<crate>-<metadata>`, with
/// `.exe` on Windows.
fn output_executable_stem(file_name: &str, windows: bool) -> Result<String, BundleSchemaError> {
    let body = if windows {
        file_name.strip_suffix(".exe")
    } else {
        Some(file_name)
    }
    .ok_or_else(|| malformed_output(file_name))?;
    artifact_stem(body, file_name)
}

/// The lib stem of a unix dynamic output — `lib<crate>-<metadata>.<ext>`
/// with the extension whatever rustc emitted (`so`, `dylib`, …).
fn output_dynamic_stem(file_name: &str) -> Result<String, BundleSchemaError> {
    let body = file_name
        .strip_prefix("lib")
        .and_then(|rest| rest.split_once('.'))
        .map(|(body, _ext)| body)
        .ok_or_else(|| malformed_output(file_name))?;
    artifact_stem(body, file_name)
}

/// The lib stem of a Windows dynamic output — `<crate>-<metadata>.dll`
/// (and the `.dll.*` companions rustc writes beside it, like the
/// import library). Windows dynamic artifacts take no `lib` prefix, so
/// a name carrying one is not a stem the shape can ever have meant —
/// it is the unix spelling on the wrong platform.
fn output_windows_dynamic_stem(file_name: &str) -> Result<String, BundleSchemaError> {
    if file_name.starts_with("lib") {
        return Err(malformed_output(file_name));
    }
    let body = file_name
        .split_once(".dll")
        .map(|(body, _ext)| body)
        .ok_or_else(|| malformed_output(file_name))?;
    artifact_stem(body, file_name)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::validate_bundle_schema;
    use crate::artifact::{ArtifactKind, RustCrateType};
    use crate::bundle::{
        ArtifactBlobConfig, ArtifactBundleFile, ArtifactBundleManifest, STOW_BUNDLE_MANIFEST_PATH,
        STOW_RLIB_MEDIA_TYPE, STOW_RMETA_MEDIA_TYPE,
    };
    use crate::identity::{
        CMetadata, CrateName, DependencyCMetadataIdentity, DependencyCMetadataJson, FeaturesJson,
        TargetTriple, WireRustcVersion,
    };
    use crate::platform::{PanicStrategy, Profile, StripLevel};
    use tar::{Builder, Header};

    fn profile() -> Profile {
        Profile {
            opt_level: "0".to_owned(),
            debuginfo: 1,
            debug_assertions: true,
            overflow_checks: true,
            panic: PanicStrategy::Unwind,
            strip: StripLevel::None,
        }
    }

    fn bundle_file(file_name: &str, media_type: &str) -> ArtifactBundleFile {
        ArtifactBundleFile {
            file_name: file_name.to_owned(),
            media_type: media_type.to_owned(),
            sha256: "deadbeef".to_owned(),
        }
    }

    fn stable_config(outputs: Vec<ArtifactBundleFile>) -> ArtifactBlobConfig {
        let dependency_identity = DependencyCMetadataIdentity {
            crate_name: CrateName::parse("unicode_ident").unwrap(),
            c_metadata: CMetadata::parse("0e63365407e7f07c").unwrap(),
        };
        ArtifactBlobConfig {
            compile_key: "df1c5df8d44a9ede068e852b56a99270d4d6b905ee849e7f4861e2c13699f43e"
                .to_owned(),
            dependency_identity: crate::identity::DependencyIdentity::leaf()
                .expect("leaf identity"),
            crate_name: CrateName::parse("proc-macro2").unwrap(),
            crate_version: "1.0.106".parse().unwrap(),
            c_metadata: CMetadata::parse("df1c5df8d44a9ede").unwrap(),
            extra_filename: "-df1c5df8d44a9ede".to_owned(),
            target: TargetTriple::parse("aarch64-apple-darwin").unwrap(),
            rustc_version: WireRustcVersion::parse("1.91.1").unwrap(),
            features_json: FeaturesJson::canonicalize(vec![
                "default".to_owned(),
                "proc-macro".to_owned(),
            ])
            .unwrap(),
            dependency_compile_keys_json: serde_json::to_string(&[
                crate::bundle::PublishedDependency {
                    key: crate::identity::DependencyCompileKeyIdentity {
                        crate_name: dependency_identity.crate_name.clone(),
                        compile_key:
                            "0e63365407e7f07c2be3d7da23fc1e46fdf371b2b1e7030e54325461657e757f"
                                .into(),
                    },
                    target: TargetTriple::parse("aarch64-apple-darwin").unwrap(),
                    instance: Some("1".repeat(64)),
                },
            ])
            .unwrap(),
            dependency_c_metadata_json: DependencyCMetadataJson::from_sorted(vec![
                dependency_identity,
            ])
            .unwrap(),
            profile: profile(),
            emit: vec![
                "dep-info".to_owned(),
                "link".to_owned(),
                "metadata".to_owned(),
            ],
            artifact_size: 1,
            compile_millis: 0,
            kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Lib],
            outputs,
            native: None,
            env_deps: Vec::new(),
            native_archive: None,
        }
    }

    #[test]
    fn published_edges_require_complete_bindings() {
        let mut config = stable_config(Vec::new());
        let mut edges = config.published_dependencies().unwrap();
        config.dependency_compile_keys_json = serde_json::to_string(&[&edges[0].key]).unwrap();
        assert!(config.published_dependencies().is_err());
        edges[0].instance = Some("bad".into());
        config.dependency_compile_keys_json = serde_json::to_string(&edges).unwrap();
        assert!(config.published_dependencies().is_err());
        config.dependency_compile_keys_json = "[]".into();
        assert!(config.published_dependencies().is_err());
    }

    fn bundle_bytes(config: ArtifactBlobConfig) -> Vec<u8> {
        let manifest = ArtifactBundleManifest {
            oci_reference: "ghcr.io/water-rs/stow-cache-v2-1.91.1:proc-macro2.test".to_owned(),
            oci_digest: "sha256:test".to_owned(),
            config,
            sigstore_signatures: Vec::new(),
        };
        let manifest_json = serde_json::to_vec(&manifest).unwrap();
        let mut tar = Builder::new(Vec::new());
        let mut header = Header::new_gnu();
        header.set_size(manifest_json.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(
            &mut header,
            STOW_BUNDLE_MANIFEST_PATH,
            Cursor::new(manifest_json),
        )
        .unwrap();
        tar.into_inner().unwrap()
    }

    #[test]
    fn mixed_library_binds_the_full_platform_output_set() {
        use crate::bundle::{STOW_CDYLIB_MEDIA_TYPE, STOW_STATICLIB_MEDIA_TYPE};
        for (target, dynamic, archive) in [
            (
                "x86_64-unknown-linux-gnu",
                "libffi-df1c5df8d44a9ede.so",
                "libffi-df1c5df8d44a9ede.a",
            ),
            (
                "aarch64-apple-darwin",
                "libffi-df1c5df8d44a9ede.dylib",
                "libffi-df1c5df8d44a9ede.a",
            ),
            (
                "x86_64-pc-windows-msvc",
                "ffi-df1c5df8d44a9ede.dll",
                "ffi-df1c5df8d44a9ede.lib",
            ),
            (
                "wasm32-unknown-unknown",
                "ffi-df1c5df8d44a9ede.wasm",
                "libffi-df1c5df8d44a9ede.a",
            ),
        ] {
            let mut config = stable_config(vec![
                bundle_file("libffi-df1c5df8d44a9ede.rlib", STOW_RLIB_MEDIA_TYPE),
                bundle_file(dynamic, STOW_CDYLIB_MEDIA_TYPE),
                bundle_file(archive, STOW_STATICLIB_MEDIA_TYPE),
                bundle_file("libffi-df1c5df8d44a9ede.rmeta", STOW_RMETA_MEDIA_TYPE),
            ]);
            config.target = TargetTriple::parse(target).unwrap();
            config.crate_types = vec![
                RustCrateType::Cdylib,
                RustCrateType::Rlib,
                RustCrateType::Staticlib,
            ];
            config.emit = vec!["link".into(), "metadata".into()];
            validate_bundle_schema(&bundle_bytes(config.clone())).unwrap();
            for i in 0..config.outputs.len() {
                let mut partial = config.clone();
                partial.outputs.remove(i);
                assert!(validate_bundle_schema(&bundle_bytes(partial)).is_err());
            }
            let mut wrong = config.clone();
            wrong.outputs[1].file_name.push_str(".extra");
            assert!(validate_bundle_schema(&bundle_bytes(wrong)).is_err());
            config.emit.remove(0);
            assert!(validate_bundle_schema(&bundle_bytes(config.clone())).is_err());
            config.outputs.drain(..3);
            validate_bundle_schema(&bundle_bytes(config)).unwrap();
        }
    }

    #[test]
    fn validate_bundle_schema_rejects_stable_bundle_without_canonical_output_names() {
        let bytes = bundle_bytes(stable_config(vec![
            bundle_file("libproc_macro2-68afcc2f66100859.rlib", STOW_RLIB_MEDIA_TYPE),
            bundle_file(
                "libproc_macro2-68afcc2f66100859.rmeta",
                STOW_RMETA_MEDIA_TYPE,
            ),
        ]));

        assert!(validate_bundle_schema(&bytes).is_err());
    }

    #[test]
    fn validate_bundle_schema_accepts_windows_proc_macro_without_lib_prefix() {
        // Windows dynamic artifacts are `<crate><extra>.dll` — no `lib`
        // prefix — so a windows-target proc-macro bundle must not be held
        // to the unix stem (stow#431).
        let mut config = stable_config(vec![bundle_file(
            "dyn_stack_macros-df1c5df8d44a9ede.dll",
            crate::bundle::STOW_PROC_MACRO_MEDIA_TYPE,
        )]);
        config.crate_name = CrateName::parse("dyn-stack-macros").unwrap();
        config.target = TargetTriple::parse("x86_64-pc-windows-msvc").unwrap();
        config.kind = ArtifactKind::ProcMacro;
        config.crate_types = vec![RustCrateType::ProcMacro];

        validate_bundle_schema(&bundle_bytes(config)).unwrap();
    }

    #[test]
    fn validate_bundle_schema_rejects_windows_proc_macro_with_lib_prefix() {
        let mut config = stable_config(vec![bundle_file(
            "libdyn_stack_macros-df1c5df8d44a9ede.dll",
            crate::bundle::STOW_PROC_MACRO_MEDIA_TYPE,
        )]);
        config.crate_name = CrateName::parse("dyn-stack-macros").unwrap();
        config.target = TargetTriple::parse("x86_64-pc-windows-msvc").unwrap();
        config.kind = ArtifactKind::ProcMacro;
        config.crate_types = vec![RustCrateType::ProcMacro];

        assert!(validate_bundle_schema(&bundle_bytes(config)).is_err());
    }

    #[test]
    fn validate_bundle_schema_accepts_stable_bundle_with_canonical_output_names() {
        let bytes = bundle_bytes(stable_config(vec![
            bundle_file("libproc_macro2-df1c5df8d44a9ede.rlib", STOW_RLIB_MEDIA_TYPE),
            bundle_file(
                "libproc_macro2-df1c5df8d44a9ede.rmeta",
                STOW_RMETA_MEDIA_TYPE,
            ),
        ]));

        validate_bundle_schema(&bytes).unwrap();
    }

    /// The copy of an output under the name cargo asked the builder for
    /// is that build's own, never part of a node: hashed per invocation
    /// in cargo's shared layout, bare in its build-unit one.
    #[test]
    fn validate_bundle_schema_rejects_cargos_names_beside_the_canonical_ones() {
        let shared = stable_config(vec![
            bundle_file("libproc_macro2-df1c5df8d44a9ede.rlib", STOW_RLIB_MEDIA_TYPE),
            bundle_file("libproc_macro2-57f123ce754eb51b.rlib", STOW_RLIB_MEDIA_TYPE),
        ]);
        let mut build_unit = stable_config(vec![
            bundle_file(
                "build_script_build-df1c5df8d44a9ede",
                crate::bundle::STOW_BUILD_SCRIPT_MEDIA_TYPE,
            ),
            bundle_file(
                "build_script_build",
                crate::bundle::STOW_BUILD_SCRIPT_MEDIA_TYPE,
            ),
        ]);
        build_unit.kind = ArtifactKind::BuildScript;
        build_unit.crate_types = vec![RustCrateType::Bin];
        for config in [shared, build_unit] {
            assert!(validate_bundle_schema(&bundle_bytes(config)).is_err());
        }
    }

    #[test]
    fn validate_bundle_schema_rejects_an_output_named_twice() {
        let bytes = bundle_bytes(stable_config(vec![
            bundle_file("libproc_macro2-df1c5df8d44a9ede.rlib", STOW_RLIB_MEDIA_TYPE),
            bundle_file("libproc_macro2-df1c5df8d44a9ede.rlib", STOW_RLIB_MEDIA_TYPE),
        ]));

        let error = validate_bundle_schema(&bytes).expect_err("a repeated output must fail");
        assert!(error.to_string().contains("appears twice"), "{error}");
    }

    #[test]
    fn validate_bundle_schema_accepts_a_lib_name_that_is_not_the_package_name() {
        // `new_debug_unreachable` declares `[lib] name = "debug_unreachable"`,
        // so rustc names the outputs after the lib target — the package
        // name in `config.crate_name` never enters the file names (stow#578).
        let mut config = stable_config(vec![
            bundle_file(
                "libdebug_unreachable-df1c5df8d44a9ede.rlib",
                STOW_RLIB_MEDIA_TYPE,
            ),
            bundle_file(
                "libdebug_unreachable-df1c5df8d44a9ede.rmeta",
                STOW_RMETA_MEDIA_TYPE,
            ),
        ]);
        config.crate_name = CrateName::parse("new_debug_unreachable").unwrap();

        validate_bundle_schema(&bundle_bytes(config)).unwrap();
    }

    #[test]
    fn validate_bundle_schema_rejects_outputs_naming_two_lib_stems() {
        let bytes = bundle_bytes(stable_config(vec![
            bundle_file(
                "libdebug_unreachable-df1c5df8d44a9ede.rlib",
                STOW_RLIB_MEDIA_TYPE,
            ),
            bundle_file("libitoa-df1c5df8d44a9ede.rmeta", STOW_RMETA_MEDIA_TYPE),
        ]));

        let error = validate_bundle_schema(&bytes).expect_err("mixed stems must fail");
        assert!(
            error.to_string().contains("two different lib stems"),
            "{error}"
        );
    }

    #[test]
    fn validate_bundle_schema_rejects_a_wrong_extra_filename() {
        // The outputs share a stem but carry a metadata suffix that is not
        // the config's `extra_filename` — no canonical output exists for
        // the identity the bundle claims.
        let bytes = bundle_bytes(stable_config(vec![
            bundle_file("libproc_macro2-68afcc2f66100859.rlib", STOW_RLIB_MEDIA_TYPE),
            bundle_file(
                "libproc_macro2-68afcc2f66100859.rmeta",
                STOW_RMETA_MEDIA_TYPE,
            ),
        ]));

        let error = validate_bundle_schema(&bytes).expect_err("a wrong extra_filename must fail");
        assert!(
            error
                .to_string()
                .contains("is not named for stable metadata df1c5df8d44a9ede"),
            "{error}"
        );
    }

    #[test]
    fn validate_bundle_schema_accepts_a_build_script_executable() {
        let mut config = stable_config(vec![bundle_file(
            "build_script_build-df1c5df8d44a9ede",
            crate::bundle::STOW_BUILD_SCRIPT_MEDIA_TYPE,
        )]);
        config.kind = ArtifactKind::BuildScript;
        config.crate_types = vec![RustCrateType::Bin];
        validate_bundle_schema(&bundle_bytes(config)).unwrap();
    }

    #[test]
    fn validate_bundle_schema_rejects_a_build_script_without_its_canonical_name() {
        let mut config = stable_config(vec![bundle_file(
            "build_script_build-68afcc2f66100859",
            crate::bundle::STOW_BUILD_SCRIPT_MEDIA_TYPE,
        )]);
        config.kind = ArtifactKind::BuildScript;
        config.crate_types = vec![RustCrateType::Bin];
        assert!(validate_bundle_schema(&bundle_bytes(config)).is_err());
    }

    #[test]
    fn validate_bundle_schema_accepts_a_windows_build_script() {
        let mut config = stable_config(vec![bundle_file(
            "build_script_build-df1c5df8d44a9ede.exe",
            crate::bundle::STOW_BUILD_SCRIPT_MEDIA_TYPE,
        )]);
        config.target = TargetTriple::parse("x86_64-pc-windows-msvc").unwrap();
        config.kind = ArtifactKind::BuildScript;
        config.crate_types = vec![RustCrateType::Bin];
        validate_bundle_schema(&bundle_bytes(config)).unwrap();
    }

    #[test]
    fn artifact_blob_config_env_deps_is_backwards_compatible_and_omitted_when_empty() {
        let config = stable_config(vec![bundle_file(
            "libproc_macro2-df1c5df8d44a9ede.rlib",
            crate::bundle::STOW_RLIB_MEDIA_TYPE,
        )]);
        let json = serde_json::to_string(&config).expect("serialize empty env_deps");
        assert!(
            !json.contains("env_deps"),
            "empty env_deps must be omitted from JSON: {json}"
        );
        let decoded: ArtifactBlobConfig =
            serde_json::from_str(&json).expect("deserialize legacy JSON without env_deps");
        assert_eq!(decoded.env_deps, []);

        let mut with_env = config;
        with_env.env_deps = vec![
            crate::rustc::EnvDep {
                name: "CARGO_PKG_VERSION".to_owned(),
                value: Some("1.0.106".to_owned()),
            },
            crate::rustc::EnvDep {
                name: "OPTIONAL_SWITCH".to_owned(),
                value: None,
            },
        ];
        let with_env_json = serde_json::to_string(&with_env).expect("serialize env_deps");
        let round_trip: ArtifactBlobConfig =
            serde_json::from_str(&with_env_json).expect("deserialize env_deps");
        assert_eq!(round_trip.env_deps, with_env.env_deps);
    }
}
